//! Evicting suspended sandboxes' local snapshots when the node's disk runs
//! low, and restoring them from the object store when they are used again.
//!
//! Eviction never deletes the stored state: every suspend uploads it to the
//! object store first, so the local files are a cache. The least-frequently-
//! used suspended sandboxes go first, ordered by how often they resumed, then
//! by when they last did, then by when they were suspended.

use std::sync::Arc;
use std::time::Duration;

use tonic::Status;

use burrow_proto::common::v1 as common;

use super::{RunningSandbox, SandboxManager};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    pub(super) id: String,
    pub(super) access_count: u64,
    pub(super) last_access_unix_ms: i64,
    pub(super) suspended_at: i64,
}

/// Orders candidates least-frequently-used first: fewer resumes, then older
/// last resume, then older suspension, then id.
pub(super) fn rank(candidates: &mut [Candidate]) {
    candidates.sort_by(|a, b| {
        (a.access_count, a.last_access_unix_ms, a.suspended_at, &a.id).cmp(&(
            b.access_count,
            b.last_access_unix_ms,
            b.suspended_at,
            &b.id,
        ))
    });
}

fn guest_os_of(record: &common::Sandbox) -> burrow_vmm::Guest {
    burrow_vmm::Guest::from_record(
        &record.guest_os,
        &record.template_kind,
        &record.template_boot,
    )
    .unwrap_or_default()
}

impl SandboxManager {
    /// Runs the state eviction policy every `every`, while it is enabled and
    /// the node has an object store to keep the evicted state in.
    pub async fn evict_states(&self, every: Duration) {
        if !self.config.state_eviction.is_enabled() || self.config.object_store.is_none() {
            return;
        }
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match self.evict_once().await {
                Ok(0) => {}
                Ok(evicted) => tracing::info!(evicted, "evicted suspended sandbox state"),
                Err(err) => {
                    tracing::warn!(
                        err = err.message(),
                        "could not evict suspended sandbox state"
                    )
                }
            }
        }
    }

    /// One pass of the eviction policy: evicts least-frequently-used
    /// suspended sandboxes until free disk reaches the target, returning how
    /// many were evicted.
    pub(crate) async fn evict_once(&self) -> Result<usize, Status> {
        let policy = self.config.state_eviction;
        if !policy.is_enabled() || self.config.object_store.is_none() {
            return Ok(0);
        }
        let dir = self.config.disk_dir();
        let (mut free, _) = crate::diskcap::filesystem_space(&dir)
            .map_err(|err| Status::internal(format!("measuring {}: {err}", dir.display())))?;
        if free >= policy.below_free_bytes {
            return Ok(0);
        }
        let mut candidates = self.eviction_candidates().await;
        rank(&mut candidates);
        let mut evicted = 0;
        for candidate in candidates {
            if free >= policy.until_free_bytes {
                break;
            }
            let Some(sandbox) = self.sandboxes.lock().await.get(&candidate.id).cloned() else {
                continue;
            };
            let _guard = sandbox.durable.eviction.lock().await;
            if self.require_settled(sandbox.id()).is_err()
                || self.creating.lock().await.contains_key(sandbox.id())
            {
                continue;
            }
            match self.storage.evict_state(&sandbox).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    tracing::warn!(
                        sandbox = sandbox.id(),
                        err = err.message(),
                        "could not evict suspended sandbox state"
                    );
                    continue;
                }
            }
            evicted += 1;
            free = crate::diskcap::filesystem_space(&dir).map_or(free, |(free, _)| free);
        }
        if evicted > 0 && free < policy.until_free_bytes {
            tracing::warn!(
                free_mib = free / burrow_common::disk::MIB,
                target_mib = policy.until_free_bytes / burrow_common::disk::MIB,
                "evicted every eligible suspended sandbox and free disk is still below the target"
            );
        }
        Ok(evicted)
    }

    async fn eviction_candidates(&self) -> Vec<Candidate> {
        let sandboxes: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        let creating = self.creating.lock().await;
        let mut candidates = Vec::new();
        for sandbox in sandboxes {
            if creating.contains_key(sandbox.id())
                || !sandbox.is_suspended()
                || sandbox.durable.is_fenced()
                || sandbox.durable.is_evicted()
                || self.require_settled(sandbox.id()).is_err()
                || !self.storage.is_movable(&sandbox)
            {
                continue;
            }
            let Some(stored) = sandbox.durable.stored.lock().unwrap().clone() else {
                continue;
            };
            if stored.is_evicted
                || !stored.is_published
                || stored.manifest.state != crate::durable::STATE_SUSPENDED
                || !stored.manifest.checkpoint.is_empty()
                || stored.manifest.is_machine()
            {
                continue;
            }
            candidates.push(Candidate {
                id: sandbox.id().to_string(),
                access_count: stored.access_count,
                last_access_unix_ms: stored.last_access_unix_ms,
                suspended_at: sandbox.suspended_at(),
            });
        }
        candidates
    }

    /// Rehydrates an evicted suspended sandbox's local files with its volumes
    /// claimed and linked and jail ownership restored. The caller holds the
    /// sandbox's `eviction` lock.
    pub(super) async fn ensure_local_locked(
        &self,
        sandbox: &Arc<RunningSandbox>,
    ) -> Result<(), Status> {
        if !sandbox.durable.is_evicted() {
            return Ok(());
        }
        if !sandbox.is_suspended() {
            return Err(Status::failed_precondition(format!(
                "sandbox {} is not suspended, so its evicted state is not restored",
                sandbox.id()
            )));
        }
        let record = sandbox.record();
        let guest_os = guest_os_of(&record);
        let volumes = record.policy.unwrap_or_default().volumes;
        self.claim_volumes(sandbox.id(), &volumes, guest_os).await?;
        let _uploading = sandbox.durable.stop_uploading().await;
        let staged = match self.storage.rehydrate(sandbox).await {
            Ok(staged) => staged,
            Err(err) => {
                if let Err(revert) = self.storage.remark_evicted(sandbox).await {
                    tracing::warn!(
                        sandbox = sandbox.id(),
                        err = revert.message(),
                        "could not keep the state marked evicted after a failed restore"
                    );
                }
                self.storage.volumes.release_all(sandbox.id());
                return Err(err);
            }
        };
        let mut linked = volumes.clone();
        let prepared = async {
            let sources = self.storage.volume_sources(&mut linked, true).await?;
            self.storage
                .finish_workdir(
                    &sandbox.workdir,
                    sandbox.hypervisor,
                    sandbox.lease.index,
                    false,
                    &linked,
                    &sources,
                )
                .await?;
            Ok::<_, Status>(())
        }
        .await;
        if let Err(err) = prepared {
            if let Err(revert) = self.storage.abandon_rehydrated(sandbox, staged).await {
                tracing::warn!(
                    sandbox = sandbox.id(),
                    err = revert.message(),
                    "could not keep the state marked evicted after a failed restore"
                );
            }
            self.storage.volumes.release_all(sandbox.id());
            return Err(err);
        }
        if let Err(err) = self.storage.commit_rehydrated(sandbox, staged).await {
            if let Err(revert) = self.storage.remark_evicted(sandbox).await {
                tracing::warn!(
                    sandbox = sandbox.id(),
                    err = revert.message(),
                    "could not keep the state marked evicted after a failed restore"
                );
            }
            self.storage.volumes.release_all(sandbox.id());
            return Err(err);
        }
        // A suspended sandbox holds no volume claims between uses.
        self.storage.volumes.release_all(sandbox.id());
        Ok(())
    }

    /// Restores only the disk and boot files of an evicted suspended
    /// sandbox, claiming and linking its volumes and then releasing the claims
    /// so a boot can take them again. The caller holds the eviction lock.
    pub(super) async fn restore_disk_locked(
        &self,
        sandbox: &Arc<RunningSandbox>,
    ) -> Result<(), Status> {
        if !sandbox.durable.is_evicted() {
            return Ok(());
        }
        let record = sandbox.record();
        let guest_os = guest_os_of(&record);
        let volumes = record.policy.unwrap_or_default().volumes;
        self.claim_volumes(sandbox.id(), &volumes, guest_os).await?;
        let _uploading = sandbox.durable.stop_uploading().await;
        let local = match self.storage.restore_disk(sandbox).await {
            Ok(local) => local,
            Err(err) => {
                if let Err(revert) = self.storage.remark_evicted(sandbox).await {
                    tracing::warn!(
                        sandbox = sandbox.id(),
                        err = revert.message(),
                        "could not keep the state marked evicted after a failed disk restore"
                    );
                }
                self.storage.volumes.release_all(sandbox.id());
                return Err(err);
            }
        };
        let mut linked = volumes.clone();
        let prepared = async {
            let sources = self.storage.volume_sources(&mut linked, true).await?;
            self.storage
                .finish_workdir(
                    &sandbox.workdir,
                    sandbox.hypervisor,
                    sandbox.lease.index,
                    false,
                    &linked,
                    &sources,
                )
                .await?;
            Ok::<_, Status>(())
        }
        .await;
        if let Err(err) = prepared {
            if let Err(revert) = self.storage.remark_evicted(sandbox).await {
                tracing::warn!(
                    sandbox = sandbox.id(),
                    err = revert.message(),
                    "could not keep the state marked evicted after a failed disk restore"
                );
            }
            self.storage.volumes.release_all(sandbox.id());
            return Err(err);
        }
        if let Err(err) = self.storage.commit_restored_disk(sandbox, local).await {
            if let Err(revert) = self.storage.remark_evicted(sandbox).await {
                tracing::warn!(
                    sandbox = sandbox.id(),
                    err = revert.message(),
                    "could not keep the state marked evicted after a failed disk restore"
                );
            }
            self.storage.volumes.release_all(sandbox.id());
            return Err(err);
        }
        self.storage.volumes.release_all(sandbox.id());
        Ok(())
    }

    pub(super) async fn restore_evicted_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
    ) -> Result<(), Status> {
        let _guard = sandbox.durable.eviction.lock().await;
        self.restore_disk_locked(sandbox).await
    }
}
