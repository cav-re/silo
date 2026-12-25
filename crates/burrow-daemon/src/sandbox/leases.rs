//! Leases and the CPU ledger: renewing, confirming and releasing what the
//! orchestrator leases this node, the reaper, and what the node reports.

use std::sync::Arc;

use tonic::Status;

use burrow_proto::common::v1 as common;

use super::{
    BootKernel, DETAIL_RELEASED, Destroy, EVENT_MOVED, ExpiredRule, RunningSandbox, SandboxManager,
    clocks_due,
};

const CLOCK_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

impl SandboxManager {
    /// Records each request rule that has expired since the last pass and
    /// re-renders the boundary once if any has.
    ///
    /// The proxy needs neither: it compares every request against the rule's
    /// expiry itself, so an expired rule has already stopped applying by the
    /// time this runs. What this adds is the record that it did, and, for an
    /// open-mode sandbox, the end of the redirect that sent its host's traffic
    /// to the proxy, so that traffic goes back to leaving the node directly.
    pub async fn sweep_expired_rules(&self) {
        let now_ms = burrow_proxy::policy::now_unix_ms();
        let candidates: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        let mut newly = Vec::new();
        {
            let mut noted = self.expired_rules.lock().unwrap();
            let mut current = std::collections::HashSet::new();
            for sandbox in &candidates {
                let record = sandbox.record();
                let Some(network) = record.policy.as_ref().and_then(|p| p.network.as_ref()) else {
                    continue;
                };
                for (index, rule) in network.rules.iter().enumerate() {
                    if rule.expires_at_unix_ms == 0 || rule.expires_at_unix_ms > now_ms {
                        continue;
                    }
                    let key = ExpiredRule {
                        sandbox_id: sandbox.id().to_string(),
                        index,
                        domain: rule.domain.clone(),
                        expires_at_unix_ms: rule.expires_at_unix_ms,
                    };
                    if noted.insert(key.clone()) {
                        newly.push((sandbox.lease.guest_ip, key.clone()));
                    }
                    current.insert(key);
                }
            }
            // Forgotten once the rule is gone, so the set is bounded by the
            // rules that exist.
            noted.retain(|key| current.contains(key));
        }
        if newly.is_empty() {
            return;
        }
        let audit = self.net.audit.lock().unwrap().clone();
        for (guest_ip, expired) in newly {
            tracing::info!(
                sandbox = expired.sandbox_id,
                rule = expired.index,
                domain = expired.domain,
                expires_at_unix_ms = expired.expires_at_unix_ms,
                "request rule expired"
            );
            if let Some(audit) = &audit {
                audit.record(expired.event(guest_ip));
            }
        }
        if let Err(err) = self.sync_firewall().await {
            tracing::warn!(%err, "could not re-render after a request rule expired");
        }
    }

    /// Retires build layers and the blobs nothing refers to any more.
    ///
    /// Run from the reaper because it is the only thing on this node that runs
    /// regularly and holds no lock anyone waits on.
    ///
    /// The index is pruned first, so the blob sweep is told what the surviving
    /// entries still refer to. Both use the same age, because they are two
    /// halves of one retention: an entry that has just been dropped leaves a
    /// blob that is now unreferenced, and it goes on the same pass.
    async fn collect_artifacts(&self) {
        let age = self.config.artifact_retention;
        if age.is_zero() {
            return;
        }
        let data_dir = &self.config.data_dir;
        let entries = crate::template::layers::prune(data_dir, age).await;
        let (blobs, freed) = crate::blobs::BlobStore::new(data_dir)
            .collect_garbage(&Default::default(), age)
            .await;
        if entries > 0 || blobs > 0 {
            tracing::info!(
                layer_entries = entries,
                blobs,
                freed_bytes = freed,
                "collected unreferenced template artifacts"
            );
        }
    }

    /// Keeps every running guest's clock on the node's, which a handshake sets
    /// but nothing else would: a guest drifts when the host or the VM under it
    /// sleeps, or its paravirtual clock does not catch up. Synced every
    /// [`CLOCK_SYNC_INTERVAL`], and as soon as the node's own wall clock jumps
    /// against its monotonic one, which is what the node's host waking from
    /// sleep or having its clock stepped looks like.
    pub async fn keep_clocks(&self) {
        let mut ticker = tokio::time::interval(CLOCK_CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last = None;
        loop {
            ticker.tick().await;
            let now = (std::time::Instant::now(), std::time::SystemTime::now());
            if last.is_some_and(|last| !clocks_due(last, now)) {
                continue;
            }
            let running: Vec<_> = self
                .sandboxes
                .lock()
                .await
                .values()
                .filter(|sandbox| sandbox.is_running())
                .cloned()
                .collect();
            futures::future::join_all(running.iter().map(|sandbox| async move {
                if let Err(err) = sandbox.sync_clock().await {
                    tracing::debug!(sandbox = sandbox.id(), %err, "guest clock not synced");
                }
            }))
            .await;
            last = Some(now);
        }
    }

    /// Applies `idle_suspend_secs` and `max_lifetime_secs`, returning what it
    /// did.
    ///
    /// Suspension is reversible and lifetime expiry is not, so they are
    /// deliberately different actions: an idle sandbox is parked, an expired
    /// one is destroyed.
    pub async fn reap(&self) -> Vec<(String, &'static str)> {
        self.suspend_if_unconfirmed().await;
        // The reaper's tick is also what keeps the usage figures on a read
        // fresh: nothing else runs regularly with every sandbox in hand.
        self.sample_usage().await;
        let (committed_cpu_millis, sleeping_cpu_millis) = self.cpu_ledger().await;
        self.metrics
            .publish_cpu_ledger(committed_cpu_millis, sleeping_cpu_millis);
        let candidates: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        self.metrics.publish(
            candidates
                .iter()
                .map(|sandbox| {
                    let record = sandbox.record();
                    crate::metrics::Reading {
                        memory_mib: match sandbox.is_running() {
                            true => sandbox.mem_mib().into(),
                            false => 0,
                        },
                        memory_resident_bytes: sandbox.resident_bytes(),
                        vcpus: sandbox.vcpus(),
                        cpu_percent: 0.0,
                        sandbox_id: record.id,
                        template: record.template,
                        lessee: record.lessee,
                        tags: record.tags,
                        cpu_usage_usec: record.cpu_usage_usec,
                        rx_bytes: record.rx_bytes,
                        tx_bytes: record.tx_bytes,
                        egress_throttled: record.egress_throttled,
                        ingress_throttled: record.ingress_throttled,
                        disk_throttled: record.disk_throttled,
                        vm: Default::default(),
                    }
                })
                .collect(),
        );

        self.metrics.publish_warm(crate::metrics::WarmReading::of(
            &self.warm_shapes().await,
            self.standbys.count(),
        ));

        self.sweep_expired_rules().await;

        let mut acted = Vec::new();
        // Snapshots outlive the sandboxes they were taken from, so they are
        // swept here rather than as part of any one sandbox's retention: the
        // source may well be gone.
        for id in self.storage.snapshots.sweep_expired().await {
            acted.push((id, "snapshot-expired"));
        }
        self.storage.snapshots.collect_orphans().await;
        self.collect_artifacts().await;
        for sandbox in candidates {
            let lifetime = sandbox.lifetime();
            let id = sandbox.id().to_string();
            if self.retire_lost_vmm(&sandbox).await {
                acted.push((id, "vmm-exited"));
                continue;
            }
            tracing::debug!(
                sandbox = id,
                idle_secs = sandbox.idle_secs(),
                age_secs = sandbox.age_secs(),
                idle_suspend_secs = lifetime.idle_suspend_secs,
                max_lifetime_secs = lifetime.max_lifetime_secs,
                suspended_secs = sandbox.suspended_secs(),
                suspended_ttl_secs = lifetime.suspended_ttl_secs,
                "reap check"
            );

            // Checked before the lifetime cap only in the sense that both
            // destroy: whichever comes due first wins, and neither is
            // reversible.
            if lifetime.suspended_ttl_secs > 0
                && !sandbox.is_running()
                && sandbox.suspended_secs() >= lifetime.suspended_ttl_secs as i64
            {
                match self.delete(&id).await {
                    Ok(()) => {
                        tracing::info!(
                            sandbox = id,
                            suspended_ttl_secs = lifetime.suspended_ttl_secs,
                            "sandbox was suspended past its retention and was destroyed"
                        );
                        acted.push((id, "retention-expired"));
                    }
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not destroy a retired sandbox")
                    }
                }
                continue;
            }

            if lifetime.max_lifetime_secs > 0
                && sandbox.age_secs() >= lifetime.max_lifetime_secs as i64
            {
                match self.delete(&id).await {
                    Ok(()) => {
                        tracing::info!(
                            sandbox = id,
                            max_lifetime_secs = lifetime.max_lifetime_secs,
                            "sandbox reached its maximum lifetime and was destroyed"
                        );
                        acted.push((id, "expired"));
                    }
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not destroy an expired sandbox")
                    }
                }
                continue;
            }

            // A suspended sandbox is already idle; only a running one has
            // anything to reclaim, and one with a shared connection open is
            // in use however long ago it was last asked for anything.
            if lifetime.idle_suspend_secs > 0
                && sandbox.is_running()
                && sandbox.idle_secs() >= lifetime.idle_suspend_secs as i64
                && self.shares.open_connections(&id).await == 0
            {
                match self.suspend(&id).await {
                    Ok(_) => {
                        tracing::info!(
                            sandbox = id,
                            idle_secs = sandbox.idle_secs(),
                            "sandbox idle past its policy and was suspended"
                        );
                        acted.push((id, "idle-suspended"));
                    }
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not suspend an idle sandbox")
                    }
                }
            }
        }
        acted
    }

    /// This node's complete inventory, with each sandbox's generation, for
    /// the orchestrator to compare against the store.
    ///
    /// Sent whole rather than as a delta: a delta needs the two sides to agree
    /// on where they started, and a full list makes a missed heartbeat
    /// self-correcting.
    pub async fn state_reports(&self) -> Vec<burrow_proto::node::v1::SandboxStateReport> {
        self.fence_if_lapsed().await;
        let report =
            |record: common::Sandbox, generation| burrow_proto::node::v1::SandboxStateReport {
                sandbox_id: record.id,
                state: record.state,
                cpu_usage_usec: record.cpu_usage_usec,
                rx_bytes: record.rx_bytes,
                tx_bytes: record.tx_bytes,
                egress_throttled: record.egress_throttled,
                ingress_throttled: record.ingress_throttled,
                disk_throttled: record.disk_throttled,
                is_agent_unconfirmed: record.is_agent_unconfirmed,
                is_durable: record.is_durable,
                state_reason: record.state_reason,
                checkpoint_at_unix_ms: record.checkpoint_at_unix_ms,
                checkpoint_kind: record.checkpoint_kind,
                activation: record.activation,
                display: record.display,
                is_memory_discarded: record.is_memory_discarded,
                memory_discarded_reason: record.memory_discarded_reason,
                generation,
                is_in_flight: false,
            };
        let mut reports: Vec<_> = self
            .sandboxes
            .lock()
            .await
            .values()
            .filter(|sandbox| {
                !sandbox
                    .id()
                    .starts_with(crate::template::BUILD_SANDBOX_PREFIX)
            })
            .map(|sandbox| report(sandbox.record(), sandbox.generation()))
            .collect();
        reports.extend(
            self.held
                .lock()
                .unwrap()
                .values()
                .map(|held| report(held.record.clone(), held.generation)),
        );
        let listed: std::collections::HashSet<String> =
            reports.iter().map(|r| r.sandbox_id.clone()).collect();
        for (id, generation) in self.creating.lock().await.iter() {
            if !listed.contains(id) {
                reports.push(burrow_proto::node::v1::SandboxStateReport {
                    sandbox_id: id.clone(),
                    state: common::SandboxState::Creating as i32,
                    generation: *generation,
                    is_in_flight: true,
                    ..Default::default()
                });
            }
        }
        reports
    }

    /// Host CPU promised across every sandbox this node holds, in thousandths
    /// of a CPU.
    ///
    /// With `--cpu-suspend-release` off (the default), a suspended sandbox
    /// keeps its charge: it holds its address, disks and snapshot and can be
    /// resumed at any moment, so counting only running ones would let a node
    /// accept work it cannot honour when they all come back. A sandbox still
    /// being created counts too, or a heartbeat sampled mid-create would hand
    /// the orchestrator back the capacity it reserved for it.
    ///
    /// With the flag on, only creating and running sandboxes count. A resume
    /// or boot re-admits the charge before the VM starts; if the node is full
    /// it fails with RESOURCE_EXHAUSTED and the sandbox stays asleep.
    pub async fn committed_cpu_millis(&self) -> u64 {
        self.cpu_ledger().await.0
    }

    /// The node's CPU ledger as `(committed, sleeping)`, in thousandths of a
    /// CPU. Both figures are read under one lock, so a heartbeat cannot sample
    /// between a state transition and see a sandbox in neither.
    ///
    /// Standbys are left out: a create that needs their CPU tears them down,
    /// so placement must not refuse it for them.
    pub async fn cpu_ledger(&self) -> (u64, u64) {
        let (registered, sleeping) = self
            .registered_cpu_millis(self.config.cpu_suspend_release)
            .await;
        (registered + *self.cpu_admitted.lock().unwrap(), sleeping)
    }

    /// The registered sandboxes' CPU charge and sleeping charge, in
    /// thousandths. `registered` leaves sleeping sandboxes out when
    /// `--cpu-suspend-release` is on; `sleeping` always counts them.
    pub(super) async fn registered_cpu_millis(&self, is_suspend_released: bool) -> (u64, u64) {
        let sandboxes = self.sandboxes.lock().await;
        let mut committed = 0;
        let mut sleeping = 0;
        for sandbox in sandboxes.values() {
            let charge = sandbox.cpu_charge_millis();
            if sandbox.is_cpu_committed() {
                committed += charge;
            } else {
                sleeping += charge;
            }
        }
        let registered = match is_suspend_released {
            true => committed,
            false => committed + sleeping,
        };
        (registered, sleeping)
    }

    pub fn renew_lease(&self, secs: u32) {
        let mut lease = self.lease.lock().unwrap();
        lease.renewed = Some(std::time::Instant::now());
        lease.length = std::time::Duration::from_secs(secs.into());
    }

    /// Fences every sandbox with stored state once the lease has run out.
    pub(super) async fn fence_if_lapsed(&self) {
        let lapsed = {
            let lease = self.lease.lock().unwrap();
            !lease.length.is_zero() && lease.renewed.is_none_or(|at| at.elapsed() >= lease.length)
        };
        if !lapsed {
            return;
        }
        let mut checkpointed = Vec::new();
        for sandbox in self.sandboxes.lock().await.values() {
            if sandbox.is_running() && sandbox.record().checkpoint_at_unix_ms > 0 {
                checkpointed.push(sandbox.id().to_string());
                continue;
            }
            if sandbox.durable.has_stored() && !sandbox.is_running() && !sandbox.durable.is_fenced()
            {
                tracing::warn!(
                    sandbox = sandbox.id(),
                    "lost the orchestrator's lease; not resuming this sandbox until it confirms \
                     this node still holds it"
                );
                sandbox.durable.set_fenced(true);
            }
        }
        // Another node may be handed its checkpoint once this one is written
        // off, so it stops here first, suspending into the store if it can.
        for id in checkpointed {
            tracing::warn!(
                sandbox = id,
                "lost the orchestrator's lease; suspending this checkpointed sandbox so it does \
                 not run here while another node recovers it"
            );
            let manager = self.clone();
            tokio::spawn(async move {
                let Ok(sandbox) = manager.get(&id).await else {
                    return;
                };
                match manager.suspend(&id).await {
                    Ok(_) => sandbox.durable.set_fenced(true),
                    Err(err) if sandbox.is_running() => {
                        tracing::error!(sandbox = id, %err, "could not suspend")
                    }
                    Err(_) => {}
                }
            });
        }
    }

    /// Deletes snapshots and volumes no row in the store names, as a delete
    /// through the orchestrator would have: deleted while this node was away,
    /// or never made through it. A volume a sandbox has attached is refused
    /// and asked about again at the next heartbeat.
    pub fn destroy_unnamed(&self, snapshots: &[String], volumes: &[String]) {
        for id in snapshots {
            let manager = self.clone();
            let id = id.clone();
            tokio::spawn(async move {
                match manager.snapshots().delete(&id).await {
                    Ok(()) => {
                        tracing::warn!(snapshot = id, "no row names this snapshot; deleted it")
                    }
                    Err(err) => {
                        tracing::warn!(snapshot = id, %err, "could not delete a snapshot no row names")
                    }
                }
            });
        }
        for name in volumes {
            let manager = self.clone();
            let name = name.clone();
            tokio::spawn(async move {
                match manager.volumes().delete(&name).await {
                    Ok(()) => tracing::warn!(volume = name, "no row names this volume; deleted it"),
                    Err(err) => {
                        tracing::warn!(volume = name, %err, "could not delete a volume no row names")
                    }
                }
            });
        }
    }

    pub fn set_confirm_lease(&self, length: std::time::Duration) {
        let mut lease = self.lease.lock().unwrap();
        lease.confirm_length = length;
        lease.confirmed = Some(std::time::Instant::now());
    }

    /// Suspends every running sandbox once the confirm lease has run out, and
    /// fences each so nothing resumes it until the orchestrator confirms it.
    pub(super) async fn suspend_if_unconfirmed(&self) {
        {
            let mut lease = self.lease.lock().unwrap();
            let lapsed = !lease.confirm_length.is_zero()
                && lease
                    .confirmed
                    .is_some_and(|at| at.elapsed() >= lease.confirm_length);
            if !lapsed {
                return;
            }
            if !lease.is_unconfirmed {
                tracing::warn!(
                    lease_secs = lease.confirm_length.as_secs(),
                    "the orchestrator has not confirmed this node's sandboxes within the lease; \
                     suspending them until it does"
                );
            }
            lease.is_unconfirmed = true;
        }
        let running: Vec<Arc<RunningSandbox>> = self
            .sandboxes
            .lock()
            .await
            .values()
            .filter(|sandbox| sandbox.is_running() && !sandbox.durable.is_fenced())
            .cloned()
            .collect();
        for sandbox in running {
            sandbox.durable.set_fenced(true);
            let id = sandbox.id().to_string();
            match self.suspend(&id).await {
                Ok(_) => tracing::warn!(sandbox = id, "suspended: not confirmed within the lease"),
                Err(err) => {
                    tracing::error!(sandbox = id, %err, "could not suspend an unconfirmed sandbox")
                }
            }
        }
    }

    /// Unfences sandboxes the store still lists here, at the generation this
    /// node holds them at, and renews the confirm lease.
    pub fn confirm(&self, ids: &[String]) {
        {
            let mut lease = self.lease.lock().unwrap();
            lease.confirmed = Some(std::time::Instant::now());
            lease.is_unconfirmed = false;
        }
        if ids.is_empty() {
            return;
        }
        let sandboxes = self.sandboxes.clone();
        let ids = ids.to_vec();
        tokio::spawn(async move {
            let sandboxes = sandboxes.lock().await;
            for id in ids {
                if let Some(sandbox) = sandboxes.get(&id) {
                    sandbox.durable.set_fenced(false);
                }
            }
        });
    }

    /// The generation this node holds a sandbox at, if it holds one.
    pub(super) async fn generation_of(&self, id: &str) -> Option<u64> {
        if let Some(sandbox) = self.sandboxes.lock().await.get(id) {
            return Some(sandbox.generation());
        }
        self.held
            .lock()
            .unwrap()
            .get(id)
            .map(|held| held.generation)
    }

    /// Destroys copies the store does not list for this node at the
    /// generation this node reported them at: deleted, placed elsewhere, or
    /// placed here again since. One this node has taken up again at a newer
    /// generation in the meantime is kept.
    pub fn destroy_unlisted(&self, unlisted: &[burrow_proto::node::v1::SandboxGeneration]) {
        for entry in unlisted {
            let manager = self.clone();
            let id = entry.sandbox_id.clone();
            let generation = entry.generation;
            tokio::spawn(async move {
                if manager.generation_of(&id).await != Some(generation) {
                    return;
                }
                let is_kit = manager.record_of(&id).await.is_ok_and(|r| r.kit.is_some());
                match manager.destroy(&id, Destroy::Unlisted(generation)).await {
                    Ok(()) => tracing::warn!(
                        sandbox = id,
                        generation,
                        "the store does not list this sandbox here at this generation; destroyed it"
                    ),
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not destroy a sandbox the store does not list here");
                        return;
                    }
                }
                if is_kit {
                    crate::kit::remove_volumes(&manager, &id).await;
                }
            });
        }
    }

    /// Holds `id` as let go of here until what it returns is dropped, which
    /// its teardown does once it finishes: an adopt of it back here waits for
    /// that, or the teardown would take the returning sandbox's directory and
    /// lease too.
    pub(super) fn hold_releasing(&self, id: &str) -> Releasing {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let held = Arc::clone(&gate)
            .try_lock_owned()
            .expect("a new gate is free");
        self.releasing
            .lock()
            .unwrap()
            .insert(id.to_string(), Arc::clone(&gate));
        Releasing {
            releasing: Arc::clone(&self.releasing),
            id: id.to_string(),
            gate,
            _held: held,
        }
    }

    /// Suspends a sandbox, makes sure its state is in the store, and lets go
    /// of it here.
    pub async fn release(&self, id: &str) -> Result<common::Sandbox, Status> {
        let _pin = self.require_settled(id)?;
        if self.config.object_store.is_none() {
            return Err(Status::failed_precondition(
                "this node has no object store to move sandboxes through",
            ));
        }
        let sandbox = self.get(id).await?;
        let is_machine = sandbox.guest_os().os().is_machine();
        if is_machine && sandbox.is_suspended() {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is suspended, and a macOS guest's saved memory restores only on \
                 this Mac; resume it, or stop it (`burrow stop {id}`), and move its disk"
            )));
        }
        if !self.storage.is_movable(&sandbox) {
            return Err(Status::failed_precondition(
                "a sandbox with volumes moves only with an object store to carry them",
            ));
        }
        // The volumes it writes move with it. One it only reads stays where it
        // is, and the new node reads a copy of it.
        let mounted: Vec<String> =
            crate::volume::block_mounts(&sandbox.record().policy.unwrap_or_default().volumes)
                .filter(|(_, mount)| {
                    !mount.is_read_only && self.storage.volumes.is_local(&mount.volume)
                })
                .map(|(_, mount)| mount.volume.clone())
                .collect();
        for other in self.sandboxes.lock().await.values() {
            if other.id() == id {
                continue;
            }
            let policy = other.record().policy.unwrap_or_default();
            if let Some((_, shared)) = crate::volume::block_mounts(&policy.volumes)
                .find(|(_, mount)| mounted.contains(&mount.volume))
            {
                return Err(Status::failed_precondition(format!(
                    "volume {} is also mounted by sandbox {}, which stays on this node",
                    shared.volume,
                    other.id()
                )));
            }
        }
        if is_machine {
            let was_running = sandbox.is_running();
            if was_running {
                self.halt(&sandbox, false).await?;
            }
            if let Err(err) = self.storage.make_machine_durable(&sandbox).await {
                if !was_running {
                    return Err(err);
                }
                return Err(match self.start(id, BootKernel::Kept).await {
                    Ok(_) => err,
                    Err(boot) => Status::new(
                        err.code(),
                        format!(
                            "{}; sandbox {id} was stopped for the move and did not start again \
                             ({}), so it is stopped on its disk",
                            err.message(),
                            boot.message()
                        ),
                    ),
                });
            }
        } else if sandbox.is_running() {
            self.suspend(id).await?;
        }
        if !is_machine && !self.storage.make_durable(&sandbox).await? {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} could not be stored: it must be suspended, and one holding \
                 brokered credentials needs --object-store-key-file on every node"
            )));
        }
        // Out of the map before anything else, so nothing can resume it here
        // while it is let go.
        let sandbox = {
            let mut sandboxes = self.sandboxes.lock().await;
            if !sandbox.durable.is_current() {
                return Err(Status::aborted(format!(
                    "sandbox {id} was resumed while moving"
                )));
            }
            sandboxes
                .remove(id)
                .ok_or_else(|| Status::not_found(format!("no sandbox {id} on this node")))?
        };
        let record = sandbox.record();
        self.storage.volumes.release_all(id);
        for name in &mounted {
            if let Err(err) = self.storage.volumes.release(name).await {
                tracing::warn!(
                    sandbox = id,
                    volume = name,
                    err = err.message(),
                    "could not release a volume the moving sandbox mounts; it stays here"
                );
            }
        }
        self.emit(&sandbox, EVENT_MOVED, DETAIL_RELEASED).await;
        // Behind the response: the sandbox is out of the map and its state is
        // in the store, so the node adopting it has nothing to wait for here.
        let releasing = self.hold_releasing(id);
        let manager = self.clone();
        let released = id.to_string();
        tokio::spawn(async move {
            if let Err(err) = manager.tear_down(sandbox).await {
                tracing::warn!(sandbox = released, %err, "could not fully release a moved sandbox");
            }
            drop(releasing);
        });
        tracing::info!(sandbox = id, "sandbox released to the object store");
        Ok(record)
    }
}

/// A sandbox let go of here, until its teardown finishes.
pub(super) struct Releasing {
    releasing:
        Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    id: String,
    gate: Arc<tokio::sync::Mutex<()>>,
    _held: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for Releasing {
    fn drop(&mut self) {
        let mut releasing = self.releasing.lock().unwrap();
        if releasing
            .get(&self.id)
            .is_some_and(|held| Arc::ptr_eq(held, &self.gate))
        {
            releasing.remove(&self.id);
        }
    }
}
