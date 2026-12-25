//! Warm snapshots and standbys: building them for the shapes a node is asked
//! for, restoring a create from them, and discarding those that fail.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tonic::Status;

use burrow_net::tap;
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt, Vm};

use crate::rootdisk::IMAGE as TEMPLATE_ROOTFS;

use super::{
    Attempt, BootKernel, ColdFallback, ENDED_FAILED, EVENT_AGENT_READY, Handshake, NoAgent, Ruled,
    Rules, RunningSandbox, SandboxManager, ShapeKey, Teardown, Unruling, WarmOrigin,
    available_memory_mib, can_plug_memory, can_resize_vcpus, charge_of, disk_wanted, error_chain,
    guest_cpu, may_discard_warm, no_agent_reason, pin_boot_memory, pin_boot_vcpus,
    require_min_machine, storage, warm_retry_after,
};

/// How long an automatic warm build waits for the node to have no create in
/// flight before giving the slot up.
const WARM_IDLE_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The pause after an automatic warm build before the next may start, so a
/// burst of new shapes does not keep the node booting warm VMs back to back.
const WARM_BUILD_GAP: std::time::Duration = std::time::Duration::from_secs(2);

impl SandboxManager {
    /// The trust material to bake into `template`'s warm snapshot.
    ///
    /// Not gated on a policy, because a warm snapshot has no policy: it is
    /// built once and restored by every later create, inspected or not. Doing
    /// the install here is what lets those creates skip it. See
    /// [`crate::warm::Trust`] for what that trades away.
    ///
    /// Empty when the node has no authority yet, which simply means the
    /// snapshot is built the way it always was and its clones install the
    /// certificate themselves.
    async fn warm_trust(&self, template: &str) -> crate::warm::Trust {
        let ca = self
            .inspection_ca
            .lock()
            .unwrap()
            .as_ref()
            .map(|root| root.pem.clone())
            .unwrap_or_default();
        if ca.is_empty() {
            return crate::warm::Trust::default();
        }
        crate::warm::Trust {
            ca,
            bundles: crate::oci::image_environment(&self.config.data_dir, template)
                .await
                .trust_bundles(),
        }
    }

    /// Warms the exact shape a create asked for, so the next one restores.
    ///
    /// The caller that missed still cold-boots: nothing here is awaited on the
    /// create path.
    pub(super) fn warm_for_demand(&self, key: &ShapeKey) {
        // Not every shape a caller can name is worth a snapshot; see
        // [`WarmShapes::record_demand`] for which ones are.
        let wanted = self
            .warm_shapes
            .lock()
            .unwrap()
            .entry(key.template.clone())
            .or_default()
            .record_demand(key, &self.config.warm);
        if !wanted {
            return;
        }
        self.warm_in_background(
            key.template.clone(),
            common::ResourcePolicy {
                vcpus: key.vcpus,
                mem_mib: key.mem_mib,
                ..Default::default()
            },
        );
    }

    /// Warms every pinned shape of a template that has just landed here.
    pub fn warm_template(&self, template: &str) {
        for shape in &self.config.warm.pinned {
            self.warm_in_background(
                template.to_string(),
                common::ResourcePolicy {
                    vcpus: shape.vcpus,
                    mem_mib: shape.mem_mib,
                    disk_mib: shape.disk_mib,
                    max_mem_mib: shape.max_mem_mib,
                    ..Default::default()
                },
            );
        }
    }

    /// Deletes a build, refused while anything on this node uses it.
    pub async fn delete_build(&self, digest: &str) -> Result<(), Status> {
        let manager = self.clone();
        crate::template::delete(&self.config.data_dir, digest, |key| async move {
            manager.build_user(&key).await
        })
        .await?;
        let key = crate::template::key_of(digest)?;
        self.forget_build_warm(&key).await;
        self.storage.spares.forget(&key).await;
        Ok(())
    }

    /// What on this node uses the build in `key`: a sandbox, a sandbox held
    /// for an operator, or a local snapshot.
    async fn build_user(&self, key: &str) -> Option<String> {
        if let Some(sandbox) = self
            .sandboxes
            .lock()
            .await
            .values()
            .find(|sandbox| sandbox.build() == key)
        {
            return Some(format!("sandbox {}", sandbox.id()));
        }
        let digest = crate::template::digest_of(key);
        if let Some(held) = self
            .held
            .lock()
            .unwrap()
            .values()
            .find(|held| held.record.build_digest == digest)
        {
            return Some(format!("sandbox {}", held.record.id));
        }
        self.storage
            .snapshots
            .list(None)
            .await
            .into_iter()
            .find(|snapshot| snapshot.build_digest == digest)
            .map(|snapshot| format!("snapshot {}", snapshot.id))
    }

    /// Discards every warm snapshot of the build `template` and what was
    /// attempted of it, for a build being deleted.
    ///
    /// Taken under the warm build lock, so a build of it already running
    /// finishes, and is discarded, before this returns rather than publishing
    /// after it.
    pub async fn forget_build_warm(&self, template: &str) {
        let _no_builds = crate::warm::hold_builds().await;
        self.warm_shapes.lock().unwrap().remove(template);
        let warm = crate::warm::warm_dir(&self.config.builds_dir(), template);
        if let Err(err) = storage::remove_shredded(&warm).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(template, %err, "could not discard the warm snapshots");
        }
    }

    /// Builds a warm snapshot of `template` at `resources`, off this task.
    ///
    /// Every trigger comes through here: a template landing on the node, a
    /// pinned shape, and a create that found no snapshot of its shape. All
    /// take the same path, with the same validation, lock and staged swap, so
    /// nothing about the resulting snapshot depends on which asked for it.
    ///
    /// A build boots a VM, so it waits its turn behind other automatic builds
    /// and for the node to have no create in flight. It waits first for the
    /// node to know the CPU its guests are shown, which the snapshot records.
    /// One that fails for a cause that may pass is tried again after a
    /// backoff, [`WARM_TRIES`] times in all, and one the CPU baseline changed
    /// under is tried again at once. A shape given up on for want of room is
    /// tried again the next time a create asks for it.
    pub fn warm_in_background(&self, template: String, resources: common::ResourcePolicy) {
        let shape = match crate::nodeapi::warm_request(&resources) {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(template, %err, "not warming this shape");
                return;
            }
        };
        let key = ShapeKey {
            template: template.clone(),
            vcpus: shape.vcpus,
            mem_mib: shape.mem_mib,
            max_mem_mib: shape.max_mem_mib,
            max_vcpus: shape.max_vcpus,
        };
        // Claimed before the task is spawned, so a burst of creates of one
        // shape queues one build rather than one each.
        let claimed = self
            .warm_shapes
            .lock()
            .unwrap()
            .entry(template.clone())
            .or_default()
            .claim_attempt(&key);
        if !claimed {
            return;
        }
        self.announce_now();

        let manager = self.clone();
        tokio::spawn(async move {
            let mut failures = 0;
            loop {
                manager.wait_for_guest_cpu(&template).await;
                let built = {
                    let _queued = manager.warm_queue.lock().await;
                    manager.advance_warm(&key, Attempt::Warming);
                    manager.build_warm(&template, shape).await
                };
                let err = match built {
                    Ok(built) => {
                        manager.advance_warm(&key, Attempt::Done);
                        if let Some(warm) = built {
                            tracing::info!(
                                template,
                                vcpus = shape.vcpus,
                                mem_mib = shape.mem_mib,
                                disk_mib = warm.shape.disk_mib,
                                bytes = warm.bytes,
                                "warmed a template automatically"
                            );
                            manager.enforce_warm_limits(None).await;
                            // Placement prefers a node that holds the
                            // snapshot, and it only knows about one it has
                            // been told about.
                            manager.announce_now();
                            tokio::time::sleep(WARM_BUILD_GAP).await;
                        }
                        return;
                    }
                    Err(err) => err,
                };
                if err.code() == tonic::Code::Aborted {
                    tracing::info!(template, err = err.message(), "warming the template again");
                    manager.advance_warm(&key, Attempt::Queued);
                    continue;
                }
                failures += 1;
                let Some(delay) = warm_retry_after(err.code(), failures) else {
                    // Not fatal to anything: creates of this shape keep
                    // working, they just keep cold-booting.
                    tracing::warn!(template, %err, "could not warm a template");
                    manager.advance_warm(
                        &key,
                        match err.code() {
                            tonic::Code::ResourceExhausted => {
                                Attempt::Declined(err.message().to_string())
                            }
                            _ => Attempt::Failed(err.message().to_string()),
                        },
                    );
                    return;
                };
                tracing::warn!(
                    template,
                    %err,
                    retry_in = ?delay,
                    "could not warm a template; trying again"
                );
                manager.advance_warm(&key, Attempt::Retrying(err.message().to_string()));
                tokio::time::sleep(delay).await;
                let is_ours = manager
                    .warm_shapes
                    .lock()
                    .unwrap()
                    .get_mut(&key.template)
                    .is_some_and(|shapes| shapes.requeue(&key));
                if !is_ours {
                    return;
                }
                manager.announce_now();
            }
        });
    }

    /// Waits until the node knows the CPU a warm build of `template` shows
    /// its guest, which the snapshot records: the cluster's CPU baseline,
    /// unless the template is shown the host's.
    async fn wait_for_guest_cpu(&self, template: &str) {
        let environment = self.image_environment(template).await;
        let is_host = environment.host_cpu
            || environment
                .machine()
                .is_ok_and(|(hypervisor, _)| !hypervisor.capabilities().is_cpu_baseline_supported);
        if !is_host {
            crate::cpuid::wait_settled().await;
        }
    }

    /// Rebuilds every warm snapshot whose guest was shown another CPU than
    /// new guests are now, once the node learns of a new CPU baseline or
    /// first learns which it has. The snapshot stays until its replacement
    /// is swapped in; no create restores it meanwhile.
    pub fn rewarm_for_cpu(&self) {
        let manager = self.clone();
        tokio::spawn(async move {
            let builds_dir = manager.config.builds_dir();
            for (template, shape) in crate::warm::cpu_stale(&builds_dir).await {
                tracing::info!(
                    template,
                    vcpus = shape.vcpus,
                    mem_mib = shape.mem_mib,
                    "rebuilding a warm snapshot under the CPU new guests are shown"
                );
                manager.rebuild_warm(&template, shape);
            }
        });
    }

    /// One automatic build, once the node can spare it. `None` when the shape
    /// turned out to be warm already.
    pub(super) async fn build_warm(
        &self,
        template: &str,
        shape: crate::warm::Shape,
    ) -> Result<Option<crate::warm::Warm>, Status> {
        let templates_dir = self.config.builds_dir();
        let environment = self.image_environment(template).await;
        let (hypervisor, guest_os) = environment.machine()?;
        if !hypervisor.capabilities().is_warm_pool_supported {
            return Ok(None);
        }
        // A pinned shape below what the guest boots on, the default 1x512 for
        // a Windows template, is not one any create of it can ask for.
        if require_min_machine(template, guest_os, shape).is_err() {
            return Ok(None);
        }
        // As a create pins it, or the snapshot is kept under a shape no
        // create of this guest asks for.
        let shape = match can_plug_memory(hypervisor, guest_os) {
            true => shape,
            false => crate::warm::Shape {
                max_mem_mib: shape.mem_mib,
                ..shape
            },
        };
        let shape = match can_resize_vcpus(hypervisor, guest_os) {
            true => shape,
            false => crate::warm::Shape {
                max_vcpus: shape.vcpus,
                ..shape
            },
        };
        let shape = crate::warm::resolve_disk(&templates_dir, template, shape).await?;
        // It may already be warm at this disk size: a pinned shape kept across
        // a restart, or one create's build finishing while another was queued.
        if crate::warm::find(&templates_dir, template, hypervisor, shape)
            .await
            .is_some_and(|warm| warm.shape.disk_mib == shape.disk_mib)
        {
            return Ok(None);
        }
        let policy = &self.config.warm;
        // The snapshot's disk is a clone of the image: free where the
        // filesystem shares blocks, and the image's data where it copies, but
        // never the image's apparent size, which for a Windows install is
        // mostly unallocated.
        let image = templates_dir.join(template).join(TEMPLATE_ROOTFS);
        let image_bytes = tokio::task::spawn_blocking({
            let (image, templates_dir) = (image.clone(), templates_dir.clone());
            move || {
                use std::os::unix::fs::MetadataExt as _;
                match crate::rootdisk::is_clone_shared(&image, &templates_dir) {
                    true => 0,
                    false => std::fs::metadata(&image).map_or(0, |meta| meta.blocks() * 512),
                }
            }
        })
        .await
        .map_err(|err| Status::internal(format!("measuring the template's image: {err}")))?;
        let estimate = u64::from(shape.mem_mib) * burrow_common::disk::MIB + image_bytes;
        if estimate > policy.per_template_bytes || estimate > policy.per_node_bytes {
            return Err(Status::failed_precondition(format!(
                "a {}x{} snapshot takes about {} MiB, more than the warm disk caps allow",
                shape.vcpus,
                shape.mem_mib,
                estimate / burrow_common::disk::MIB
            )));
        }

        let deadline = std::time::Instant::now() + WARM_IDLE_WAIT;
        while !self.creating.lock().await.is_empty() {
            if std::time::Instant::now() >= deadline {
                return Err(Status::resource_exhausted(
                    "creates kept the node busy; the warm build gave up its turn",
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        self.admit_cpu(0, u64::from(shape.vcpus) * 1000).await?;
        let available_mib = {
            let mut sys = sysinfo::System::new()
                .map_err(|err| Status::internal(format!("reading memory: {err}")))?;
            sys.refresh_memory();
            sys.available_memory() / burrow_common::disk::MIB
        };
        let needed_mib = u64::from(self.config.memory_ceiling_mib(hypervisor, shape.mem_mib));
        if available_mib < needed_mib {
            return Err(Status::resource_exhausted(format!(
                "a {}x{} warm build needs {needed_mib} MiB and the node has {available_mib} MiB \
                 available",
                shape.vcpus, shape.mem_mib
            )));
        }
        // What the caps would evict once this snapshot is in goes first, so
        // the disk it frees counts towards admitting the build.
        if !self
            .enforce_warm_limits(Some((template, hypervisor, shape, estimate)))
            .await
        {
            return Err(Status::failed_precondition(format!(
                "a {}x{} snapshot takes about {} MiB, and the pinned shapes' snapshots leave no \
                 room for it under the --warm-disk-* and --warm-shapes-per-* caps; raise them \
                 to warm it",
                shape.vcpus,
                shape.mem_mib,
                estimate / burrow_common::disk::MIB
            )));
        }
        let _charged = self.admit_disk("", "warm a template", estimate).await?;
        let _slot = self
            .reserve_slot(&format!("warm:{template}"), &hypervisor.to_string(), true)
            .await?;
        let trust = self.warm_trust(template).await;
        let pool = self.net.ipam().await?.pool();
        crate::warm::build_warm_snapshot(
            &self.config,
            pool,
            template,
            shape,
            &trust,
            &self.cold_boots,
        )
        .await
        .map(Some)
    }

    /// Discards `template`'s snapshot of `shape` under `hypervisor` if it is
    /// there with a file gone or of another size than it was built with, or
    /// built with another agent, and builds it again. Left in place it would
    /// send every create of its shape to a cold boot until the node
    /// restarted, since the attempt that built it is still recorded.
    pub(super) async fn rebuild_if_broken(
        &self,
        template: &str,
        hypervisor: Hypervisor,
        shape: crate::warm::Shape,
    ) {
        let templates_dir = self.config.builds_dir();
        let Some(dir) = crate::warm::find_broken(&templates_dir, template, hypervisor, shape).await
        else {
            return;
        };
        match crate::warm::discard_broken(&dir).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                tracing::warn!(template, %err, "could not discard a broken warm snapshot");
                return;
            }
        }
        tracing::warn!(
            template,
            vcpus = shape.vcpus,
            mem_mib = shape.mem_mib,
            "discarded a warm snapshot with a file gone, cut short or built with another agent; \
             rebuilding it"
        );
        self.rebuild_warm(template, shape);
    }

    /// Discards the warm snapshot a sandbox was restored from once the
    /// hypervisor refused to restore it or the sandbox's guest never came up,
    /// and builds it again. Left in place, every create of its shape restored
    /// the same broken snapshot and failed.
    pub(super) async fn discard_failed_warm(
        &self,
        warm: &WarmOrigin,
        restored: &crate::warm::Restored,
        cause: &'static str,
    ) {
        if !may_discard_warm(
            &mut self.warm_discards.lock().unwrap(),
            &warm.dir,
            std::time::Instant::now(),
        ) {
            tracing::warn!(
                template = warm.template,
                vcpus = warm.shape.vcpus,
                mem_mib = warm.shape.mem_mib,
                cause,
                "keeping a failed warm snapshot: one of its shape was discarded within the last \
                 5 minutes"
            );
            return;
        }
        match crate::warm::discard_restored(&warm.dir, restored).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                tracing::warn!(
                    template = warm.template,
                    cause,
                    %err,
                    "could not discard a failed warm snapshot"
                );
                return;
            }
        }
        tracing::warn!(
            template = warm.template,
            vcpus = warm.shape.vcpus,
            mem_mib = warm.shape.mem_mib,
            cause,
            "discarded a failed warm snapshot; rebuilding it"
        );
        self.rebuild_warm(&warm.template, warm.shape);
    }

    /// [`Self::discard_failed_warm`] for a snapshot the hypervisor has refused
    /// to restore [`WARM_RESTORE_FAILURES`] times in a row, on a task of its
    /// own so the create fails without waiting on a warm build.
    pub(super) fn discard_unrestorable_warm(
        &self,
        snapshot: &crate::warm::Warm,
        template: &str,
        workdir: &Path,
        hypervisor: Hypervisor,
        err: &burrow_vmm::Error,
    ) {
        let Ok(restored) = crate::warm::Restored::of(&workdir.join(hypervisor.layout().state))
        else {
            return;
        };
        if !self
            .warm_restore_failures
            .lock()
            .unwrap()
            .record(restored.clone(), err)
        {
            return;
        }
        let warm = WarmOrigin {
            template: template.to_string(),
            dir: snapshot.dir.clone(),
            shape: snapshot.shape,
        };
        let manager = self.clone();
        tokio::spawn(async move {
            manager
                .discard_failed_warm(&warm, &restored, "the hypervisor could not restore it")
                .await
        });
    }

    /// Starts the count of refused restores over for the snapshot `workdir`
    /// was just restored from.
    pub(super) fn restored_warm(&self, workdir: &Path, hypervisor: Hypervisor) {
        let mut failures = self.warm_restore_failures.lock().unwrap();
        if failures.0.is_empty() {
            return;
        }
        if let Ok(restored) = crate::warm::Restored::of(&workdir.join(hypervisor.layout().state)) {
            failures.0.remove(&restored);
        }
    }

    fn rebuild_warm(&self, template: &str, shape: crate::warm::Shape) {
        self.forget_warm(&ShapeKey {
            template: template.to_string(),
            vcpus: shape.vcpus,
            mem_mib: shape.mem_mib,
            max_mem_mib: shape.max_mem_mib,
            max_vcpus: shape.max_vcpus,
        });
        let disk_mib = self.config.warm.pinned_disk_mib(shape).unwrap_or(0);
        self.warm_in_background(
            template.to_string(),
            common::ResourcePolicy {
                vcpus: shape.vcpus,
                mem_mib: shape.mem_mib,
                disk_mib,
                max_mem_mib: shape.max_mem_mib,
                max_vcpus: shape.max_vcpus,
                ..Default::default()
            },
        );
    }

    pub(super) fn rebuild_in_background_if_broken(
        &self,
        template: &str,
        hypervisor: Hypervisor,
        shape: crate::warm::Shape,
    ) {
        let (manager, template) = (self.clone(), template.to_string());
        tokio::spawn(async move {
            manager
                .rebuild_if_broken(&template, hypervisor, shape)
                .await
        });
    }

    pub(super) fn forget_warm(&self, key: &ShapeKey) {
        if let Some(shapes) = self.warm_shapes.lock().unwrap().get_mut(&key.template) {
            shapes.forget(key);
        }
    }

    /// Records where a shape's warm build is and tells the orchestrator,
    /// unless the attempt was forgotten meanwhile.
    fn advance_warm(&self, key: &ShapeKey, attempt: Attempt) {
        let advanced = self
            .warm_shapes
            .lock()
            .unwrap()
            .get_mut(&key.template)
            .is_some_and(|shapes| shapes.advance(key, attempt));
        if advanced {
            self.announce_now();
        }
    }

    /// Evicts the least recently used warm snapshots past the node's caps,
    /// counting `incoming`, a snapshot about to be built, as the newest.
    /// Returns false, evicting nothing, when the caps would evict `incoming`
    /// itself: the snapshots they keep leave it no room.
    pub(super) async fn enforce_warm_limits(
        &self,
        incoming: Option<(&str, Hypervisor, crate::warm::Shape, u64)>,
    ) -> bool {
        let mut entries = crate::warm::list_all(&self.config.builds_dir()).await;
        let incoming_index = if let Some((template, hypervisor, shape, bytes)) = incoming {
            // Rebuilding an existing snapshot replaces it in place rather than
            // adding a second one beside it.
            entries.retain(|(existing_template, warm)| {
                !(existing_template == template
                    && warm.hypervisor == hypervisor
                    && warm.shape.is_machine(shape))
            });
            let index = entries.len();
            entries.push((
                template.to_string(),
                crate::warm::Warm {
                    dir: PathBuf::new(),
                    hypervisor,
                    shape,
                    cpu: String::new(),
                    bytes,
                    used_at: i64::MAX,
                },
            ));
            Some(index)
        } else {
            None
        };
        let wanted = self.warm_wanted.lock().unwrap().clone();
        let evictions = self.config.warm.evictions(&entries, wanted.as_ref());
        if incoming_index.is_some_and(|incoming| evictions.contains(&incoming)) {
            return false;
        }
        for index in evictions {
            let (template, warm) = &entries[index];
            let _no_builds = crate::warm::hold_builds().await;
            if let Err(err) = storage::remove_shredded(&warm.dir).await {
                tracing::warn!(template, %err, "could not evict a warm snapshot");
                continue;
            }
            self.forget_warm(&ShapeKey {
                template: template.clone(),
                vcpus: warm.shape.vcpus,
                mem_mib: warm.shape.mem_mib,
                max_mem_mib: warm.shape.max_mem_mib,
                max_vcpus: warm.shape.max_vcpus,
            });
            tracing::info!(
                template,
                vcpus = warm.shape.vcpus,
                mem_mib = warm.shape.mem_mib,
                bytes = warm.bytes,
                used_at = warm.used_at,
                "evicted a warm snapshot"
            );
        }
        true
    }

    /// At startup: discards warm snapshots this build cannot restore, warms
    /// the pinned shapes of every template, and applies the caps, which may
    /// have changed. Waits for the node to know the CPU its guests are
    /// shown, before which every snapshot taken under a baseline would look
    /// stale.
    pub async fn sweep_warm(&self) {
        crate::cpuid::wait_settled().await;
        let templates_dir = self.config.builds_dir();
        for build in crate::template::bootable(&self.config.data_dir).await {
            let Ok(template) = crate::template::key_of(&build.digest) else {
                continue;
            };
            let environment = self.image_environment(&template).await;
            let is_warmable = environment
                .machine()
                .is_ok_and(|(hypervisor, _)| hypervisor.capabilities().is_warm_pool_supported);
            if !is_warmable {
                continue;
            }
            for path in crate::warm::stale(&templates_dir, &template).await {
                let removed = match tokio::fs::metadata(&path).await {
                    Ok(meta) if meta.is_dir() => tokio::fs::remove_dir_all(&path).await,
                    _ => tokio::fs::remove_file(&path).await,
                };
                if let Err(err) = removed {
                    tracing::warn!(build = template, %err, "could not discard a stale warm snapshot");
                }
            }
        }
        self.enforce_warm_limits(None).await;
    }

    /// Records which builds the orchestrator wants warm, and warms the
    /// pinned shapes of each one held here that it did not want before.
    /// The pinned shapes of a build no longer wanted are evicted like any
    /// other.
    pub fn set_warm_wanted(&self, digests: &[String]) {
        let wanted: std::collections::HashSet<String> = digests
            .iter()
            .filter_map(|digest| crate::template::key_of(digest).ok())
            .collect();
        let added: Vec<String> = {
            let mut held = self.warm_wanted.lock().unwrap();
            let before = held.replace(wanted.clone()).unwrap_or_default();
            wanted.difference(&before).cloned().collect()
        };
        if added.is_empty() {
            return;
        }
        let manager = self.clone();
        tokio::spawn(async move {
            for key in added {
                if crate::template::read_manifest(&manager.config.data_dir, &key)
                    .await
                    .is_some()
                {
                    manager.warm_template(&key);
                }
            }
            manager.enforce_warm_limits(None).await;
        });
    }

    /// Every warm snapshot here, as the node reports them, and the builds
    /// queued, running or failed.
    pub async fn warm_shapes(&self) -> Vec<common::WarmShape> {
        let mut shapes: Vec<common::WarmShape> = crate::warm::list_all(&self.config.builds_dir())
            .await
            .iter()
            .map(|(template, warm)| warm.to_proto(template, &self.config.warm))
            .collect();
        let attempts = self.warm_shapes.lock().unwrap();
        for (key, attempt) in attempts.values().flat_map(|shapes| &shapes.attempted) {
            let Some((state, error)) = attempt.state() else {
                continue;
            };
            shapes.push(common::WarmShape {
                build_digest: crate::template::digest_of(&key.template),
                resources: Some(common::ResourcePolicy {
                    vcpus: key.vcpus,
                    mem_mib: key.mem_mib,
                    max_mem_mib: key.max_mem_mib,
                    max_vcpus: key.max_vcpus,
                    ..Default::default()
                }),
                is_pinned: self.config.warm.is_pinned(key.shape()),
                state: state.into(),
                error: error.to_string(),
                ..Default::default()
            });
        }
        shapes
    }

    /// Stops a sandbox whose guest never answered, on its disk, with the
    /// reason in its record.
    ///
    /// A warm create returns once the VM is restored, so a handshake that ends
    /// in failure has no create left to fail. The sandbox stays, stopped, so
    /// its caller sees why and can boot or delete it as any other: one that
    /// vanished instead could no longer be deleted by a caller who still held
    /// it.
    ///
    /// Idempotent, and correct from either side of registration: the handshake
    /// task calls it when it gives up, and the paths that register a sandbox
    /// call it once the sandbox is theirs, so the window between a create's
    /// provisioning and its registration is not one a failure can fall
    /// through.
    pub(super) async fn stop_unconfirmed(&self, id: &str) {
        // Re-read rather than trusted from when the failure was recorded: a
        // resume handshakes for itself and clears it, and a sandbox that has
        // since come up must not be stopped over a VM that is gone.
        let Some(sandbox) = self.sandboxes.lock().await.get(id).cloned() else {
            return;
        };
        let Handshake::Failed(err) = sandbox.handshake.borrow().clone() else {
            return;
        };
        if sandbox.is_suspended() {
            return;
        }
        // One stopped already, by a cold boot in its place that failed too,
        // still has its reason recorded here.
        if sandbox.is_running() {
            tracing::error!(
                sandbox = id,
                "the guest agent never came up; stopping the sandbox on its disk"
            );
            if let Err(err) = sandbox.shutdown().await {
                tracing::warn!(
                    sandbox = id,
                    err = err.message(),
                    "could not stop a sandbox with no agent"
                );
            }
        }
        sandbox.base_record.lock().unwrap().state_reason = format!(
            "its guest agent never came up after it was created, so it was stopped on its disk; \
             `burrow start` starts it again: {err}"
        );
        self.resync_public(&sandbox).await;
        self.storage.volumes.release_all(id);
        self.persist(&sandbox).await;
        self.close_session(&sandbox, ENDED_FAILED).await;
        self.announce_now();
    }

    /// Boots a warm-created sandbox cold in place once the guest restored
    /// from its snapshot has failed to come up with `err`, keeping its id,
    /// address, volumes and resources, so the create still ends in a working
    /// sandbox. The snapshot is discarded and rebuilt.
    pub(super) async fn boot_cold_after_warm(
        &self,
        sandbox: &Arc<RunningSandbox>,
        warm: &WarmOrigin,
        err: &anyhow::Error,
    ) -> ColdFallback {
        let id = sandbox.id();
        let is_held = self
            .sandboxes
            .lock()
            .await
            .get(id)
            .is_some_and(|held| Arc::ptr_eq(held, sandbox));
        if !is_held
            || sandbox.guest_os().os().is_machine()
            || *sandbox.handshake.borrow() != Handshake::Pending
        {
            return ColdFallback::NotTried;
        }
        let reason = match &mut *sandbox.vm.lock().await {
            Some(vm) => no_agent_reason(vm, NoAgent::Stalled(error_chain(&**err))).await,
            None => return ColdFallback::NotTried,
        };
        tracing::warn!(
            sandbox = id,
            reason,
            "the guest restored from a warm snapshot never came up; booting the sandbox cold"
        );
        if let Ok(restored) =
            crate::warm::Restored::of(&sandbox.workdir.join(sandbox.layout().state))
        {
            self.discard_failed_warm(warm, &restored, "its restored guest never came up")
                .await;
        }
        let booted = async {
            sandbox.shutdown().await?;
            self.close_session(sandbox, ENDED_FAILED).await;
            self.storage.volumes.release_all(id);
            self.restage_cold(sandbox).await?;
            self.start_now(id, BootKernel::Kept).await
        }
        .await;
        if let Err(cold) = booted {
            tracing::error!(
                sandbox = id,
                err = cold.message(),
                "the sandbox did not boot cold either"
            );
            return ColdFallback::Failed(format!(
                "{}; booted cold instead, it failed too: {}",
                error_chain(&**err),
                cold.message()
            ));
        }
        // Deleted while it booted: the delete took the sandbox out of the
        // registry before this VM existed, so it is this task's to stop.
        if !self
            .sandboxes
            .lock()
            .await
            .get(id)
            .is_some_and(|held| Arc::ptr_eq(held, sandbox))
        {
            let _ = sandbox.shutdown().await;
            return ColdFallback::Booted;
        }
        self.emit(sandbox, EVENT_AGENT_READY, "").await;
        tracing::info!(sandbox = id, "booted cold after its warm restore failed");
        ColdFallback::Booted
    }

    /// Readies a warm-created sandbox's directory for a cold boot: fresh
    /// disks from its template in place of the snapshot's, and a fresh
    /// TPM in place of the snapshot's, as a cold create gets.
    pub(super) async fn restage_cold(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        let io = |err: std::io::Error| Status::internal(format!("making a fresh root disk: {err}"));
        let disk = sandbox.workdir.join(crate::rootdisk::ROOT_DISK);
        match tokio::fs::remove_file(&disk).await {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(io(err)),
            _ => {}
        }
        let disk_mib = sandbox
            .record()
            .policy
            .and_then(|policy| policy.resources)
            .unwrap_or_default()
            .disk_mib;
        self.storage
            .spares
            .take(
                &self.config.builds_dir(),
                sandbox.build(),
                &disk,
                disk_wanted(sandbox.id(), sandbox.guest_os(), disk_mib),
            )
            .await?;
        for name in crate::datadisk::disk_names(&sandbox.workdir) {
            tokio::fs::remove_file(sandbox.workdir.join(name))
                .await
                .map_err(io)?;
        }
        crate::datadisk::clone_images(&sandbox.workdir)
            .await
            .map_err(io)?;
        let _ = tokio::fs::remove_file(sandbox.workdir.join(crate::warm::PREFETCH_PLAN)).await;
        let _ = tokio::fs::remove_dir_all(self.config.tpm_dir(sandbox.id())).await;
        Ok(())
    }

    /// Whether this node keeps standbys: not one that takes a lessee's
    /// sandboxes, where a standby would hold memory, CPU and a slot of the
    /// lessee's for nobody, nor one draining.
    fn is_standby_allowed(&self) -> bool {
        !self.config.is_lease_required
            && !self.has_lessee.load(std::sync::atomic::Ordering::Relaxed)
            && !self.is_draining()
    }

    /// Notes that a lessee's sandbox is placed here, which ends standbys on
    /// the node for as long as it runs.
    pub async fn forgo_standbys(&self) {
        self.has_lessee
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.make_room().await;
    }

    /// Takes the standby of `snapshot` for sandbox `id`, renaming its jail to
    /// `workdir` and handing it the standby's lease. A standby of an older
    /// snapshot, one whose VMM has exited, or one that cannot be handed over,
    /// is torn down and the create goes on without.
    pub(super) async fn take_standby(
        &self,
        snapshot: &crate::warm::Warm,
        id: &str,
        workdir: &Path,
    ) -> Option<crate::standby::Standby> {
        use std::os::unix::fs::MetadataExt as _;
        let memory = snapshot.hypervisor.layout().memory?;
        let inode = tokio::fs::metadata(snapshot.dir.join(memory))
            .await
            .ok()?
            .ino();
        let mut standby = self.standbys.take(&snapshot.dir)?;
        if standby.memory != inode || standby.vm.has_exited() {
            let manager = self.clone();
            tokio::spawn(async move { manager.discard_standby(standby).await });
            return None;
        }
        let ipam = self.net.ipam().await.ok()?;
        if ipam.transfer(&standby.id, id).is_none() {
            self.discard_standby(standby).await;
            return None;
        }
        let (from, to) = (
            self.config.tree_of(&standby.workdir).to_path_buf(),
            self.config.tree_of(workdir).to_path_buf(),
        );
        let tpm_root = self.config.tpm_root();
        let has_tpm = match crate::tpm::hand_over(&tpm_root, &standby.id, id).await {
            Ok(has_tpm) => has_tpm,
            Err(err) => {
                tracing::warn!(sandbox = id, %err, "could not take over a standby's TPM");
                ipam.transfer(id, &standby.id);
                self.discard_standby(standby).await;
                return None;
            }
        };
        let _ = tokio::fs::remove_dir_all(&to).await;
        if let Err(err) = tokio::fs::rename(&from, &to).await {
            tracing::warn!(sandbox = id, %err, "could not take over a standby");
            if has_tpm {
                crate::tpm::hand_back(&tpm_root, &standby.id, id).await;
            }
            ipam.transfer(id, &standby.id);
            self.discard_standby(standby).await;
            return None;
        }
        standby.workdir = workdir.to_path_buf();
        Some(standby)
    }

    /// Makes a standby of `snapshot` behind the create that just restored
    /// it, for the next create of it to take, unless it has one.
    pub(super) fn standby_behind(
        &self,
        template: &str,
        snapshot: &crate::warm::Warm,
        environment: &crate::oci::ImageEnvironment,
        guest_os: burrow_vmm::Guest,
    ) {
        if !self.standbys.claim(&snapshot.dir) {
            return;
        }
        let (manager, template, snapshot, environment) = (
            self.clone(),
            template.to_string(),
            snapshot.clone(),
            environment.clone(),
        );
        tokio::spawn(async move {
            // Clear of the create's own handshake and first exec, which it
            // would otherwise contend with for the host.
            tokio::time::sleep(crate::standby::SETTLE).await;
            let made = manager
                .make_standby(&template, &snapshot, &environment, guest_os)
                .await;
            let made = match made {
                Ok(standby) => Some(standby),
                Err(err) => {
                    tracing::debug!(template, err = err.message(), "no standby made");
                    None
                }
            };
            let made = match made {
                Some(standby) if !manager.is_standby_allowed() => {
                    manager.discard_standby(standby).await;
                    None
                }
                made => made,
            };
            let id = made.as_ref().map(|standby| standby.id.clone());
            manager.standbys.made(&snapshot.dir, made);
            if let Some(id) = id {
                tokio::time::sleep(crate::standby::IDLE).await;
                if let Some(standby) = manager.standbys.expire(&id) {
                    manager.discard_standby(standby).await;
                }
            }
        });
    }

    /// Restores `snapshot` into a jail, tap and lease of its own, paused.
    async fn make_standby(
        &self,
        template: &str,
        snapshot: &crate::warm::Warm,
        environment: &crate::oci::ImageEnvironment,
        guest_os: burrow_vmm::Guest,
    ) -> Result<crate::standby::Standby, Status> {
        use std::os::unix::fs::MetadataExt as _;
        let began = std::time::Instant::now();
        let hypervisor = snapshot.hypervisor;
        let id = format!(
            "{}{}",
            crate::standby::PREFIX,
            &uuid::Uuid::new_v4().simple().to_string()[..16]
        );
        if !self.is_standby_allowed() {
            return Err(Status::failed_precondition("this node keeps no standbys"));
        }
        let available = available_memory_mib();
        let wanted = 2 * u64::from(snapshot.shape.mem_mib) + crate::standby::MEMORY_FLOOR_MIB;
        if available < wanted {
            return Err(Status::resource_exhausted(format!(
                "{available} MiB of memory available, under the {wanted} MiB a standby leaves room                  for"
            )));
        }
        // Counted against the node's caps and CPU like a sandbox, but given
        // up to a create that needs the room: see [`Self::make_room`].
        let slot = self
            .reserve_slot(&id, &hypervisor.to_string(), false)
            .await?;
        let cpu = self
            .hold_standby_cpu(charge_of(&common::ResourcePolicy {
                vcpus: snapshot.shape.vcpus,
                ..Default::default()
            }))
            .await?;
        let lease = self.net.allocate_lease(&id).await?;
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let tap_name = tap::tap_name(&lease);
        let is_lazy = hypervisor.capabilities().is_lazy_memory_supported;
        let is_learning = is_lazy && crate::warm::is_learning(&snapshot.dir, "").await;
        let made = async {
            let memory = hypervisor
                .layout()
                .memory
                .ok_or_else(|| Status::internal("a standby needs a memory file"))?;
            let inode = tokio::fs::metadata(snapshot.dir.join(memory))
                .await
                .map_err(|err| Status::internal(format!("reading the warm snapshot: {err}")))?
                .ino();
            let io = |err: std::io::Error| Status::internal(format!("staging a standby: {err}"));
            let mut phases = burrow_vmm::Phases::start();
            let templates_dir = self.config.builds_dir();
            crate::warm::link_warm(
                &templates_dir,
                template,
                snapshot,
                &workdir,
                "",
                &mut phases,
            )
            .await
            .map_err(io)?;
            // Its own copy of the template's TPM, which the sandbox that
            // takes it is handed, as a warm create unpacks one for itself.
            if environment.tpm {
                crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await?;
            }
            self.storage
                .finish_workdir(&workdir, hypervisor, lease.index, true, &[], &[])
                .await?;
            crate::warm::clone_warm_disk(snapshot, &workdir, &mut phases)
                .await
                .map_err(io)?;
            let owner = self.config.jail_owner(hypervisor, lease.index);
            if owner.is_some() {
                for disk in crate::warm::disks(&workdir) {
                    burrow_vmm::beneath::own(&workdir.join(disk), owner, 0o600).map_err(io)?;
                }
            }
            self.net
                .create_tap(&lease, hypervisor, owner)
                .await
                .map_err(|err| Status::internal(format!("tap setup: {err}")))?;
            self.rule_ahead(Ruled {
                id: id.clone(),
                tap: tap_name.clone(),
                lease,
                hypervisor,
                record: common::Sandbox {
                    id: id.clone(),
                    guest_ip: lease.guest_ip.to_string(),
                    ..Default::default()
                },
                rules: Rules::Standby,
            })
            .await?;
            let mut resources = common::ResourcePolicy {
                vcpus: snapshot.shape.vcpus,
                mem_mib: snapshot.shape.mem_mib,
                disk_mib: snapshot.shape.disk_mib,
                max_mem_mib: snapshot.shape.max_mem_mib,
                max_vcpus: snapshot.shape.max_vcpus,
                ..Default::default()
            };
            pin_boot_memory(&mut resources, hypervisor, guest_os)?;
            pin_boot_vcpus(&mut resources, hypervisor, guest_os)?;
            let mut spec = crate::spec::sandbox(
                &self.config,
                &crate::spec::Guest {
                    id: &id,
                    workdir: &workdir,
                    hypervisor,
                    guest_os,
                    root: environment.root(),
                    lease: &lease,
                    tap: &tap_name,
                },
                &crate::spec::Sandbox {
                    resources: &resources,
                    volumes: &[],
                    systemd: environment.booted_systemd(),
                    is_console_verbose: false,
                    is_tpm: environment.tpm,
                    display: environment.display,
                    bandwidth: crate::bandwidth::of(None),
                    disk_io: crate::diskio::of(None),
                },
            );
            spec.cpu.template = guest_cpu(environment, hypervisor)?.1;
            // Restored ahead of its create, a Cloud Hypervisor standby has
            // time to take all of its memory in now, so the guest the create
            // resumes takes no fault on its way back to its working set.
            spec.restore.memory.is_filled = hypervisor == burrow_vmm::Hypervisor::CloudHypervisor;
            if is_lazy
                && tokio::fs::try_exists(workdir.join(crate::warm::PREFETCH_PLAN))
                    .await
                    .unwrap_or(false)
            {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
            if is_learning {
                spec.restore.memory.record_early = Some(crate::warm::EARLY_SET.to_string());
            }
            self.secrets.keys().open_chain(&mut spec).await?;
            // Mounted before the VMM starts, for the sandbox that takes it to
            // seal its snapshots through: a jailed Cloud Hypervisor sees only
            // what is mounted in its directory when it starts.
            let scratch = match spec.layout().memory {
                Some(_) => {
                    let size_mib = u64::from(spec.memory.mib + spec.memory.hotplug_mib) + 64;
                    Some(
                        burrow_vmm::scratch::mount(&workdir, owner, size_mib).map_err(|err| {
                            Status::internal(format!("mounting the snapshot scratch: {err}"))
                        })?,
                    )
                }
                None => None,
            };
            let vm = Vm::launch(spec)
                .await
                .map_err(|err| Status::internal(format!("starting a standby: {err}")))?
                .load(false)
                .await
                .map_err(|err| Status::internal(format!("restoring a standby: {err}")))?;
            if let Some(scratch) = scratch {
                scratch.keep();
            }
            Ok::<_, Status>((vm, inode))
        }
        .await;
        match made {
            Ok((vm, memory)) => {
                tracing::debug!(
                    standby = id,
                    took_ms = began.elapsed().as_millis() as u64,
                    "standby ready"
                );
                Ok(crate::standby::Standby {
                    id,
                    lease,
                    tap: tap_name,
                    workdir,
                    vm,
                    memory,
                    is_learning,
                    _slot: slot,
                    _cpu: cpu,
                })
            }
            Err(err) => {
                let _ = self
                    .teardown(Teardown {
                        id,
                        vm: None,
                        tap: Some(tap_name),
                        rules: Unruling::Ahead,
                        is_leased: true,
                        is_recorded: false,
                        workdir: Some(workdir),
                    })
                    .await;
                Err(err)
            }
        }
    }

    /// Tears down a standby no create took.
    pub(super) async fn discard_standby(&self, standby: crate::standby::Standby) {
        let _ = self
            .teardown(Teardown {
                id: standby.id,
                vm: Some(standby.vm),
                tap: Some(standby.tap),
                rules: Unruling::Ahead,
                is_leased: true,
                is_recorded: false,
                workdir: Some(standby.workdir),
            })
            .await;
    }
}
