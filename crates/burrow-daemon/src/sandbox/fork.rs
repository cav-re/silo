//! Snapshots and forks: capturing a sandbox, and creating sandboxes from what
//! a snapshot or a running sandbox holds.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Mutex;
use tonic::Status;

use burrow_net::tap;
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt, Vm};

use crate::guestconn;
use burrow_proto::api::v1::ResourceChange;

use super::{
    Admitted, BootKernel, ENDED_FAILED, EVENT_CREATED, EVENT_FORKED, EVENT_MEMORY_DISCARDED,
    FIRST_GENERATION, Fact, Handshake, MAX_MEMORY_CHAIN, Provisioning, Reshape, RestoreSource,
    RestoredShape, Ruled, Rules, RunningSandbox, SandboxManager, SavedMemory, Seed, Usage,
    build_key, charge_of, no_virtio_mem, plan_reshape, record_working_set, settled,
    spawn_handshake, storage, timed,
};

/// What a restore's VMM refusing its saved state answers with.
const RESTORE_FAILED: &str = "restore failed";

/// Whether `err` is a VMM refusing to load saved state, which a cold boot
/// of the disk saved with it does without.
fn is_unloadable(err: &Status) -> bool {
    err.code() == tonic::Code::Internal && err.message().starts_with(RESTORE_FAILED)
}

/// Longest chain a sandbox restored from a snapshot object is left with.
///
/// Past this its chain is flattened behind the create, which is sequential
/// file work the running guest never notices. Lower than [`MAX_MEMORY_CHAIN`]
/// because the chain only grows from here, and a flatten now is cheaper than
/// one under a later suspend. A fork is not held to it: its children are
/// mostly short-lived, so theirs waits for [`MAX_MEMORY_CHAIN`].
const MAX_RESTORED_CHAIN: usize = 2;

const STARTED_RESTORE: common::SessionStart = common::SessionStart::Restore;

const EVENT_SNAPSHOT_CREATED: common::EventKind = common::EventKind::SnapshotCreated;

impl SandboxManager {
    /// Writes a running sandbox's state without stopping it.
    ///
    /// Internal on purpose, and not a public RPC. What it produces is the
    /// guest's memory, not its disk, and the guest goes straight back to
    /// writing to `scratch.ext4`, so the pair stops agreeing the moment it
    /// resumes. Valid only to a caller that consumes it immediately, which is
    /// what `fork` and `create_snapshot` do and a "save a restore point" call
    /// could not.
    ///
    /// The record is persisted whichever way it ends, because a write that
    /// could not resume its guest leaves the sandbox suspended and a store
    /// still saying `Running` would have recovery discard it.
    ///
    /// `is_synced` is [`RunningSandbox::checkpoint`]'s.
    pub(super) async fn write_state(
        &self,
        sandbox: &Arc<RunningSandbox>,
        capture: Option<&Path>,
        also: &[(PathBuf, PathBuf)],
        is_synced: bool,
    ) -> Result<std::time::Duration, Status> {
        self.require_vmm(sandbox).await?;
        let sandbox = Arc::clone(sandbox);
        let capture = capture.map(Path::to_path_buf);
        let also = also.to_vec();
        // Detached: the guest is paused while it runs, and a caller dropped
        // there would leave it paused.
        self.detached(move |manager| async move {
            let result = sandbox
                .checkpoint(capture.as_deref(), &also, is_synced)
                .await;
            // The pause ended the feed along with every other connection, and
            // a command still running has output to send.
            sandbox.ensure_feed();
            // That failure mode leaves the sandbox suspended, which ends its
            // session as surely as a suspend does.
            if result.is_err() && !sandbox.is_running() {
                manager.close_session(&sandbox, ENDED_FAILED).await;
            }
            manager.persist(&sandbox).await;
            result
        })
        .await
    }

    /// Takes a sandbox's state and keeps it as a snapshot object.
    ///
    /// The sandbox goes on running. A running source is checkpointed first so
    /// the snapshot holds the state the caller could observe, exactly as a fork
    /// does; the guest is paused only for that write.
    #[tracing::instrument(skip_all, fields(sandbox = %sandbox_id, snapshot = %snapshot_id))]
    pub async fn create_snapshot(
        &self,
        sandbox_id: &str,
        snapshot_id: String,
        expiration_secs: u64,
    ) -> Result<common::Snapshot, Status> {
        let _pin = self.require_settled(sandbox_id)?;
        crate::snapshot::validate_id(&snapshot_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let is_disk_only = sandbox.guest_os().profile().is_disk_only_snapshot;
        let capture = sandbox.workdir.join(format!(".capture-{snapshot_id}"));
        let is_captured = sandbox.is_running() && !is_disk_only;
        if is_captured {
            self.write_state(&sandbox, Some(&capture), &[], true)
                .await?;
        } else if !is_disk_only
            && sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
                != common::SandboxState::Suspended as i32
        {
            return Err(Status::failed_precondition(
                "only a running or suspended sandbox can be snapshotted",
            ));
        }

        let snapshots = sandbox.snapshot_policy();
        // The request wins over the sandbox's default, and 0 in both means the
        // snapshot is kept until something deletes it.
        let expiration_secs = match expiration_secs {
            0 => snapshots.expiration_secs,
            secs => secs,
        };

        let started = std::time::Instant::now();
        let environment = self.environment_of(&sandbox).await;
        let staged = match self.storage.snapshots.begin(&snapshot_id).await {
            Ok(dir) if is_disk_only => sandbox.stage_machine_snapshot(&dir, &environment).await,
            Ok(dir) => {
                sandbox
                    .stage_snapshot(&dir, is_captured.then_some(capture.as_path()))
                    .await
            }
            Err(err) => Err(err),
        };
        sandbox.discard_capture(&capture).await;
        self.compact_behind(&sandbox, MAX_MEMORY_CHAIN);
        let staged = match staged {
            Ok(staged) => staged,
            Err(err) => {
                self.storage.snapshots.abandon(&snapshot_id).await;
                return Err(err);
            }
        };
        let snapshot = match self
            .storage
            .snapshots
            .publish(&snapshot_id, staged, expiration_secs)
            .await
        {
            Ok(snapshot) => snapshot,
            Err(err) => {
                self.storage.snapshots.abandon(&snapshot_id).await;
                return Err(err);
            }
        };

        // Applied as the snapshot lands rather than on a timer: this is the
        // one moment the count grows, so it is the moment to bound it.
        self.storage
            .snapshots
            .retain_newest(sandbox_id, snapshots.keep_last, snapshots.is_evicted_kept)
            .await;
        self.emit(&sandbox, EVENT_SNAPSHOT_CREATED, &snapshot.id)
            .await;
        tracing::info!(
            size_bytes = snapshot.size_bytes,
            took_ms = started.elapsed().as_millis() as u64,
            "snapshot created"
        );
        Ok(snapshot)
    }

    /// Creates a sandbox by restoring a snapshot object.
    ///
    /// The template comes from the snapshot, and the machine restores at the
    /// shape it was taken with: a different shape is reached once it runs, as
    /// a fork's is, and one it cannot reach that way is refused up front.
    ///
    /// Memory this node cannot restore is discarded, as `memory` allows, and
    /// the snapshot's disk boots cold.
    ///
    /// Detached, as a create is.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_from_snapshot(
        &self,
        id: String,
        snapshot_id: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        memory: SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        self.detached(move |manager| async move {
            manager
                .create_from_snapshot_now(
                    id,
                    &snapshot_id,
                    policy,
                    tags,
                    node_id,
                    name,
                    request_id,
                    &memory,
                )
                .await
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(sandbox = %id, snapshot = %snapshot_id))]
    async fn create_from_snapshot_now(
        &self,
        id: String,
        snapshot_id: &str,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        memory: &SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        let manifest = self
            .storage
            .snapshots
            .manifest_for_restore(snapshot_id)
            .await?;
        let mut policy = policy;
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        policy.disk_io = self
            .config
            .disk_io
            .resolve(policy.disk_io.as_ref(), manifest.hypervisor()?)?;
        if manifest.is_disk_only {
            return self
                .create_from_disk_snapshot(id, &manifest, policy, tags, node_id, name, request_id)
                .await;
        }
        policy.volumes = crate::volume::restored_mounts(
            &format!("snapshot {snapshot_id}"),
            &manifest.mounts(),
            std::mem::take(&mut policy.volumes),
        )?;
        let wanted = policy.resources.clone().unwrap_or_default();
        let hypervisor = manifest.hypervisor()?;
        let mut discarded = self.memory_to_discard(
            &format!("snapshot {snapshot_id}"),
            hypervisor,
            &manifest.hypervisor_version,
            memory,
        )?;
        let from = RestoredShape {
            hypervisor,
            guest_os: manifest.guest_os(),
            vcpus: manifest.vcpus,
            max_vcpus: manifest.max_vcpus.max(manifest.vcpus),
            mem_mib: manifest.mem_mib,
            boot_mem_mib: manifest.boot_mem_mib,
            max_mem_mib: manifest.max_mem_mib,
            disk_mib: manifest.disk_mib,
            cpu_floor_millis: burrow_common::cpu::cap_millis(wanted.cpus)
                .max(burrow_common::cpu::cap_millis(wanted.reserved_cpus)),
        };
        let reshape = plan_reshape(
            &format!("a sandbox created from snapshot {snapshot_id}"),
            &from,
            &wanted,
        )?;
        if reshape.mem_mib.is_some_and(|mib| mib > from.mem_mib)
            && let Some(why) = no_virtio_mem(&self.storage.snapshots.path(snapshot_id)).await
        {
            return Err(Status::failed_precondition(why));
        }
        // Written back so the record, the cgroup and any later restore all
        // describe the machine the snapshot actually holds, until the
        // reshape below moves it.
        policy.resources = Some(manifest.resources(policy.resources.take().unwrap_or_default()));
        let shape = policy.resources.clone().unwrap_or_default();
        let growth = self
            .admit_growth(
                &node_id,
                "create a sandbox from a snapshot",
                hypervisor,
                &shape,
                &reshape.applied(shape.clone()),
            )
            .await?;
        let _slot = self.hold_slot(&id, &hypervisor.to_string()).await?;

        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&id) || creating.contains_key(&id) {
                return Err(Status::already_exists(format!("sandbox {id} exists")));
            }
            creating.insert(id.clone(), FIRST_GENERATION);
        }
        if discarded.is_none()
            && !self.inspection_ca_for(&policy).is_empty()
            && let Err(err) = self.require_inspection_root(
                &id,
                &burrow_common::build::prefixed(&manifest.inspection_root),
            )
        {
            self.creating.lock().await.remove(&id);
            return Err(err);
        }
        let source = || RestoreSource::Snapshot {
            id: snapshot_id,
            template: manifest.template.clone(),
            build_digest: manifest.build_digest.clone(),
            hypervisor,
            disk_mib: manifest.disk_mib,
            kernel: manifest.kernel(),
            guest_cpu: crate::cpuid::guest_of(&manifest.cpu),
            volumes: crate::volume::block_mounts(&manifest.mounts()).count(),
        };
        let provision = |discarded: Option<String>| {
            let (id, policy, tags) = (id.clone(), policy.clone(), tags.clone());
            let (node_id, name) = (node_id.clone(), name.clone());
            Box::pin(async move {
                self.provision_restored(
                    source(),
                    id,
                    policy,
                    tags,
                    node_id,
                    name,
                    Vec::new(),
                    discarded.as_deref(),
                )
                .await
            })
        };
        let provisioned = match provision(discarded.clone()).await {
            Err(err) if discarded.is_none() && is_unloadable(&err) => match memory.discard(format!(
                "snapshot {snapshot_id}'s memory could not be loaded by {hypervisor} {}: {}",
                self.config.version(hypervisor),
                err.message()
            )) {
                Ok(reason) => {
                    discarded = reason;
                    provision(discarded.clone()).await
                }
                Err(refused) => Err(refused),
            },
            provisioned => provisioned,
        };
        let registered = match provisioned {
            Ok((sandbox, disk)) => {
                sandbox.base_record.lock().unwrap().create_request_id = request_id;
                self.register_or_discard(&sandbox, disk)
                    .await
                    .map(|()| sandbox)
            }
            Err(err) => Err(err),
        };
        self.creating.lock().await.remove(&id);
        let sandbox = registered?;
        if discarded.is_some() {
            self.boot_discarded(&sandbox).await?;
        }
        if let Err(err) = self.apply_reshape(&sandbox, reshape, growth).await {
            self.discard_restored(&sandbox).await;
            return Err(err);
        }

        self.emit_behind(&sandbox, EVENT_CREATED, &format!("snapshot:{snapshot_id}"));
        match &discarded {
            Some(reason) => self.emit_behind(&sandbox, EVENT_MEMORY_DISCARDED, reason),
            None => self.open_session_behind(&sandbox, STARTED_RESTORE, None),
        }
        let record = sandbox.record();
        self.persist(&sandbox).await;
        // The snapshot has just proved itself worth keeping.
        self.storage.snapshots.touch(snapshot_id).await;
        self.compact_behind(&sandbox, MAX_RESTORED_CHAIN);
        tracing::info!(
            is_memory_discarded = discarded.is_some(),
            "sandbox created from a snapshot"
        );
        Ok(record)
    }

    /// Boots a sandbox [`Self::provision_restored`] left stopped with its
    /// memory discarded, and drops it when the boot fails.
    async fn boot_discarded(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        if let Err(err) = self.start_now(sandbox.id(), BootKernel::Kept).await {
            self.discard_restored(sandbox).await;
            return Err(err);
        }
        Ok(())
    }

    /// Creates a sandbox from a macOS machine's disk snapshot by booting it
    /// cold, as a create from a template does, at the shape it was taken
    /// with.
    #[allow(clippy::too_many_arguments)]
    async fn create_from_disk_snapshot(
        &self,
        id: String,
        manifest: &crate::snapshot::Manifest,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
    ) -> Result<common::Sandbox, Status> {
        let snapshot_id = &manifest.id;
        let dir = self.storage.snapshots.machine_dir(snapshot_id).await?;
        let mut policy = policy;
        let environment =
            crate::oci::sandbox_environment(&self.config.data_dir, &dir, &manifest.template).await;
        let from = RestoredShape {
            hypervisor: manifest.hypervisor()?,
            guest_os: environment
                .machine()
                .map_or_else(|_| Default::default(), |(_, os)| os),
            vcpus: manifest.vcpus,
            max_vcpus: manifest.max_vcpus.max(manifest.vcpus),
            mem_mib: manifest.mem_mib,
            boot_mem_mib: manifest.boot_mem_mib,
            max_mem_mib: manifest.max_mem_mib,
            disk_mib: manifest.disk_mib,
            cpu_floor_millis: 0,
        };
        plan_reshape(
            &format!("a sandbox created from snapshot {snapshot_id}"),
            &from,
            &policy.resources.clone().unwrap_or_default(),
        )?;
        policy.resources = Some(manifest.resources(policy.resources.take().unwrap_or_default()));
        let record = self
            .create_seeded(
                id,
                crate::template::key_of(&manifest.build_digest).unwrap_or_default(),
                policy,
                tags,
                node_id,
                Some(Seed::Machine(&dir)),
                name,
                request_id,
                manifest.template.clone(),
                "",
            )
            .await?;
        self.storage.snapshots.touch(snapshot_id).await;
        tracing::info!(
            snapshot = snapshot_id,
            sandbox = record.id,
            "sandbox booted from a disk snapshot"
        );
        Ok(record)
    }

    /// Creates a sandbox from another's current state.
    ///
    /// A running source is checkpointed first, so the child starts from the
    /// state the caller could observe; a suspended one is forked from the
    /// snapshot it already has. Either way the source is left as it was found.
    ///
    /// The child is built by restoring the copied snapshot rather than booting:
    /// the point of a fork is to arrive with the source's processes and memory,
    /// which a cold boot would discard. It restores at the source's shape and
    /// is resized live to the one asked for before it is handed back.
    ///
    /// Detached, as a create is: a caller that gives up mid-resize leaves no
    /// child half made.
    pub async fn fork(
        &self,
        source_id: &str,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
        memory: SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        let source_id = source_id.to_string();
        self.detached(move |manager| async move {
            manager
                .fork_now(&source_id, child_id, policy, node_id, name, &memory)
                .await
        })
        .await
    }

    #[tracing::instrument(skip_all, fields(source = %source_id, sandbox = %child_id))]
    async fn fork_now(
        &self,
        source_id: &str,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
        memory: &SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        let began = std::time::Instant::now();
        let _pin = self.require_settled(source_id)?;
        let source = self.get(source_id).await?;
        if source.guest_os().os().is_machine() {
            return self
                .detached(move |manager| async move {
                    manager
                        .fork_mac(&source, child_id, policy, node_id, name)
                        .await
                })
                .await;
        }

        // Claimed the same way a create claims one, and before any state is
        // captured: two forks naming the same child would otherwise share a
        // lease, a tap and a working directory.
        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&child_id) || creating.contains_key(&child_id) {
                return Err(Status::already_exists(format!("sandbox {child_id} exists")));
            }
            creating.insert(child_id.clone(), FIRST_GENERATION);
        }

        let forked = self
            .fork_inner(&source, child_id.clone(), policy, node_id, name, memory)
            .await;
        // After the child has linked the chain it restores from, so a flatten
        // the capture made due stays off the fork's critical path.
        self.compact_behind(&source, MAX_MEMORY_CHAIN);
        // The child has its own address and its own policy, neither of which
        // the ruleset knows about until now.
        let registered = match forked {
            Ok((sandbox, disk, growth, reshape, discarded)) => {
                let chosen = source.base_record.lock().unwrap().chosen_kernel.clone();
                sandbox.base_record.lock().unwrap().chosen_kernel = chosen;
                self.register_or_discard(&sandbox, disk)
                    .await
                    .map(|()| (sandbox, growth, reshape, discarded))
            }
            Err(err) => Err(err),
        };
        self.creating.lock().await.remove(&child_id);
        let (sandbox, growth, reshape, discarded) = registered?;
        if discarded.is_some() {
            self.boot_discarded(&sandbox).await?;
        }
        if let Err(err) = self.apply_reshape(&sandbox, reshape, growth).await {
            self.discard_restored(&sandbox).await;
            return Err(err);
        }

        self.emit_behind(&sandbox, EVENT_FORKED, Fact::forked(source_id));
        match &discarded {
            Some(reason) => self.emit_behind(&sandbox, EVENT_MEMORY_DISCARDED, reason),
            None => self.open_session_behind(&sandbox, STARTED_RESTORE, None),
        }
        let record = sandbox.record();
        // The child's chain is its source's, flattened only once it suspends
        // or forks past [`MAX_MEMORY_CHAIN`]: most children are gone before
        // then, and a flatten now would be a merge and an fsync for nothing.
        self.persist(&sandbox).await;
        tracing::info!(
            source = source_id,
            sandbox = child_id,
            total_ms = began.elapsed().as_millis() as u64,
            "sandbox forked"
        );
        Ok(record)
    }

    /// Forks a macOS sandbox by its disk: a clone of its machine with a new
    /// identity, booted cold on this Mac and counted against its guests. Its
    /// memory stays behind, since the framework restores a saved state only
    /// into the machine it was saved from, and into one at a time.
    async fn fork_mac(
        &self,
        source: &Arc<RunningSandbox>,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
    ) -> Result<common::Sandbox, Status> {
        let source_id = source.id().to_string();
        let state = source.state.load(std::sync::atomic::Ordering::Relaxed);
        if ![
            common::SandboxState::Running,
            common::SandboxState::Suspended,
            common::SandboxState::Stopped,
        ]
        .iter()
        .any(|allowed| *allowed as i32 == state)
        {
            return Err(Status::failed_precondition(
                "only a running, suspended or shut-down macOS sandbox can be forked",
            ));
        }
        // A copy of the disk boots cold, so the source's volumes are only
        // what the override names.
        let asked = policy
            .as_ref()
            .map(|policy| policy.volumes.clone())
            .unwrap_or_default();
        let (mut policy, wanted, tags) = Self::fork_policy(source, policy);
        policy.volumes = asked;
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        policy.disk_io = self
            .config
            .disk_io
            .resolve(policy.disk_io.as_ref(), source.hypervisor)?;
        if let Some(wanted) = &wanted {
            plan_reshape("a fork", &source.restored_shape(), wanted)?;
        }
        let _slot = self
            .hold_slot(&child_id, &source.hypervisor.to_string())
            .await?;
        let staged = self
            .config
            .sandbox_dir(&format!(".fork-{child_id}"), source.hypervisor);
        let _ = tokio::fs::remove_dir_all(&staged).await;
        let environment = self.environment_of(source).await;
        let created = async {
            source.capture_machine(&staged, &environment).await?;
            self.create_seeded(
                child_id.clone(),
                source.build().to_string(),
                policy,
                tags,
                node_id,
                Some(Seed::Machine(&staged)),
                name,
                String::new(),
                source.template_ref(),
                "",
            )
            .await
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&staged).await;
        let record = created?;
        tracing::info!(
            source = source_id,
            sandbox = child_id,
            "macOS sandbox forked by its disk"
        );
        Ok(record)
    }

    /// The child's policy and tags: the source's, with each section an
    /// override names replaced, and the machine shape it asked for apart.
    fn fork_policy(
        source: &RunningSandbox,
        policy: Option<common::Policy>,
    ) -> (
        common::Policy,
        Option<common::ResourcePolicy>,
        HashMap<String, String>,
    ) {
        let (inherited, tags) = {
            let record = source.base_record.lock().unwrap();
            (
                record.policy.clone().unwrap_or_default(),
                record.tags.clone(),
            )
        };
        // Inherited unless overridden, including the network policy and the
        // tags: a fork is meant to be the same sandbox again.
        match policy {
            None => (inherited, None, tags),
            Some(mut over) => {
                let wanted = over.resources.take();
                over.resources = inherited.resources;
                // Section by section, because the sections are independent
                // policies that happen to travel together: a child given only
                // an exec policy asked to change exec, not to be stripped of
                // the egress allowlist its source was built with.
                over.network = over.network.or(inherited.network);
                over.exec = over.exec.or(inherited.exec);
                over.fs = over.fs.or(inherited.fs);
                over.lifetime = over.lifetime.or(inherited.lifetime);
                over.snapshots = over.snapshots.or(inherited.snapshots);
                over.bandwidth = match (over.bandwidth, inherited.bandwidth) {
                    (Some(asked), Some(inherited)) => Some(common::BandwidthPolicy {
                        egress: asked.egress.or(inherited.egress),
                        ingress: asked.ingress.or(inherited.ingress),
                    }),
                    (asked, inherited) => asked.or(inherited),
                };
                over.disk_io = match (over.disk_io, inherited.disk_io) {
                    (Some(asked), Some(inherited)) => {
                        let bytes =
                            match asked.bytes_per_sec.is_some() || asked.burst_bytes.is_some() {
                                true => &asked,
                                false => &inherited,
                            };
                        let ops = match asked.ops_per_sec.is_some() || asked.burst_ops.is_some() {
                            true => &asked,
                            false => &inherited,
                        };
                        Some(common::DiskIoPolicy {
                            bytes_per_sec: bytes.bytes_per_sec,
                            burst_bytes: bytes.burst_bytes,
                            ops_per_sec: ops.ops_per_sec,
                            burst_ops: ops.burst_ops,
                        })
                    }
                    (asked, inherited) => asked.or(inherited),
                };
                over.is_console_verbose |= inherited.is_console_verbose;
                if over.networks.is_empty() {
                    over.networks = inherited.networks;
                }
                (over, wanted, tags)
            }
        }
    }

    /// Holds what a restored sandbox grows by once it runs, from `from` to
    /// `to`, refusing a node without room for it before anything is restored.
    async fn admit_growth(
        &self,
        node_id: &str,
        what: &str,
        hypervisor: Hypervisor,
        from: &common::ResourcePolicy,
        to: &common::ResourcePolicy,
    ) -> Result<Admitted, Status> {
        let cap = |mib: u32| self.config.memory_ceiling_mib(hypervisor, mib);
        self.admit_memory(cap(from.mem_mib), cap(to.mem_mib))?;
        Ok(Admitted {
            _disk: self
                .admit_disk_evicting(
                    node_id,
                    what,
                    u64::from(to.disk_mib.saturating_sub(from.disk_mib)) * burrow_common::disk::MIB,
                )
                .await?,
            _cpu: self
                .hold_cpu(charge_of(to).saturating_sub(charge_of(from)))
                .await?,
        })
    }

    /// Makes a restored sandbox the shape it was asked for, through the
    /// resize a running sandbox takes. Anything short of the whole change
    /// done live is a failure.
    /// `growth` holds what it grows by until the resize takes it again.
    async fn apply_reshape(
        &self,
        sandbox: &Arc<RunningSandbox>,
        reshape: Reshape,
        growth: Admitted,
    ) -> Result<(), Status> {
        if reshape.is_empty() {
            return Ok(());
        }
        let id = sandbox.id();
        // A guest that never woke takes no memory or vCPUs, and its device
        // requests would be left waiting on it.
        sandbox.await_handshake().await?;
        drop(growth);
        if let Some(mib) = reshape.disk_mib {
            let (change, _, reason) = self.resize_disk(sandbox, mib).await?;
            if !matches!(change, ResourceChange::Live | ResourceChange::Unchanged) {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id}'s disk could not grow to {mib} MiB while it runs: {reason}"
                )));
            }
        }
        if reshape.vcpus.is_none() && reshape.mem_mib.is_none() {
            return Ok(());
        }
        let limits = sandbox.spec.lock().unwrap().limits.clone();
        let (vcpus, mem_mib) = self
            .reshape(
                sandbox,
                reshape.vcpus,
                reshape.mem_mib,
                limits.cpu_max_millis,
                limits.cpu_reserve_millis,
            )
            .await?;
        for (what, outcome) in [("vcpus", vcpus), ("memory", mem_mib)] {
            if let Some(outcome) = outcome
                && !matches!(
                    ResourceChange::try_from(outcome.change),
                    Ok(ResourceChange::Live | ResourceChange::Unchanged)
                )
            {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id}'s {what} could not change from {} to the {} asked for while it \
                     runs, reaching {}: {}",
                    outcome.previous,
                    match what {
                        "vcpus" => reshape.vcpus,
                        _ => reshape.mem_mib,
                    }
                    .unwrap_or_default(),
                    outcome.value,
                    outcome.reason
                )));
            }
        }
        Ok(())
    }

    /// Drops a restored sandbox whose change of shape failed, as though it
    /// had never been made.
    async fn discard_restored(&self, sandbox: &Arc<RunningSandbox>) {
        self.sandboxes.lock().await.remove(sandbox.id());
        if let Err(err) = self.tear_down(Arc::clone(sandbox)).await {
            tracing::warn!(sandbox = sandbox.id(), %err, "could not release a sandbox whose resize failed");
        }
    }

    /// The part of a fork that runs with the child's id already claimed.
    #[allow(clippy::type_complexity)]
    async fn fork_inner(
        &self,
        source: &Arc<RunningSandbox>,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
        memory: &SavedMemory,
    ) -> Result<
        (
            Arc<RunningSandbox>,
            Admitted,
            Admitted,
            Reshape,
            Option<String>,
        ),
        Status,
    > {
        let is_captured = source.is_running();
        if !is_captured
            && source.state.load(std::sync::atomic::Ordering::Relaxed)
                != common::SandboxState::Suspended as i32
        {
            return Err(Status::failed_precondition(
                "only a running or suspended sandbox can be forked",
            ));
        }
        // A running source's memory is captured by this node's own VMM; a
        // suspended one's is whatever build last suspended it.
        let discarded = match is_captured {
            true => None,
            false => {
                let written = source
                    .base_record
                    .lock()
                    .unwrap()
                    .hypervisor_version
                    .clone();
                self.memory_to_discard(
                    &format!("sandbox {}'s memory", source.id()),
                    source.hypervisor,
                    &written,
                    memory,
                )?
            }
        };
        // A fork copies the source's own disk and memory, not its volumes,
        // which are storage of their own. Its guest still has them mounted,
        // so they are mounted again, as a create from a snapshot mounts them.
        let (mut policy, wanted, tags) = Self::fork_policy(source, policy);
        let saved = source.record().policy.unwrap_or_default().volumes;
        policy.volumes = crate::volume::restored_mounts(
            &format!("sandbox {}", source.id()),
            &saved,
            std::mem::take(&mut policy.volumes),
        )?;
        // Refused before the source is paused: it holds what it mounts
        // writable for as long as it runs.
        if is_captured
            && let Some((_, mount)) =
                crate::volume::block_mounts(&saved).find(|(_, mount)| !mount.is_read_only)
        {
            return Err(Status::failed_precondition(format!(
                "sandbox {} has volume {} mounted writable, and its fork's guest has it mounted \
                 too; a writable volume takes one sandbox at a time, so suspend {} and fork it \
                 suspended",
                source.id(),
                mount.volume,
                source.id()
            )));
        }
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        policy.disk_io = self
            .config
            .disk_io
            .resolve(policy.disk_io.as_ref(), source.hypervisor)?;
        // The child restores at the source's shape, which Firecracker takes
        // from the snapshot, and is changed once it runs. Whatever cannot
        // change then is refused here, before the source is paused.
        let from = source.restored_shape();
        let reshape = match &wanted {
            Some(wanted) => plan_reshape("a fork", &from, wanted)?,
            None => Reshape::default(),
        };
        if reshape.mem_mib.is_some_and(|mib| mib > from.mem_mib)
            && let Some(why) = no_virtio_mem(&source.workdir).await
        {
            return Err(Status::failed_precondition(why));
        }
        if !self.inspection_ca_for(&policy).is_empty() {
            let parent = source
                .base_record
                .lock()
                .unwrap()
                .inspection_root_digest
                .clone();
            self.require_inspection_root(&child_id, &parent)?;
        }
        let shape = common::ResourcePolicy {
            vcpus: from.vcpus,
            mem_mib: from.mem_mib,
            disk_mib: from.disk_mib,
            ..policy.resources.clone().unwrap_or_default()
        };
        let growth = self
            .admit_growth(
                &node_id,
                "fork a sandbox",
                source.hypervisor,
                &shape,
                &reshape.applied(shape.clone()),
            )
            .await?;

        // A running source has state in memory that its snapshot does not
        // hold; capturing it is the whole difference between forking a sandbox
        // and cloning its last suspend.
        let capture = source.workdir.join(format!(".capture-{child_id}"));
        // Not synced: the source runs on with its page cache, and the child
        // restores the memory that holds it with the disk cloned beside it,
        // so neither depends on the guest having written it back. On
        // Firecracker, whose disks are cached on the host, a sync is a host
        // fsync that waits behind every other write on the data directory.
        if is_captured {
            self.write_state(source, Some(&capture), &[], false).await?;
        }
        let restored = self
            .provision_restored(
                RestoreSource::Sandbox(source, is_captured.then(|| capture.clone())),
                child_id,
                policy,
                tags,
                node_id,
                name,
                Vec::new(),
                discarded.as_deref(),
            )
            .await;
        source.discard_capture(&capture).await;
        let (sandbox, admitted) = restored?;
        Ok((sandbox, admitted, growth, reshape, discarded))
    }

    /// Builds a VM that starts by restoring state rather than booting: its own
    /// lease, tap and working directory, with a copy of someone else's snapshot
    /// staged into it.
    ///
    /// Shared by forking a sandbox and creating from a snapshot object: the two
    /// differ only in where the bytes come from, and everything after staging
    /// is the same restore, the same re-addressing handshake and the same
    /// record.
    ///
    /// Links the template's prefetch plan into a restore's working directory,
    /// returning whether there is one to use. A plan is an optimisation, so a
    /// missing or unlinkable one costs faults rather than the restore.
    async fn link_prefetch_plan(
        &self,
        template: &str,
        hypervisor: Hypervisor,
        resources: &common::ResourcePolicy,
        workdir: &Path,
    ) -> bool {
        let dest = workdir.join(crate::warm::PREFETCH_PLAN);
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            return true;
        }
        let shape = crate::warm::Shape::wanted(resources);
        let Some(warm) =
            crate::warm::find(&self.config.builds_dir(), template, hypervisor, shape).await
        else {
            return false;
        };
        let plan = warm.dir.join(crate::warm::PREFETCH_PLAN);
        tokio::fs::hard_link(&plan, &dest).await.is_ok()
            || burrow_vmm::beneath::copy(&plan, &dest).is_ok()
    }

    /// Flattens a sandbox's chain behind the call when it is longer than
    /// `depth`.
    fn compact_behind(&self, sandbox: &Arc<RunningSandbox>, depth: usize) {
        let sandbox = Arc::clone(sandbox);
        tokio::spawn(async move { sandbox.compact_past(depth).await });
    }

    /// With `discarded`, why the source's memory cannot be restored: its
    /// files are staged as for a restore, the memory is dropped, and the
    /// sandbox is left stopped on the disk for [`Self::start_now`] to boot.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn provision_restored(
        &self,
        source: RestoreSource<'_>,
        id: String,
        mut policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        public_ips: Vec<common::PublicIp>,
        discarded: Option<&str>,
    ) -> Result<(Arc<RunningSandbox>, Admitted), Status> {
        let began = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        // State restores only under the hypervisor that wrote it, so the
        // source decides, whatever the template says now.
        let hypervisor = source.hypervisor()?;
        self.require_hypervisor(hypervisor)?;
        let capabilities = self.config.capabilities(hypervisor);
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let mut resources = policy.resources.clone().unwrap_or_default();
        self.require_nested_virt(hypervisor, &resources)?;
        // A restored sandbox gets a disk of its source's size, provisioned
        // like a created one's. An adopt is charged here too, after its claim
        // in the store, which a refusal hands back.
        resources.disk_mib = source.disk_mib();
        policy.resources = Some(resources.clone());
        let what = match source {
            RestoreSource::Sandbox(..) => "fork a sandbox",
            RestoreSource::Snapshot { .. } => "create a sandbox from a snapshot",
            RestoreSource::Stored { .. } => "adopt a sandbox",
        };
        let data_bytes = match &source {
            RestoreSource::Sandbox(source, _) => crate::datadisk::bytes_in(&source.workdir),
            RestoreSource::Snapshot { id, .. } => {
                crate::datadisk::bytes_in(&self.storage.snapshots.dir(id))
            }
            RestoreSource::Stored { manifest, .. } => manifest
                .image
                .data_disks
                .iter()
                .map(|disk| disk.bytes)
                .sum(),
        };
        let disk = Admitted {
            _disk: self
                .admit_disk_evicting(
                    &node_id,
                    what,
                    u64::from(resources.disk_mib) * burrow_common::disk::MIB + data_bytes,
                )
                .await?,
            _cpu: self.admit_new_cpu(&resources).await?,
        };
        // The state holds the drives of the volumes its guest had, which
        // restore with it under the ids they were attached with. Only the
        // mounts after them are new, and arrive by hotplug.
        let saved = source.saved_volumes(&policy.volumes);
        let is_attached = matches!(source, RestoreSource::Stored { .. });
        if !capabilities.is_drive_hotplug_supported
            && crate::volume::block_mounts(&policy.volumes).count() > saved
        {
            return Err(Status::failed_precondition(format!(
                "{hypervisor} cannot attach a volume to a restored sandbox; create one from the \
                 template with the volume instead"
            )));
        }

        // A restored sandbox mounts volumes exactly as a created one does. It
        // used to take them only as far as the spec and the handshake, which
        // told the guest to mount devices no one had attached and left the
        // volume unclaimed, so a second sandbox could take it writable at the
        // same time. Claimed first, for the reason the create path gives: a
        // conflict must fail before there is a tap or an address to give back.
        crate::volume::validate_mounts(&policy.volumes)?;
        if let Some((index, mount)) = self.storage.unreachable_volume(&policy.volumes) {
            return Err(match index < saved && !is_attached {
                true => Status::failed_precondition(format!(
                    "{}'s guest has volume {} mounted at {}, and there is no volume {} on this \
                     node: it was deleted, or is held by another node",
                    source.describe(),
                    mount.volume,
                    mount.path,
                    mount.volume
                )),
                false => Status::not_found(format!("no volume {} on this node", mount.volume)),
            });
        }
        let guest_os = match &source {
            RestoreSource::Sandbox(source, _) => source.guest_os(),
            RestoreSource::Stored { manifest, .. } => manifest
                .image
                .machine()
                .map_or_else(|_| Default::default(), |(_, os)| os),
            _ => self
                .image_environment(&source.build())
                .await
                .machine()
                .map_or_else(|_| Default::default(), |(_, os)| os),
        };
        self.claim_volumes(&id, &policy.volumes, guest_os).await?;
        let mut guard = Provisioning::new(self, &id, &workdir);
        let sources = match self.storage.volume_sources(&mut policy.volumes, true).await {
            Ok(sources) => sources,
            Err(err) => return Err(guard.fail(err).await),
        };

        phases.mark("checks");
        let lease = match self.net.allocate_lease(&id).await {
            Ok(lease) => lease,
            Err(err) => return Err(guard.fail(err).await),
        };

        let stage = async {
            if tokio::fs::try_exists(&workdir).await.unwrap_or(false) {
                tokio::fs::remove_dir_all(&workdir)
                    .await
                    .map_err(|err| Status::internal(format!("clearing the workdir: {err}")))?;
            }
            tokio::fs::create_dir_all(&workdir)
                .await
                .map_err(|err| Status::internal(format!("creating the workdir: {err}")))?;
            // Every source brings the output of the commands its guest
            // remembers.
            let logs_dir = self.config.command_logs_dir(&id);
            let _ = tokio::fs::remove_dir_all(&logs_dir).await;
            let (chain, arriving) = source
                .stage_into(&self.storage.snapshots, &workdir, &logs_dir)
                .await?;
            // A TPM guest's copy brings its TPM, which goes to this sandbox's
            // own state directory before anything is the jail's.
            let is_tpm = crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await?;
            // Linked in the same shape as a create's, so the guest sees the
            // same devices in the same order as the handshake describes.
            for ((index, mount), source) in
                crate::volume::block_mounts(&policy.volumes).zip(&sources)
            {
                let dest = workdir.join(crate::sandbox::volume_image(index));
                let _ = tokio::fs::remove_file(&dest).await;
                tokio::fs::hard_link(source, &dest).await.map_err(|err| {
                    Status::internal(format!("attaching volume {}: {err}", mount.volume))
                })?;
            }
            if let Some(owner) = self.config.jail_owner(hypervisor, lease.index) {
                // Both a fork and a snapshot restore hard-link only the
                // template's own kernel and rootfs; the snapshot state, the
                // memory chain and the root disk are copies (or reflinks)
                // made just for this sandbox, so they still need the chown. A
                // read-only volume mount is a link into the volume store and is
                // left alone, for the reason [`grant_to_jail`] spells out.
                let mut shared = crate::boot::shared();
                // A fork links its source's memory chain rather than copying
                // it. Those inodes stay the source's, and reach this VMM
                // through the page-fault handler or a copy of its own; a
                // snapshot restore copies its chain and the copies are this
                // sandbox's to own.
                if matches!(source, RestoreSource::Sandbox(..)) {
                    shared.extend(chain.iter().cloned());
                }
                for (index, mount) in crate::volume::block_mounts(&policy.volumes) {
                    if mount.is_read_only {
                        shared.insert(crate::sandbox::volume_image(index));
                    }
                }
                self.storage.remember_volume_owners(&policy.volumes).await;
                storage::grant_to_jail(&workdir, owner, &shared)
                    .await
                    .map_err(|err| Status::internal(format!("preparing the jail: {err}")))?;
            }
            Ok::<_, Status>((chain, arriving, is_tpm))
        };

        phases.mark("ipam");
        // The rules need only the lease, the tap's name and the policy, so
        // they land alongside the staging; see the warm create.
        let tap_name = match capabilities.is_tap_networked {
            true => tap::tap_name(&lease),
            false => String::new(),
        };
        let ruled = Ruled {
            id: id.clone(),
            tap: tap_name.clone(),
            lease,
            hypervisor,
            record: common::Sandbox {
                id: id.clone(),
                state: common::SandboxState::Running as i32,
                policy: Some(policy.clone()),
                guest_ip: lease.guest_ip.to_string(),
                public_ips: public_ips.clone(),
                ..Default::default()
            },
            rules: Rules::Own,
        };
        guard.tap = Some(tap_name.clone()).filter(|name| !name.is_empty());
        let ((staged, stage_ms), (tap, tap_ms), (rules, rules_ms)) = tokio::join!(
            timed(stage),
            timed(self.net.create_tap(
                &lease,
                hypervisor,
                self.config.jail_owner(hypervisor, lease.index)
            )),
            timed(self.rule_ahead(ruled))
        );
        phases.mark("stage");
        phases.add("files", stage_ms);
        phases.add("tap", tap_ms);
        phases.add("rules", rules_ms);
        if let Err(err) = rules {
            return Err(guard.fail(err).await);
        }
        let (chain, mut arriving, is_tpm) = match staged {
            Ok(staged) => staged,
            Err(err) => return Err(guard.fail(err).await),
        };
        let kernel = match crate::kernels::require_saved(&workdir, source.kernel().as_ref()).await {
            Ok(kernel) => kernel,
            Err(err) => return Err(guard.fail(err).await),
        };
        // Without the page-fault handler the guest cannot take memory as it
        // faults, so a base still arriving is waited for in full.
        if !capabilities.is_lazy_memory_supported
            && discarded.is_none()
            && let Some(hydrator) = arriving.take()
        {
            hydrator.wait().await;
        }
        if let Err(err) = tap {
            return Err(guard
                .fail(Status::internal(format!("tap setup: {err}")))
                .await);
        }

        // Every volume in the spec: firecracker takes a restored VM's drives
        // from its state and Cloud Hypervisor checks the state's against the
        // spec, and a later restore of this sandbox's own state holds the
        // hotplugged ones too.
        let environment = match &source {
            RestoreSource::Stored { manifest, .. } => crate::oci::ImageEnvironment {
                systemd: manifest.is_systemd,
                ..manifest.image.clone()
            },
            _ => self.image_environment(&source.build()).await,
        };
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
                volumes: &policy.volumes,
                systemd: environment.booted_systemd(),
                is_console_verbose: policy.is_console_verbose,
                is_tpm,
                display: environment.display,
                bandwidth: crate::bandwidth::of(Some(&policy)),
                disk_io: crate::diskio::of(Some(&policy)),
            },
        );
        if let Some(reason) = discarded {
            guard.keep();
            let record = common::Sandbox {
                id: id.clone(),
                node_id,
                template: source.template_ref(),
                build_digest: crate::template::record_digest(&source.build()),
                state: common::SandboxState::Stopped as i32,
                policy: Some(policy),
                created_at_unix_ms: burrow_common::unix_now_ms(),
                tags,
                name,
                guest_ip: lease.guest_ip.to_string(),
                hypervisor: hypervisor.to_string(),
                guest_os: guest_os.as_str().to_string(),
                template_kind: guest_os.kind().as_str().to_string(),
                template_boot: guest_os.boot().as_str().to_string(),
                kernel,
                public_ips,
                is_tpm,
                display: environment.display.map(crate::oci::Display::to_proto),
                is_memory_discarded: true,
                memory_discarded_reason: reason.to_string(),
                ..Default::default()
            };
            let sandbox = Arc::new(RunningSandbox {
                id: id.clone(),
                build: build_key(&record),
                hypervisor,
                generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
                base_record: std::sync::Mutex::new(record),
                state: std::sync::atomic::AtomicI32::new(common::SandboxState::Stopped as i32),
                vm: Arc::new(Mutex::new(None)),
                retiring: Default::default(),
                spec: std::sync::Mutex::new(spec),
                last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
                suspended_at: std::sync::atomic::AtomicI64::new(0),
                agent_channel: Mutex::new(None),
                agent_features: Mutex::new(None),
                agent_timeout: self.config.agent_timeout(guest_os),
                handshake: settled(),
                memory_chain: Mutex::new(chain),
                usage: std::sync::Mutex::new(Usage::default()),
                session: std::sync::Mutex::new(None),
                durable: Default::default(),
                logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                    &self.config.command_logs_dir(&id),
                    self.config.command_log_rotation,
                )),
                workdir,
                lease,
                tap: tap_name,
            });
            *sandbox.durable.hydration.lock().unwrap() = arriving;
            sandbox.discard_memory().await;
            tracing::warn!(
                sandbox = id,
                reason,
                "booting a restored sandbox on its disk; its memory cannot be restored here"
            );
            return Ok((sandbox, disk));
        }
        // The template's plan names the pages its agent touches on the way to
        // a usable handshake, which is the same code whether the guest was
        // just warmed or has been running for an hour, and the offsets hold
        // across a chain, since every layer is laid out as the base is. A
        // fork or a snapshot restore would otherwise take those pages one
        // stalled vCPU at a time.
        if capabilities.is_lazy_memory_supported {
            let linked = self
                .link_prefetch_plan(&source.build(), hypervisor, &resources, &workdir)
                .await;
            let merged = matches!(source, RestoreSource::Stored { .. })
                && crate::durable::merge_working_set(&workdir, crate::warm::PREFETCH_PLAN)
                    .await
                    .unwrap_or(false);
            if linked || merged {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
        }
        let boot_spec = spec.clone();
        spec.restore.memory.chain = chain.clone();
        spec.restore.memory.source = arriving.clone().map(|h| burrow_vmm::MemorySource(h));
        record_working_set(&mut spec, self.config.object_store.is_some());
        phases.mark("spec");
        if let Err(err) = self.secrets.keys().prepare(&id, &mut spec).await {
            return Err(guard.fail(err).await);
        }

        let started = std::time::Instant::now();
        match Vm::restore(spec, true).await {
            Ok(vm) => guard.vm = Some(vm),
            Err(err) => {
                return Err(guard
                    .fail(Status::internal(format!("{RESTORE_FAILED}: {err}")))
                    .await);
            }
        }
        phases.mark("vmm");
        phases.append(&guard.vm().phases());
        // Dialled as soon as there is a guest to dial, as a warm create does.
        guard.dialing = Some(tokio::spawn(guestconn::connect_when_ready(
            guard.vm().guest(),
            self.config.agent_timeout(guest_os),
        )));

        if let Err(err) =
            storage::attach_volumes(guard.vm(), &policy.volumes, saved, guest_os).await
        {
            return Err(guard.fail(err).await);
        }

        // The guest wakes holding the address baked into the snapshot, which
        // belongs to someone else; only the host knows this sandbox's own
        // lease. Told behind the response, as a warm create does: the caller
        // has its sandbox as soon as the VM is up, and the first call into
        // the guest waits for the handshake to settle.
        let request = guestconn::handshake_full(
            true,
            self.net
                .guest_network(&lease, &[], capabilities.is_tap_networked, true),
            self.inspection_ca_for(&policy),
            match &source {
                RestoreSource::Stored { manifest, .. } => {
                    self.trust_bundles_in(&manifest.image, &policy)
                }
                _ => self.trust_bundles_for(&source.build(), &policy).await,
            },
            match is_attached {
                true => Vec::new(),
                false => crate::volume::agent_mounts(
                    &policy.volumes,
                    guest_os,
                    environment.data_disks.len(),
                ),
            },
            &id,
        );
        let request = guestconn::desktop(request, &environment);
        let inspection_root = self.inspection_root_of(&request);
        phases.mark("attach");
        // Nothing below can fail, so the sandbox takes over here.
        let dialing = guard.dialing.take();
        let vm = guard.keep().expect("a restore that reaches here has a vm");

        let record = common::Sandbox {
            id: id.clone(),
            node_id,
            template: source.template_ref(),
            build_digest: crate::template::record_digest(&source.build()),
            state: common::SandboxState::Running as i32,
            policy: Some(policy),
            created_at_unix_ms: burrow_common::unix_now_ms(),
            tags,
            // A restore does not inherit a name: names are unique, so the new
            // sandbox is named by the caller or not at all.
            name,
            guest_ip: lease.guest_ip.to_string(),
            is_agent_unconfirmed: true,
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            template_kind: guest_os.kind().as_str().to_string(),
            template_boot: guest_os.boot().as_str().to_string(),
            inspection_root_digest: inspection_root,
            kernel,
            public_ips,
            is_tpm,
            display: environment.display.map(crate::oci::Display::to_proto),
            guest_cpu: source.guest_cpu(),
            ..Default::default()
        };
        tracing::info!(
            sandbox = id,
            layers = chain.len(),
            restore_ms = vm.boot_latency().as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            "restored sandbox running; handshake deferred"
        );
        tracing::info!(
            sandbox = id,
            what,
            total_ms = began.elapsed().as_millis() as u64,
            %phases,
            "restore timing"
        );

        let sandbox = Arc::new(RunningSandbox {
            id: record.id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(record),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
            vm: Arc::new(Mutex::new(Some(vm))),
            retiring: Default::default(),
            spec: std::sync::Mutex::new(boot_spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: self.config.agent_timeout(guest_os),
            handshake: Arc::new(tokio::sync::watch::channel(Handshake::Pending).0),
            memory_chain: Mutex::new(chain),
            // A restore copies state, not the bill for producing it: the child
            // is a new sandbox and starts from nothing.
            usage: std::sync::Mutex::new(Usage::default()),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: tap_name,
        });
        *sandbox.durable.hydration.lock().unwrap() = arriving;
        spawn_handshake(
            self,
            &sandbox,
            request,
            None,
            dialing,
            self.config.agent_timeout(guest_os),
            None,
            crate::opreport::OpTrace::off(),
        );
        // A VMM that copies memory in at restore is done with the file, and
        // one fetched from the object store is sealed from now on.
        if !hypervisor.capabilities().is_lazy_memory_supported {
            let sealing = Arc::clone(&sandbox);
            tokio::spawn(async move { sealing.seal_plain_layers().await });
        }
        Ok((sandbox, disk))
    }
}
