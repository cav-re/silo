//! The storage driver: a sandbox's working directory, root disk, volumes,
//! snapshots and the state it keeps in the object store.
//!
//! The manager decides when a sandbox's files are made, handed to its jail,
//! uploaded or removed; this module does the disk work.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use burrow_proto::common::v1 as common;
use burrow_vmm::{DriveSpec, Hypervisor, HypervisorExt, Vm};
use tonic::Status;

use super::secrets::Secrets;
use super::{NodeConfig, RunningSandbox, TEMPLATE_ROOTFS, size_mib, volume_image, with_frozen};

pub(super) struct Storage {
    pub(super) config: NodeConfig,
    secrets: Secrets,
    /// Root disks made ahead of creates, where the filesystem cannot clone.
    pub(super) spares: crate::rootdisk::Spares,
    pub(super) volumes: Arc<crate::volume::VolumeStore>,
    /// Snapshot objects this node holds. Outside the sandbox map deliberately:
    /// a snapshot outlives the sandbox it was taken from.
    pub(super) snapshots: Arc<crate::snapshot::SnapshotStore>,
    /// Disk promised to creates still building, and the lock that makes
    /// measuring and promising one step.
    disk_admissions: Arc<crate::diskcap::Admissions>,
    /// Woken once a sandbox's stored copy is current.
    announce: Arc<tokio::sync::Notify>,
}

/// An evicted sandbox's state staged back onto local disk, before its durable
/// marker, counters and in-memory handles are committed.
pub(super) struct Rehydrated {
    pub(super) local: crate::durable::LocalState,
    pub(super) chain: Vec<String>,
    pub(super) hydration: Option<Arc<crate::chunks::Hydrator>>,
}

impl Rehydrated {
    pub(super) fn detach(&self, workdir: &Path) {
        if let (Some(hydrator), Some(layer)) = (self.hydration.as_ref(), self.local.layers.first())
        {
            hydrator.detach(&workdir.join(&layer.name));
        }
    }
}

impl Storage {
    pub(super) fn new(
        config: &NodeConfig,
        secrets: Secrets,
        announce: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            snapshots: Arc::new(crate::snapshot::SnapshotStore::new(
                &config.data_dir,
                config.object_store.clone(),
                Hypervisor::ALL
                    .into_iter()
                    .map(|h| (h, config.version(h).to_string()))
                    .collect(),
                Arc::clone(secrets.keys().data_keys()),
            )),
            volumes: Arc::new(
                crate::volume::VolumeStore::new(&config.data_dir).with_object_store(
                    config.object_store.clone(),
                    Arc::clone(secrets.keys().data_keys()),
                ),
            ),
            spares: crate::rootdisk::Spares::new(
                config.data_dir.join("spares"),
                config.upgrade_for(burrow_vmm::GuestOs::Linux).cloned(),
            ),
            disk_admissions: Default::default(),
            config: config.clone(),
            secrets,
            announce,
        }
    }

    /// Removes a sandbox's working directory, its TPM's state and its
    /// command output.
    pub(super) async fn remove_files(&self, id: &str, workdir: Option<&Path>) {
        if let Some(workdir) = workdir
            && let Err(err) = self.config.remove_workdir(workdir).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(sandbox = id, %err, "failed to remove sandbox directory");
        }
        let _ = tokio::fs::remove_dir_all(self.config.tpm_dir(id)).await;
        let _ = tokio::fs::remove_dir_all(self.config.command_logs_dir(id)).await;
    }

    pub(super) async fn environment_of(
        &self,
        sandbox: &RunningSandbox,
    ) -> crate::oci::ImageEnvironment {
        crate::oci::sandbox_environment(&self.config.data_dir, &sandbox.workdir, sandbox.build())
            .await
    }

    /// This node's disk as admission sees it, logging loudly while free disk
    /// is under the reserve with sandboxes here. `None` when the data
    /// directory cannot be measured.
    pub(super) async fn disk_status(
        &self,
        disks: Vec<PathBuf>,
        running: usize,
    ) -> Option<(burrow_common::disk::DiskCapacity, bool)> {
        let capacity = self
            .disk_admissions
            .capacity(
                &self.config.disk_dir(),
                self.config.disk,
                self.provisioned(disks).await,
            )
            .await?;
        let is_low = self.disk_admissions.watch(&capacity, running);
        Some((capacity, is_low))
    }

    /// Admits `request_bytes` more disk for `what`, or refuses with
    /// `ResourceExhausted` naming `node` and the shortfall. `disks` are the
    /// sandboxes' own.
    pub(super) async fn admit_disk(
        &self,
        node: &str,
        what: &str,
        request_bytes: u64,
        disks: Vec<PathBuf>,
    ) -> Result<crate::diskcap::Admitted, Status> {
        let node = if node.is_empty() { "this node" } else { node };
        self.disk_admissions
            .admit(
                node,
                what,
                request_bytes,
                &self.config.disk_dir(),
                self.config.disk,
                self.provisioned(disks).await,
            )
            .await
    }

    /// Removes what crashes leave: an import's staging, the copies of disk
    /// shrinks a stop cut short, and sandbox directories with no
    /// corresponding record. `workdirs` are the live sandboxes' and `known`
    /// every id this node holds; `journaled` are directories a journal still
    /// names.
    ///
    /// Each orphan holds a root disk and possibly a memory snapshot, so left
    /// alone they quietly consume the node's disk.
    pub(super) async fn collect_orphan_dirs(
        &self,
        workdirs: &[PathBuf],
        known: &std::collections::HashSet<String>,
        journaled: &std::collections::HashSet<PathBuf>,
    ) {
        // An import stages under build/ and removes its directory when it is
        // done; one that died mid-unpack, out of disk say, left gigabytes
        // nothing will read.
        let build = self.config.data_dir.join("build");
        if let Ok(mut entries) = tokio::fs::read_dir(&build).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                if entry.file_name().to_string_lossy().starts_with("import-") {
                    let _ = tokio::fs::remove_dir_all(entry.path()).await;
                }
            }
        }
        crate::staged::Cache::new(&self.config.data_dir).prune();
        crate::template::sweep_pending(&self.config.data_dir).await;
        crate::winbuild::sweep(&self.config.data_dir).await;
        let mut copies = 0;
        for workdir in workdirs {
            copies += crate::rootdisk::sweep_shrink_copies(workdir).await;
            let _ = tokio::fs::remove_file(workdir.join(crate::resizer::HELPER_IMAGE)).await;
        }
        if copies > 0 {
            tracing::info!(
                copies,
                "removed the copies of disk shrinks a stop cut short"
            );
        }
        // Both roots are scanned, not one: with `--jail` a sandbox's workdir
        // is its chroot under the jailer's base, so scanning only
        // `data_dir/sandboxes` would leave every jailed sandbox's directory
        // behind forever.
        //
        // Each root carries the *paths* its known sandboxes occupy rather than
        // their ids. The jailer names a chroot after its own sanitised id, so
        // matching directory names against ids there finds nothing and reads
        // every live sandbox as an orphan.
        let sandboxes_root = self.config.data_dir.join("sandboxes");
        let mut roots = vec![(
            sandboxes_root.clone(),
            known
                .iter()
                .map(|id| sandboxes_root.join(id))
                .collect::<std::collections::HashSet<_>>(),
        )];
        if let Some(jail) = self.config.jail.as_ref().map(|jail| &jail.layout) {
            for hypervisor in Hypervisor::ALL {
                roots.push((
                    jail.hypervisor_dir(hypervisor),
                    known
                        .iter()
                        .map(|id| jail.dir_for(hypervisor, id))
                        .collect(),
                ));
            }
        }
        let logs_root = self.config.data_dir.join("command-logs");
        roots.push((
            logs_root.clone(),
            known.iter().map(|id| logs_root.join(id)).collect(),
        ));
        roots.push((
            self.config.tpm_root(),
            known.iter().map(|id| self.config.tpm_dir(id)).collect(),
        ));

        let tpm_root = self.config.tpm_root();
        let mut removed = 0;
        for (root, live) in roots {
            let Ok(mut entries) = tokio::fs::read_dir(&root).await else {
                continue;
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                if live.contains(&entry.path()) || journaled.contains(&entry.path()) {
                    continue;
                }
                // Beside the TPMs' directories are the captures copies of a
                // sandbox are made from, named after it, which a live
                // sandbox's upload or fork may be writing as this runs.
                let is_capture =
                    root == tpm_root && entry.file_type().await.is_ok_and(|kind| kind.is_file());
                if is_capture && known.contains(crate::tpm::capture_owner(&entry.file_name())) {
                    continue;
                }
                let gone = match is_capture {
                    true => tokio::fs::remove_file(entry.path()).await,
                    false => tokio::fs::remove_dir_all(entry.path()).await,
                };
                if gone.is_ok() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            tracing::info!(removed, "removed orphaned sandbox directories");
        }
    }

    /// Takes one sandbox's volume claims and readies the images under them,
    /// all before anything attaches one; see
    /// [`crate::volume::VolumeStore::prepare`]. `dormant` are the writable
    /// volumes suspended sandboxes mount.
    pub(super) async fn claim_volumes(
        &self,
        id: &str,
        volumes: &[common::VolumeMount],
        guest_os: burrow_vmm::Guest,
        dormant: &std::collections::HashSet<String>,
    ) -> Result<(), Status> {
        self.volumes.claim(id, volumes)?;
        if let Err(err) = self
            .volumes
            .prepare(volumes, guest_os.as_str(), dormant)
            .await
        {
            self.volumes.release_all(id);
            return Err(err);
        }
        Ok(())
    }

    /// Records who owns each writable volume image before the jail is handed
    /// it, so the grant can be taken back when the sandbox lets go.
    ///
    /// Only the writable ones: a read-only mount is left in `shared` and never
    /// chowned at all.
    pub(super) async fn remember_volume_owners(&self, mounts: &[common::VolumeMount]) {
        for mount in mounts
            .iter()
            .filter(|mount| !mount.is_tmpfs && !mount.is_read_only)
        {
            self.volumes.remember_owner(&mount.volume).await;
        }
    }

    /// What this node has provisioned: every sandbox's disks and every
    /// volume, at their sizes, and the disk its warm snapshots take.
    async fn provisioned(&self, disks: Vec<PathBuf>) -> crate::diskcap::Provisioned {
        let volume_bytes = self
            .volumes
            .list()
            .await
            .iter()
            .map(|volume| volume.size_mib.saturating_mul(burrow_common::disk::MIB))
            .sum();
        let warm_bytes = crate::warm::list_all(&self.config.builds_dir())
            .await
            .iter()
            .map(|(_, warm)| warm.bytes)
            .sum();
        crate::diskcap::Provisioned {
            disks,
            volume_bytes,
            warm_bytes,
        }
    }

    /// Refuses mounts of volumes this node can neither attach nor fetch: one
    /// it holds, or a read-only mount of one kept in the object store.
    #[allow(clippy::result_large_err)]
    pub(super) fn require_volumes(&self, mounts: &[common::VolumeMount]) -> Result<(), Status> {
        for (_, mount) in crate::volume::block_mounts(mounts) {
            let is_reachable = self.volumes.is_local(&mount.volume)
                || (mount.is_read_only && self.volumes.is_durable());
            if !is_reachable {
                return Err(Status::not_found(format!(
                    "no volume {} on this node",
                    mount.volume
                )));
            }
        }
        Ok(())
    }

    /// The image each block mount attaches: the volume itself where this node
    /// holds it, or a read-only copy of a durable volume another node holds,
    /// whose generation is stamped on the mount. `is_pinned` keeps the
    /// generation a mount already names, for a sandbox taken up elsewhere
    /// whose guest read that one; otherwise the latest upload is fetched.
    /// Called once the claims are held, so no reader letting go here removes
    /// a copy in between.
    pub(super) async fn volume_sources(
        &self,
        mounts: &mut [common::VolumeMount],
        is_pinned: bool,
    ) -> Result<Vec<PathBuf>, Status> {
        let mut sources = Vec::new();
        for mount in mounts.iter_mut().filter(|mount| !mount.is_tmpfs) {
            if self.volumes.is_local(&mount.volume) {
                mount.generation = 0;
                sources.push(self.volumes.image(&mount.volume));
                continue;
            }
            let pinned = (is_pinned && mount.generation != 0).then_some(mount.generation);
            let (copy, generation) = self.volumes.reader_copy(&mount.volume, pinned).await?;
            mount.generation = generation;
            sources.push(copy);
        }
        Ok(sources)
    }

    /// Hard-links a sandbox's volumes into its working directory and hands
    /// the directory, and what in it is the sandbox's own, to its jail.
    ///
    /// The template's own files are always hard links; a warm boot
    /// additionally hard-links the snapshot state and memory image (and, if
    /// one exists, the prefetch plan) instead of writing fresh copies. A
    /// read-only volume mount is a hard link too, regardless of warm or cold:
    /// the many-readers side of the volume store's "many readers, one writer"
    /// rule has nothing else keeping a reader from writing back if this
    /// doesn't.
    pub(super) async fn finish_workdir(
        &self,
        workdir: &Path,
        hypervisor: Hypervisor,
        lease_index: u32,
        is_warm: bool,
        volumes: &[common::VolumeMount],
        sources: &[PathBuf],
    ) -> Result<(), Status> {
        // Hard-linked in after the template's own files, so a cold boot that
        // rebuilt the directory does not clear them again.
        for ((index, mount), source) in crate::volume::block_mounts(volumes).zip(sources) {
            let dest = workdir.join(crate::sandbox::volume_image(index));
            let _ = tokio::fs::remove_file(&dest).await;
            tokio::fs::hard_link(source, &dest).await.map_err(|err| {
                Status::internal(format!("attaching volume {}: {err}", mount.volume))
            })?;
        }
        let Some(owner) = self.config.jail_owner(hypervisor, lease_index) else {
            return Ok(());
        };
        let mut shared = crate::boot::shared();
        if is_warm {
            shared.extend(hypervisor.layout().memory.map(String::from));
            shared.insert(crate::warm::PREFETCH_PLAN.to_string());
        }
        for (index, mount) in crate::volume::block_mounts(volumes) {
            if mount.is_read_only {
                shared.insert(crate::sandbox::volume_image(index));
            }
        }
        // A writable mount is the one shared inode that does get chowned, so
        // its owner is recorded first and put back when the claim goes.
        self.remember_volume_owners(volumes).await;
        grant_to_jail(workdir, owner, &shared)
            .await
            .map_err(|err| Status::internal(format!("preparing the jail: {err}")))
    }

    /// Hands the jail its writable volume images again after a suspend,
    /// which gave their ownership back with the claims. Only those: the rest
    /// of the directory is the jail's already, or links to a template's warm
    /// files that must stay the template's.
    pub(super) async fn regrant_volumes(
        &self,
        sandbox: &RunningSandbox,
        volumes: &[common::VolumeMount],
    ) -> Result<(), Status> {
        let Some((uid, gid)) = self
            .config
            .jail_owner(sandbox.hypervisor, sandbox.lease.index)
        else {
            return Ok(());
        };
        self.remember_volume_owners(volumes).await;
        for (index, mount) in crate::volume::block_mounts(volumes) {
            if mount.is_read_only {
                continue;
            }
            let image = sandbox.workdir.join(volume_image(index));
            if let Err(err) = burrow_vmm::beneath::own(&image, Some((uid, gid)), None) {
                self.volumes.release_all(sandbox.id());
                return Err(Status::internal(format!("preparing the jail: {err}")));
            }
        }
        Ok(())
    }

    /// Whether a sandbox can live in the object store at all: one mounting
    /// volumes only where they are kept there too.
    pub(super) fn is_movable(&self, sandbox: &RunningSandbox) -> bool {
        self.volumes.is_durable()
            || crate::volume::block_mounts(&sandbox.record().policy.unwrap_or_default().volumes)
                .next()
                .is_none()
    }

    /// Brings every volume a suspended sandbox mounts up to date in the
    /// store, so the sandbox and its volumes move together.
    pub(super) async fn sync_volumes(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        let policy = sandbox.record().policy.unwrap_or_default();
        for (_, mount) in crate::volume::block_mounts(&policy.volumes)
            .filter(|(_, mount)| self.volumes.is_local(&mount.volume))
        {
            self.volumes.sync(&mount.volume).await?;
        }
        Ok(())
    }

    /// The writable volumes a running sandbox holds, with where its guest
    /// mounts each.
    pub(super) fn written_volumes(&self, sandbox: &RunningSandbox) -> Vec<(String, String)> {
        let policy = sandbox.record().policy.unwrap_or_default();
        crate::volume::block_mounts(&policy.volumes)
            .filter(|(_, mount)| !mount.is_read_only)
            .filter(|(_, mount)| {
                self.volumes.writer(&mount.volume).as_deref() == Some(sandbox.id())
            })
            .map(|(_, mount)| (mount.volume.clone(), mount.path.clone()))
            .collect()
    }

    /// Captures the volumes a running sandbox writes, those that changed and
    /// are not already uploading, with its guest's filesystems frozen for
    /// the clones, and uploads them behind it.
    pub(super) async fn upload_live_volumes(&self, sandbox: &Arc<RunningSandbox>) {
        let mut held = Vec::new();
        for (name, path) in self.written_volumes(sandbox) {
            if !self.volumes.is_changed(&name).await {
                continue;
            }
            if let Some(guard) = self.volumes.try_lock_upload(&name) {
                held.push((name, path, guard));
            }
        }
        if held.is_empty() {
            return;
        }
        let paths = held.iter().map(|(_, path, _)| path.clone()).collect();
        let (captures, frozen_for, is_frozen) = with_frozen(sandbox, paths, async {
            let mut captures = Vec::new();
            for (name, _, _) in &held {
                captures.push(self.volumes.capture(name).await);
            }
            captures
        })
        .await;
        tracing::info!(
            sandbox = sandbox.id(),
            volumes = held.len(),
            frozen_ms = frozen_for.as_millis() as u64,
            is_frozen,
            "captured the volumes a running sandbox writes"
        );
        for ((name, _, guard), captured) in held.into_iter().zip(captures) {
            let volumes = Arc::clone(&self.volumes);
            tokio::spawn(async move {
                let uploaded = match captured {
                    Ok((capture, stamp)) => volumes.upload_capture(&name, &capture, stamp).await,
                    Err(err) => Err(err),
                };
                drop(guard);
                if let Err(err) = uploaded {
                    tracing::warn!(
                        volume = name,
                        err = err.message(),
                        "could not upload the volume"
                    );
                }
            });
        }
    }

    /// Uploads a suspended sandbox's state behind whatever suspended it, and
    /// tries again with backoff until it is stored or the sandbox moves on: a
    /// resume, stop or delete cancels it.
    pub(super) fn spawn_upload(self: &Arc<Self>, sandbox: &Arc<RunningSandbox>) {
        let Some(store) = self.config.object_store.clone() else {
            return;
        };
        if !self.is_movable(sandbox) {
            return;
        }
        let storage = Arc::clone(self);
        let sandbox = Arc::clone(sandbox);
        tokio::spawn(async move {
            for attempt in 1.. {
                let token = sandbox.durable.cancel.lock().unwrap().clone();
                let err = match storage.make_durable(&sandbox).await {
                    Ok(_) => return,
                    Err(err) => err,
                };
                // Refused for good: another node holds it, or it cannot be
                // stored at all.
                if matches!(
                    err.code(),
                    tonic::Code::Aborted | tonic::Code::FailedPrecondition
                ) || !sandbox.is_suspended()
                {
                    tracing::warn!(
                        sandbox = sandbox.id(),
                        %err,
                        "could not store the suspended sandbox; it stays on this node until its \
                         next suspend"
                    );
                    return;
                }
                let wait = store.requeue_delay(attempt);
                tracing::warn!(
                    sandbox = sandbox.id(),
                    %err,
                    attempt,
                    retry_in_secs = wait.as_secs(),
                    "could not store the suspended sandbox yet; it is on this node only until a \
                     retry lands"
                );
                tokio::select! {
                    () = token.cancelled() => return,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        });
    }

    /// Brings the stored copy of a suspended sandbox up to date, returning
    /// whether it is. A resume cancels this, so it only ever reads a guest
    /// that is not running.
    pub(super) async fn make_durable(&self, sandbox: &Arc<RunningSandbox>) -> Result<bool, Status> {
        let Some(store) = &self.config.object_store else {
            return Ok(false);
        };
        if !self.is_movable(sandbox) {
            return Ok(false);
        }
        let token = sandbox.durable.cancel.lock().unwrap().clone();
        let _uploading = sandbox.durable.upload.lock().await;
        if token.is_cancelled() || !sandbox.is_suspended() {
            return Ok(false);
        }
        if sandbox
            .durable
            .stored
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(crate::durable::LocalState::is_evicted_current)
        {
            sandbox.durable.set_evicted(true);
            sandbox
                .durable
                .is_current
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(true);
        }
        let synced = tokio::select! {
            () = token.cancelled() => return Ok(false),
            synced = self.sync_volumes(sandbox) => synced,
        };
        if let Err(err) = synced {
            tracing::warn!(
                sandbox = sandbox.id(),
                err = err.message(),
                "a volume the sandbox mounts could not be uploaded; it stays on this node"
            );
            return Ok(false);
        }
        let chain = sandbox.memory_chain.lock().await.clone();
        let previous = sandbox.durable.stored.lock().unwrap().clone();
        if previous
            .as_ref()
            .is_some_and(|stored| stored.is_current(&sandbox.workdir, &chain))
        {
            sandbox.durable.set_evicted(false);
            sandbox
                .durable
                .is_current
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(true);
        }
        let Some(mut draft) = self.draft_manifest(sandbox, previous.as_ref()).await? else {
            return Ok(false);
        };
        let store = &store.sealed(self.secrets.keys().sandbox_key(sandbox.id()).await?);
        draft.tpm_digest = self.store_tpm(store, sandbox, None).await?;
        let uploaded = tokio::select! {
            () = token.cancelled() => return Ok(false),
            uploaded = async {
                // The base of a chain that arrived from the store is read
                // directly here, so it has to have arrived.
                sandbox.durable.settle_memory().await;
                crate::durable::upload(
                    store,
                    &crate::blobs::BlobStore::new(&self.config.data_dir),
                    &sandbox.workdir,
                    sandbox.logs.dir(),
                    &chain,
                    draft,
                    previous.as_ref(),
                )
                    .await
            } => uploaded?,
        };
        *sandbox.durable.stored.lock().unwrap() = Some(uploaded);
        sandbox.durable.set_evicted(false);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.announce.notify_one();
        Ok(true)
    }

    /// Stores a shut-down macOS sandbox's machine, its disk and identity, as
    /// a disk checkpoint marked suspended: what another Mac boots it from.
    pub(super) async fn make_machine_durable(
        &self,
        sandbox: &Arc<RunningSandbox>,
    ) -> Result<(), Status> {
        let Some(store) = &self.config.object_store else {
            return Err(Status::failed_precondition("this node has no object store"));
        };
        let _uploading = sandbox.durable.upload.lock().await;
        let previous = sandbox.durable.stored.lock().unwrap().clone();
        let Some(mut draft) = self.draft_manifest(sandbox, previous.as_ref()).await? else {
            return Err(Status::failed_precondition(format!(
                "sandbox {} holds brokered credentials and this node has no \
                 --object-store-key-file to store them with",
                sandbox.id()
            )));
        };
        draft.state = crate::durable::STATE_SUSPENDED.to_string();
        let capture = sandbox.workdir.join(".release.img");
        crate::rootdisk::clone(&sandbox.disk_path(), &capture)
            .await
            .map_err(|err| Status::internal(format!("capturing the disk: {err}")))?;
        let stamp = crate::durable::Stamp::of(&sandbox.disk_path())
            .map_err(|err| Status::internal(format!("reading the disk: {err}")))?;
        let store = &store.sealed(self.secrets.keys().sandbox_key(sandbox.id()).await?);
        let image = self.disk_image_of(sandbox).await;
        let uploaded = crate::durable::upload_disk_checkpoint(
            store,
            &crate::blobs::BlobStore::new(&self.config.data_dir),
            &sandbox.workdir,
            &capture,
            image.as_deref(),
            stamp,
            draft,
            previous.as_ref(),
        )
        .await;
        let _ = tokio::fs::remove_file(&capture).await;
        *sandbox.durable.stored.lock().unwrap() = Some(uploaded?);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// What a manifest says about a sandbox, before an upload fills in its
    /// generation and digests. `None` when its brokered credentials cannot be
    /// sealed for the store.
    pub(super) async fn draft_manifest(
        &self,
        sandbox: &RunningSandbox,
        previous: Option<&crate::durable::LocalState>,
    ) -> Result<Option<crate::durable::Manifest>, Status> {
        let record = sandbox.record();
        let Some(secrets) = self.secrets.seal_for_store(&record)? else {
            tracing::warn!(
                sandbox = sandbox.id(),
                "sandbox holds brokered credentials and this node has no \
                 --object-store-key-file; it stays on this node"
            );
            return Ok(None);
        };
        let image = self.environment_of(sandbox).await;
        let is_systemd = match previous {
            Some(previous) => previous.manifest.is_systemd,
            None => image.systemd,
        };
        Ok(Some(crate::durable::Manifest {
            format: 0,
            id: sandbox.id().to_string(),
            generation: 0,
            node_id: record.node_id.clone(),
            placement: sandbox.generation(),
            state: String::new(),
            template: sandbox.template_ref(),
            build_digest: crate::template::record_digest(sandbox.build()),
            vcpus: sandbox.vcpus(),
            mem_mib: sandbox.mem_mib(),
            boot_mem_mib: sandbox.boot_mem_mib(),
            max_mem_mib: sandbox.max_mem_mib(),
            max_vcpus: sandbox.recorded_max_vcpus(),
            is_nested_virt_enabled: sandbox.is_nested_virt_enabled(),
            disk_mib: size_mib(&sandbox.disk_path()),
            is_systemd,
            arch: std::env::consts::ARCH.to_string(),
            hypervisor_version: self.config.version(sandbox.hypervisor).to_string(),
            hypervisor: sandbox.hypervisor.to_string(),
            cpu: sandbox.recorded_cpu(),
            kernel: record
                .kernel
                .as_ref()
                .map(|k| k.name.clone())
                .unwrap_or_default(),
            kernel_digest: String::new(),
            firmware_digest: String::new(),
            tpm_digest: String::new(),
            rootfs_digest: String::new(),
            cpu_usage_usec: record.cpu_usage_usec,
            rx_bytes: record.rx_bytes,
            tx_bytes: record.tx_bytes,
            secrets,
            inspection_root: burrow_common::build::key_form(&record.inspection_root_digest)
                .to_string(),
            checkpoint: String::new(),
            checkpoint_at_ms: 0,
            volumes: Default::default(),
            image,
        }))
    }

    /// Puts a TPM guest's packed state in the store and returns its digest,
    /// or nothing for a guest without one. `packed` is a capture taken with
    /// the guest paused; without one the state is packed from the TPM's own
    /// directory: a suspended guest's whole, a running guest's permanent
    /// state for a cold boot.
    pub(super) async fn store_tpm(
        &self,
        store: &crate::objstore::ObjectStore,
        sandbox: &RunningSandbox,
        packed: Option<&Path>,
    ) -> Result<String, Status> {
        if !sandbox.has_tpm() {
            return Ok(String::new());
        }
        if let Some(packed) = packed {
            return crate::snapshot::put_blob(store, packed).await;
        }
        let dir = sandbox
            .tpm_dir()
            .ok_or_else(|| Status::internal("the sandbox's TPM has no directory"))?;
        let temp = self
            .config
            .tpm_root()
            .join(format!("{}.store.tpm", sandbox.id()));
        crate::tpm::pack(&dir, &temp).await?;
        let digest = crate::snapshot::put_blob(store, &temp).await;
        let _ = tokio::fs::remove_file(&temp).await;
        digest
    }

    /// Records in the store that a sandbox with stored state is about to run
    /// here. Refused rather than skipped when the store cannot be reached: a
    /// node that adopted the sandbox after this one was written off would
    /// otherwise resume the same stored state alongside it. Refused for good,
    /// as `Aborted`, when the store names another node: that node took the
    /// sandbox while this one was not looking.
    pub(super) async fn mark_running(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        let Some(store) = &self.config.object_store else {
            return Ok(());
        };
        let stored = sandbox.durable.stored.lock().unwrap().clone();
        let Some(mut stored) = stored else {
            return Ok(());
        };
        if stored.manifest.state == crate::durable::STATE_RUNNING {
            return Ok(());
        }
        if stored.is_evicted {
            return Err(Status::failed_precondition(format!(
                "sandbox {}'s local state was evicted; restore it before marking it running",
                sandbox.id()
            )));
        }
        // LFU eviction counts how often a sandbox resumes, and when it last
        // did, so the least-used suspended states are the ones evicted first.
        stored.access_count = stored.access_count.saturating_add(1);
        stored.last_access_unix_ms = burrow_common::unix_now_ms();
        let node_id = sandbox.record().node_id;
        crate::durable::mark_running(store, &sandbox.workdir, &mut stored, &node_id)
            .await
            .map_err(|err| {
                if err.code() == tonic::Code::Aborted {
                    return err;
                }
                Status::unavailable(format!(
                    "sandbox {} is kept in the object store and cannot resume until the store \
                     records it as running here: {}",
                    sandbox.id(),
                    err.message()
                ))
            })?;
        *sandbox.durable.stored.lock().unwrap() = Some(stored);
        Ok(())
    }

    /// Removes a sandbox's stored state, for a sandbox whose guest is gone.
    pub(super) async fn forget_stored(&self, sandbox: &RunningSandbox) {
        let _uploading = sandbox.durable.stop_uploading().await;
        sandbox.durable.invalidate();
        sandbox.durable.set_evicted(false);
        let Some(store) = &self.config.object_store else {
            return;
        };
        if sandbox.durable.stored.lock().unwrap().take().is_none() {
            return;
        }
        crate::durable::remove_local(&sandbox.workdir).await;
        let holder = sandbox.record().node_id;
        let placement = sandbox.generation();
        if let Err(err) =
            crate::durable::purge(store, sandbox.id(), Some((&holder, placement))).await
        {
            tracing::warn!(sandbox = sandbox.id(), %err, "could not remove the sandbox's stored state");
        }
    }

    /// Reads back what a recovered sandbox has in the store. Every sandbox
    /// with stored state comes back fenced: while this node was down another
    /// may have adopted it, and only the orchestrator can say.
    pub(super) async fn recover_durability(self: &Arc<Self>, sandbox: &Arc<RunningSandbox>) {
        let workdir = &sandbox.workdir;
        let stored = crate::durable::load_local(workdir).await;
        let is_evicted = sandbox.is_suspended()
            && stored
                .as_ref()
                .is_some_and(crate::durable::LocalState::is_evicted_current);
        if is_evicted {
            // Without an object store an evicted state still must fail closed
            // when used, rather than reading as a stopped sandbox with a disk.
            sandbox.durable.set_evicted(true);
        }
        let Some(store) = &self.config.object_store else {
            return;
        };
        let Some(memory) = sandbox.layout().memory else {
            return;
        };
        let path = workdir.join(memory);
        // A staged restore leaves a memory marker beside the evicted durable
        // marker until it commits. That fill is not to be resumed: the state
        // it was filling was never finished, and the next use stages it fresh.
        let is_filling = !is_evicted && crate::chunks::marker_path(&path).exists();
        let resumed = match is_filling {
            false => None,
            true => match self.secrets.keys().sandbox_key(sandbox.id()).await {
                Ok(key) => match store
                    .for_object(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                    .await
                {
                    Ok(source) => crate::chunks::Hydrator::resume(
                        source.sealed(key),
                        &path,
                        &stored
                            .as_ref()
                            .and_then(|local| local.memory_index_key())
                            .unwrap_or_default(),
                    ),
                    Err(err) => Some(Err(std::io::Error::other(err.message().to_string()))),
                },
                Err(err) => Some(Err(std::io::Error::other(err.message().to_string()))),
            },
        };
        match resumed {
            Some(Ok(hydrator)) => {
                hydrator.start();
                *sandbox.durable.hydration.lock().unwrap() = Some(hydrator);
            }
            Some(Err(err)) => {
                tracing::error!(sandbox = sandbox.id(), %err, "cannot resume filling guest memory")
            }
            None => {}
        }
        let Some(stored) = stored else {
            if sandbox.is_suspended() {
                self.spawn_upload(sandbox);
            }
            return;
        };
        let evicted = sandbox.is_suspended() && stored.is_evicted_current();
        let chain = sandbox.memory_chain.lock().await.clone();
        let is_current = sandbox.is_suspended() && (evicted || stored.is_current(workdir, &chain));
        sandbox
            .durable
            .is_current
            .store(is_current, std::sync::atomic::Ordering::Relaxed);
        sandbox.durable.set_evicted(evicted);
        sandbox.durable.set_fenced(true);
        *sandbox.durable.stored.lock().unwrap() = Some(stored);
        if sandbox.is_suspended() && !is_current {
            self.spawn_upload(sandbox);
        }
    }

    /// Restores a suspended evicted sandbox's local state from the object
    /// store, with its memory image arriving lazily. The caller holds the
    /// sandbox's `eviction` lock and its upload lock (`stop_uploading`), and
    /// links its volumes and grants the jail ownership afterwards. Nothing is
    /// committed here: the evicted marker stays on disk and in memory until
    /// [`Self::commit_rehydrated`] after every link and check succeeded.
    pub(super) async fn rehydrate(
        &self,
        sandbox: &Arc<RunningSandbox>,
    ) -> Result<Rehydrated, Status> {
        let Some(store) = &self.config.object_store else {
            return Err(Status::failed_precondition(format!(
                "sandbox {}'s local state was evicted and this node has no object store to \
                 restore it from",
                sandbox.id()
            )));
        };
        let stored = sandbox
            .durable
            .stored
            .lock()
            .unwrap()
            .clone()
            .filter(crate::durable::LocalState::is_evicted_current)
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "sandbox {} has no evicted state to restore",
                    sandbox.id()
                ))
            })?;
        let key = self.secrets.keys().sandbox_key(sandbox.id()).await?;
        let sealed = store.sealed(key);
        let source = match stored.store_node == store.node() {
            true => sealed,
            false => {
                sealed
                    .for_object(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                    .await?
            }
        };
        detach_hydration(sandbox);
        clear_workdir(&sandbox.workdir).await?;
        let (mut local, chain, hydration) = crate::durable::stage_restorable(
            &source,
            &self.snapshots,
            &stored.manifest,
            &sandbox.workdir,
            sandbox.logs.dir(),
        )
        .await?;
        local.access_count = stored.access_count;
        local.last_access_unix_ms = stored.last_access_unix_ms;
        local.is_evicted = false;
        let staged = Rehydrated {
            local,
            chain,
            hydration,
        };
        if let Err(err) =
            crate::tpm::take(&sandbox.workdir, &self.config.tpm_dir(sandbox.id())).await
        {
            staged.detach(&sandbox.workdir);
            return Err(err);
        }
        Ok(staged)
    }

    /// Commits a staged cold restore once its volumes, jail ownership and
    /// kernel check passed: the durable marker goes last, then the handles.
    pub(super) async fn commit_rehydrated(
        &self,
        sandbox: &Arc<RunningSandbox>,
        staged: Rehydrated,
    ) -> Result<(), Status> {
        let Rehydrated {
            local,
            chain,
            hydration,
        } = staged;
        if let Err(err) = crate::durable::save_local(&sandbox.workdir, &local).await {
            if let (Some(hydrator), Some(layer)) = (hydration.as_ref(), local.layers.first()) {
                hydrator.detach(&sandbox.workdir.join(&layer.name));
            }
            return Err(err);
        }
        let access_count = local.access_count;
        *sandbox.memory_chain.lock().await = chain;
        *sandbox.durable.hydration.lock().unwrap() = hydration;
        *sandbox.durable.stored.lock().unwrap() = Some(local);
        sandbox.durable.set_evicted(false);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            sandbox = sandbox.id(),
            access_count,
            "restored evicted suspended sandbox state from the object store"
        );
        Ok(())
    }

    /// Abandons a staged restore that failed before committing: the fill stops
    /// and the workdir goes back to its evicted placeholder.
    pub(super) async fn abandon_rehydrated(
        &self,
        sandbox: &Arc<RunningSandbox>,
        staged: Rehydrated,
    ) -> Result<(), Status> {
        staged.detach(&sandbox.workdir);
        self.remark_evicted(sandbox).await
    }

    /// Restores only an evicted suspended sandbox's disk and boot files from
    /// the object store, for a stop or boot that discards its memory. Nothing
    /// is marked local until [`Self::commit_restored_disk`].
    pub(super) async fn restore_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
    ) -> Result<crate::durable::LocalState, Status> {
        let Some(store) = &self.config.object_store else {
            return Err(Status::failed_precondition(format!(
                "sandbox {}'s local state was evicted and this node has no object store to \
                 restore its disk from",
                sandbox.id()
            )));
        };
        let stored = sandbox
            .durable
            .stored
            .lock()
            .unwrap()
            .clone()
            .filter(crate::durable::LocalState::is_evicted_current)
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "sandbox {} has no evicted state to restore",
                    sandbox.id()
                ))
            })?;
        let key = self.secrets.keys().sandbox_key(sandbox.id()).await?;
        let sealed = store.sealed(key);
        let source = match stored.store_node == store.node() {
            true => sealed,
            false => {
                sealed
                    .for_object(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                    .await?
            }
        };
        detach_hydration(sandbox);
        clear_workdir(&sandbox.workdir).await?;
        let mut local = crate::durable::stage_disk_restorable(
            &source,
            &self.snapshots,
            &stored.manifest,
            &sandbox.workdir,
        )
        .await?;
        local.access_count = stored.access_count;
        local.last_access_unix_ms = stored.last_access_unix_ms;
        local.is_evicted = false;
        crate::tpm::take(&sandbox.workdir, &self.config.tpm_dir(sandbox.id())).await?;
        Ok(local)
    }

    /// Commits a staged disk-only restore: the durable marker goes last.
    pub(super) async fn commit_restored_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
        local: crate::durable::LocalState,
    ) -> Result<(), Status> {
        crate::durable::save_local(&sandbox.workdir, &local).await?;
        detach_hydration(sandbox);
        *sandbox.memory_chain.lock().await = Vec::new();
        *sandbox.durable.stored.lock().unwrap() = Some(local);
        sandbox.durable.set_evicted(false);
        sandbox
            .durable
            .is_current
            .store(false, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            sandbox = sandbox.id(),
            "restored the disk of an evicted suspended sandbox from the object store"
        );
        Ok(())
    }

    /// Evicts a suspended sandbox's local files, keeping durable.json and a
    /// sparse placeholder for its root disk so admission still charges it.
    /// The object store copy stays the source, and a resume restores it cold.
    /// Returns whether the state was evicted; false when it is not eligible.
    pub(super) async fn evict_state(&self, sandbox: &Arc<RunningSandbox>) -> Result<bool, Status> {
        let Some(store) = &self.config.object_store else {
            return Ok(false);
        };
        if !self.is_movable(sandbox) {
            return Ok(false);
        }
        let _uploading = sandbox.durable.stop_uploading().await;
        if sandbox.durable.is_fenced()
            || sandbox.durable.is_evicted()
            || !sandbox.is_suspended()
            || sandbox.durable.arriving().is_some()
        {
            return Ok(false);
        }
        let chain = sandbox.memory_chain.lock().await.clone();
        let stored = sandbox.durable.stored.lock().unwrap().clone();
        let Some(stored) = stored else {
            return Ok(false);
        };
        let is_eligible = !stored.is_evicted
            && stored.manifest.state == crate::durable::STATE_SUSPENDED
            && stored.manifest.checkpoint.is_empty()
            && !stored.manifest.is_machine()
            && stored.store_node == store.node()
            && stored
                .manifest
                .hypervisor()
                .is_ok_and(|hypervisor| hypervisor.layout().memory.is_some())
            && stored.is_current(&sandbox.workdir, &chain);
        if !is_eligible {
            return Ok(false);
        }
        let mut marked = stored;
        marked.is_evicted = true;
        // Mark first: a crash after removing files then still leaves a state
        // a resume restores cold, not one recovery reads as lost.
        crate::durable::save_local(&sandbox.workdir, &marked).await?;
        let disk_file = super::disk_file(sandbox.guest_os());
        let (workdir, disk_name, disk_size) = (
            sandbox.workdir.clone(),
            disk_file.to_string(),
            marked.disk.size,
        );
        tokio::task::spawn_blocking(move || {
            evict_workdir_blocking(&workdir, &disk_name, disk_size)
        })
        .await
        .map_err(|err| Status::internal(format!("evicting the sandbox files: {err}")))?
        .map_err(|err| Status::internal(format!("evicting the sandbox files: {err}")))?;
        let (access_count, last_access_unix_ms, disk_mib) = (
            marked.access_count,
            marked.last_access_unix_ms,
            marked.disk.size / burrow_common::disk::MIB,
        );
        detach_hydration(sandbox);
        *sandbox.memory_chain.lock().await = Vec::new();
        *sandbox.durable.stored.lock().unwrap() = Some(marked);
        sandbox.durable.set_evicted(true);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            sandbox = sandbox.id(),
            access_count,
            last_access_unix_ms,
            disk_mib,
            "evicted suspended sandbox state from the local disk"
        );
        Ok(true)
    }

    /// Puts a suspended sandbox back into the evicted state after a restore
    /// that did not finish, so the next use restores it cleanly from the
    /// object store rather than relying on half-linked local files. The
    /// original stored state stays as it was; partial staged files are removed
    /// and the sparse disk placeholder is put back.
    pub(super) async fn remark_evicted(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        let Some(mut stored) = sandbox.durable.stored.lock().unwrap().clone() else {
            return Ok(());
        };
        stored.is_evicted = true;
        stored.manifest.state = crate::durable::STATE_SUSPENDED.to_string();
        crate::durable::save_local(&sandbox.workdir, &stored).await?;
        detach_hydration(sandbox);
        let disk_file = super::disk_file(sandbox.guest_os());
        let (workdir, disk_name, disk_size) = (
            sandbox.workdir.clone(),
            disk_file.to_string(),
            stored.disk.size,
        );
        tokio::task::spawn_blocking(move || {
            evict_workdir_blocking(&workdir, &disk_name, disk_size)
        })
        .await
        .map_err(|err| Status::internal(format!("evicting the sandbox files: {err}")))?
        .map_err(|err| Status::internal(format!("evicting the sandbox files: {err}")))?;
        *sandbox.memory_chain.lock().await = Vec::new();
        *sandbox.durable.stored.lock().unwrap() = Some(stored);
        sandbox.durable.set_evicted(true);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// The image a sandbox's disk is stored as a diff against: its own link
    /// to its template's image, or for a macOS machine its template's disk
    /// while this node has the template.
    pub(super) async fn disk_image_of(&self, sandbox: &RunningSandbox) -> Option<PathBuf> {
        let path = match sandbox.guest_os().os().is_machine() {
            true => self
                .config
                .builds_dir()
                .join(sandbox.build())
                .join(burrow_vmm::VZ_DISK_FILE),
            false => sandbox.workdir.join(TEMPLATE_ROOTFS),
        };
        tokio::fs::try_exists(&path)
            .await
            .unwrap_or(false)
            .then_some(path)
    }
}

/// Stops any lazy memory fill for `sandbox` and forgets its marker, so the
/// file can be removed or replaced without the fill still writing into it.
fn detach_hydration(sandbox: &RunningSandbox) {
    let memory = sandbox.layout().memory;
    if let Some(hydrator) = sandbox.durable.hydration.lock().unwrap().take()
        && let Some(memory) = memory
    {
        hydrator.detach(&sandbox.workdir.join(memory));
    }
}

/// Removes everything in a sandbox's working directory except its durable
/// state and image environment, which a staged restore replaces once it has
/// the whole state.
async fn clear_workdir(workdir: &Path) -> Result<(), Status> {
    let workdir = workdir.to_path_buf();
    tokio::task::spawn_blocking(move || clear_workdir_blocking(&workdir))
        .await
        .map_err(|err| Status::internal(format!("clearing the sandbox directory: {err}")))?
        .map_err(|err| Status::internal(format!("clearing the sandbox directory: {err}")))
}

fn clear_workdir_blocking(workdir: &Path) -> std::io::Result<()> {
    let dir = burrow_vmm::beneath::Dir::open(workdir)?;
    for name in dir.names()? {
        if name.as_os_str() == std::ffi::OsStr::new(crate::durable::LOCAL)
            || name.as_os_str() == std::ffi::OsStr::new(crate::oci::SANDBOX_ENVIRONMENT)
        {
            continue;
        }
        remove_entry(&dir, &name)?;
    }
    Ok(())
}

/// Replaces a sandbox's root disk with a sparse file of its size and removes
/// every other local snapshot file except durable.json, whose marker the
/// caller has already saved, and image.json, which the next restore may need
/// before it can rewrite it. Memory files are shredded so their blocks do not
/// linger on disk.
fn evict_workdir_blocking(workdir: &Path, disk_file: &str, disk_size: u64) -> std::io::Result<()> {
    let dir = burrow_vmm::beneath::Dir::open(workdir)?;
    let temp = ".evict-disk.tmp";
    {
        let placeholder = dir.create(temp, 0o600)?;
        placeholder.set_len(disk_size)?;
        placeholder.sync_all()?;
    }
    dir.rename(temp, disk_file)?;
    for name in dir.names()? {
        if name.as_os_str() == std::ffi::OsStr::new(crate::durable::LOCAL)
            || name.as_os_str() == std::ffi::OsStr::new(crate::oci::SANDBOX_ENVIRONMENT)
            || name.as_os_str() == std::ffi::OsStr::new(disk_file)
        {
            continue;
        }
        let removed = if burrow_vmm::memfile::is_memory_file(&name.to_string_lossy()) {
            dir.at(&name)
                .and_then(|at| burrow_vmm::memfile::shred(at.path()))
        } else {
            remove_entry(&dir, &name)
        };
        if let Err(err) = removed {
            tracing::warn!(
                workdir = %workdir.display(),
                name = %name.to_string_lossy(),
                %err,
                "could not remove an evicted snapshot file"
            );
        }
    }
    Ok(())
}

fn remove_entry(dir: &burrow_vmm::beneath::Dir, name: &std::ffi::OsStr) -> std::io::Result<()> {
    match dir.dir(name) {
        Ok(_) => dir.remove_dir_all(name),
        Err(_) => dir.remove_file(name),
    }
}

/// Hotplugs a sandbox's volumes onto its running VM, in the order the
/// handshake names their devices.
pub(crate) async fn attach_volumes(
    vm: &Vm,
    mounts: &[common::VolumeMount],
    guest_os: burrow_vmm::Guest,
) -> Result<(), Status> {
    for (index, mount) in crate::volume::block_mounts(mounts) {
        let drive = DriveSpec {
            id: crate::volume::drive_id(index, guest_os),
            path: volume_image(index),
            is_root: false,
            is_read_only: mount.is_read_only,
            partuuid: None,
        };
        vm.attach_drive(&drive)
            .await
            .map_err(|err| Status::internal(format!("attaching volume {}: {err}", mount.volume)))?;
    }
    Ok(())
}

/// Hands a sandbox's staged files to the uid and gid its VMM drops to, which
/// no other VM on the node has: the directory becomes theirs alone, 0700, and
/// every file in it the VMM uses theirs alone, 0600.
///
/// `shared` names the entries in `workdir` that are hard links into a
/// directory this sandbox does not own alone (the template's kernel and
/// rootfs, a warm snapshot's files, a read-only volume mount), and those are
/// left untouched: a shared inode cannot carry one sandbox's owner, and
/// handing it to one VMM would let a guest that escapes it write what every
/// other sandbox restores from. The warm snapshot's files are root's alone and
/// reach the VMM without its opening them, its memory through the page-fault
/// handler. What is not in `shared` is this sandbox's alone, a copy rather
/// than a link.
///
/// The one shared inode that is *not* in `shared` is a writable volume mount,
/// which has to be writable by the VMM and cannot be a copy without ceasing to
/// be the volume. That grant is therefore made temporary rather than avoided:
/// the image's owner is recorded before this runs (see
/// [`crate::volume::VolumeStore::remember_owner`]) and put back the moment the
/// sandbox's claim is released, so it lasts as long as the mount and not the
/// life of the volume.
///
/// What only burrowd reads (the TPM's state, the console log) stays root's.
pub(crate) async fn grant_to_jail(
    workdir: &Path,
    (uid, gid): (u32, u32),
    shared: &std::collections::HashSet<String>,
) -> std::io::Result<()> {
    let workdir = workdir.to_path_buf();
    let shared = shared.clone();
    tokio::task::spawn_blocking(move || own_tree(&workdir, (uid, gid), &shared))
        .await
        .map_err(|err| std::io::Error::other(format!("chown did not run: {err}")))?
}

/// [`grant_to_jail`]'s work, blocking.
pub(crate) fn own_tree(
    workdir: &Path,
    (uid, gid): (u32, u32),
    shared: &std::collections::HashSet<String>,
) -> std::io::Result<()> {
    // Through descriptors: a VMM that has run here owns the directory and
    // can have put a link to anything in place of any name.
    let dir = burrow_vmm::beneath::Dir::open(workdir)?;
    dir.own_self(Some((uid, gid)), 0o700)?;
    // What Firecracker's jailer makes in the chroot, its copy of the binary
    // and the device and mount points, is the jailer's to own.
    const JAILER_MADE: [&str; 5] = ["firecracker", "firecracker.pid", "dev", "run", "sys"];
    for entry in dir.names()? {
        let name = entry.to_string_lossy().into_owned();
        if shared.contains(&name) || JAILER_MADE.contains(&name.as_str()) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(workdir.join(&entry)) else {
            continue;
        };
        if meta.is_symlink() {
            continue;
        }
        if name == crate::tpm::FILE
            || name == burrow_vmm::console::LOG
            || name == burrow_vmm::console::ROTATED
        {
            dir.own(&entry, Some((0, 0)), 0o600)?;
            continue;
        }
        let mode = match meta.is_dir() {
            true => 0o700,
            false => 0o600,
        };
        dir.own(&entry, Some((uid, gid)), mode)?;
    }
    Ok(())
}

/// Removes a directory holding guest memory, shredding the memory first:
/// see [`burrow_vmm::memfile::shred`].
pub(crate) async fn remove_shredded(dir: &Path) -> std::io::Result<()> {
    let tree = dir.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || burrow_vmm::memfile::shred_memory(&tree)).await;
    tokio::fs::remove_dir_all(dir).await
}

/// Creates a sandbox working directory with the template's image linked in
/// beside the guest's boot file: the template's kernel, linked, or for a
/// Windows guest the node's `firmware`, copied. Hard links keep creation
/// cheap; the root disk cloned from the image is the sandbox's own, and the
/// guest never sees the image itself.
pub(crate) async fn prepare_workdir(
    template_dir: &Path,
    workdir: &Path,
    guest_os: burrow_vmm::Guest,
    firmware: &Path,
) -> std::io::Result<()> {
    if tokio::fs::try_exists(workdir).await.unwrap_or(false) {
        tokio::fs::remove_dir_all(workdir).await?;
    }
    tokio::fs::create_dir_all(workdir).await?;
    let mut linked = vec![TEMPLATE_ROOTFS];
    match crate::boot::file(guest_os) {
        crate::boot::FIRMWARE => crate::boot::take_firmware(firmware, workdir).await?,
        kernel => linked.push(kernel),
    }
    for file in linked {
        let source = template_dir.join(file);
        if !tokio::fs::try_exists(&source).await.unwrap_or(false) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("missing {}", source.display()),
            ));
        }
        crate::rootdisk::link_or_clone(&source, &workdir.join(file)).await?;
    }
    Ok(())
}
