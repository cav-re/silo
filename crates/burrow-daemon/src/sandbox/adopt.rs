//! Bringing sandboxes back to a node: recovering its own on start, adopting
//! those the object store holds, and the checkpoints and uploads that keep the
//! store able to.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Mutex;
use tonic::Status;

use burrow_net::firewall;
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt};

use super::{
    Admitted, BootKernel, DETAIL_LOST, Destroy, EVENT_DELETED, EVENT_MOVED, EVENT_RECOVERED,
    EVENT_STOPPED, FIRST_GENERATION, MAX_MEMORY_CHAIN, Provisioning, REASON_LOST, Recovery,
    RestoreSource, RunningSandbox, STARTED_RESUME, SandboxManager, Teardown, Unruling, Usage,
    build_key, discover_memory_chain, disk_file, settled, storage, volume_image, with_frozen,
    with_totals,
};

/// A session that was still open when the node died. Nothing observed when its
/// VM stopped, so its end time stays unset rather than being invented.
const ENDED_UNKNOWN: common::SessionEnd = common::SessionEnd::Unknown;

fn throttled_of(record: &common::Sandbox) -> burrow_vmm::Throttled {
    burrow_vmm::Throttled {
        egress: record.egress_throttled,
        ingress: record.ingress_throttled,
        disk: record.disk_throttled,
    }
}

impl SandboxManager {
    /// Moves a sandbox's files into its jail when a run with `--jailer` off
    /// left them outside it. Without this the sandbox would be found with no
    /// snapshot and discarded.
    async fn move_into_jail(&self, id: &str, hypervisor: Hypervisor, index: u32, workdir: &Path) {
        let Some(owner) = self.config.jail_owner(hypervisor, index) else {
            return;
        };
        if tokio::fs::try_exists(workdir).await.unwrap_or(true) {
            return;
        }
        let found = self.config.data_dir.join("sandboxes").join(id);
        if found == workdir || !tokio::fs::try_exists(&found).await.unwrap_or(false) {
            return;
        }
        let moved = async {
            if let Some(parent) = workdir.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::rename(&found, workdir).await?;
            storage::grant_to_jail(workdir, owner, &crate::boot::shared()).await
        };
        match moved.await {
            Ok(()) => {
                tracing::info!(sandbox = id, %hypervisor, "moved the sandbox's files into its jail")
            }
            Err(err) => {
                tracing::error!(sandbox = id, %err, "could not move the sandbox's files into its jail")
            }
        }
    }

    /// Reattaches to sandboxes recorded by a previous run of this daemon.
    ///
    /// A VMM does not survive its parent, so nothing is running at this point.
    /// Sandboxes that were snapshotted (paused explicitly, or suspended during
    /// a graceful shutdown) are restored to `SUSPENDED`, and stopped ones to
    /// `STOPPED`. One that was running when the daemon died has lost its
    /// memory but not its disk, so it comes back stopped with the reason on
    /// its record. One that cannot be put back in service keeps its row and
    /// its files and is reported failed. Only a sandbox with nothing left on
    /// disk is dropped, and its `destroyed` event says so.
    pub async fn recover(&self) {
        let rows = match self.store.list_sandboxes().await {
            Ok(rows) => self.undo_recreations(rows).await,
            Err(err) => {
                tracing::error!(%err, "cannot read sandbox store; starting empty");
                crate::health::recovery_finished();
                return;
            }
        };
        let (rows, leased_by_0_4) = super::migrate_0_4::set_aside(rows);
        crate::health::recovery_started(rows.len());
        // A VMM does not survive its parent, so every session still open
        // belongs to a VM that is already gone. Closed here rather than left
        // open forever, and without an end time: nothing observed when those
        // VMs stopped.
        match self.store.close_open_sessions(ENDED_UNKNOWN as i32).await {
            Ok(0) => {}
            Ok(closed) => tracing::info!(closed, "closed sessions left open by the previous run"),
            Err(err) => tracing::error!(%err, "could not close open sessions"),
        }

        // Not returned early when there are no rows: a node that crashed
        // mid-create has nothing recorded and everything to clean up.
        let (mut restored, mut held, mut discarded) = (0, 0, 0);
        for row in rows {
            match self.recover_one(row).await {
                Recovery::Restored => restored += 1,
                Recovery::Held => held += 1,
                Recovery::Gone => discarded += 1,
            }
            crate::health::recovered_one();
        }

        self.collect_orphan_workdirs(leased_by_0_4).await;
        if let Some(root) = self.config.cgroup_root.clone() {
            let _ =
                tokio::task::spawn_blocking(move || burrow_vmm::sweep_empty_cgroups(&root)).await;
        }
        tracing::info!(restored, held, discarded, "sandbox recovery complete");
        if self.config.object_store.is_some() {
            let (blobs, templates) = (
                crate::blobs::BlobStore::new(&self.config.data_dir),
                self.config.builds_dir(),
            );
            tokio::spawn(async move { crate::rootdisk::index_templates(&blobs, &templates).await });
        }
        if let Err(err) = self.sync_firewall().await {
            tracing::error!(%err, "recovered sandboxes have no firewall rules");
        }
        crate::health::recovery_finished();
    }

    pub(super) async fn recover_one(&self, mut row: burrow_store::SandboxRow) -> Recovery {
        // Read before anything else, because it decides where the sandbox's
        // files are. Secrets are sealed field by field, so the record decodes
        // without them.
        let mut stored = match <common::Sandbox as prost::Message>::decode(&row.record[..]) {
            Ok(mut stored) => {
                super::migrate_0_4::prefix_digests(&mut stored);
                stored
            }
            Err(err) => {
                let stored = common::Sandbox {
                    template: row.template.clone(),
                    ..Default::default()
                };
                let reason = format!("its stored record does not decode: {err}");
                return self.hold(&row, stored, None, false, reason).await;
            }
        };
        // A hypervisor this build does not know (a newer build's, say) puts
        // the files somewhere this one cannot look, and not finding a
        // snapshot there is no reason to destroy the sandbox.
        let Some(hypervisor) = Hypervisor::from_record(&stored.hypervisor) else {
            let reason = format!(
                "it runs under {}, a hypervisor this build does not know",
                stored.hypervisor
            );
            return self.hold(&row, stored, None, false, reason).await;
        };
        let workdir = self.config.sandbox_dir(&row.id, hypervisor);
        // Its VMM died with the last run, and the tmpfs it sealed memory
        // through with it.
        burrow_vmm::scratch::unmount(&workdir);
        self.move_into_jail(&row.id, hypervisor, row.lease_index, &workdir)
            .await;
        let layout = hypervisor.layout();
        let guest_os = burrow_vmm::Guest::from_record(
            &stored.guest_os,
            &stored.template_kind,
            &stored.template_boot,
        )
        .unwrap_or_default();
        let exists = async |file: &str| {
            tokio::fs::try_exists(workdir.join(file))
                .await
                .unwrap_or(false)
        };
        let is_resumable =
            row.state == common::SandboxState::Suspended as i32 && exists(layout.state).await;

        if !exists(disk_file(guest_os)).await {
            tracing::warn!(
                sandbox = row.id,
                "nothing of the sandbox is left on disk; recording it deleted"
            );
            stored.id = row.id.clone();
            self.log_recorded(&stored, EVENT_DELETED, DETAIL_LOST).await;
            // Recovery has not reserved its lease or ruled it yet.
            let _ = self
                .teardown(Teardown {
                    id: row.id.clone(),
                    vm: None,
                    tap: Some(row.tap.clone()),
                    rules: Unruling::None,
                    is_leased: false,
                    is_recorded: true,
                    workdir: Some(workdir),
                })
                .await;
            return Recovery::Gone;
        }
        if !is_resumable && row.state != common::SandboxState::Stopped as i32 {
            // Its VM died with the daemon, so the memory is gone and the
            // disk is what is left, which is what a stop leaves too. An older
            // snapshot goes with it: a boot must not come back to one.
            tracing::warn!(
                sandbox = row.id,
                "the VM did not survive the daemon; keeping the sandbox stopped on its disk"
            );
            for file in layout.files() {
                let _ = tokio::fs::remove_file(workdir.join(file)).await;
            }
            RunningSandbox::remove_stale_diffs(&workdir, true).await;
            row.state = common::SandboxState::Stopped as i32;
            row.suspended_at = 0;
            stored.id = row.id.clone();
            stored.state = row.state;
            stored.state_reason = REASON_LOST.to_string();
            row.record = prost::Message::encode_to_vec(&stored);
            if let Err(err) = self.store.put_sandbox(&row).await {
                tracing::error!(sandbox = row.id, %err, "could not record the sandbox as stopped");
            }
            self.log_recorded(&stored, EVENT_STOPPED, DETAIL_LOST).await;
        }

        let mut record = stored.clone();
        if let Err(err) = self.secrets.open_record(&mut record) {
            let reason = format!("its stored secrets do not open: {err}");
            return self.hold(&row, stored, Some(workdir), false, reason).await;
        }
        // Hold the recorded lease before anything else can be allocated, so a
        // recovered sandbox keeps the address baked into its snapshot. A
        // duplicate lease may name a tap the accepted sandbox owns; the orphan
        // sweep removes only taps no sandbox kept.
        let reserved = match self.net.ipam().await {
            Ok(ipam) => ipam
                .reserve(&row.id, row.lease_index)
                .map(|()| ipam)
                .map_err(|err| err.to_string()),
            Err(status) => Err(status.message().to_string()),
        };
        let ipam = match reserved {
            Ok(ipam) => ipam,
            Err(err) => {
                let reason = format!(
                    "its address index {} cannot be reserved: {err}",
                    row.lease_index
                );
                return self.hold(&row, stored, Some(workdir), false, reason).await;
            }
        };
        let Some(lease) = ipam.get(&row.id) else {
            ipam.release(&row.id);
            let reason = format!("its address index {} has no lease", row.lease_index);
            return self.hold(&row, stored, Some(workdir), false, reason).await;
        };
        let owner = self.config.jail_owner(hypervisor, lease.index);
        if let Some((uid, _)) = owner {
            use std::os::unix::fs::MetadataExt as _;
            if let Ok(meta) = tokio::fs::metadata(&workdir).await
                && meta.uid() != uid
            {
                let reason = format!(
                    "its files belong to uid {}, not uid {uid} its VM runs as; a node upgrading \
                     from Burrow 0.1 upgrades through 0.2 first",
                    meta.uid()
                );
                return self.hold(&row, stored, Some(workdir), true, reason).await;
            }
        }
        if hypervisor.capabilities().is_tap_networked
            && let Err(err) = self.net.create_tap(&lease, hypervisor, owner).await
        {
            let reason = format!("its tap {} cannot be created: {err}", row.tap);
            return self.hold(&row, stored, Some(workdir), true, reason).await;
        }

        let stored_policy = record.policy.clone().unwrap_or_default();
        let resources = stored_policy.resources.unwrap_or_default();
        // Recovery has to describe the VM exactly as it was, volumes
        // included, or a restore is refused for a drive set that does not
        // match the snapshot.
        let volumes = stored_policy.volumes.clone();
        let usage = Usage {
            cpu_usec: record.cpu_usage_usec,
            rx_bytes: record.rx_bytes,
            tx_bytes: record.tx_bytes,
            throttled: throttled_of(&record),
            ..Default::default()
        };
        let environment =
            crate::oci::sandbox_environment(&self.config.data_dir, &workdir, &build_key(&record))
                .await;
        let spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id: &row.id,
                workdir: &workdir,
                hypervisor,
                guest_os,
                root: environment.root(),
                lease: &lease,
                tap: &row.tap,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: &volumes,
                systemd: environment.booted_systemd(),
                is_console_verbose: stored_policy.is_console_verbose,
                is_tpm: record.is_tpm,
                display: crate::oci::Display::of(&environment, record.display.as_ref()),
                bandwidth: crate::bandwidth::of(record.policy.as_ref()),
                disk_io: crate::diskio::of(record.policy.as_ref()),
            },
        );

        let sandbox = Arc::new(RunningSandbox {
            id: record.id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(row.generation),
            base_record: std::sync::Mutex::new(record),
            state: std::sync::atomic::AtomicI32::new(row.state),
            vm: Arc::new(Mutex::new(None)),
            retiring: Default::default(),
            spec: std::sync::Mutex::new(spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            // A sandbox that was running when the node went down never
            // recorded a suspension, so its row says 0, which read
            // literally is 1970 and would put it instantly past its
            // retention. Its suspension starts now, at recovery.
            suspended_at: std::sync::atomic::AtomicI64::new(match row.suspended_at {
                0 => burrow_common::unix_now(),
                at => at,
            }),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: self.config.agent_timeout(guest_os),
            // A recovered sandbox is suspended: it has no VM, so there is
            // no handshake in flight. The resume that starts one does its
            // own, synchronously.
            handshake: settled(),
            // Rebuilt from disk rather than persisted: the files are the
            // record, and a chain that disagreed with them would fail
            // every restore.
            memory_chain: Mutex::new(discover_memory_chain(&workdir, hypervisor.layout()).await),
            // Carried forward from the stored record: what the sandbox
            // spent before the daemon restarted is still what it spent.
            // The raw readings are not restored, because the counters they
            // came from are gone.
            usage: std::sync::Mutex::new(usage),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&row.id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: row.tap.clone(),
        });
        self.storage.recover_durability(&sandbox).await;
        if !row.ports.is_empty() {
            self.net.ports.lock().await.insert(
                row.id.clone(),
                row.ports
                    .iter()
                    .map(|p| firewall::PortMap {
                        host_port: p.host_port,
                        guest_port: p.guest_port,
                        protocol: if p.is_udp {
                            firewall::Protocol::Udp
                        } else {
                            firewall::Protocol::Tcp
                        },
                    })
                    .collect(),
            );
        }
        self.emit(&sandbox, EVENT_RECOVERED, "").await;
        self.sandboxes.lock().await.insert(row.id.clone(), sandbox);
        // Restarted from its stored keys, so the address clients hold is
        // still the one that works. A relay that is unreachable right now
        // is not a reason to lose the share: the server keeps trying.
        if let Some(share) = row.share
            && let Err(err) = self.shares.start(self, &row.id, share).await
        {
            tracing::error!(sandbox = row.id, %err, "could not restart the sandbox's share");
        }
        Recovery::Restored
    }

    /// Removes sandbox directories with no corresponding record.
    ///
    /// These accumulate from crashes. Each holds a root disk and possibly
    /// a memory snapshot, so left alone they quietly consume the node's disk.
    /// `kept` are sandboxes recorded but not yet recovered.
    async fn collect_orphan_workdirs(&self, kept: Vec<String>) {
        let workdirs: Vec<PathBuf> = self
            .sandboxes
            .lock()
            .await
            .values()
            .map(|sandbox| sandbox.workdir.clone())
            .collect();
        let mut known: std::collections::HashSet<String> =
            self.sandboxes.lock().await.keys().cloned().collect();
        known.extend(self.held.lock().unwrap().keys().cloned());
        known.extend(kept);

        let journaled = self.journaled_dirs().await;
        self.storage
            .collect_orphan_dirs(&workdirs, &known, &journaled)
            .await;
        self.collect_orphan_taps(&known).await;
    }

    /// Removes tap devices belonging to no recovered sandbox.
    ///
    /// A tap is programmed before its sandbox is recorded, so a crash in that
    /// window leaves one with no store row to reclaim it by. The host's own
    /// interface list is the only record left, so it is what recovery
    /// reconciles against.
    async fn collect_orphan_taps(&self, known: &std::collections::HashSet<String>) {
        let live: std::collections::HashSet<String> = {
            let sandboxes = self.sandboxes.lock().await;
            known
                .iter()
                .filter_map(|id| sandboxes.get(id).map(|sandbox| sandbox.tap.clone()))
                .collect()
        };

        self.net.collect_orphan_taps(&live).await;
    }
}

/// Keeping suspended sandboxes in the object store, and taking them over.
impl SandboxManager {
    /// Uploads the volumes running sandboxes write, every `every`, and keeps
    /// this node's copies in step with who the store says holds them.
    pub async fn upload_volumes(&self, every: std::time::Duration) {
        if !self.storage.volumes.is_durable() {
            return;
        }
        let tick = match every.is_zero() {
            true => std::time::Duration::from_secs(60),
            false => every.min(std::time::Duration::from_secs(60)),
        };
        let mut last = std::time::Instant::now();
        loop {
            tokio::time::sleep(tick).await;
            if every.is_zero() || last.elapsed() < every {
                continue;
            }
            last = std::time::Instant::now();
            let running: Vec<Arc<RunningSandbox>> = self
                .sandboxes
                .lock()
                .await
                .values()
                .filter(|sandbox| sandbox.is_running())
                .cloned()
                .collect();
            for sandbox in running {
                // Its checkpoints carry its volumes, at the instant they carry
                // its memory, and an upload between them would be newer.
                let lifetime = sandbox.lifetime();
                if lifetime.checkpoint_secs > 0 && lifetime.is_memory_checkpointed {
                    continue;
                }
                self.storage.upload_live_volumes(&sandbox).await;
            }
        }
    }

    /// The ids of every sandbox the object store holds state for.
    pub async fn stored_ids(&self) -> Result<Vec<String>, Status> {
        let store = self
            .config
            .object_store
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("this node has no object store"))?;
        crate::durable::stored_ids(store).await
    }

    /// Deletes a stored sandbox no row references.
    pub async fn purge(&self, id: &str) -> Result<(), Status> {
        let store = self
            .config
            .object_store
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("this node has no object store"))?;
        crate::durable::purge(store, id, None).await
    }

    /// Takes over a sandbox from the object store and resumes it here.
    ///
    /// `record` is the orchestrator's: its id, name, policy, tags and
    /// tags are the sandbox's, and only its secrets come from the store.
    #[tracing::instrument(skip_all, fields(sandbox = %record.id))]
    pub async fn adopt(
        &self,
        record: common::Sandbox,
        node_id: String,
        generation: u64,
    ) -> Result<common::Sandbox, Status> {
        let store = self.config.object_store.as_ref().ok_or_else(|| {
            Status::failed_precondition("this node has no object store to adopt sandboxes from")
        })?;
        let id = record.id.clone();
        let key = self.secrets.keys().sandbox_key(&id).await?;
        let store = &store.sealed(key);
        let source = &store
            .for_object(burrow_common::datakey::Kind::Sandbox, &id)
            .await?;
        let releasing = self.releasing.lock().unwrap().get(&id).cloned();
        if let Some(gate) = releasing {
            drop(gate.lock().await);
        }
        // A copy from an older placement, kept from before the sandbox moved
        // away, or recovered after a restart, is stale: the store has handed
        // the sandbox to this node again since.
        if let Some(stale) = self
            .generation_of(&id)
            .await
            .filter(|held| *held < generation)
        {
            tracing::warn!(
                sandbox = id,
                generation,
                "replacing a stale copy of a sandbox placed here again"
            );
            self.destroy(&id, Destroy::Unlisted(stale)).await?;
        }
        let started = std::time::Instant::now();
        let held = crate::durable::read_manifest(source, &id)
            .await?
            .ok_or_else(|| {
                Status::not_found(format!("sandbox {id} has no state in the object store"))
            })?;
        let manifest = &held.manifest;
        for claimant in store
            .for_claimants(burrow_common::datakey::Kind::Sandbox, &id)
            .await?
        {
            let claimed = crate::durable::read_manifest(&claimant, &id).await?;
            crate::durable::refuse_superseded(
                manifest,
                claimed.as_ref().map(|held| &held.manifest),
            )?;
        }
        if manifest.placement > generation {
            return Err(Status::aborted(format!(
                "sandbox {id} was placed again since, at generation {}; this adopt at {generation} \
                 is stale",
                manifest.placement
            )));
        }
        if !manifest.is_adoptable() {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} was running on {} when it was last heard of, with no checkpoint; \
                 what the object store holds is from before that, and is not resumed in its place",
                manifest.node_id
            )));
        }
        let hypervisor = manifest.hypervisor()?;
        self.require_hypervisor(hypervisor)?;
        let mut boots = manifest.checkpoint == crate::durable::CHECKPOINT_DISK;
        let mut discarded = None;
        if manifest.checkpoint == crate::durable::CHECKPOINT_MEMORY {
            for (name, generation) in &manifest.volumes {
                if self.storage.volumes.generation(name).await != Some(*generation) {
                    tracing::warn!(
                        sandbox = id,
                        volume = name,
                        "volume moved on since the memory checkpoint; booting on its disk instead"
                    );
                    boots = true;
                    discarded = Some(format!(
                        "volume {name} moved on since sandbox {id}'s memory checkpoint"
                    ));
                }
            }
        }
        if manifest.arch != std::env::consts::ARCH {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} was stored on {} and cannot restore on this {} node",
                manifest.arch,
                std::env::consts::ARCH,
            )));
        }
        if !boots
            && let Err(err) = self.require_restorable(
                &format!("sandbox {id}'s stored memory"),
                hypervisor,
                &manifest.hypervisor_version,
            )
        {
            tracing::warn!(
                sandbox = id,
                reason = err.message(),
                "stored memory cannot be restored here; booting on its disk instead"
            );
            boots = true;
            discarded = Some(err.message().to_string());
        }
        if !self
            .inspection_ca_for(&record.policy.clone().unwrap_or_default())
            .is_empty()
        {
            self.require_inspection_root(
                &id,
                &burrow_common::build::prefixed(&manifest.inspection_root),
            )?;
        }
        let mut record = record;
        self.secrets
            .unseal_from_store(&mut record, &manifest.secrets)?;
        let _slot = self.hold_slot(&id, &hypervisor.to_string()).await?;
        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&id) || creating.contains_key(&id) {
                return Err(Status::already_exists(format!("sandbox {id} exists")));
            }
            creating.insert(id.clone(), generation);
        }
        let read = started.elapsed();
        if boots {
            let booted = self
                .adopt_booting(
                    store,
                    source,
                    &held,
                    record,
                    node_id,
                    generation,
                    discarded.as_deref(),
                )
                .await;
            self.creating.lock().await.remove(&id);
            return booted;
        }
        let adopted = self
            .adopt_inner(store, source, &held, record, node_id.clone(), generation)
            .await;
        let (sandbox, from, _disk) = match adopted {
            Ok(adopted) => adopted,
            Err(err) => {
                self.creating.lock().await.remove(&id);
                return Err(err);
            }
        };
        // Read before the sandbox is in the map, so no sample can have
        // counted the restore yet.
        let totals = Some(sandbox.totals());
        let restored = started.elapsed();
        // Waited for here, unlike a create: a sandbox whose guest never
        // answers would otherwise be reclaimed as a failed create, and its
        // stored state is the only copy there is. Its rules are applied
        // before it is registered, so a node that cannot apply them has not
        // let the sandbox run either. Either failure stops the guest and
        // hands the state back untouched for another attempt.
        let registered = match sandbox.await_handshake().await {
            Ok(()) => self.register(&sandbox).await,
            Err(err) => Err(err),
        };
        self.creating.lock().await.remove(&id);
        if let Err(err) = registered {
            if let Err(err) = self.tear_down(Arc::clone(&sandbox)).await {
                tracing::warn!(sandbox = id, %err, "could not release a failed adopt");
            }
            self.hand_back(store, source, &node_id, manifest, generation)
                .await;
            return Err(err);
        }
        let handshaken = started.elapsed();

        let shape = (sandbox.vcpus(), sandbox.mem_mib());
        self.log_event(
            &with_totals(sandbox.record(), totals),
            shape,
            EVENT_MOVED,
            &from,
        )
        .await;
        self.open_session(&sandbox, STARTED_RESUME, totals).await;
        let record = sandbox.record();
        self.persist(&sandbox).await;
        tracing::info!(
            from,
            manifest_ms = read.as_millis() as u64,
            restore_ms = (restored - read).as_millis() as u64,
            handshake_ms = (handshaken - restored).as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            "sandbox adopted from the object store"
        );
        Ok(record)
    }

    async fn adopt_inner(
        &self,
        store: &crate::objstore::ObjectStore,
        source: &crate::objstore::ObjectStore,
        held: &crate::durable::Held,
        record: common::Sandbox,
        node_id: String,
        generation: u64,
    ) -> Result<(Arc<RunningSandbox>, String, Admitted), Status> {
        let manifest = &held.manifest;
        let from = manifest.node_id.clone();
        let mut claimed = manifest.clone();
        claimed.state = crate::durable::STATE_RUNNING.to_string();
        claimed.node_id = node_id.clone();
        claimed.placement = generation;
        let mut policy = record.policy.clone().unwrap_or_default();
        policy.resources = Some(manifest.resources(policy.resources.take().unwrap_or_default()));
        // Claimed in the store before the guest starts, the rule a resume
        // follows too, and handed back if it never does. Conditional on the
        // manifest read above, so a node that lost the race to another stops
        // here.
        crate::durable::claim(store, source, held, &claimed).await?;
        let provisioned = self
            .provision_restored(
                RestoreSource::Stored {
                    store: source,
                    manifest: &claimed,
                },
                record.id.clone(),
                policy,
                record.tags.clone(),
                node_id.clone(),
                record.name.clone(),
                record.public_ips.clone(),
                None,
            )
            .await;
        let (sandbox, disk) = match provisioned {
            Ok(provisioned) => provisioned,
            Err(err) => {
                self.hand_back(store, source, &node_id, manifest, generation)
                    .await;
                return Err(err);
            }
        };
        sandbox
            .generation
            .store(generation, std::sync::atomic::Ordering::Relaxed);
        *sandbox.durable.stored.lock().unwrap() =
            crate::durable::load_local(&sandbox.workdir).await;
        {
            let mut base = sandbox.base_record.lock().unwrap();
            base.created_at_unix_ms = record.created_at_unix_ms;
            base.env = record.env.clone();
            base.kit = record.kit.clone();
            base.kit_credentials = record.kit_credentials.clone();
            base.kit_selection = record.kit_selection.clone();
            base.access_revoked_at_ms = record.access_revoked_at_ms;
            base.chosen_kernel = record.chosen_kernel.clone();
            base.node_labels = record.node_labels.clone();
        }
        *sandbox.usage.lock().unwrap() = Usage {
            cpu_usec: record.cpu_usage_usec.max(manifest.cpu_usage_usec),
            rx_bytes: record.rx_bytes.max(manifest.rx_bytes),
            tx_bytes: record.tx_bytes.max(manifest.tx_bytes),
            throttled: throttled_of(&record),
            ..Default::default()
        };
        Ok((sandbox, from, disk))
    }

    /// Takes over a sandbox from a disk checkpoint by booting on it: what
    /// its guest had in memory is gone, and its disk is as the checkpoint
    /// left it.
    /// `discarded` is why a memory checkpoint's memory was dropped for it.
    #[allow(clippy::too_many_arguments)]
    async fn adopt_booting(
        &self,
        store: &crate::objstore::ObjectStore,
        source: &crate::objstore::ObjectStore,
        held: &crate::durable::Held,
        record: common::Sandbox,
        node_id: String,
        generation: u64,
        discarded: Option<&str>,
    ) -> Result<common::Sandbox, Status> {
        let manifest = &held.manifest;
        let id = record.id.clone();
        let from = manifest.node_id.clone();
        let mut claimed = manifest.clone();
        claimed.state = crate::durable::STATE_RUNNING.to_string();
        claimed.node_id = node_id.clone();
        claimed.placement = generation;
        crate::durable::claim(store, source, held, &claimed).await?;
        let sandbox = match self
            .provision_from_checkpoint(source, &claimed, record, node_id.clone())
            .await
        {
            Ok(sandbox) => sandbox,
            Err(err) => {
                self.hand_back(store, source, &node_id, manifest, generation)
                    .await;
                return Err(err);
            }
        };
        sandbox
            .generation
            .store(generation, std::sync::atomic::Ordering::Relaxed);
        if let Err(err) = self.start(&id, BootKernel::Kept).await {
            self.sandboxes.lock().await.remove(&id);
            if let Err(err) = self.tear_down(sandbox).await {
                tracing::warn!(sandbox = id, %err, "could not release a failed adopt");
            }
            self.hand_back(store, source, &node_id, manifest, generation)
                .await;
            return Err(err);
        }
        if let Some(reason) = discarded {
            self.note_memory_discarded(&sandbox, reason);
            self.persist(&sandbox).await;
        }
        tracing::info!(
            sandbox = id,
            from,
            checkpoint_at_ms = manifest.checkpoint_at_ms,
            "sandbox booted on its checkpointed disk"
        );
        Ok(sandbox.record())
    }

    /// Builds a stopped sandbox on a checkpoint's disk, in the map and ready
    /// for [`Self::start`].
    async fn provision_from_checkpoint(
        &self,
        store: &crate::objstore::ObjectStore,
        manifest: &crate::durable::Manifest,
        record: common::Sandbox,
        node_id: String,
    ) -> Result<Arc<RunningSandbox>, Status> {
        let id = record.id.clone();
        let hypervisor = manifest.hypervisor()?;
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let mut policy = record.policy.clone().unwrap_or_default();
        let resources = manifest.resources(policy.resources.take().unwrap_or_default());
        policy.resources = Some(resources.clone());
        let _disk = self
            .admit_disk(
                &node_id,
                "recover a sandbox",
                u64::from(resources.disk_mib) * burrow_common::disk::MIB,
            )
            .await?;
        let _cpu = self.admit_new_cpu(&resources).await?;
        crate::volume::validate_mounts(&policy.volumes)?;
        self.storage.require_volumes(&policy.volumes)?;
        let guest_os = burrow_vmm::Guest::from_record(
            &record.guest_os,
            &record.template_kind,
            &record.template_boot,
        )
        .unwrap_or_default();
        let mut guard = Provisioning::new(self, &id, &workdir);
        let sources = match self.storage.volume_sources(&mut policy.volumes, true).await {
            Ok(sources) => sources,
            Err(err) => return Err(guard.fail(err).await),
        };
        let lease = match self.net.allocate_lease(&id).await {
            Ok(lease) => lease,
            Err(err) => return Err(guard.fail(err).await),
        };
        let stage = async {
            let _ = tokio::fs::remove_dir_all(&workdir).await;
            tokio::fs::create_dir_all(&workdir)
                .await
                .map_err(|err| Status::internal(format!("creating the workdir: {err}")))?;
            let local =
                crate::durable::stage_disk(store, &self.storage.snapshots, manifest, &workdir)
                    .await?;
            let is_tpm = crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await?;
            for ((index, mount), source) in
                crate::volume::block_mounts(&policy.volumes).zip(&sources)
            {
                tokio::fs::hard_link(source, workdir.join(volume_image(index)))
                    .await
                    .map_err(|err| {
                        Status::internal(format!("attaching volume {}: {err}", mount.volume))
                    })?;
            }
            Ok::<_, Status>((local, is_tpm))
        };
        let capabilities = hypervisor.capabilities();
        let tapped = async {
            match capabilities.is_tap_networked {
                true => {
                    self.net
                        .create_tap(
                            &lease,
                            hypervisor,
                            self.config.jail_owner(hypervisor, lease.index),
                        )
                        .await
                }
                false => Ok(String::new()),
            }
        };
        let (staged, tap) = tokio::join!(stage, tapped);
        guard.tap = tap.as_ref().ok().filter(|name| !name.is_empty()).cloned();
        let (local, is_tpm) = match staged {
            Ok(staged) => staged,
            Err(err) => return Err(guard.fail(err).await),
        };
        let tap_name = match tap {
            Ok(name) => name,
            Err(err) => {
                return Err(guard
                    .fail(Status::internal(format!("tap setup: {err}")))
                    .await);
            }
        };
        let spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id: &id,
                workdir: &workdir,
                hypervisor,
                guest_os,
                root: manifest.image.root(),
                lease: &lease,
                tap: &tap_name,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: &policy.volumes,
                systemd: manifest.is_systemd.then_some(&manifest.image.systemd_boot),
                is_console_verbose: policy.is_console_verbose,
                is_tpm,
                display: crate::oci::Display::of(&manifest.image, record.display.as_ref()),
                bandwidth: crate::bandwidth::of(Some(&policy)),
                disk_io: crate::diskio::of(Some(&policy)),
            },
        );
        let record = common::Sandbox {
            id: id.clone(),
            node_id,
            template: manifest.template.clone(),
            build_digest: manifest.build_digest.clone(),
            state: common::SandboxState::Stopped as i32,
            policy: Some(policy),
            guest_ip: lease.guest_ip.to_string(),
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            template_kind: guest_os.kind().as_str().to_string(),
            template_boot: guest_os.boot().as_str().to_string(),
            state_reason: String::new(),
            kernel: match crate::kernels::in_dir(&workdir, &manifest.kernel).await {
                Ok(kernel) => kernel,
                Err(err) => return Err(guard.fail(err).await),
            },
            is_tpm,
            ..record
        };
        guard.keep();
        let sandbox = Arc::new(RunningSandbox {
            id: id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(record.clone()),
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
            memory_chain: Mutex::new(Vec::new()),
            usage: std::sync::Mutex::new(Usage {
                cpu_usec: record.cpu_usage_usec.max(manifest.cpu_usage_usec),
                rx_bytes: record.rx_bytes.max(manifest.rx_bytes),
                tx_bytes: record.tx_bytes.max(manifest.tx_bytes),
                throttled: throttled_of(&record),
                ..Default::default()
            }),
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
        *sandbox.durable.stored.lock().unwrap() = Some(local);
        if let Err(err) = self.register(&sandbox).await {
            let _ = self.tear_down(Arc::clone(&sandbox)).await;
            return Err(err);
        }
        self.persist(&sandbox).await;
        Ok(sandbox)
    }

    /// Puts back the manifest a failed adopt claimed over at `generation`,
    /// provided the store still names this node: the guest never ran, or was
    /// stopped, so the state is exactly as it was read.
    async fn hand_back(
        &self,
        store: &crate::objstore::ObjectStore,
        source: &crate::objstore::ObjectStore,
        node_id: &str,
        manifest: &crate::durable::Manifest,
        generation: u64,
    ) {
        if let Err(err) =
            crate::durable::release_claim(store, source, node_id, manifest, generation).await
        {
            tracing::error!(
                sandbox = manifest.id,
                %err,
                "adopt failed and the store still says the sandbox runs here; it cannot be \
                 adopted again until that is corrected"
            );
        }
    }

    /// Collects stored state nothing references, every few hours, with
    /// jitter so a fleet started together does not list the bucket together.
    /// A failed pass is retried, and warned about, every hour until one
    /// succeeds.
    pub async fn collect_stored_garbage(&self) {
        let Some(store) = self.config.object_store.clone() else {
            return;
        };
        let mut is_stalled = false;
        loop {
            let jitter = std::time::Duration::from_secs(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::from(d.subsec_nanos()) % 3600),
            );
            let interval = match is_stalled {
                true => std::time::Duration::from_secs(3600),
                false => std::time::Duration::from_secs(6 * 3600),
            };
            tokio::time::sleep(interval + jitter).await;
            is_stalled = !self.collect_stored_garbage_once(&store).await;
        }
    }

    /// One collection pass, recorded for the metrics and the heartbeat. Says
    /// whether it finished.
    pub(super) async fn collect_stored_garbage_once(
        &self,
        store: &crate::objstore::ObjectStore,
    ) -> bool {
        let collector = &self.metrics.collector;
        match crate::durable::collect_garbage(store, &self.storage.snapshots).await {
            Ok(()) => {
                if collector.error().is_some() {
                    tracing::info!("the object-store collector finished a pass again");
                }
                collector.succeeded(burrow_common::unix_now());
                true
            }
            Err(err) => {
                let failures = collector.failed(err.message().to_string());
                tracing::warn!(
                    %err,
                    failures,
                    succeeded_at = collector.succeeded_at(),
                    "the object-store collector could not finish a pass; nothing unreferenced \
                     is deleted until one does"
                );
                false
            }
        }
    }
}

/// When a sandbox was last checkpointed, and what it had done by then.
struct CheckpointClock {
    at: std::time::Instant,
    cpu_usec: u64,
    activity: i64,
}

/// How many sandboxes a node checkpoints at once.
const CHECKPOINTS_AT_ONCE: usize = 2;

/// Checkpointing running sandboxes into the object store.
impl SandboxManager {
    /// Refuses checkpoints on a node with nowhere to keep them.
    #[allow(clippy::result_large_err)]
    pub fn require_checkpoint_store(&self) -> Result<(), Status> {
        match self.config.object_store {
            Some(_) => Ok(()),
            None => Err(Status::failed_precondition(
                "checkpoints need an object store; this node has no --object-store",
            )),
        }
    }

    /// Refuses a policy asking for checkpoints on a node that cannot keep them.
    #[allow(clippy::result_large_err)]
    pub fn require_checkpointable(&self, policy: &common::Policy) -> Result<(), Status> {
        match policy.lifetime.is_some_and(|l| l.checkpoint_secs > 0) {
            true => self.require_checkpoint_store(),
            false => Ok(()),
        }
    }

    /// Checkpoints every running sandbox whose policy asks for it, once its
    /// interval, raised to the node's floor, has passed since the last.
    pub async fn checkpoint_running(&self) {
        if self.config.object_store.is_none() {
            return;
        }
        let floor = self.config.checkpoint_min_secs.max(1);
        let limit = Arc::new(tokio::sync::Semaphore::new(CHECKPOINTS_AT_ONCE));
        let clocks: Arc<std::sync::Mutex<HashMap<String, CheckpointClock>>> = Arc::default();
        let busy: Arc<std::sync::Mutex<std::collections::HashSet<String>>> = Arc::default();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let running: Vec<Arc<RunningSandbox>> = self
                .sandboxes
                .lock()
                .await
                .values()
                .filter(|sandbox| {
                    sandbox.is_running()
                        && sandbox.lifetime().checkpoint_secs > 0
                        && self.require_settled(sandbox.id()).is_ok()
                })
                .cloned()
                .collect();
            {
                let ids: std::collections::HashSet<&str> =
                    running.iter().map(|sandbox| sandbox.id()).collect();
                clocks
                    .lock()
                    .unwrap()
                    .retain(|id, _| ids.contains(id.as_str()));
            }
            for sandbox in running {
                let every =
                    std::time::Duration::from_secs(sandbox.lifetime().checkpoint_secs.max(floor));
                let id = sandbox.id().to_string();
                let is_due = clocks
                    .lock()
                    .unwrap()
                    .get(&id)
                    .is_none_or(|clock| clock.at.elapsed() >= every);
                if !is_due || !busy.lock().unwrap().insert(id.clone()) {
                    continue;
                }
                let (manager, limit, clocks, busy) = (
                    self.clone(),
                    Arc::clone(&limit),
                    Arc::clone(&clocks),
                    Arc::clone(&busy),
                );
                tokio::spawn(async move {
                    let _slot = limit.acquire().await;
                    let since = clocks.lock().unwrap().remove(&id);
                    let clock = CheckpointClock {
                        at: std::time::Instant::now(),
                        cpu_usec: sandbox.record().cpu_usage_usec,
                        activity: sandbox
                            .last_activity
                            .load(std::sync::atomic::Ordering::Relaxed),
                    };
                    if let Err(err) = manager.checkpoint_sandbox(&sandbox, since.as_ref()).await {
                        tracing::warn!(sandbox = id, err = err.message(), "checkpoint failed");
                    }
                    clocks.lock().unwrap().insert(id.clone(), clock);
                    busy.lock().unwrap().remove(&id);
                });
            }
        }
    }

    /// Whether a sandbox's disks are as its last checkpoint left them and,
    /// for a memory checkpoint, its guest has been idle since: nobody called
    /// into it and it spent under 1% of a CPU.
    async fn is_unchanged_since(
        &self,
        sandbox: &RunningSandbox,
        since: Option<&CheckpointClock>,
        is_memory: bool,
    ) -> bool {
        let Some(stored) = sandbox.durable.stored.lock().unwrap().clone() else {
            return false;
        };
        let kind = match is_memory {
            true => crate::durable::CHECKPOINT_MEMORY,
            false => crate::durable::CHECKPOINT_DISK,
        };
        if !stored.is_published || stored.manifest.checkpoint != kind {
            return false;
        }
        if crate::durable::Stamp::of(&sandbox.disk_path()).ok() != Some(stored.disk) {
            // A freeze and thaw rewrite the superblock alone, which the clone
            // the last disk checkpoint kept tells apart from a guest's writes.
            let (disk, base) = (
                sandbox.disk_path(),
                sandbox.workdir.join(crate::durable::CHECKPOINT_BASE),
            );
            let is_changed = is_memory
                || tokio::task::spawn_blocking(move || {
                    crate::rootdisk::changed_since(&disk, &base).unwrap_or(true)
                })
                .await
                .unwrap_or(true);
            if is_changed {
                return false;
            }
        }
        if !crate::datadisk::is_current(&sandbox.workdir, &stored.data) {
            return false;
        }
        for (name, _) in self.storage.written_volumes(sandbox) {
            if self.storage.volumes.is_changed(&name).await {
                return false;
            }
        }
        if !is_memory {
            return true;
        }
        let Some(since) = since else {
            return false;
        };
        let spent = sandbox
            .record()
            .cpu_usage_usec
            .saturating_sub(since.cpu_usec);
        sandbox
            .last_activity
            .load(std::sync::atomic::Ordering::Relaxed)
            <= since.activity
            && u128::from(spent) * 100 < since.at.elapsed().as_micros()
    }

    /// Takes one checkpoint of a running sandbox, skipping it when nothing
    /// changed since the last.
    async fn checkpoint_sandbox(
        &self,
        sandbox: &Arc<RunningSandbox>,
        since: Option<&CheckpointClock>,
    ) -> Result<(), Status> {
        let Some(store) = self.config.object_store.clone() else {
            return Ok(());
        };
        let store = store.sealed(self.secrets.keys().sandbox_key(sandbox.id()).await?);
        self.require_vmm(sandbox).await?;
        let is_memory = sandbox.lifetime().is_memory_checkpointed
            && sandbox.layout().memory.is_some()
            && !sandbox.guest_os().profile().is_disk_only_snapshot;
        if self.is_unchanged_since(sandbox, since, is_memory).await {
            tracing::debug!(
                sandbox = sandbox.id(),
                "nothing changed; checkpoint skipped"
            );
            return Ok(());
        }
        let previous = sandbox.durable.stored.lock().unwrap().clone();
        let Some(mut draft) = self
            .storage
            .draft_manifest(sandbox, previous.as_ref())
            .await?
        else {
            return Ok(());
        };
        draft.checkpoint_at_ms = burrow_common::unix_now_ms();
        let token = sandbox.durable.cancel.lock().unwrap().clone();
        // Taken before the guest is touched, so the freeze or pause never
        // waits on an upload still running.
        let mut volumes = Vec::new();
        for (name, path) in self.storage.written_volumes(sandbox) {
            let guard = self.storage.volumes.lock_upload(&name).await;
            volumes.push((name, path, guard));
        }
        let capture = sandbox.workdir.join(".checkpoint.ext4");
        let started = std::time::Instant::now();
        // Read before each clone, with the disks still: a later read that
        // matches means nothing was written since the clone either. The
        // root disk's first, then the data disks', then the volumes'.
        let data_disks = crate::datadisk::disks_in(&sandbox.workdir);
        let stamps = || {
            std::iter::once(sandbox.disk_path())
                .chain(
                    (0..data_disks).map(|index| sandbox.workdir.join(crate::datadisk::disk(index))),
                )
                .chain(
                    volumes
                        .iter()
                        .map(|(name, _, _)| self.storage.volumes.image(name)),
                )
                .map(|path| crate::durable::Stamp::of(&path))
                .collect::<std::io::Result<Vec<_>>>()
        };
        let volume_captures: Vec<(PathBuf, PathBuf)> = volumes
            .iter()
            .map(|(name, _, _)| {
                (
                    self.storage.volumes.image(name),
                    sandbox.workdir.join(format!(".checkpoint-{name}.img")),
                )
            })
            .collect();
        let (paused_for, is_frozen, stamps) = match is_memory {
            true => {
                let stamps = stamps()
                    .map_err(|err| Status::internal(format!("reading the disks: {err}")))?;
                let paused_for = self
                    .write_state(sandbox, Some(&capture), &volume_captures, true)
                    .await?;
                sandbox.compact_past(MAX_MEMORY_CHAIN).await;
                (paused_for, false, stamps)
            }
            false => {
                let mut paths: Vec<String> =
                    volumes.iter().map(|(_, path, _)| path.clone()).collect();
                paths.insert(0, "/".to_string());
                let disk = sandbox.disk_path();
                let (captured, frozen_for, is_frozen) = with_frozen(sandbox, paths, async {
                    let stamps = stamps()?;
                    crate::rootdisk::clone(&disk, &capture).await?;
                    crate::datadisk::capture(&sandbox.workdir, &capture).await?;
                    for (image, dest) in &volume_captures {
                        crate::rootdisk::clone(image, dest).await?;
                    }
                    Ok::<_, std::io::Error>(stamps)
                })
                .await;
                let stamps = captured
                    .map_err(|err| Status::internal(format!("capturing the disks: {err}")))?;
                (frozen_for, is_frozen, stamps)
            }
        };
        let mut stamps = stamps.into_iter();
        let stamp = stamps.next().unwrap_or_default();
        let data_stamps: Vec<crate::durable::Stamp> = stamps.by_ref().take(data_disks).collect();
        tracing::info!(
            sandbox = sandbox.id(),
            kind = if is_memory { "memory" } else { "disk" },
            paused_ms = paused_for.as_millis() as u64,
            is_frozen,
            "checkpoint captured"
        );

        let _uploading = sandbox.durable.upload.lock().await;
        let uploaded = tokio::select! {
            () = token.cancelled() => Err(Status::aborted("the sandbox suspended or stopped")),
            uploaded = async {
                for (((name, _, _), (_, dest)), stamp) in
                    volumes.iter().zip(&volume_captures).zip(stamps)
                {
                    self.storage.volumes.upload_capture(name, dest, stamp).await?;
                    if let Some(generation) = self.storage.volumes.generation(name).await {
                        draft.volumes.insert(name.clone(), generation);
                    }
                }
                let blobs = crate::blobs::BlobStore::new(&self.config.data_dir);
                match is_memory {
                    true => {
                        // Inside the working directory, which the VMM owns,
                        // so held open and reached through its descriptor.
                        let held = burrow_vmm::beneath::Dir::open(&sandbox.workdir)
                            .and_then(|workdir| {
                                workdir.remove_dir_all(".checkpoint")?;
                                workdir.create_dir(".checkpoint", 0o700)?;
                                workdir.dir(".checkpoint")
                            })
                            .map_err(|err| Status::internal(format!("staging: {err}")))?;
                        let staged = held.through();
                        draft.checkpoint = crate::durable::CHECKPOINT_MEMORY.to_string();
                        let chain = sandbox.stage_fork(&staged, None, Some(&capture)).await?;
                        let packed = staged.join(crate::tpm::FILE);
                        draft.tpm_digest = self.storage.store_tpm(&store, sandbox, Some(&packed))
                            .await?;
                        let mut uploaded = crate::durable::upload(
                            &store,
                            &blobs,
                            &staged,
                            sandbox.logs.dir(),
                            &chain,
                            draft,
                            previous.as_ref(),
                        )
                        .await;
                        if let Ok(local) = &mut uploaded {
                            local.disk = stamp;
                        }
                        drop(held);
                        let _ = burrow_vmm::beneath::Dir::open(&sandbox.workdir)
                            .and_then(|workdir| workdir.remove_dir_all(".checkpoint"));
                        uploaded
                    }
                    false => {
                        let image = self.storage.disk_image_of(sandbox).await;
                        draft.tpm_digest = self.storage.store_tpm(&store, sandbox, None).await?;
                        crate::durable::upload_disk_checkpoint(
                            &store,
                            &blobs,
                            &sandbox.workdir,
                            &capture,
                            image.as_deref(),
                            stamp,
                            draft,
                            previous.as_ref(),
                        )
                        .await
                    }
                }
            } => uploaded,
        };
        drop(volumes);
        for (_, dest) in &volume_captures {
            let _ = tokio::fs::remove_file(dest).await;
        }
        sandbox.discard_capture(&capture).await;
        let mut local = uploaded?;
        // The data disks as they were when captured, as the root disk's
        // stamp is, so the next checkpoint sees whether they changed since.
        for (stored, stamp) in local.data.iter_mut().zip(data_stamps) {
            stored.stamp = stamp;
        }
        // Kept in the working directory as a suspend's record is, so a
        // restarted node knows what the store holds.
        crate::durable::save_local(&sandbox.workdir, &local).await?;
        *sandbox.durable.stored.lock().unwrap() = Some(local);
        self.announce_now();
        tracing::info!(
            sandbox = sandbox.id(),
            took_ms = started.elapsed().as_millis() as u64,
            "checkpoint is in the object store"
        );
        Ok(())
    }
}
