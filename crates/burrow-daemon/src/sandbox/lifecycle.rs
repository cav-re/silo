//! Pausing, resuming, stopping, starting and deleting a sandbox, and
//! suspending every sandbox when the node shuts down.

use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::sync::Arc;

use tonic::Status;

use burrow_proto::common::v1 as common;
use burrow_vmm::HypervisorExt;

use crate::guestconn;
use crate::opreport::{OpTrace, Operation};

use super::{
    BootKernel, DETAIL_UNLISTED, Destroy, ENDED_SUSPENDED, EVENT_DELETED, KernelTake,
    REASON_MEMORY_DISCARDED, RunningSandbox, STARTED_BOOT, STARTED_RESUME, SandboxManager,
    TEMPLATE_KERNEL, flush_guest, guest_cpu, pin_boot_memory, pin_boot_vcpus, storage,
    take_pending, volume_image,
};

/// Makes `source`, of `digest`, the kernel in `workdir`, unless it already
/// is. Hard-linked when `is_linked` and the two share a filesystem, else
/// copied.
async fn replace_kernel(
    workdir: &Path,
    source: &Path,
    digest: &str,
    is_linked: bool,
) -> std::io::Result<()> {
    let current = workdir.join(TEMPLATE_KERNEL);
    if crate::kernels::digest_unfollowed(&current)
        .await?
        .as_deref()
        == Some(digest)
    {
        return Ok(());
    }
    let next = workdir.join("vmlinux.next");
    let _ = tokio::fs::remove_file(&next).await;
    if !is_linked || tokio::fs::hard_link(source, &next).await.is_err() {
        let mut to = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&next)
            .await?;
        let mut from = tokio::fs::File::open(source).await?;
        tokio::io::copy(&mut from, &mut to).await?;
    }
    tokio::fs::rename(&next, &current).await
}

/// Freezes a guest's root filesystem through its agent and leaves it frozen,
/// for a VM about to be killed. False where it could not be.
async fn freeze_root(sandbox: &RunningSandbox) -> bool {
    use burrow_proto::guest::v1::{RootDiskRequest, root_disk_request::Op};
    if !sandbox.guest_os().profile().is_root_freezable {
        return false;
    }
    let Ok(mut agent) = sandbox.agent().await else {
        return false;
    };
    let request = RootDiskRequest {
        op: Op::Freeze as i32,
        paths: vec!["/".to_string()],
        ..Default::default()
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(10), agent.root_disk(request)).await,
        Ok(Ok(_))
    )
}

const ENDED_DELETED: common::SessionEnd = common::SessionEnd::Deleted;

const ENDED_STOPPED: common::SessionEnd = common::SessionEnd::Stopped;

const REASON_MEMORY_UNRESTORABLE: &str = "its memory was saved by a VMM build this node cannot \
                                          restore, so it was discarded and it booted on its disk; \
                                          what it had not written to its disk is lost";

impl SandboxManager {
    /// Snapshots every running sandbox so a restart can resume them.
    ///
    /// Called on shutdown. Without it, stopping the daemon destroys every
    /// sandbox on the node; with it, a restart is a suspend and a resume.
    pub async fn suspend_all(&self) {
        for standby in self.standbys.drain() {
            self.discard_standby(standby).await;
        }
        let sandboxes: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        let mut suspended = 0;
        for sandbox in sandboxes {
            if !sandbox.is_running() {
                continue;
            }
            match sandbox
                .suspend(self.config.version(sandbox.hypervisor))
                .await
            {
                // Persisted before the event is sent: a stop that runs out of
                // time waiting on the control plane must not leave the store
                // saying `Running` over a snapshot that is on disk.
                Ok(()) => {
                    self.storage.volumes.release_all(sandbox.id());
                    self.sample_last(&sandbox).await;
                    self.persist(&sandbox).await;
                    self.close_session(&sandbox, ENDED_SUSPENDED).await;
                    suspended += 1;
                }
                Err(err) => {
                    tracing::error!(sandbox = sandbox.id(), %err, "could not suspend for shutdown")
                }
            }
        }
        tracing::info!(suspended, "suspended sandboxes for shutdown");
    }

    /// Saves a sandbox's memory and disks and ends its VM.
    pub async fn suspend(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        self.require_vmm(&sandbox).await?;
        sandbox
            .suspend(self.config.version(sandbox.hypervisor))
            .await?;
        self.resync_public(&sandbox).await;
        self.net.usernets.detach(id, false);
        // The VM is stopped, so nothing is touching the volumes; a suspended
        // sandbox holding them would make a volume unusable until deleted.
        self.storage.volumes.release_all(id);
        self.sample_last(&sandbox).await;
        self.persist(&sandbox).await;
        self.close_session(&sandbox, ENDED_SUSPENDED).await;
        self.storage.spawn_upload(&sandbox);
        tracing::info!(sandbox = id, "sandbox suspended");
        Ok(sandbox.record())
    }

    /// Restores a suspended sandbox from its snapshot, or boots it on its
    /// disk when its memory was saved by a VMM build this node cannot
    /// restore.
    pub async fn resume(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        if sandbox.is_suspended() && !sandbox.durable.is_fenced() {
            let written = sandbox
                .base_record
                .lock()
                .unwrap()
                .hypervisor_version
                .clone();
            if let Err(err) = self.require_restorable(
                &format!("sandbox {id}'s memory"),
                sandbox.hypervisor,
                &written,
            ) {
                return self.boot_unrestorable(&sandbox, err).await;
            }
        }
        self.resume_now(id).await
    }

    /// Discards a suspended sandbox's memory that `why` says cannot be
    /// restored here and boots it on the disk it was suspended with.
    async fn boot_unrestorable(
        &self,
        sandbox: &Arc<RunningSandbox>,
        why: Status,
    ) -> Result<common::Sandbox, Status> {
        let id = sandbox.id();
        tracing::warn!(
            sandbox = id,
            reason = why.message(),
            "booting a suspended sandbox on its disk; its memory cannot be restored here"
        );
        {
            let _eviction = sandbox.durable.eviction.lock().await;
            if sandbox.durable.is_evicted() {
                self.restore_disk_locked(sandbox).await?;
            }
            sandbox.discard_memory().await;
            sandbox.base_record.lock().unwrap().state_reason =
                format!("{REASON_MEMORY_UNRESTORABLE}: {}", why.message());
            self.note_memory_discarded(sandbox, why.message());
            self.resync_public(sandbox).await;
            self.storage.forget_stored(sandbox).await;
            self.storage.volumes.release_all(id);
            self.persist(sandbox).await;
        }
        self.start_now(id, BootKernel::Default).await
    }

    pub(super) async fn resume_now(&self, id: &str) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        let trace = self.trace(Operation::Resume, &sandbox);
        let resumed = self.resume_traced(Arc::clone(&sandbox), &trace).await;
        self.finish_trace(
            &sandbox,
            &trace,
            resumed.as_ref().err().map(Status::message),
        );
        resumed
    }

    async fn resume_traced(
        &self,
        sandbox: Arc<RunningSandbox>,
        trace: &OpTrace,
    ) -> Result<common::Sandbox, Status> {
        let id = sandbox.id();
        if sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
            == common::SandboxState::Stopped as i32
        {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is stopped, with no memory image to resume; start it on its disk \
                 instead (`burrow start {id}`, StartSandbox)"
            )));
        }
        self.require_vmm(&sandbox).await?;
        self.fence_if_lapsed().await;
        drop(sandbox.clear_stale_vmm(std::time::Duration::ZERO).await?);
        if sandbox.durable.is_fenced() {
            return Err(Status::unavailable(format!(
                "sandbox {id} is waiting for the orchestrator to confirm this node still holds \
                 it; try again shortly"
            )));
        }
        let _eviction = sandbox.durable.eviction.lock().await;
        let was_evicted = sandbox.durable.is_evicted();
        if sandbox.is_suspended() {
            let written = sandbox
                .base_record
                .lock()
                .unwrap()
                .hypervisor_version
                .clone();
            self.require_restorable(
                &format!("sandbox {id}'s memory"),
                sandbox.hypervisor,
                &written,
            )?;
        }
        let saved = sandbox.base_record.lock().unwrap().kernel.clone();
        if !was_evicted {
            crate::kernels::require_saved(&sandbox.workdir, saved.as_ref()).await?;
        }
        // Its disk is already counted; what is checked is that the node is not
        // already past its reserve, where a running guest's writes may fail.
        if !sandbox.is_running() {
            self.admit_disk(&sandbox.record().node_id, "resume a sandbox", 0)
                .await?;
        }
        // A suspended sandbox was not charged while it slept when
        // --cpu-suspend-release is on. Take its charge back before the guest
        // starts; the guard is held until the state becomes Running, and
        // dropped on any failure while it is still Suspended.
        let _cpu = if self.config.cpu_suspend_release && !sandbox.is_running() {
            Some(self.hold_cpu(sandbox.cpu_charge_millis()).await?)
        } else {
            None
        };
        let record = sandbox.record();
        let guest_os = burrow_vmm::Guest::from_record(
            &record.guest_os,
            &record.template_kind,
            &record.template_boot,
        )
        .unwrap_or_default();
        let _slot = self.hold_slot(id, &sandbox.hypervisor.to_string()).await?;
        trace.mark("admission");
        // Sent again, so a guest given another root before this node's
        // changed has the one its leaves now chain to. A guest that already
        // holds it has nothing to do.
        let policy = record.policy.clone().unwrap_or_default();
        let mut request = guestconn::handshake_request(true);
        request.hostname = guestconn::hostname(id);
        request.sandbox_id = id.to_string();
        request.network = self
            .net
            .guest_network(
                &sandbox.lease,
                &record.public_ips,
                sandbox.hypervisor.capabilities().is_tap_networked,
                false,
            )
            .map(|network| burrow_proto::guest::v1::NetworkConfig {
                is_address_kept: true,
                ..network
            });
        self.readdress_resume(&sandbox, &record, &mut request);
        request.inspection_ca_pem = self.inspection_ca_for(&policy);
        let environment = self.environment_of(&sandbox).await;
        request.extra_trust_bundles = self.trust_bundles_in(&environment, &policy);
        let request = guestconn::desktop(request, &environment);
        let inspection_root = self.inspection_root_of(&request);
        // Suspending gave the volumes back, so another sandbox may hold them
        // now. Taken before the VM starts, so a sandbox that cannot have them
        // stays suspended rather than resuming without its data.
        let volumes = record.policy.unwrap_or_default().volumes;
        self.claim_volumes(id, &volumes, guest_os).await?;
        if !was_evicted {
            self.storage.regrant_volumes(&sandbox, &volumes).await?;
        }
        let uploading = sandbox.durable.stop_uploading().await;
        if was_evicted {
            let staged = match self.storage.rehydrate(&sandbox).await {
                Ok(staged) => staged,
                Err(err) => {
                    if let Err(revert) = self.storage.remark_evicted(&sandbox).await {
                        tracing::warn!(
                            sandbox = id,
                            err = revert.message(),
                            "could not keep the state marked evicted after a failed restore"
                        );
                    }
                    self.storage.volumes.release_all(id);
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
                crate::kernels::require_saved(&sandbox.workdir, saved.as_ref()).await?;
                Ok::<_, Status>(())
            }
            .await;
            if let Err(err) = prepared {
                if let Err(revert) = self.storage.abandon_rehydrated(&sandbox, staged).await {
                    tracing::warn!(
                        sandbox = id,
                        err = revert.message(),
                        "could not keep the state marked evicted after a failed restore"
                    );
                }
                self.storage.volumes.release_all(id);
                return Err(err);
            }
            if let Err(err) = self.storage.commit_rehydrated(&sandbox, staged).await {
                if let Err(revert) = self.storage.remark_evicted(&sandbox).await {
                    tracing::warn!(
                        sandbox = id,
                        err = revert.message(),
                        "could not keep the state marked evicted after a failed restore"
                    );
                }
                self.storage.volumes.release_all(id);
                return Err(err);
            }
        }
        if let Err(err) = self.storage.mark_running(&sandbox).await {
            self.storage.volumes.release_all(id);
            return Err(err);
        }
        sandbox.durable.invalidate();
        let from = self.boundary(&sandbox).await;
        {
            let mut spec = sandbox.spec.lock().unwrap();
            if let Err(err) = self.net.usernets.attach(id, &sandbox.lease, &mut spec) {
                drop(spec);
                self.storage.volumes.release_all(id);
                return Err(err);
            }
        }
        trace.mark("prepare");
        let resumed = sandbox
            .resume(
                request,
                self.config.agent_timeout(guest_os),
                self.config.upgrade_for(guest_os.os()),
                self.config.object_store.is_some(),
                trace,
            )
            .await;
        drop(uploading);
        if let Err(err) = resumed {
            self.storage.volumes.release_all(id);
            // Still suspended on files that did not change, so the stored
            // copy can be made current again.
            self.storage.spawn_upload(&sandbox);
            sandbox.base_record.lock().unwrap().state_reason =
                format!("its last resume failed: {}", err.message());
            self.persist(&sandbox).await;
            return Err(err);
        }
        if was_evicted && !sandbox.hypervisor.capabilities().is_lazy_memory_supported {
            // A restore that copied the memory file in leaves it unsealed
            // until the next suspend; seal it behind the restore as an adopt
            // does.
            let sealing = Arc::clone(&sandbox);
            tokio::spawn(async move { sealing.seal_plain_layers().await });
        }
        self.readdress_resumed(&sandbox).await;
        sandbox.base_record.lock().unwrap().inspection_root_digest = inspection_root;
        // A fresh stack knows nothing of the sandbox's published ports until
        // a sync hands them over again.
        if !sandbox.hypervisor.capabilities().is_tap_networked
            && let Err(err) = self.sync_firewall().await
        {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "republishing ports after resume"
            );
        }
        self.resync_public(&sandbox).await;
        self.open_session_behind(&sandbox, STARTED_RESUME, Some(from));
        self.persist(&sandbox).await;
        trace.mark("finish");
        Ok(sandbox.record())
    }

    /// Shuts a sandbox down, keeping its disks. Unlike a suspend, nothing of
    /// the guest's memory survives: a start boots the image's init again.
    ///
    /// A suspended sandbox is resumed first and shut down from there, since
    /// its snapshot can hold writes its guest had not yet put on the disk.
    /// One that cannot be resumed is stopped on what its disk holds, and the
    /// reason says its memory was discarded.
    pub async fn stop(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        self.halt(&sandbox, false).await
    }

    /// Stops a sandbox's VM with its disk as the guest last wrote it. One
    /// about to be replaced has its root filesystem frozen first, so a
    /// guest still writing leaves it whole rather than mid-write.
    pub(super) async fn halt(
        &self,
        sandbox: &Arc<RunningSandbox>,
        is_replaced: bool,
    ) -> Result<common::Sandbox, Status> {
        let id = sandbox.id();
        let was_suspended = sandbox.is_suspended();
        let discarded = match was_suspended {
            true => self.resume_now(id).await.err(),
            false => None,
        };
        // Hold eviction off from before deciding the disk is real until the
        // stopped sandbox's stored state is gone, so an eviction cannot turn
        // the disk into a sparse placeholder under the stop and purge.
        let _eviction = sandbox.durable.eviction.lock().await;
        if sandbox.durable.is_evicted() {
            // Its local disk is only a sparse placeholder after eviction.
            // Restore the real one before stopping discards the memory and
            // purges the stored copy.
            if let Err(disk) = self.restore_disk_locked(sandbox).await {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id} is suspended with its local snapshot evicted, and \
                     its disk could not be restored from the object store to stop \
                     it safely: {}",
                    disk.message()
                )));
            }
        }
        if let Some(err) = &discarded {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "could not resume a suspended sandbox to stop it cleanly; discarding its memory"
            );
        }
        // The VMM is killed, not powered off, so the guest's page cache
        // would otherwise die with it and the disk a boot comes back to
        // would miss what was last written.
        if !is_replaced || !freeze_root(sandbox).await {
            flush_guest(sandbox).await;
        }
        sandbox.shutdown().await?;
        if let Some(err) = discarded {
            sandbox.base_record.lock().unwrap().state_reason =
                format!("{REASON_MEMORY_DISCARDED}: {}", err.message());
        }
        self.resync_public(sandbox).await;
        // Its memory is gone, so what the store holds is a guest that no
        // longer exists.
        self.storage.forget_stored(sandbox).await;
        self.storage.volumes.release_all(id);
        self.sample_last(sandbox).await;
        self.persist(sandbox).await;
        self.close_session(sandbox, ENDED_STOPPED).await;
        tracing::info!(sandbox = id, "sandbox stopped");
        Ok(sandbox.record())
    }

    /// Shuts a macOS sandbox's guest down from inside, so its disk is as
    /// macOS left it, and returns the directory holding the stopped machine.
    #[cfg(target_os = "macos")]
    pub async fn shut_down_from_inside(
        &self,
        id: &str,
        timeout: std::time::Duration,
    ) -> Result<PathBuf, Status> {
        let sandbox = self.get(id).await?;
        let halt = burrow_proto::guest::v1::ExecStart {
            cmd: vec!["/sbin/shutdown".into(), "-h".into(), "now".into()],
            ..Default::default()
        };
        // The agent goes down with the guest, so the command may never report
        // back.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            guestconn::run_to_completion(&sandbox, halt),
        )
        .await;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let vm = sandbox.vm.lock().await;
                let not_macos = || {
                    Status::failed_precondition(format!(
                        "sandbox {id} is not a running macOS guest"
                    ))
                };
                let Some(vm) = vm.as_ref() else {
                    return Err(not_macos());
                };
                match vm.wait_stopped(std::time::Duration::ZERO).await {
                    Ok(()) => break,
                    Err(burrow_vmm::Error::Unsupported { .. }) => return Err(not_macos()),
                    Err(_) => {}
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(Status::deadline_exceeded(format!(
                    "the guest did not shut down within {timeout:?}"
                )));
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        Ok(sandbox.workdir.clone())
    }

    /// Boots a stopped sandbox on its existing disks, and on the kernel
    /// `kernel` names.
    pub async fn start(&self, id: &str, kernel: BootKernel) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        self.start_now(id, kernel).await
    }

    pub(super) async fn start_now(
        &self,
        id: &str,
        kernel: BootKernel,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        if sandbox.durable.is_fenced() {
            return Err(Status::unavailable(format!(
                "sandbox {id} is waiting for the orchestrator to confirm this node still holds \
                 it; try again shortly"
            )));
        }
        drop(sandbox.clear_stale_vmm(std::time::Duration::ZERO).await?);
        if sandbox.durable.is_evicted() {
            if sandbox.is_suspended() {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id} is suspended with its local snapshot evicted; resume it instead \
                     (`burrow resume {id}`)"
                )));
            }
            self.restore_evicted_disk(&sandbox).await?;
        }
        let record = sandbox.record();
        let is_held = record.state == common::SandboxState::Stopped as i32
            && self
                .kernels()
                .choose(
                    sandbox.hypervisor,
                    &record.chosen_kernel,
                    record.display.is_some(),
                )
                .is_ok();
        let take = kernel.take(&record.chosen_kernel, is_held);
        let named = match &take {
            KernelTake::Node(name) => Some(self.kernel_to_take(&sandbox, &record, name)?),
            _ => None,
        };
        if kernel == BootKernel::Build && !sandbox.build().is_empty() {
            self.ensure_build(sandbox.build()).await?;
        }
        // Refused for the reason a resume is: a node past its reserve.
        if !sandbox.is_running() {
            self.admit_disk(&record.node_id, "start a sandbox", 0)
                .await?;
        }
        // A stopped sandbox was not charged while it slept when
        // --cpu-suspend-release is on. Take its charge back before the guest
        // boots; the guard is held until the state becomes Running, and
        // dropped on any failure while it is still Stopped.
        let _cpu = if self.config.cpu_suspend_release && !sandbox.is_running() {
            Some(self.hold_cpu(sandbox.cpu_charge_millis()).await?)
        } else {
            None
        };
        let guest_os = burrow_vmm::Guest::from_record(
            &record.guest_os,
            &record.template_kind,
            &record.template_boot,
        )
        .unwrap_or_default();
        let _slot = self.hold_slot(id, &sandbox.hypervisor.to_string()).await?;
        match (&take, &named) {
            (KernelTake::Build, _) => self.take_template_kernel(&sandbox).await?,
            (_, Some(named)) => self.take_node_kernel(&sandbox, named).await?,
            _ => {}
        }
        sandbox.base_record.lock().unwrap().chosen_kernel =
            kernel.chosen_after(&record.chosen_kernel);
        let policy = record.policy.unwrap_or_default();
        self.claim_volumes(id, &policy.volumes, guest_os).await?;
        // A stop handed the volume images' ownership back with the claims, so
        // the jail has to be given them again before the VMM opens them.
        if let Some(owner) = self
            .config
            .jail_owner(sandbox.hypervisor, sandbox.lease.index)
        {
            let mut shared = crate::boot::shared();
            for (index, mount) in crate::volume::block_mounts(&policy.volumes) {
                if mount.is_read_only {
                    shared.insert(volume_image(index));
                }
            }
            self.storage.remember_volume_owners(&policy.volumes).await;
            if let Err(err) = storage::grant_to_jail(&sandbox.workdir, owner, &shared).await {
                self.storage.volumes.release_all(id);
                return Err(Status::internal(format!("preparing the jail: {err}")));
            }
        }
        let mut resources = policy.resources.clone().unwrap_or_default();
        let pending = sandbox.base_record.lock().unwrap().pending_resources.take();
        take_pending(&mut resources, pending);
        if let Err(err) = pin_boot_memory(&mut resources, sandbox.hypervisor, guest_os)
            .and_then(|()| pin_boot_vcpus(&mut resources, sandbox.hypervisor, guest_os))
        {
            self.storage.volumes.release_all(id);
            return Err(err);
        }
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .resources = Some(resources.clone());
        let environment = self.environment_of(&sandbox).await;
        // Hotplugged once the agent is up, as a create does.
        let is_hotplugged = self
            .config
            .capabilities(sandbox.hypervisor)
            .is_drive_hotplug_supported
            && !guest_os.os().is_machine();
        let (boot_volumes, hotplugged): (&[common::VolumeMount], &[common::VolumeMount]) =
            match is_hotplugged {
                true => (&[], &policy.volumes),
                false => (&policy.volumes, &[]),
            };
        let (guest_cpu, cpu_template) = match guest_cpu(&environment, sandbox.hypervisor) {
            Ok(chosen) => chosen,
            Err(err) => {
                self.storage.volumes.release_all(id);
                return Err(err);
            }
        };
        let mut spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id,
                workdir: &sandbox.workdir,
                hypervisor: sandbox.hypervisor,
                guest_os,
                root_partuuid: &environment.root_partuuid,
                lease: &sandbox.lease,
                tap: &sandbox.tap,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: boot_volumes,
                systemd: environment.booted_systemd(),
                is_console_verbose: policy.is_console_verbose,
                is_tpm: record.is_tpm,
                display: crate::oci::Display::of(&environment, record.display.as_ref()),
                bandwidth: crate::bandwidth::of(Some(&policy)),
                disk_io: crate::diskio::of(Some(&policy)),
            },
        );
        spec.cpu.template = cpu_template;
        sandbox.base_record.lock().unwrap().guest_cpu = guest_cpu;
        let from = self.boundary(&sandbox).await;
        if let Err(err) = self.net.usernets.attach(id, &sandbox.lease, &mut spec) {
            self.storage.volumes.release_all(id);
            return Err(err);
        }
        let request = guestconn::handshake_full(
            false,
            self.net.guest_network(
                &sandbox.lease,
                &sandbox.record().public_ips,
                sandbox.hypervisor.capabilities().is_tap_networked,
                guest_os.profile().is_network_in_handshake,
            ),
            self.inspection_ca_for(&policy),
            self.trust_bundles_in(&environment, &policy),
            crate::volume::agent_mounts(&policy.volumes, guest_os),
            id,
        );
        let request = guestconn::desktop(request, &environment);
        let trace = self.trace(Operation::Boot, &sandbox);
        let booted = match self.cold_boots.admit(id).await {
            Ok(cold_boot) => {
                trace.mark("cold boot queue");
                sandbox
                    .boot(
                        spec,
                        request,
                        self.config.agent_timeout(guest_os),
                        self.config.upgrade_for(guest_os.os()),
                        hotplugged,
                        cold_boot,
                        &trace,
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        self.finish_trace(&sandbox, &trace, booted.as_ref().err().map(Status::message));
        if let Err(err) = booted {
            self.storage.volumes.release_all(id);
            sandbox.base_record.lock().unwrap().state_reason =
                format!("its last boot failed: {}", err.message());
            self.persist(&sandbox).await;
            return Err(err);
        }
        if !sandbox.hypervisor.capabilities().is_tap_networked
            && let Err(err) = self.sync_firewall().await
        {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "republishing ports after boot"
            );
        }
        self.open_session(&sandbox, STARTED_BOOT, Some(from)).await;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Points a stopped sandbox at its build's kernel, or a firmware guest at
    /// the node's firmware.
    async fn take_template_kernel(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        if crate::boot::file(sandbox.guest_os()) == crate::boot::FIRMWARE {
            return crate::boot::take_firmware(
                &self.config.cloud_hypervisor.firmware,
                &sandbox.workdir,
            )
            .await
            .map_err(|err| Status::internal(format!("taking the node's firmware: {err}")));
        }
        let current = sandbox.workdir.join(TEMPLATE_KERNEL);
        if tokio::fs::symlink_metadata(&current).await.is_err() {
            return Ok(());
        }
        let template = sandbox.template_ref();
        // A build never changes, so a sandbox whose build is not here already
        // has the kernel it would take.
        let source = self
            .config
            .builds_dir()
            .join(sandbox.build())
            .join(TEMPLATE_KERNEL);
        if sandbox.build().is_empty() || !tokio::fs::try_exists(&source).await.unwrap_or(false) {
            return Ok(());
        }
        let inspected = crate::kernels::inspect(&source)
            .await
            .map_err(Status::failed_precondition)?;
        if let Some(why) = inspected.detected.unbootable_under(sandbox.hypervisor) {
            return Err(Status::failed_precondition(format!(
                "template {template}'s kernel cannot boot under {}: {why}; keep the kernel the \
                 sandbox last ran (--keep-kernel)",
                sandbox.hypervisor
            )));
        }
        replace_kernel(&sandbox.workdir, &source, &inspected.digest, true)
            .await
            .map_err(|err| Status::internal(format!("taking the template's kernel: {err}")))?;
        let name = self.image_environment(sandbox.build()).await.kernel;
        sandbox.base_record.lock().unwrap().kernel =
            crate::kernels::in_dir(&sandbox.workdir, &name).await?;
        Ok(())
    }

    /// This node's kernel `name` for `sandbox` to boot, refused unless the
    /// sandbox is shut down and the kernel boots under its hypervisor, with a
    /// display's drivers if it has a display.
    fn kernel_to_take(
        &self,
        sandbox: &RunningSandbox,
        record: &common::Sandbox,
        name: &str,
    ) -> Result<crate::kernels::Kernel, Status> {
        let id = sandbox.id();
        if record.state == common::SandboxState::Suspended as i32 {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is suspended, and its memory restores only onto the kernel that \
                 wrote it; stop it first, then start it on kernel {name}"
            )));
        }
        if record.state != common::SandboxState::Stopped as i32 {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is not stopped, and a running guest cannot change kernel; stop \
                 it first, then start it on kernel {name}"
            )));
        }
        if crate::boot::file(sandbox.guest_os()) != crate::boot::KERNEL {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} boots from firmware, not from a kernel"
            )));
        }
        self.kernels()
            .choose(sandbox.hypervisor, name, record.display.is_some())
            .cloned()
    }

    /// Points a stopped sandbox at one of this node's kernels, which becomes
    /// the kernel it last ran.
    async fn take_node_kernel(
        &self,
        sandbox: &RunningSandbox,
        kernel: &crate::kernels::Kernel,
    ) -> Result<(), Status> {
        replace_kernel(&sandbox.workdir, &kernel.path, &kernel.digest, false)
            .await
            .map_err(|err| Status::internal(format!("taking kernel {}: {err}", kernel.name)))?;
        sandbox.base_record.lock().unwrap().kernel =
            crate::kernels::in_dir(&sandbox.workdir, &kernel.name).await?;
        Ok(())
    }

    pub async fn delete(&self, id: &str) -> Result<(), Status> {
        self.destroy(id, Destroy::Deleted).await
    }

    /// Destroys a sandbox here: deleted, with its stored state, or a copy the
    /// store does not list here at the generation named, which is kept if
    /// this node holds the sandbox at another by now.
    pub(super) async fn destroy(&self, id: &str, how: Destroy) -> Result<(), Status> {
        self.require_settled(id)?;
        self.secrets.keys().forget(id);
        let (detail, unlisted) = match how {
            Destroy::Deleted => ("", None),
            Destroy::Unlisted(generation) => (DETAIL_UNLISTED, Some(generation)),
        };
        let held = {
            let mut held = self.held.lock().unwrap();
            match held.get(id) {
                Some(entry) if unlisted.is_none_or(|g| entry.generation == g) => held.remove(id),
                Some(_) => return Ok(()),
                None => None,
            }
        };
        if let Some(held) = held {
            self.remove_held(held, detail).await;
            return Ok(());
        }
        let sandbox = {
            let mut sandboxes = self.sandboxes.lock().await;
            match sandboxes.get(id) {
                Some(sandbox) if unlisted.is_none_or(|g| sandbox.generation() == g) => {}
                Some(_) => return Ok(()),
                None => return Err(Status::not_found(format!("no sandbox {id} on this node"))),
            }
            sandboxes.remove(id).expect("checked above")
        };
        // A writable volume outlives the sandbox, and what the guest had not
        // written back would otherwise die with its page cache. Committed to
        // the journal, it is replayed for the next reader.
        let policy = sandbox.record().policy.unwrap_or_default();
        if sandbox.is_running()
            && crate::volume::block_mounts(&policy.volumes).any(|(_, mount)| !mount.is_read_only)
        {
            flush_guest(&sandbox).await;
        }
        match unlisted {
            // Stored state may be the only copy, handed back by another
            // node's failed adopt; the collector takes it once no row names
            // the sandbox.
            Some(_) => {
                let _uploading = sandbox.durable.stop_uploading().await;
                sandbox.durable.invalidate();
                if sandbox.durable.stored.lock().unwrap().take().is_some() {
                    crate::durable::remove_local(&sandbox.workdir).await;
                }
            }
            None => self.storage.forget_stored(&sandbox).await,
        }
        // Closed before the rows go, so the same one function ends every
        // session and the store is never left holding an open one.
        self.close_session(&sandbox, ENDED_DELETED).await;
        self.emit(&sandbox, EVENT_DELETED, detail).await;
        let released = self.tear_down(sandbox).await;
        tracing::info!(sandbox = id, "sandbox deleted");
        released
    }
}
