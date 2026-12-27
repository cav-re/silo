//! A running sandbox: its record, its VM and the agent connection inside it,
//! and what suspends, resumes, checkpoints and stages it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tonic::{Status, transport::Channel};

use burrow_net::firewall;
use burrow_proto::common::v1 as common;
use burrow_proto::guest::v1::guest_client::GuestClient;
use burrow_vmm::{GuestAddr, HypervisorExt, Layout, MachineSpec, Vm};

use crate::guestconn;
use crate::opreport::OpTrace;
use crate::rootdisk::IMAGE as TEMPLATE_ROOTFS;

use super::{
    ENDED_CRASHED, ENDED_FAILED, ENDED_GUEST_EXITED, Handshake, MAX_MEMORY_CHAIN, NoAgent,
    REASON_GUEST_EXITED, REASON_VMM_EXITED, RestoredShape, RunningSandbox, Usage, container_agent,
    disk_file, error_chain, feed, flush_guest, no_agent_reason, record_working_set, secrets,
    size_mib, start_cpu_cap, storage, suspend_sync_order,
};

/// How long a resume or boot that holds its CPU charge waits for its
/// sandbox's VMM slot. The slot is held only across a state transition.
const VMM_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// What a suspend leaves to do once it is reported: the paused VMM's exit,
/// sealing and flattening its memory chain. It holds the VMM slot throughout.
pub(super) type Retire = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

const SCROLL_ASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// Listed by a guest agent that scrolls its desktop as a trackpad does.
const SCROLL: &str = "scroll";

impl RunningSandbox {
    pub fn record(&self) -> common::Sandbox {
        let mut record = self.base_record.lock().unwrap().clone();
        record.state = self.state.load(std::sync::atomic::Ordering::Relaxed);
        // Read rather than stored, for the same reason `state` is: it belongs
        // to the VM running now, and a create returns while it is still true.
        record.is_agent_unconfirmed = *self.handshake.borrow() != Handshake::Done;
        let usage = self.usage.lock().unwrap();
        record.cpu_usage_usec = usage.cpu_usec;
        record.rx_bytes = usage.rx_bytes;
        record.tx_bytes = usage.tx_bytes;
        record.egress_throttled = usage.throttled.egress;
        record.ingress_throttled = usage.throttled.ingress;
        record.disk_throttled = usage.throttled.disk;
        record.drives = usage.drive_usage();
        drop(usage);
        record.is_durable = self.durable.is_current();
        record.checkpoint_at_unix_ms = 0;
        record.checkpoint_kind = common::CheckpointKind::Unspecified as i32;
        record.cpu = None;
        if let Some(stored) = self.durable.stored.lock().unwrap().as_ref() {
            let cpu = stored.manifest.cpu.fingerprint();
            if record.is_durable {
                record.arch = stored.manifest.arch.clone();
                record.hypervisor_version = stored.manifest.hypervisor_version.clone();
                record.cpu = cpu.clone();
            }
            let kind = match stored.manifest.checkpoint.as_str() {
                crate::durable::CHECKPOINT_DISK => common::CheckpointKind::Disk,
                crate::durable::CHECKPOINT_MEMORY => common::CheckpointKind::Memory,
                _ => common::CheckpointKind::Unspecified,
            };
            if stored.is_published
                && kind != common::CheckpointKind::Unspecified
                && record.state != common::SandboxState::Suspended as i32
            {
                record.checkpoint_at_unix_ms = stored.manifest.checkpoint_at_ms;
                record.checkpoint_kind = kind as i32;
                record.arch = stored.manifest.arch.clone();
                record.hypervisor_version = stored.manifest.hypervisor_version.clone();
                record.cpu = cpu;
            }
        }
        record
    }

    /// Folds this VM's cgroup reading into the sandbox's CPU total.
    ///
    /// Called on every sample and once more before a VM is killed, because the
    /// cgroup is removed with it: whatever the guest did since the last sample
    /// is only readable while the VMM is still there.
    pub(super) fn absorb_cpu(&self, vm: &Vm) {
        self.usage
            .lock()
            .unwrap()
            .advance(vm.cpu_usage_usec(), None);
    }

    /// Folds the limiter counts into the sandbox's totals: its userspace
    /// stack's where it has one, otherwise this VM's own.
    pub(super) async fn absorb_throttled(&self, vm: &Vm, stack: Option<burrow_vmm::Throttled>) {
        let raw = match stack {
            Some(raw) => Some(raw),
            None => vm.throttled().await,
        };
        if let Some(raw) = raw {
            self.usage.lock().unwrap().advance_throttled(raw);
        }
    }

    /// Folds this VM's drive counts into the sandbox's drive totals.
    pub(super) async fn absorb_drives(&self, vm: &Vm) {
        if let Some(drives) = vm.drive_io().await {
            self.usage.lock().unwrap().advance_drives(drives);
        }
    }

    /// The last [`Self::absorb_cpu`] and [`Self::absorb_drives`] of a VM about
    /// to be killed. The next VM's counters (a new cgroup, a new vz service
    /// process, a new VMM's drive counts) start at zero, so they are counted
    /// from zero rather than from this one's last reading.
    async fn retire_usage(&self, vm: &Vm) {
        self.absorb_drives(vm).await;
        let mut usage = self.usage.lock().unwrap();
        usage.advance(vm.cpu_usage_usec(), None);
        usage.retire();
    }

    /// Folds a reading of this sandbox's byte counters into its totals.
    pub(super) fn absorb_traffic(&self, traffic: firewall::Traffic) {
        self.usage.lock().unwrap().advance(None, Some(traffic));
    }

    pub(super) fn rebase_traffic(&self, traffic: firewall::Traffic) {
        self.usage.lock().unwrap().rebase(traffic);
    }

    /// The totals as they stand, for an event that has to be bounded by a
    /// reading taken before the VM it reports on started.
    pub(super) fn totals(&self) -> Usage {
        self.usage.lock().unwrap().clone()
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The policy this sandbox runs under.
    ///
    /// Separate from `record()` because the exec and fs sections are consulted
    /// on the hot path of every pass-through call, and the caller there wants
    /// the policy rather than a whole record with a freshly loaded state.
    pub fn policy(&self) -> common::Policy {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .clone()
            .unwrap_or_default()
    }

    /// The disk this sandbox's guest writes: its root disk or a macOS
    /// guest's disk image.
    pub fn disk_path(&self) -> PathBuf {
        self.workdir.join(disk_file(self.guest_os()))
    }

    /// Whether the guest has a TPM of its own, whose state its copies carry;
    /// see [`crate::tpm`].
    pub(super) fn has_tpm(&self) -> bool {
        self.base_record.lock().unwrap().is_tpm
    }

    /// The directory its TPM keeps its state in, when it has one.
    pub(super) fn tpm_dir(&self) -> Option<PathBuf> {
        self.spec
            .lock()
            .unwrap()
            .devices
            .tpm
            .as_ref()
            .map(|tpm| tpm.dir.clone())
    }

    /// Where a checkpoint captures this sandbox's TPM beside the disk it
    /// captures to `capture`: beside the TPM's own directory.
    fn tpm_capture(&self, capture: &Path) -> Option<PathBuf> {
        let dir = self.tpm_dir()?;
        Some(crate::tpm::capture_path(dir.parent()?, &self.id, capture))
    }

    /// Removes a checkpoint's captures, disks and TPM, that nothing took.
    pub(super) async fn discard_capture(&self, capture: &Path) {
        let _ = tokio::fs::remove_file(capture).await;
        crate::datadisk::discard_capture(capture).await;
        if let Some(tpm) = self.tpm_capture(capture) {
            let _ = tokio::fs::remove_file(tpm).await;
        }
    }

    pub(super) fn guest_os(&self) -> burrow_vmm::Guest {
        let record = self.base_record.lock().unwrap();
        burrow_vmm::Guest::from_record(
            &record.guest_os,
            &record.template_kind,
            &record.template_boot,
        )
        .unwrap_or_default()
    }

    /// The size of this sandbox's disk in MiB. A macOS guest's is the size
    /// recorded for it, which a shrink records before its next boot cuts the
    /// image to it.
    pub(super) fn disk_mib(&self) -> u32 {
        let recorded = self
            .base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .map_or(0, |resources| resources.disk_mib);
        match self.guest_os().os().is_machine() && recorded != 0 {
            true => recorded,
            false => size_mib(&self.disk_path()),
        }
    }

    /// The build this sandbox was created from, by directory key.
    pub fn build(&self) -> &str {
        &self.build
    }

    /// The template as its creator named it.
    pub fn template_ref(&self) -> String {
        self.base_record.lock().unwrap().template.clone()
    }

    pub(super) fn layout(&self) -> Layout {
        self.hypervisor.layout()
    }

    /// The files a suspend has to get onto the disk before it is reported:
    /// the state, the memory file it just wrote, and every disk the guest can
    /// write. In that order, which is the order they are synced in.
    fn snapshot_files(&self, memory: Option<&str>) -> Vec<String> {
        let spec = self.spec.lock().unwrap();
        let drives: Vec<String> = spec
            .devices
            .drives
            .iter()
            .filter(|drive| !drive.is_read_only)
            .map(|drive| drive.path.clone())
            .chain(aux_storage(&spec.boot))
            .collect();
        suspend_sync_order(self.layout(), memory, drives)
    }

    /// The disk files this sandbox's guest writes, volumes aside, which
    /// admission charges at their size. A volume is counted as the volume.
    pub(super) fn disk_files(&self) -> Vec<PathBuf> {
        self.spec
            .lock()
            .unwrap()
            .devices
            .drives
            .iter()
            .filter(|drive| !drive.is_read_only && !crate::volume::is_volume_drive(&drive.id))
            .map(|drive| self.workdir.join(&drive.path))
            .collect()
    }

    /// Syncs what a suspend wrote, then the working directory. A suspend is
    /// not reported until this returns: without it the memory file, the
    /// vmstate and the guest's disk may still be only in the host page cache,
    /// and a power cut leaves a torn state that restores into a corrupt guest.
    pub(super) async fn sync_snapshot(&self, memory: Option<&str>) -> Result<(), Status> {
        crate::fsync::files_then_dir(&self.workdir, self.snapshot_files(memory))
            .await
            .map_err(|err| Status::internal(format!("syncing the snapshot to disk: {err}")))
    }

    /// vCPUs this sandbox is promised, whether or not its VMM is running.
    /// The machine a restore of this sandbox's state comes back as.
    pub(super) fn restored_shape(&self) -> RestoredShape {
        let cpu_floor_millis = {
            let spec = self.spec.lock().unwrap();
            spec.limits
                .cpu_max_millis
                .max(spec.limits.cpu_reserve_millis)
        };
        RestoredShape {
            hypervisor: self.hypervisor,
            guest_os: self.guest_os(),
            vcpus: self.vcpus(),
            max_vcpus: self.max_vcpus(),
            mem_mib: self.mem_mib(),
            boot_mem_mib: self.boot_mem_mib(),
            max_mem_mib: self.max_mem_mib(),
            disk_mib: self.disk_mib(),
            cpu_floor_millis,
        }
    }

    pub fn vcpus(&self) -> u32 {
        self.spec.lock().unwrap().cpu.vcpus
    }

    /// What the vCPUs may go up to while the VM runs.
    pub fn max_vcpus(&self) -> u32 {
        self.recorded_max_vcpus().max(self.vcpus())
    }

    /// The ceiling as its policy records it, which its snapshots and stored
    /// state keep: 0 for a VM booted with no vCPUs parked that takes the
    /// node's default at its next fresh boot.
    pub(super) fn recorded_max_vcpus(&self) -> u32 {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .map_or(0, |resources| resources.max_vcpus)
    }

    /// Host memory the running VM holds; 0 without one, or while a suspend
    /// or restore holds it.
    pub(super) fn resident_bytes(&self) -> u64 {
        match self.vm.try_lock() {
            Ok(slot) if self.is_running() => {
                slot.as_ref().and_then(Vm::resident_bytes).unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// Host CPU this node is charged for the sandbox, in thousandths of a
    /// CPU: its cap where it has one, otherwise its vCPUs.
    pub fn cpu_charge_millis(&self) -> u64 {
        let spec = self.spec.lock().unwrap();
        burrow_common::cpu::charge_millis(
            spec.cpu.vcpus,
            spec.limits.cpu_max_millis,
            spec.limits.cpu_reserve_millis,
        )
    }

    /// The memory the VM is given, the node's default or a macOS guest's
    /// minimum included, where the policy may say 0: what it booted with and
    /// what has been plugged since.
    pub fn mem_mib(&self) -> u32 {
        let spec = self.spec.lock().unwrap();
        spec.memory.mib + spec.memory.plugged_mib
    }

    /// What the VM booted with, the floor a running guest's memory shrinks
    /// to.
    pub fn boot_mem_mib(&self) -> u32 {
        self.spec.lock().unwrap().memory.mib
    }

    /// What the memory may grow to while the VM runs.
    pub fn max_mem_mib(&self) -> u32 {
        let max = self
            .base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .map_or(0, |resources| resources.max_mem_mib);
        max.max(self.mem_mib())
    }

    /// Whether the guest was shown the host's virtualization extensions,
    /// which its snapshots keep.
    pub fn is_nested_virt_enabled(&self) -> bool {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .is_some_and(|resources| resources.is_nested_virt_enabled)
    }

    /// Marks the sandbox as used, deferring idle suspension.
    pub fn touch(&self) {
        self.last_activity.store(
            burrow_common::unix_now(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    pub(super) fn idle_secs(&self) -> i64 {
        burrow_common::unix_now()
            - self
                .last_activity
                .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn lifetime(&self) -> common::LifetimePolicy {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.lifetime)
            .unwrap_or_default()
    }

    pub(super) fn snapshot_policy(&self) -> common::SnapshotPolicy {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.snapshots)
            .unwrap_or_default()
    }

    /// Seconds since creation.
    pub(super) fn age_secs(&self) -> i64 {
        let created = self.base_record.lock().unwrap().created_at_unix_ms;
        (burrow_common::unix_now_ms() - created) / 1000
    }

    pub(super) fn set_state(&self, state: common::SandboxState) {
        self.state
            .store(state as i32, std::sync::atomic::Ordering::Relaxed);
        if state == common::SandboxState::Running {
            self.base_record.lock().unwrap().state_reason.clear();
        }
    }

    /// Whether the sandbox has no VM by design: whatever its counters see
    /// now never reached a guest.
    pub(super) fn is_parked(&self) -> bool {
        let state = self.state.load(std::sync::atomic::Ordering::Relaxed);
        state == common::SandboxState::Suspended as i32
            || state == common::SandboxState::Stopped as i32
    }

    /// Marks the sandbox suspended and starts its retention clock.
    pub(super) fn enter_suspended(&self) {
        self.suspended_at.store(
            burrow_common::unix_now(),
            std::sync::atomic::Ordering::Relaxed,
        );
        self.set_state(common::SandboxState::Suspended);
    }

    /// Seconds spent suspended, or 0 for a sandbox that is not.
    pub(super) fn suspended_secs(&self) -> i64 {
        match self.suspended_at.load(std::sync::atomic::Ordering::Relaxed) {
            0 => 0,
            at => burrow_common::unix_now() - at,
        }
    }

    pub(super) fn suspended_at(&self) -> i64 {
        self.suspended_at.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn is_running(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::Relaxed)
            == common::SandboxState::Running as i32
    }

    pub(super) fn is_suspended(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::Relaxed)
            == common::SandboxState::Suspended as i32
    }

    /// Waits for a suspend's VMM to be gone and its memory chain settled,
    /// which happen behind the suspend's reply.
    pub(super) async fn retired(&self) {
        let _ = tokio::time::timeout(VMM_SLOT_WAIT, self.retiring.lock()).await;
    }

    /// Takes the VMM slot within `wait` and kills a handle the sandbox should
    /// not have: any while it is not running, and one whose process has
    /// exited. A handle left behind would make every later resume or boot
    /// report "already running". A slot another call holds past `wait` is
    /// refused as busy, so a resume or boot checks it before taking its CPU
    /// charge rather than holding the charge while it waits.
    pub(super) async fn clear_stale_vmm(
        &self,
        wait: std::time::Duration,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<Vm>>, Status> {
        let mut slot = tokio::time::timeout(wait, self.vm.lock())
            .await
            .map_err(|_| {
                Status::unavailable(format!("sandbox {} is busy; try again shortly", self.id()))
            })?;
        let is_stale = !self.is_running() || slot.as_mut().is_some_and(Vm::has_exited);
        if let Some(vm) = slot.take_if(|_| is_stale) {
            tracing::warn!(
                sandbox = self.id(),
                "cleared a VMM handle the sandbox's state says it should not have"
            );
            self.retire_usage(&vm).await;
            let _ = vm.kill().await;
        }
        Ok(slot)
    }

    /// Whether this sandbox's CPU charge is committed while it has no VM to
    /// run. Creating counts, because a registered create is about to take the
    /// CPU; Running does. Suspended, stopped and failed do not.
    pub(super) fn is_cpu_committed(&self) -> bool {
        let state = self.state.load(std::sync::atomic::Ordering::Relaxed);
        state == common::SandboxState::Creating as i32
            || state == common::SandboxState::Running as i32
    }

    pub async fn agent(&self) -> Result<GuestClient<Channel>, Status> {
        // Every exec, file transfer and watch reaches the guest through here,
        // which makes it the honest definition of "in use". It excludes the
        // orchestrator's own bookkeeping, which must not keep an otherwise
        // idle sandbox alive.
        self.touch();
        self.reach_agent().await
    }

    /// [`Self::agent`] without counting as use, for the node's own traffic.
    pub(super) async fn reach_agent(&self) -> Result<GuestClient<Channel>, Status> {
        // A warm create hands back a record before the guest has answered, so
        // this is where that debt is paid: the first caller that actually needs
        // the guest waits for it, and hears about it if it never came. Waited
        // for first: a warm create booting cold instead is stopped meanwhile.
        self.await_handshake().await?;
        if !self.is_running() {
            return Err(Status::failed_precondition(
                "sandbox is suspended; resume it first",
            ));
        }

        let mut cached = self.agent_channel.lock().await;
        if let Some(client) = cached.as_ref() {
            // Cloning a tonic client shares the channel rather than dialling
            // again, which is the whole point.
            return Ok(client.clone());
        }
        let client = guestconn::connect(GuestAddr::in_workdir(&self.workdir), self.agent_timeout)
            .await
            .map_err(|err| {
                Status::unavailable(format!("agent unreachable: {}", error_chain(&*err)))
            })?;
        *cached = Some(client.clone());
        Ok(client)
    }

    /// Waits for this VM's handshake to settle, if it has not already.
    ///
    /// No timeout of its own: the task that drives the handshake runs under
    /// one, so the watch always settles, and a second deadline here would only
    /// give up on a guest that was still within the first.
    pub(super) async fn await_handshake(&self) -> Result<(), Status> {
        let mut settled = self.handshake.subscribe();
        loop {
            match &*settled.borrow_and_update() {
                Handshake::Done => return Ok(()),
                // Named, and named as the agent rather than the network, because
                // the alternative is a caller reading "connection refused" and
                // going looking at its own side.
                Handshake::Failed(err) => {
                    return Err(Status::internal(format!(
                        "sandbox {}: its guest agent never came up: {err}",
                        self.id
                    )));
                }
                Handshake::Pending => {}
            }
            if settled.changed().await.is_err() {
                return Err(Status::internal(format!(
                    "sandbox {}: its guest agent never came up",
                    self.id
                )));
            }
        }
    }

    /// Drops the cached channel.
    ///
    /// Called whenever the VM behind it goes away. A channel kept across a
    /// pause points at a vsock that no longer exists, and fails in ways that
    /// look like the guest is broken rather than the connection.
    async fn forget_agent(&self) {
        *self.agent_channel.lock().await = None;
        *self.agent_features.lock().await = None;
        self.logs.stop_feed();
    }

    /// Whether the agent says it supports `feature`. One it does not name
    /// reads as no.
    pub async fn agent_has(&self, feature: &str) -> Result<bool, Status> {
        let mut agent = self.reach_agent().await?;
        let mut features = self.agent_features.lock().await;
        if features.as_ref().is_none_or(Vec::is_empty) {
            let health = agent
                .health(burrow_proto::guest::v1::GuestHealthRequest {})
                .await?
                .into_inner();
            *features = Some(crate::guestconn::features(health.features));
        }
        Ok(features
            .as_ref()
            .is_some_and(|held| held.iter().any(|f| f == feature)))
    }

    /// Tells a macOS guest's display which way its user's scrolling setting
    /// turns the wheel, asked each time since the user may change it. A
    /// guest that does not answer within a second keeps the last answer.
    pub(super) async fn sync_scroll(&self) {
        if !self.guest_os().os().is_machine() || *self.handshake.borrow() != Handshake::Done {
            return;
        }
        let Ok(mut agent) = self.reach_agent().await else {
            return;
        };
        let health = agent.health(burrow_proto::guest::v1::GuestHealthRequest {});
        let Ok(Ok(health)) = tokio::time::timeout(SCROLL_ASK_TIMEOUT, health).await else {
            return;
        };
        if let Ok(vm) = self.vm.try_lock()
            && let Some(vm) = vm.as_ref()
        {
            vm.set_scroll_inverted(health.into_inner().is_scroll_inverted);
        }
    }

    /// A stream of scroll events to a macOS or Windows guest whose agent
    /// scrolls its desktop itself, by the pixel. The sender closes when the
    /// stream fails.
    pub(super) async fn scroller(
        &self,
    ) -> Option<tokio::sync::mpsc::Sender<burrow_proto::guest::v1::ScrollEvent>> {
        let os = self.guest_os().os();
        if !matches!(
            os,
            burrow_vmm::GuestOs::MacOs | burrow_vmm::GuestOs::Windows
        ) || *self.handshake.borrow() != Handshake::Done
        {
            return None;
        }
        let has = tokio::time::timeout(SCROLL_ASK_TIMEOUT, self.agent_has(SCROLL)).await;
        if !matches!(has, Ok(Ok(true))) {
            return None;
        }
        let mut agent = self.reach_agent().await.ok()?;
        let (sender, events) = tokio::sync::mpsc::channel(64);
        let id = self.id.clone();
        tokio::spawn(async move {
            let events = tokio_stream::wrappers::ReceiverStream::new(events);
            if let Err(status) = agent.scroll(events).await {
                tracing::info!(
                    sandbox = id,
                    err = status.message(),
                    "the guest agent stopped taking scroll events"
                );
            }
        });
        Some(sender)
    }

    /// Steps the guest's clock to the node's if the two have drifted apart,
    /// measuring first and stepping in a second call. A guest still
    /// handshaking is left to its handshake, which sets the clock itself.
    pub(super) async fn sync_clock(&self) -> Result<(), Status> {
        if *self.handshake.borrow() != Handshake::Done {
            return Ok(());
        }
        let mut agent = self.reach_agent().await?;
        let sent = std::time::Instant::now();
        let measured = agent
            .sync_clock(guestconn::clock_request(0))
            .await?
            .into_inner();
        let Some(step) = guestconn::clock_step(
            measured.offset_nanos,
            sent.elapsed(),
            measured.is_disciplined,
        ) else {
            return Ok(());
        };
        agent.sync_clock(guestconn::clock_request(step)).await?;
        tracing::info!(
            sandbox = self.id(),
            offset_ms = -step / 1_000_000,
            is_disciplined = measured.is_disciplined,
            "guest clock had drifted from the node's; stepped it"
        );
        Ok(())
    }

    /// Starts draining the guest's output feed into this sandbox's logs, if
    /// nothing is yet. Ends with the VM; the next call starts it again.
    pub fn ensure_feed(self: &Arc<Self>) {
        if !self.is_running() {
            return;
        }
        let weak = Arc::downgrade(self);
        let logs = Arc::clone(&self.logs);
        self.logs.feed_with(|| async move {
            if let Err(err) = feed(weak, &logs).await {
                tracing::debug!(%err, "command output feed ended");
            }
        });
    }

    /// Snapshots to disk and records the sandbox suspended. The sandbox keeps
    /// its address, tap device, and disks, so resuming restores it exactly.
    /// `vmm_version` is what its VMM reports, recorded as the only one that
    /// restores it.
    ///
    /// Returns once the snapshot is on the disk, with what is left: stopping
    /// the paused VMM and the file work behind it. That holds the VMM slot
    /// until it is done, so a resume, start or delete waits for it.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id(), diff))]
    pub(super) async fn suspend(
        self: &Arc<Self>,
        vmm_version: &str,
        trace: &OpTrace,
    ) -> Result<Retire, Status> {
        let began = std::time::Instant::now();
        // A warm create or an adopt returns before its handshake lands. A
        // snapshot taken under it captures a guest half reconfigured, and the
        // task driving it outlives the VM, retrying the vsock path until its
        // deadline: the next VM at that path, a resume or an adopt back onto
        // this node, would be handshaken twice at once.
        self.await_handshake().await?;
        trace.mark("handshake wait");
        self.sync_guest().await;
        trace.mark("guest sync");
        self.forget_agent().await;
        let retiring = Arc::clone(&self.retiring).lock_owned().await;
        let mut slot = Arc::clone(&self.vm).lock_owned().await;
        trace.mark("vmm slot");
        let Some(vm) = slot.take() else {
            let state = self.state.load(std::sync::atomic::Ordering::Relaxed);
            return Err(Status::failed_precondition(
                match common::SandboxState::try_from(state) {
                    Ok(common::SandboxState::Suspended) => "sandbox is already suspended",
                    Ok(common::SandboxState::Stopped) => "sandbox is stopped",
                    _ => "sandbox is marked running but has no VMM",
                },
            ));
        };

        // A diff records only the pages touched since the snapshot this VM was
        // restored from, which is nearly always a small fraction of the guest.
        // It is only possible when there is something to diff *against*, under
        // a hypervisor that can take one, and when the pages it holds can be
        // known exactly.
        let chain = self.memory_chain.lock().await.clone();
        let diff =
            !chain.is_empty() && vm.capabilities().is_diff_snapshot_supported && vm.can_map_diff();
        tracing::Span::current().record("diff", diff);

        let next = Layout::diff(chain.len());
        let result = async {
            vm.pause().await?;
            trace.mark("pause");
            if diff {
                vm.snapshot_diff(&next, &chain).await
            } else {
                vm.snapshot().await
            }
        }
        .await;

        if let Err(err) = result {
            // The snapshot failed but the VM is still paused and usable;
            // resume it rather than stranding the sandbox.
            let _ = vm.resume().await;
            *slot = Some(vm);
            return Err(Status::internal(format!("snapshot failed: {err}")));
        }
        trace.mark_with("snapshot", if diff { "diff" } else { "full" }.to_string());
        self.logs.clear_checkpoint();

        // On the disk before anything says suspended. The guest is still
        // paused, so its disks are not moving under the sync, and a sync that
        // fails leaves a VM that can simply carry on.
        let written = if diff {
            Some(next.as_str())
        } else {
            self.layout().memory
        };
        if let Err(err) = self.sync_snapshot(written).await {
            let _ = vm.resume().await;
            *slot = Some(vm);
            return Err(err);
        }
        trace.mark("sync");

        // Recorded only after the snapshot succeeded: a chain naming a file
        // that was never written would fail every later restore. But recorded
        // *before* the kill, because what reached disk is the truth: a kill
        // that fails must not leave the sandbox marked Running with no VM and
        // a chain missing the diff that was just written, which a later resume
        // would restore around.
        let flattened = {
            let mut current = self.memory_chain.lock().await;
            if diff {
                current.push(next);
            } else {
                // A full snapshot supersedes everything before it.
                *current = self.layout().memory.map(String::from).into_iter().collect();
                Self::remove_stale_diffs(&self.workdir, false).await;
            }
            current.len() > MAX_MEMORY_CHAIN
        };
        self.base_record.lock().unwrap().hypervisor_version = vmm_version.to_string();
        self.enter_suspended();

        // The cgroup goes with the VMM, so this is the last chance to read what
        // it spent.
        self.retire_usage(&vm).await;
        tracing::info!(
            sandbox = self.id(),
            took_ms = began.elapsed().as_millis() as u64,
            diff,
            "suspend timing"
        );

        let sandbox = Arc::clone(self);
        Ok(Box::pin(async move {
            // A VMM that will not die is a leak, not a lost snapshot: the
            // sandbox is suspended either way, and its state already says so.
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = sandbox.id(), %err, "vmm did not stop after snapshotting");
            }
            sandbox.seal_plain_layers().await;
            // Flattened here rather than by taking a full snapshot: the VM is
            // gone, so this is sequential file work instead of faulting the
            // whole guest back through the page-fault handler.
            if flattened {
                sandbox.compact_memory_chain().await;
            }
            secrets::sandbox_keys().forget(sandbox.id());
            drop(slot);
            drop(retiring);
        }))
    }

    /// Has the guest write back what its page cache holds before its memory
    /// is captured, so the snapshot is not the only copy of writes it has
    /// acknowledged: a snapshot lost while suspended, or one a stop has to
    /// discard, still leaves them on the disk. An agent that cannot sync
    /// through RootDisk runs `sync` instead.
    async fn sync_guest(&self) {
        use burrow_proto::guest::v1::{RootDiskRequest, root_disk_request::Op};
        let synced = async {
            self.reach_agent()
                .await?
                .root_disk(RootDiskRequest {
                    op: Op::Sync as i32,
                    ..Default::default()
                })
                .await
        };
        match tokio::time::timeout(std::time::Duration::from_secs(5), synced).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) if err.code() == tonic::Code::Unimplemented => flush_guest(self).await,
            Ok(Err(err)) => {
                tracing::warn!(
                    sandbox = self.id(),
                    err = err.message(),
                    "could not sync the guest before capturing its memory"
                )
            }
            Err(_) => {
                tracing::warn!(
                    sandbox = self.id(),
                    "the guest did not sync within 5s of a capture"
                )
            }
        }
    }

    /// Seals the layers of the memory chain still in the clear that are this
    /// sandbox's alone, a base that arrived from the object store, so that a
    /// suspended sandbox's memory is sealed whole. A warm snapshot's, linked
    /// from its template, is template state and stays as it is, as does a
    /// base still arriving, sealed on a later suspend.
    pub(crate) async fn seal_plain_layers(&self) {
        use std::os::unix::fs::MetadataExt as _;
        let chain = self.memory_chain.lock().await.clone();
        for (index, name) in chain.iter().enumerate() {
            let path = self.workdir.join(name);
            let is_own = std::fs::metadata(&path).is_ok_and(|meta| meta.nlink() == 1);
            if !is_own
                || crate::chunks::marker_path(&path).exists()
                || burrow_vmm::sealed::is_sealed(&path).unwrap_or(true)
            {
                continue;
            }
            let sealer = match secrets::sandbox_keys().memory_sealer(self.id()).await {
                Ok(sealer) => sealer,
                Err(err) => {
                    tracing::warn!(
                        sandbox = self.id(),
                        err = err.message(),
                        "could not seal the memory chain"
                    );
                    return;
                }
            };
            let sealed = tokio::task::spawn_blocking(move || {
                burrow_vmm::sealed::seal_in_place(&path, index, &sealer)
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|sealed| sealed);
            if let Err(err) = sealed {
                tracing::warn!(sandbox = self.id(), layer = name, %err, "could not seal a memory layer");
            }
        }
    }

    /// Merges the memory chain back down to a single base file.
    async fn compact_memory_chain(&self) {
        self.durable.settle_memory().await;
        let mut chain = self.memory_chain.lock().await;
        let paths: Vec<std::path::PathBuf> =
            chain.iter().map(|name| self.workdir.join(name)).collect();
        // A chain only grows over a memory file, so a layout without one
        // never has anything to compact.
        let Some(memory) = self.layout().memory else {
            return;
        };
        let target = self.workdir.join(memory);
        let started = std::time::Instant::now();
        // Into one sealed file, through this process alone.
        let keys = secrets::sandbox_keys();
        let sealing = async {
            let sealer = keys.memory_sealer(self.id()).await?;
            let opened = keys.for_files(&paths).await?;
            Ok::<_, Status>((sealer, opened))
        };
        let (sealer, opened) = match sealing.await {
            Ok(sealing) => sealing,
            Err(err) => {
                tracing::warn!(
                    sandbox = self.id(),
                    err = err.message(),
                    "could not flatten the memory chain"
                );
                return;
            }
        };

        let merged = tokio::task::spawn_blocking({
            let paths = paths.clone();
            let target = target.clone();
            move || burrow_vmm::sealed::merge(&paths, &opened, &target, &sealer)
        })
        .await;

        // The diffs go only once the merged base is on the disk: until then
        // the base may hold a partial merge, which is harmless only while the
        // diffs layered over it are still there to restore through.
        let merged = match merged {
            Ok(Ok(())) => Ok(crate::fsync::file(&target).await.map_err(|err| {
                std::io::Error::new(err.kind(), format!("syncing the merged memory file: {err}"))
            })),
            other => other,
        };
        match merged {
            Ok(Ok(())) => {
                *chain = vec![memory.to_string()];
                drop(chain);
                Self::remove_stale_diffs(&self.workdir, self.is_suspended()).await;
                if let Err(err) = crate::fsync::dir(&self.workdir).await {
                    tracing::warn!(sandbox = self.id(), %err, "could not sync the working directory after flattening");
                }
                tracing::info!(
                    sandbox = self.id(),
                    layers = paths.len(),
                    took_ms = started.elapsed().as_millis() as u64,
                    "flattened the memory chain"
                );
            }
            // The chain is still valid and still restorable; it just stays
            // long, which costs lookups rather than correctness.
            Ok(Err(err)) => {
                tracing::warn!(sandbox = self.id(), %err, "could not flatten the memory chain")
            }
            Err(err) => {
                tracing::warn!(sandbox = self.id(), %err, "chain flattening did not run")
            }
        }
    }

    /// Deletes diff files a full snapshot has made irrelevant.
    /// `is_shredded` only where no VM may still be serving them.
    /// Shredded only where `is_shredded`, which is where no VM can still be
    /// serving them: a running guest's page-fault handler reads the inodes
    /// it opened.
    pub(super) async fn remove_stale_diffs(workdir: &Path, is_shredded: bool) {
        let Ok(mut entries) = tokio::fs::read_dir(workdir).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name();
            if Layout::diff_index(&name.to_string_lossy()).is_none() {
                continue;
            }
            let path = entry.path();
            match is_shredded {
                true => {
                    let _ = tokio::task::spawn_blocking(move || burrow_vmm::memfile::shred(&path))
                        .await;
                }
                false => {
                    let _ = tokio::fs::remove_file(&path).await;
                }
            }
        }
    }

    /// Restores from the on-disk snapshot and re-handshakes with the agent.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id()))]
    pub(super) async fn resume(
        &self,
        request: burrow_proto::guest::v1::HandshakeRequest,
        agent_timeout: std::time::Duration,
        upgrade: Option<&guestconn::GuestUpgrade>,
        is_stored: bool,
        trace: &OpTrace,
    ) -> Result<(), Status> {
        let began = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        self.forget_agent().await;
        let mut slot = self.clear_stale_vmm(VMM_SLOT_WAIT).await?;
        if slot.is_some() {
            return Err(Status::failed_precondition("sandbox is already running"));
        }
        trace.mark("vmm slot");

        let mut spec = self.spec.lock().unwrap().clone();
        spec.restore.memory.chain = self.memory_chain.lock().await.clone();
        // Without the page-fault handler a base still arriving cannot be
        // served as the guest asks for it, so it has to be all here first.
        if !self.hypervisor.capabilities().is_lazy_memory_supported {
            self.durable.settle_memory().await;
            trace.mark("memory download");
        }
        spec.restore.memory.source = self.durable.arriving().map(|h| burrow_vmm::MemorySource(h));
        // Memory on local disk, past the handler's threshold, is all copied
        // in before the guest runs, so it comes back to its working set
        // without a fault. Memory still arriving from the store is served as
        // the guest asks for it.
        spec.restore.memory.is_filled = spec.restore.memory.source.is_none()
            && self.hypervisor.capabilities().is_lazy_memory_supported;
        // The pages the guest held when it was suspended, streamed back ahead
        // of its faults. Only a VM the page-fault handler served leaves them.
        if self.hypervisor.capabilities().is_lazy_memory_supported
            && tokio::fs::try_exists(self.workdir.join(burrow_vmm::RESIDENT_PLAN))
                .await
                .unwrap_or(false)
        {
            spec.restore.memory.prefetch = Some(burrow_vmm::RESIDENT_PLAN.to_string());
            // What the resume waits for: the pages its template's guest
            // reached for on its way to a first exec, and those this guest
            // faulted on when it last ran.
            for plan in [crate::warm::PREFETCH_PLAN, burrow_vmm::STALLED_PLAN] {
                if tokio::fs::try_exists(self.workdir.join(plan))
                    .await
                    .unwrap_or(false)
                {
                    spec.restore.memory.head.push(plan.to_string());
                }
            }
        }
        record_working_set(&mut spec, is_stored);
        secrets::sandbox_keys()
            .prepare(self.id(), &mut spec)
            .await?;
        phases.mark("keys");
        trace.mark("keys");
        let limits = spec.limits.clone();
        phases.mark("spec");
        let mut vm = Vm::restore(spec, true)
            .await
            .map_err(|err| Status::internal(format!("restore failed: {err}")))?;
        phases.mark("vmm");
        trace.mark_with("restore", vm.phases().to_string());
        trace.attach(vm.probe());
        phases.append(&vm.phases());
        // Retried to the deadline, as a warm create's handshake is, and the
        // connection that succeeds is the one kept. Probing first and then
        // dialling again failed a resume outright whenever the second dial was
        // cut off, which a guest still waking does now and then.
        let guest = vm.guest();
        // `restored: true` is what tells the guest to reseed its RNG and reset
        // its clock, which it cannot know on its own.
        let handshook =
            match guestconn::connect_unless_crashed(guest.clone(), &self.workdir, agent_timeout)
                .await
            {
                Ok((agent, _)) => {
                    phases.mark("dial");
                    trace.mark("vsock connect");
                    let handshook = guestconn::handshake_upgrading(
                        agent,
                        guest,
                        request,
                        upgrade,
                        agent_timeout,
                        trace,
                    )
                    .await;
                    trace.mark("handshake");
                    handshook
                        .map(|(agent, response)| {
                            (agent, crate::guestconn::features(response.features))
                        })
                        .map_err(|err| NoAgent::Handshake(err.message().to_string()))
                }
                Err(err) => {
                    trace.mark("vsock connect");
                    Err(NoAgent::Unreachable(agent_timeout, error_chain(&*err)))
                }
            };
        let (agent, features) = match handshook {
            Ok(handshook) => handshook,
            Err(failure) => {
                let reason = no_agent_reason(&mut vm, failure).await;
                let _ = vm.kill().await;
                return Err(Status::internal(format!(
                    "the guest did not come back: {reason}"
                )));
            }
        };
        // Kept, so the first call into the resumed guest does not dial again.
        *self.agent_channel.lock().await = Some(agent);
        *self.agent_features.lock().await = Some(features);
        start_cpu_cap(&vm, &limits, self.id());
        // This VM handshook synchronously, whatever the last one did. A failure
        // recorded there was a verdict on a VM that no longer exists.
        self.handshake.send_replace(Handshake::Done);

        self.touch();
        phases.mark("handshake");
        trace.mark("cpu cap");
        tracing::info!(
            sandbox = self.id(),
            restore_ms = vm.boot_latency().as_millis() as u64,
            total_ms = began.elapsed().as_millis() as u64,
            %phases,
            "sandbox resumed"
        );
        *slot = Some(vm);
        self.suspended_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.set_state(common::SandboxState::Running);
        Ok(())
    }

    /// Kills the VM without snapshotting it. The sandbox keeps its address,
    /// tap and disks; what it loses is its memory, so a later boot starts the
    /// image's init over the same writable disk rather than resuming.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id()))]
    pub(super) async fn shutdown(&self) -> Result<(), Status> {
        self.forget_agent().await;
        let mut slot = self.vm.lock().await;
        if let Some(vm) = slot.take() {
            self.retire_usage(&vm).await;
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = self.id(), %err, "vmm did not stop");
            }
        } else if !self.is_running() && !self.is_suspended() {
            // A running sandbox with no VM lost its VMM, and is stopped here.
            return Err(Status::failed_precondition("sandbox is already stopped"));
        }
        self.discard_memory().await;
        Ok(())
    }

    /// Stops a running sandbox whose VMM is gone, its slot emptied or its
    /// process exited on its own, keeping its disk, and says how its session
    /// ended. `None` while it has a live VMM, or a lifecycle call holds the
    /// slot and settles it itself.
    ///
    /// Firecracker exits 0 when the guest resets or powers the machine off,
    /// which a kernel panic does too, under the `panic=1` every guest boots
    /// with. Cloud Hypervisor exits 0 on a power-off, and reboots the VM in
    /// place on a reset. A jailed Cloud Hypervisor's helper exits with the
    /// VMM's code, or 128 and the signal that killed it.
    pub(super) async fn retire_lost_vmm(&self) -> Option<common::SessionEnd> {
        let Ok(mut slot) = self.vm.try_lock() else {
            return None;
        };
        if !self.is_running() || slot.as_mut().is_some_and(|vm| !vm.has_exited()) {
            return None;
        }
        let (ended_by, reason) = match slot.as_mut().and_then(Vm::exit_status) {
            Some(status) if status.success() => {
                (ENDED_GUEST_EXITED, REASON_GUEST_EXITED.to_string())
            }
            Some(status) => (
                ENDED_CRASHED,
                format!(
                    "its VMM died ({status}) while it was running, so its memory is lost; \
                     its disk is kept, and `burrow start` starts it again"
                ),
            ),
            None => (ENDED_FAILED, REASON_VMM_EXITED.to_string()),
        };
        if let Some(vm) = slot.take() {
            self.retire_usage(&vm).await;
            // Reaps the exited process and removes its cgroup.
            let _ = vm.kill().await;
        }
        self.discard_memory().await;
        self.base_record.lock().unwrap().state_reason = reason;
        drop(slot);
        self.forget_agent().await;
        Some(ended_by)
    }

    /// Drops the memory a stopped sandbox no longer has. A suspended
    /// sandbox's is on disk and goes too, since a boot must not come back to
    /// a snapshot a later resume would restore around.
    pub(super) async fn discard_memory(&self) {
        self.memory_chain.lock().await.clear();
        secrets::sandbox_keys().forget(self.id());
        let layout = self.layout();
        for file in layout.files() {
            let path = self.workdir.join(file);
            let _ = tokio::task::spawn_blocking(move || burrow_vmm::memfile::shred(&path)).await;
        }
        if let (Some(hydrator), Some(memory)) =
            (self.durable.hydration.lock().unwrap().take(), layout.memory)
        {
            hydrator.detach(&self.workdir.join(memory));
        }
        Self::remove_stale_diffs(&self.workdir, true).await;
        for plan in [burrow_vmm::RESIDENT_PLAN, burrow_vmm::STALLED_PLAN] {
            let _ = tokio::fs::remove_file(self.workdir.join(plan)).await;
        }
        self.suspended_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.set_state(common::SandboxState::Stopped);
    }

    /// Cold-boots a stopped sandbox on its existing disks and handshakes.
    /// `hotplugged` are volumes attached once the agent is up rather than at
    /// boot, as a create on a root disk attaches them. `cold_boot` is the
    /// boot's slot, given back once the agent accepts.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id()))]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn boot(
        &self,
        mut spec: MachineSpec,
        request: burrow_proto::guest::v1::HandshakeRequest,
        agent_timeout: std::time::Duration,
        upgrade: Option<&guestconn::GuestUpgrade>,
        hotplugged: &[common::VolumeMount],
        cold_boot: crate::coldboot::ColdBoot,
        trace: &OpTrace,
    ) -> Result<(), Status> {
        self.forget_agent().await;
        let mut slot = self.clear_stale_vmm(VMM_SLOT_WAIT).await?;
        if slot.is_some() {
            return Err(Status::failed_precondition("sandbox is already running"));
        }
        if self.state.load(std::sync::atomic::Ordering::Relaxed)
            != common::SandboxState::Stopped as i32
        {
            return Err(Status::failed_precondition(
                "sandbox is not stopped; resume a suspended one instead",
            ));
        }
        // The guest starts its command ids over.
        self.logs.clear();
        let is_machine = spec.guest.os().is_machine();
        if is_machine {
            self.cut_mac_disk().await;
            crate::macnode::seed(&spec.workdir, &request.inspection_ca_pem).await;
        }
        let mut sealed = spec.clone();
        secrets::sandbox_keys()
            .prepare(self.id(), &mut sealed)
            .await?;
        let deferred = crate::diskio::defer(&mut sealed);
        trace.mark("prepare");
        let mut vm = Vm::boot(sealed)
            .await
            .map_err(|err| Status::internal(format!("boot failed: {err}")))?;
        trace.mark_with("vmm", vm.phases().to_string());
        trace.attach(vm.probe());
        let connected =
            guestconn::connect_unless_crashed(vm.guest(), &spec.workdir, agent_timeout).await;
        trace.mark("kernel boot and vsock connect");
        drop(cold_boot);
        let (agent, _) = match connected {
            Ok(ready) => ready,
            Err(err) => {
                let failure = NoAgent::Unreachable(agent_timeout, error_chain(&*err));
                let reason = no_agent_reason(&mut vm, failure).await;
                let _ = vm.kill().await;
                return Err(Status::internal(reason));
            }
        };
        if let Err(err) = storage::attach_volumes(&vm, hotplugged, 0, spec.guest).await {
            let _ = vm.kill().await;
            return Err(err);
        }
        let guest_os = spec.guest;
        storage::describe_volumes(&mut spec, hotplugged, guest_os);
        trace.mark("volumes");
        let handshook = guestconn::handshake_upgrading(
            agent,
            vm.guest(),
            request,
            upgrade,
            agent_timeout,
            trace,
        )
        .await;
        trace.mark("handshake");
        if let Err(err) = handshook {
            let failure = NoAgent::Handshake(err.message().to_string());
            let reason = no_agent_reason(&mut vm, failure).await;
            let _ = vm.kill().await;
            return Err(Status::internal(reason));
        }
        if let Err(err) = crate::diskio::apply(&mut vm, &deferred).await {
            let _ = vm.kill().await;
            return Err(err);
        }
        start_cpu_cap(&vm, &spec.limits, self.id());
        self.handshake.send_replace(Handshake::Done);
        self.touch();
        tracing::info!(
            sandbox = self.id(),
            boot_ms = vm.boot_latency().as_millis() as u64,
            "sandbox booted"
        );
        *slot = Some(vm);
        *self.spec.lock().unwrap() = spec;
        self.set_state(common::SandboxState::Running);
        let guest = slot.as_ref().map(Vm::guest);
        drop(slot);
        if let Some(guest) = guest.filter(|_| is_machine) {
            self.fill_mac_disk(guest).await;
        }
        Ok(())
    }

    /// Cuts a macOS guest's disk image to the size a shrink recorded, its
    /// container having been shrunk while it ran. A failure leaves the disk
    /// as big as it was, which the guest boots on as before.
    async fn cut_mac_disk(&self) {
        let (recorded, actual) = (self.disk_mib(), size_mib(&self.disk_path()));
        if recorded >= actual {
            return;
        }
        match crate::macnode::cut_disk(&self.workdir, recorded).await {
            Ok(()) => tracing::info!(
                sandbox = self.id(),
                from_mib = actual,
                disk_mib = recorded,
                "cut a macOS sandbox's disk to its shrunk container"
            ),
            Err(err) => tracing::warn!(
                sandbox = self.id(),
                err = err.message(),
                "could not cut a macOS sandbox's disk; it boots at {actual} MiB"
            ),
        }
    }

    /// Has the guest's container take the space a grow added while it was
    /// shut down, on the first boot after the grow and on no other. The
    /// request stays until the guest has done it.
    async fn fill_mac_disk(&self, guest: GuestAddr) {
        if !crate::macnode::is_fill_requested(&self.workdir).await {
            return;
        }
        let filled = async {
            container_agent(guest)
                .await?
                .root_disk(burrow_proto::guest::v1::RootDiskRequest {
                    op: burrow_proto::guest::v1::root_disk_request::Op::Grow as i32,
                    ..Default::default()
                })
                .await
                .map(tonic::Response::into_inner)
        }
        .await;
        match filled {
            Ok(filled) => {
                crate::macnode::clear_fill(&self.workdir).await;
                tracing::info!(
                    sandbox = self.id(),
                    container_mib = filled.size_bytes / burrow_common::disk::MIB,
                    "a macOS guest's container took its grown disk"
                );
            }
            Err(err) => tracing::warn!(
                sandbox = self.id(),
                err = err.message(),
                "a macOS guest's container did not take its grown disk; it tries again on its \
                 next boot"
            ),
        }
    }

    /// Writes the same snapshot a suspend would and leaves the guest running.
    ///
    /// The chain is extended exactly as [`Self::suspend`] extends it, in the
    /// same order and for the same reason: what reached disk is the truth, so
    /// the chain names the new layer before the guest is allowed to dirty
    /// another page. Only the end differs, the VM being resumed rather than
    /// killed.
    ///
    /// Failure never leaves the sandbox between states. A snapshot that fails
    /// wrote nothing and the guest goes back to running; a resume that fails
    /// after a snapshot that succeeded leaves a sandbox that *is* its snapshot,
    /// so it is suspended cleanly and `resume` brings it back.
    ///
    /// `capture`, when given, is where the guest's disk is cloned to while it
    /// is paused, so the disk a fork or a snapshot takes is the one the memory
    /// just written describes rather than one the guest has written to since.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id(), diff))]
    /// Also clones each `(image, dest)` in `also` while the guest is paused,
    /// so volumes are captured at the instant its memory is. Returns how long
    /// the guest was paused.
    ///
    /// `is_synced` has the guest write its page cache back first, for a
    /// capture that may outlive the memory it was taken with.
    pub(super) async fn checkpoint(
        &self,
        capture: Option<&Path>,
        also: &[(PathBuf, PathBuf)],
        is_synced: bool,
    ) -> Result<std::time::Duration, Status> {
        // As in a suspend: a fork restores whatever the snapshot caught.
        self.await_handshake().await?;
        if is_synced {
            self.sync_guest().await;
        }
        let mut slot = self.vm.lock().await;
        let Some(vm) = slot.as_ref() else {
            return Err(Status::failed_precondition(
                "sandbox is suspended; resume it first",
            ));
        };

        let chain = self.memory_chain.lock().await.clone();
        let diff =
            !chain.is_empty() && vm.capabilities().is_diff_snapshot_supported && vm.can_map_diff();
        tracing::Span::current().record("diff", diff);
        let next = Layout::diff(chain.len());

        let paused = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        let result = async {
            vm.pause().await?;
            phases.mark("pause");
            if diff {
                vm.write_diff(&next, &chain).await
            } else {
                vm.snapshot().await.map(|()| burrow_vmm::Sealing::done())
            }
        }
        .await;
        phases.mark("snapshot");

        let sealing = match result {
            Ok(sealing) => sealing,
            Err(err) => {
                // Nothing usable was written; the VM is only paused.
                let _ = vm.resume().await;
                return Err(Status::internal(format!("snapshot failed: {err}")));
            }
        };
        if let Some(capture) = capture
            && let Err(err) = async {
                crate::rootdisk::clone(&self.disk_path(), capture).await?;
                crate::datadisk::capture(&self.workdir, capture).await
            }
            .await
        {
            let _ = vm.resume().await;
            return Err(Status::internal(format!("capturing the disk: {err}")));
        }
        for (image, dest) in also {
            if let Err(err) = crate::rootdisk::clone(image, dest).await {
                let _ = vm.resume().await;
                return Err(Status::internal(format!("capturing a volume: {err}")));
            }
        }
        phases.mark("capture");
        // While the guest is still paused, so the mark holds no output the
        // snapshot does not.
        self.logs.mark_checkpoint();

        let tpm = capture
            .filter(|_| self.has_tpm())
            .and_then(|capture| self.tpm_capture(capture));
        // The guest runs again as soon as the VMM has written the snapshot;
        // its memory is sealed into place behind it, from a copy the guest
        // no longer touches. A TPM capture restores from the layer, so it
        // waits for it.
        let (resumed, paused_for, sealed) = match tpm {
            Some(_) => (Ok(()), None, sealing.finish().await),
            None => {
                let resumed = vm.resume().await;
                let paused_for = paused.elapsed();
                phases.mark("resume");
                (resumed, Some(paused_for), sealing.finish().await)
            }
        };
        if let Err(err) = sealed {
            if tpm.is_some() {
                let _ = vm.resume().await;
            }
            return Err(Status::internal(format!("snapshot failed: {err}")));
        }
        phases.mark("seal");

        {
            let mut current = self.memory_chain.lock().await;
            if diff {
                current.push(next.clone());
            } else {
                *current = self.layout().memory.map(String::from).into_iter().collect();
                Self::remove_stale_diffs(&self.workdir, false).await;
            }
        }

        if let Some(tpm) = tpm {
            let written = match diff {
                true => Some(next.as_str()),
                false => self.layout().memory,
            };
            if let Err(err) = self.sync_snapshot(written).await {
                let _ = vm.resume().await;
                return Err(err);
            }
            return self.restore_past_tpm(slot, &tpm, paused).await;
        }

        let paused_for = paused_for.unwrap_or_else(|| paused.elapsed());
        tracing::debug!(
            sandbox = self.id(),
            paused_ms = paused_for.as_millis() as u64,
            %phases,
            "checkpoint timing"
        );
        if let Err(err) = resumed {
            let vm = slot.take().expect("the vm was present a moment ago");
            self.forget_agent().await;
            self.enter_suspended();
            self.retire_usage(&vm).await;
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = self.id(), %err, "vmm did not stop after a failed resume");
            }
            return Err(Status::internal(format!(
                "checkpoint written but the guest could not be resumed; \
                 the sandbox is suspended and can be resumed: {err}"
            )));
        }

        // The pause severed the guest's vsock, so the cached channel now points
        // at a connection that no longer exists. Dropping it here is what stops
        // the next exec failing as though the guest itself were broken.
        self.forget_agent().await;
        Ok(paused_for)
    }

    /// Ends a checkpoint of a TPM guest, paused with its snapshot written:
    /// packs its TPM's state into `tpm` and restores the guest from that
    /// snapshot. swtpm answers one control connection at a time, which the
    /// running VMM holds, so the state is read once that VMM has stopped and
    /// had the emulator store its volatile state, which the restore resumes
    /// from. The guest carries on from the instant it was paused, as after a
    /// resume. A guest that cannot be restored is left suspended on the
    /// snapshot.
    async fn restore_past_tpm(
        &self,
        mut slot: tokio::sync::MutexGuard<'_, Option<Vm>>,
        tpm: &Path,
        paused: std::time::Instant,
    ) -> Result<std::time::Duration, Status> {
        let vm = slot.take().expect("the vm was present a moment ago");
        self.retire_usage(&vm).await;
        if let Err(err) = vm.kill().await {
            tracing::error!(sandbox = self.id(), %err, "vmm did not stop for a TPM capture");
        }
        let packed = match self.tpm_dir() {
            Some(dir) => crate::tpm::pack(&dir, tpm).await,
            None => Err(Status::internal("the sandbox's TPM has no directory")),
        };
        let mut spec = self.spec.lock().unwrap().clone();
        spec.restore.memory.chain = self.memory_chain.lock().await.clone();
        let limits = spec.limits.clone();
        secrets::sandbox_keys()
            .prepare(self.id(), &mut spec)
            .await?;
        let restored = Vm::restore(spec, true).await;
        let paused_for = paused.elapsed();
        self.forget_agent().await;
        match restored {
            Ok(vm) => {
                start_cpu_cap(&vm, &limits, self.id());
                *slot = Some(vm);
            }
            Err(err) => {
                self.enter_suspended();
                return Err(Status::internal(format!(
                    "checkpoint written but the guest could not be restored after its TPM was \
                     captured; the sandbox is suspended and can be resumed: {err}"
                )));
            }
        }
        packed?;
        Ok(paused_for)
    }

    /// Clones a macOS sandbox's machine into `dest` for a cold boot, with its
    /// image environment. A running guest flushes its writes and is paused
    /// for the clone, which is crash-consistent at that instant. The pause,
    /// clone and resume run on a task of their own, so a caller that gives up
    /// cannot leave the guest paused.
    pub(super) async fn capture_machine(
        self: &Arc<Self>,
        dest: &Path,
        environment: &crate::oci::ImageEnvironment,
    ) -> Result<(), Status> {
        if self.is_running() {
            self.await_handshake().await?;
            self.sync_guest().await;
        }
        let (sandbox, to) = (Arc::clone(self), dest.to_path_buf());
        tokio::spawn(async move {
            let captured = sandbox.capture_paused(&to).await;
            // A macOS guest's clock falls back to its own across a pause.
            if sandbox.is_running()
                && let Err(err) = sandbox.sync_clock().await
            {
                tracing::debug!(sandbox = sandbox.id(), %err, "guest clock not synced after a capture");
            }
            captured
        })
        .await
        .map_err(|err| Status::internal(format!("the capture did not finish: {err}")))??;
        crate::oci::keep_environment(dest, environment)
            .await
            .map_err(|err| Status::internal(format!("keeping the image environment: {err}")))
    }

    /// [`Self::capture_machine`]'s clone, under a paused guest when it runs.
    /// A clone past its deadline is given up on. A guest that cannot be
    /// resumed is stopped on its disk rather than left paused while it reads
    /// as running.
    async fn capture_paused(&self, dest: &Path) -> Result<(), Status> {
        let capture = |dest: &Path| {
            let (from, to) = (self.workdir.clone(), dest.to_path_buf());
            async move {
                match tokio::time::timeout(CAPTURE_TIMEOUT, crate::macnode::capture(&from, &to))
                    .await
                {
                    Ok(captured) => captured
                        .map_err(|err| Status::internal(format!("capturing the machine: {err}"))),
                    Err(_) => Err(Status::deadline_exceeded(format!(
                        "cloning the machine took longer than {}s",
                        CAPTURE_TIMEOUT.as_secs()
                    ))),
                }
            }
        };
        let mut slot = self.vm.lock().await;
        let Some(vm) = slot.as_ref() else {
            return capture(dest).await;
        };
        let mut phases = burrow_vmm::Phases::start();
        vm.pause()
            .await
            .map_err(|err| Status::internal(format!("pausing the guest: {err}")))?;
        phases.mark("pause");
        let captured = capture(dest).await;
        phases.mark("clone");
        let mut resumed = vm.resume().await;
        for _ in 1..RESUME_ATTEMPTS {
            if resumed.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            resumed = vm.resume().await;
        }
        phases.mark("resume");
        tracing::debug!(sandbox = self.id(), %phases, "captured a running macOS machine");
        if let Err(err) = resumed {
            let vm = slot.take().expect("the vm was present a moment ago");
            self.retire_usage(&vm).await;
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = self.id(), %err, "vmm did not stop");
            }
            drop(slot);
            self.forget_agent().await;
            return Err(Status::internal(format!(
                "the guest paused for a capture could not be resumed, so it was stopped on its \
                 disk: {err}"
            )));
        }
        captured
    }

    /// Flattens the memory chain when it is longer than `depth`.
    ///
    /// Safe with the guest running: `merge_chain` renames a new file over the
    /// base and the diffs are only unlinked, so the page-fault handler keeps
    /// serving the inodes it already holds open.
    pub(super) async fn compact_past(&self, depth: usize) {
        if self.memory_chain.lock().await.len() > depth {
            self.compact_memory_chain().await;
        }
    }

    /// Copies everything a fork needs into `dest`, and the command logs into
    /// `logs`, returning the child's memory chain. `capture` is the disk a
    /// checkpoint cloned while the guest was paused, moved in as the child's;
    /// without one the source is not running and its disk is cloned as is.
    ///
    /// The VM slot is held throughout, so a suspend, resume or checkpoint
    /// cannot add a layer to the chain half way through copying it.
    ///
    /// The chain is copied whole rather than flattened: the restore path
    /// already reads a chain, being how every suspended sandbox comes back, and
    /// flattening here would put an extra full-image rewrite on the fork's
    /// critical path for a cost the child pays lazily anyway.
    pub(super) async fn stage_fork(
        &self,
        dest: &Path,
        logs: Option<&Path>,
        capture: Option<&Path>,
    ) -> Result<Vec<String>, Status> {
        self.durable.settle_memory().await;
        let _slot = self.vm.lock().await;
        let chain = self.memory_chain.lock().await.clone();
        if chain.is_empty() {
            return Err(Status::failed_precondition(
                "sandbox has no snapshot to fork from",
            ));
        }

        let io =
            |what: &str, err: std::io::Error| Status::internal(format!("forking {what}: {err}"));

        // Read-only for the guest's whole life, and already links to the
        // template; another link costs nothing and shares the same pages.
        for file in [crate::boot::file(self.guest_os()), TEMPLATE_ROOTFS] {
            crate::rootdisk::link_or_clone(&self.workdir.join(file), &dest.join(file))
                .await
                .map_err(|err| io(file, err))?;
        }
        crate::datadisk::link_images(&self.workdir, dest)
            .await
            .map_err(|err| io("the data disk images", err))?;
        // Small, and the child writes its own over it on its first suspend.
        let state = self.layout().state;
        burrow_vmm::beneath::copy(&self.workdir.join(state), &dest.join(state))
            .map_err(|err| io(state, err))?;

        // The chain is linked, not copied. A layer is never written again
        // once it exists: a suspend writes a new diff, and a flatten renames
        // a merged base into place and unlinks the old names, so the child's
        // links keep serving the bytes the source had at the fork. The base
        // is already a link to the template's warm image for the same reason.
        for file in &chain {
            crate::rootdisk::link_or_clone(&self.workdir.join(file), &dest.join(file))
                .await
                .map_err(|err| io(file, err))?;
        }
        // The files both sides write: clones, which share their blocks
        // where the filesystem can.
        let disk = crate::rootdisk::ROOT_DISK;
        match capture {
            Some(capture) => {
                if tokio::fs::rename(capture, dest.join(disk)).await.is_err() {
                    crate::rootdisk::clone(capture, &dest.join(disk))
                        .await
                        .map_err(|err| io(disk, err))?;
                    let _ = tokio::fs::remove_file(capture).await;
                }
                let count = crate::datadisk::disks_in(&self.workdir);
                crate::datadisk::place_capture(capture, dest, count)
                    .await
                    .map_err(|err| io("the data disks", err))?;
            }
            None => {
                crate::rootdisk::clone(&self.workdir.join(disk), &dest.join(disk))
                    .await
                    .map_err(|err| io(disk, err))?;
                crate::datadisk::clone_disks(&self.workdir, dest)
                    .await
                    .map_err(|err| io("the data disks", err))?;
            }
        }
        // The TPM a checkpoint captured with the disk, or a suspended
        // guest's, whose emulator stored its volatile state as it stopped.
        if self.has_tpm() {
            let dest = dest.join(crate::tpm::FILE);
            match capture.and_then(|capture| self.tpm_capture(capture)) {
                Some(captured) => crate::tpm::place(&captured, &dest)
                    .await
                    .map_err(|err| io(crate::tpm::FILE, err))?,
                None => match self.tpm_dir() {
                    Some(dir) => crate::tpm::pack(&dir, &dest).await?,
                    None => return Err(Status::internal("the sandbox's TPM has no directory")),
                },
            }
        }
        // The child's guest holds the same command table, so it needs the
        // output too: without it, a command that finished before the fork
        // replays nothing.
        if let Some(logs) = logs {
            let (source, logs) = (Arc::clone(&self.logs), logs.to_path_buf());
            tokio::task::spawn_blocking(move || source.copy_to(&logs))
                .await
                .map_err(|err| Status::internal(format!("forking command logs: {err}")))?
                .map_err(|err| io("command logs", err))?;
        }
        Ok(chain)
    }

    /// Copies everything a snapshot object needs into `dest`.
    ///
    /// The same files a fork stages, plus the shape they were taken with:
    /// Firecracker restores a machine configuration from the snapshot rather
    /// than from what a later caller asks for, and a snapshot that outlives its
    /// sandbox has nothing else left to read it from.
    pub(super) async fn stage_snapshot(
        &self,
        dest: &Path,
        capture: Option<&Path>,
    ) -> Result<crate::snapshot::Staged, Status> {
        let chain = self
            .stage_fork(
                dest,
                Some(&dest.join(crate::snapshot::COMMAND_LOGS)),
                capture,
            )
            .await?;
        let (kernel, inspection_root, volumes) = {
            let record = self.base_record.lock().unwrap();
            (
                record.kernel.clone(),
                record.inspection_root_digest.clone(),
                record.policy.clone().unwrap_or_default().volumes,
            )
        };
        let cpu = self.recorded_cpu();
        Ok(crate::snapshot::Staged {
            sandbox_id: self.id.clone(),
            template: self.template_ref(),
            build_digest: crate::template::record_digest(&self.build),
            hypervisor: self.hypervisor,
            guest_os: self.guest_os(),
            vcpus: self.vcpus(),
            mem_mib: self.mem_mib(),
            boot_mem_mib: self.boot_mem_mib(),
            max_mem_mib: self.max_mem_mib(),
            max_vcpus: self.recorded_max_vcpus(),
            is_nested_virt_enabled: self.is_nested_virt_enabled(),
            disk_mib: size_mib(&dest.join(crate::rootdisk::ROOT_DISK)),
            kernel,
            chain,
            inspection_root,
            is_disk_only: false,
            cpu,
            volumes,
        })
    }

    /// What memory this sandbox's guest saves records of its CPU.
    pub fn recorded_cpu(&self) -> crate::cpuid::Cpu {
        let guest = self.base_record.lock().unwrap().guest_cpu.clone();
        crate::cpuid::recorded(guest.as_ref(), self.hypervisor)
    }

    /// A macOS sandbox's disk snapshot, staged into `dest`: its machine as
    /// [`Self::capture_machine`] takes it, at the shape it has now.
    pub(super) async fn stage_machine_snapshot(
        self: &Arc<Self>,
        dest: &Path,
        environment: &crate::oci::ImageEnvironment,
    ) -> Result<crate::snapshot::Staged, Status> {
        self.capture_machine(dest, environment).await?;
        let _ = tokio::fs::remove_file(dest.join(burrow_vmm::VZ_MACHINE_ID_FILE)).await;
        Ok(crate::snapshot::Staged {
            sandbox_id: self.id.clone(),
            template: self.template_ref(),
            build_digest: crate::template::record_digest(&self.build),
            hypervisor: self.hypervisor,
            guest_os: self.guest_os(),
            vcpus: self.vcpus(),
            mem_mib: self.mem_mib(),
            boot_mem_mib: self.boot_mem_mib(),
            max_mem_mib: self.max_mem_mib(),
            max_vcpus: self.recorded_max_vcpus(),
            is_nested_virt_enabled: false,
            disk_mib: size_mib(&dest.join(burrow_vmm::VZ_DISK_FILE)),
            kernel: None,
            chain: Vec::new(),
            inspection_root: String::new(),
            is_disk_only: true,
            cpu: crate::cpuid::host().clone(),
            volumes: Vec::new(),
        })
    }
}

/// Where the state a new sandbox restores from comes from.
///
/// A live sandbox and a snapshot object hold the same files under the same
/// names, which is what makes both restorable, so they differ only in the copy.
/// How long cloning a paused macOS machine may hold it paused.
const CAPTURE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Tries at resuming a guest paused for a capture before it is stopped.
const RESUME_ATTEMPTS: usize = 3;

/// A Mac's auxiliary storage, which its machine writes like a disk and its
/// restore reads back as the save left it.
fn aux_storage(boot: &burrow_vmm::Boot) -> Option<String> {
    match boot {
        #[cfg(target_os = "macos")]
        burrow_vmm::Boot::MacOs(boot) => Some(boot.aux.clone()),
        _ => None,
    }
}
