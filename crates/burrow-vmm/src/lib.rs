//! The hypervisor-neutral VM interface the daemon drives.
//!
//! A sandbox runs under one hypervisor, chosen when it is created and fixed for
//! its life. Everything the daemon does to a VM goes through [`Vm`], and
//! everything it decides about one comes from [`Capabilities`]: a lifecycle
//! path asks whether the backend can take a diff or hotplug a drive, never
//! which backend it is talking to.
//!
//! Each backend is a driver: a type implementing the crate's `Driver` trait,
//! whose defaults refuse what a backend cannot do. [`Vm`] holds one as a
//! `Box<dyn Driver>`, picked from [`Backend`] in one place, and adds what is
//! the same under every backend: the cgroup, the vsock address, the memory
//! resize loop.

mod acl;
pub mod beneath;
mod caps;
mod cgroup;
mod child;
pub mod console;
mod cpu;
mod driver;
mod error;
mod guest;
mod http;
pub mod jail;
mod pit;
pub mod probe;
mod process;
mod rlimit;
mod snapfile;
mod spec;
mod vsock;

pub mod cloud_hypervisor;
pub mod firecracker;
pub mod memfile;
pub mod scratch;
pub mod sealed;
pub mod swtpm;
#[cfg(target_os = "macos")]
pub mod vz;

use std::time::Duration;

pub use acl::plain_mode;
pub use caps::{
    Capabilities, HypervisorExt, Layout, VZ_AUX_FILE, VZ_DISK_FILE, VZ_HARDWARE_MODEL_FILE,
    VZ_MACHINE_ID_FILE, VZ_REQUIREMENTS_FILE, VZ_SAVE_FILE, is_nested_virt_supported,
};
pub use cgroup::{Cgroup, Limits, is_io_weight_supported, sweep_empty_cgroups};
pub use cloud_hypervisor::{ChJail, CloudHypervisorConfig};
pub use cpu::{
    ADDRESS_LEAF, ARCH_CAPABILITIES_BIT, ARCH_CAPABILITIES_MSR, CpuTemplate, Register,
    host_arch_capabilities,
};
use driver::{Driver, Launched};
pub use error::{Error, Result};
pub use firecracker::{FirecrackerConfig, IoEngine, Jail, MemorySource, PageSource, Throttled};
pub use guest::{DISPLAY_UDS, GUEST_CID, GuestAddr, VSOCK_UDS};
pub use jail::{JailLayout, UidRange};
pub use memfile::{data_extents, merge_chain};
pub use spec::{
    Backend, Boot, ConsoleSpec, CpuSpec, DISPLAY_OVERHEAD_MIB, Devices, DisplaySpec, DriveSpec,
    EARLY_WINDOW, MachineSpec, MemorySpec, NetSpec, RESIDENT_PLAN, RestoreMemory, RestoreSpec,
    STALLED_PLAN, TpmSpec,
};
#[cfg(target_os = "macos")]
pub use vz::{MacOsBoot, Requirements, VzConfig};

/// `console=ttyS0` is the guest serial port, which both backends capture to
/// the VM's console log; `panic=1 reboot=k` makes a panicking guest exit the
/// VMM rather than hang.
/// `pci=off` is deliberately absent: virtio devices sit on a PCI bus so that
/// volumes can be hotplugged onto a sandbox restored from a warm snapshot, and
/// a guest told to ignore the bus would never see them.
/// `memhp_default_state=online_movable` onlines memory virtio-mem plugs as
/// soon as it arrives, there being no udev in the guest to do it, and in
/// ZONE_MOVABLE, which the kernel keeps its own allocations out of so that the
/// memory can be emptied and unplugged again.
/// `i8042.dumbkbd` binds Firecracker's keyboard controller without probing
/// it: the controller answers none of the keyboard's commands, and waiting
/// out each one held the boot for half a second. It is a no-op on a guest
/// without one.
pub const DEFAULT_BOOT_ARGS: &str =
    "console=ttyS0 reboot=k panic=1 memhp_default_state=online_movable i8042.dumbkbd";

/// What a guest's memory moves in, the virtio-mem block size both backends
/// use.
pub const MEMORY_BLOCK_MIB: u32 = 2;
/// What a hotplug region is sized in: Firecracker's slot, and Cloud
/// Hypervisor's alignment for a virtio-mem region.
pub const MEMORY_REGION_ALIGN_MIB: u32 = 128;
/// What an ACPI memory hotplug adds at least and in multiples of: Cloud
/// Hypervisor's DIMM alignment.
pub const ACPI_MEMORY_BLOCK_MIB: u32 = 128;
/// How many ACPI memory hotplugs a running guest can take, Cloud
/// Hypervisor's DIMM slots.
pub const ACPI_MEMORY_SLOTS: usize = 8;

/// How long, in microseconds, a disk queue's VMM thread keeps polling for
/// the guest's next request after completing some, under both backends
/// (their cav-re forks). A request the guest queues meanwhile costs it no
/// VM exit and the thread no wakeup, which shortens each request at low
/// queue depth. The thread polls only right after completions, so an idle
/// disk costs nothing.
pub(crate) const DISK_POLL_US: u32 = 25;

/// Where a VM start spent its time, phase by phase, in the order they ran.
#[derive(Debug, Clone, Default)]
pub struct Phases {
    marks: Vec<Phase>,
    last: Option<std::time::Instant>,
}

/// One phase: what it took, and whether it ran inside or beside the phases
/// marked one after another rather than as one of them.
#[derive(Debug, Clone, Copy)]
pub struct Phase {
    pub name: &'static str,
    pub took: Duration,
    pub is_nested: bool,
}

impl Phases {
    pub fn start() -> Self {
        Self {
            marks: Vec::new(),
            last: Some(std::time::Instant::now()),
        }
    }

    /// Starts timing again from now, leaving out the time since the last mark.
    pub fn restart(&mut self) {
        self.last = Some(std::time::Instant::now());
    }

    /// Charges the time since the previous mark to `name`.
    pub fn mark(&mut self, name: &'static str) {
        let now = std::time::Instant::now();
        let since = self.last.replace(now).unwrap_or(now);
        self.marks.push(Phase {
            name,
            took: now - since,
            is_nested: false,
        });
    }

    /// Records a phase that ran alongside the others, without moving the mark.
    pub fn add(&mut self, name: &'static str, took: Duration) {
        self.marks.push(Phase {
            name,
            took,
            is_nested: true,
        });
    }

    /// Records `other`'s phases as having run inside the last one marked.
    pub fn append(&mut self, other: &Phases) {
        self.marks.extend(other.marks.iter().map(|phase| Phase {
            is_nested: true,
            ..*phase
        }));
    }

    /// Each phase, in the order recorded.
    pub fn marks(&self) -> &[Phase] {
        &self.marks
    }
}

impl std::fmt::Display for Phases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, phase) in self.marks.iter().enumerate() {
            let sep = if index == 0 { "" } else { " " };
            write!(
                f,
                "{sep}{}={:.1}",
                phase.name,
                phase.took.as_secs_f64() * 1000.0
            )?;
        }
        Ok(())
    }
}

/// The rest of writing a snapshot's memory into place, once the VMM has
/// written the snapshot.
pub struct Sealing(Option<std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>>);

impl Sealing {
    pub fn done() -> Self {
        Self(None)
    }

    pub fn pending(rest: impl std::future::Future<Output = Result<()>> + Send + 'static) -> Self {
        Self(Some(Box::pin(rest)))
    }

    pub async fn finish(self) -> Result<()> {
        match self.0 {
            Some(rest) => rest.await,
            None => Ok(()),
        }
    }
}

/// A VM restore under way: its VMM started, its snapshot not yet loaded.
pub struct Restoring(Pending);

enum Pending {
    Launched(Box<dyn Launched>),
    /// A backend that starts and loads in one step, which happens at load.
    Later(Box<MachineSpec>),
}

impl Restoring {
    pub async fn load(self, resume: bool) -> Result<Vm> {
        match self.0 {
            Pending::Launched(vm) => Vm(vm.load(resume).await?).restrict_display().await,
            Pending::Later(spec) => Vm::restore(*spec, resume).await,
        }
    }

    pub async fn abandon(self) {
        if let Pending::Launched(vm) = self.0 {
            vm.abandon().await;
        }
    }
}

pub use burrow_common::hypervisor::{BootMethod, Guest, GuestOs, Hypervisor, TemplateKind};

/// One drive's I/O as its VMM counted it, since the VM started.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DriveIo {
    pub id: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub reads: u64,
    pub writes: u64,
}

const MEMORY_POLL: Duration = Duration::from_millis(50);
/// How long a guest may make no progress plugging or unplugging before it is
/// taken to have stopped where it is.
const MEMORY_STALL: Duration = Duration::from_secs(3);
const MEMORY_TIMEOUT: Duration = Duration::from_secs(120);

/// A running (or paused) VM under any backend, driven through its backend's
/// driver.
pub struct Vm(Box<dyn Driver>);

/// Commits a booting guest's writable drives on the host while it boots.
/// The guest flushes its root disk as it mounts it, and a disk cloned or
/// grown moments before would otherwise be committed then, with the guest
/// waiting.
fn commit_drives(spec: &MachineSpec) {
    let paths: Vec<String> = spec
        .devices
        .drives
        .iter()
        .filter(|drive| !drive.is_read_only)
        .map(|drive| drive.path.clone())
        .collect();
    if paths.is_empty() {
        return;
    }
    let workdir = spec.workdir.clone();
    std::thread::spawn(move || {
        for path in paths {
            if let Err(err) = beneath::Dir::open(&workdir)
                .and_then(|dir| dir.file(&path))
                .and_then(|file| file.sync_all())
            {
                tracing::debug!(drive = path, %err, "could not commit a drive");
            }
        }
    });
}

impl Vm {
    /// Starts a VM and boots its guest from [`MachineSpec::boot`].
    pub async fn boot(spec: MachineSpec) -> Result<Self> {
        spec.capabilities().check(&spec, None)?;
        commit_drives(&spec);
        Self(driver::boot(spec).await?).restrict_display().await
    }

    /// Starts the VMM for [`Restoring::load`], before the snapshot it loads
    /// need be in `spec.workdir`, so the two can be made ready together.
    pub async fn launch(spec: MachineSpec) -> Result<Restoring> {
        if !driver::launches_apart(&spec.backend) {
            return Ok(Restoring(Pending::Later(Box::new(spec))));
        }
        spec.capabilities().check(&spec, Some(&spec.restore))?;
        Ok(Restoring(Pending::Launched(driver::launch(spec).await?)))
    }

    /// Starts a VM from the snapshot in `spec.workdir` instead of booting.
    /// `spec` must describe the same machine the snapshot was taken of.
    pub async fn restore(spec: MachineSpec, resume: bool) -> Result<Self> {
        spec.capabilities().check(&spec, Some(&spec.restore))?;
        Self(driver::restore(spec, resume).await?)
            .restrict_display()
            .await
    }

    /// Leaves the display socket the VMM bound to its own uid alone, for
    /// burrowd, as root, to connect to.
    async fn restrict_display(self) -> Result<Self> {
        if let Some(socket) = self.display() {
            snapfile::restrict(&socket).await?;
        }
        Ok(self)
    }

    pub fn hypervisor(&self) -> Hypervisor {
        self.0.hypervisor()
    }

    pub fn capabilities(&self) -> Capabilities {
        self.hypervisor().capabilities()
    }

    /// Where the guest's vsock listeners are reached from the host.
    pub fn guest(&self) -> GuestAddr {
        GuestAddr::in_workdir(self.0.workdir())
    }

    /// The display socket, for a VM with a display.
    pub fn display(&self) -> Option<std::path::PathBuf> {
        self.0.display()
    }

    /// Tells the display the guest turns a wheel's scrolling around, so that
    /// it turns its wheel events around and a scroll goes the way it goes on
    /// every other guest.
    pub fn set_scroll_inverted(&self, is_inverted: bool) {
        self.0.set_scroll_inverted(is_inverted)
    }

    /// Waits for a guest vsock listener to accept, which is the agent's
    /// readiness signal.
    pub async fn wait_for_vsock(&self, port: u32, timeout: Duration) -> Result<Duration> {
        self.guest().wait(port, timeout).await
    }

    /// The VMM's pid; for vz, the XPC service the framework spawned for the
    /// machine.
    pub fn pid(&self) -> Option<u32> {
        self.0.pid()
    }

    /// Whether the VMM process has exited on its own. A vz machine runs in a
    /// service process this node does not own, so it never reads as exited.
    pub fn has_exited(&mut self) -> bool {
        self.0
            .process_mut()
            .is_some_and(|process| process.has_exited())
    }

    /// The phases of this VM's start; empty for a backend that does not
    /// record them.
    pub fn phases(&self) -> Phases {
        self.0.phases()
    }

    /// From spawning the VMM to a guest that is running or ready to.
    pub fn boot_latency(&self) -> Duration {
        self.0.boot_latency()
    }

    /// Host CPU this VM has consumed, in microseconds; `None` without a
    /// cgroup, or for a vz machine whose process could not be found.
    pub fn cpu_usage_usec(&self) -> Option<u64> {
        self.0.cpu_usage_usec()
    }

    /// Where the host reads this VM's CPU, pressure, vCPU threads and memory
    /// serving from, apart from the VM.
    pub fn probe(&self) -> probe::Probe {
        probe::Probe {
            cgroup: self
                .0
                .process()
                .and_then(|process| process.cgroup())
                .map(|cgroup| cgroup.path().to_path_buf()),
            pid: self.pid(),
            faults: self.0.fault_stats(),
        }
    }

    /// How the VMM process ended, once it has.
    pub fn exit_status(&mut self) -> Option<std::process::ExitStatus> {
        self.0.process_mut()?.exit_status()
    }

    /// The last of what the VMM itself printed. Firecracker's goes to the
    /// console log with the guest's.
    pub async fn vmm_log_tail(&self, lines: usize) -> String {
        match self.process() {
            Some(process) => process.output_tail(lines).await,
            None => String::new(),
        }
    }

    /// The last of the guest's serial console. A macOS guest writes nothing
    /// to one.
    pub async fn console_tail(&self, lines: usize) -> String {
        self.0.console_tail(lines).await
    }

    /// Writes to the guest serial console, for dev and rescue only.
    pub async fn console_write(&mut self, input: &str) -> Result<()> {
        self.0.console_write(input).await
    }

    pub async fn pause(&self) -> Result<()> {
        self.0.pause().await
    }

    /// Presses the machine's ACPI power button, where the backend has one.
    pub async fn power_button(&self) -> Result<()> {
        self.0.power_button().await
    }

    /// Waits up to `timeout` for the VMM process to exit on its own, as it
    /// does once its guest has powered off. Returns whether it has.
    pub async fn wait_exited(&mut self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.has_exited() {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn resume(&self) -> Result<()> {
        self.0.resume().await
    }

    /// Snapshots a **paused** VM in full, into its [`Layout`].
    pub async fn snapshot(&self) -> Result<()> {
        let _outside = self.snapshotting();
        self.0.snapshot().await
    }

    /// Snapshots a **paused** VM's dirtied pages into `mem_file`, layered over
    /// `below`, the chain its memory is now, oldest first. Only where
    /// [`Capabilities::is_diff_snapshot_supported`].
    pub async fn snapshot_diff(&self, mem_file: &str, below: &[String]) -> Result<()> {
        let _outside = self.snapshotting();
        self.0.snapshot_diff(mem_file, below).await
    }

    /// [`Self::snapshot_diff`], returning once the VMM has written it, with
    /// what is left of putting its memory in place. The guest may be resumed
    /// in between; the layer is only there once the rest is finished.
    pub async fn write_diff(&self, mem_file: &str, below: &[String]) -> Result<Sealing> {
        let _outside = self.snapshotting();
        self.0.write_diff(mem_file, below).await
    }

    /// Waits for the guest to shut itself down, as after a `shutdown -h` in
    /// it. Only a vz machine is watched for that.
    pub async fn wait_stopped(&self, timeout: Duration) -> Result<()> {
        self.0.wait_stopped(timeout).await
    }

    fn process(&self) -> Option<&process::VmmProcess> {
        self.0.process()
    }

    fn cgroup(&self) -> Option<&Cgroup> {
        self.process()?.cgroup()
    }

    /// Moves the VMM out of its cgroup for a snapshot, so the page cache the
    /// write fills is not charged against the guest's memory ceiling. A VMM
    /// that cannot be moved snapshots where it is, only slower.
    fn snapshotting(&self) -> Option<cgroup::Snapshotting<'_>> {
        self.cgroup()?
            .snapshotting()
            .inspect_err(
                |err| tracing::warn!(%err, "could not move the vmm out of its cgroup to snapshot"),
            )
            .ok()
    }

    /// Whether a diff taken now would know exactly which pages it holds. A
    /// suspend or checkpoint that cannot takes a full snapshot instead.
    pub fn can_map_diff(&self) -> bool {
        self.0.can_map_diff()
    }

    /// Attaches a drive to the running guest. Only where
    /// [`Capabilities::is_drive_hotplug_supported`].
    pub async fn attach_drive(&self, drive: &DriveSpec) -> Result<()> {
        self.0.attach_drive(drive).await
    }

    /// Tells the running guest that the drive `id` is now `bytes` long.
    /// Cloud Hypervisor sets the length itself; Firecracker reopens a file the
    /// caller has grown already. Only where
    /// [`Capabilities::is_live_disk_growth_supported`].
    pub async fn resize_disk(&self, id: &str, bytes: u64) -> Result<()> {
        self.0.resize_disk(id, bytes).await
    }

    /// Hotplugs vCPUs into a running Windows guest up to `vcpus`, within the
    /// [`CpuSpec::max_vcpus`] it was booted with. Only where
    /// [`Capabilities::is_acpi_vcpu_hotplug_supported`]; a Linux guest's
    /// agent brings its parked vCPUs online instead.
    pub async fn resize_vcpus(&self, vcpus: u32) -> Result<()> {
        self.0.resize_vcpus(vcpus).await
    }

    /// How often the NIC's and the drives' limiters have held the guest back
    /// since this VM started; `None` for a backend that does not count it.
    pub async fn throttled(&self) -> Option<Throttled> {
        self.0.throttled().await
    }

    /// Host memory this VM holds, in bytes: its cgroup's `memory.current`,
    /// or a vz machine's resident size. `None` where it cannot be read.
    pub fn resident_bytes(&self) -> Option<u64> {
        self.0.resident_bytes()
    }

    /// Each drive's bytes and requests since this VM started, as of the
    /// VMM's last report, which each read asks it to renew; `None` for a
    /// backend that does not count them, or before its first report.
    pub async fn drive_io(&self) -> Option<Vec<DriveIo>> {
        self.0.drive_io().await
    }

    /// Gives the running guest's NIC new token buckets. A vz guest's buckets
    /// are in the node's network stack instead.
    pub async fn set_bandwidth(
        &mut self,
        bandwidth: &burrow_common::bandwidth::Bandwidth,
    ) -> Result<()> {
        self.0.set_bandwidth(bandwidth).await
    }

    /// Gives every drive of the running guest new token buckets. Only where
    /// [`Capabilities::is_disk_io_limited`].
    pub async fn set_disk_io(&mut self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        self.0.set_disk_io(disk_io).await
    }

    /// Hands a VM loaded to wait paused to sandbox `vm_id`, whose working
    /// directory its own was just renamed to. Only where
    /// [`Capabilities::is_standby_supported`].
    pub fn move_to(
        &mut self,
        workdir: std::path::PathBuf,
        vm_id: String,
        seal: Option<sealed::Sealer>,
    ) -> Result<()> {
        self.0.move_to(workdir, vm_id, seal)
    }

    /// Moves the running VMM's CPU and IO limits.
    pub fn set_limits(&self, limits: &Limits) -> Result<()> {
        let Some(process) = self.process() else {
            return Err(Error::Unsupported {
                hypervisor: self.hypervisor(),
                what: "limit a machine's host CPU or IO",
            });
        };
        match process.cgroup() {
            Some(cgroup) => cgroup.set_limits(limits),
            None => Err(Error::CgroupUnavailable {
                reason: "this VM runs under no cgroup".into(),
            }),
        }
    }

    /// Asks the guest to have `plugged_mib` of its virtio-mem region plugged
    /// and follows it there, returning the MiB plugged once it arrives or
    /// stops making progress. A guest that stops short is asked to stay
    /// where it stopped, so the device does not keep pulling at memory the
    /// caller was told it kept. Only where
    /// [`Capabilities::is_memory_hotplug_supported`], on a VM booted with a
    /// region.
    pub async fn resize_memory(&self, plugged_mib: u32) -> Result<u32> {
        let mut plugged = self.plugged_memory().await?;
        if plugged == plugged_mib {
            return Ok(plugged);
        }
        self.request_memory(plugged_mib).await?;
        let started = std::time::Instant::now();
        let mut progressed = started;
        while plugged != plugged_mib
            && progressed.elapsed() < MEMORY_STALL
            && started.elapsed() < MEMORY_TIMEOUT
        {
            tokio::time::sleep(MEMORY_POLL).await;
            let now = self.plugged_memory().await?;
            if now != plugged {
                plugged = now;
                progressed = std::time::Instant::now();
            }
        }
        if plugged != plugged_mib {
            self.request_memory(plugged).await?;
            plugged = self.plugged_memory().await?;
        }
        Ok(plugged)
    }

    async fn request_memory(&self, plugged_mib: u32) -> Result<()> {
        self.0.request_memory(plugged_mib).await
    }

    /// MiB of the hotplug region the guest has plugged.
    pub async fn plugged_memory(&self) -> Result<u32> {
        self.0.plugged_memory().await
    }

    /// Moves the VMM's memory cap. A grow raises it before memory is plugged
    /// and a shrink lowers it once memory is out, so the cap never sits below
    /// what the guest holds.
    pub fn set_memory_limit(&self, mib: u32) -> Result<()> {
        match self.cgroup() {
            Some(cgroup) => cgroup.set_memory(mib),
            None => Ok(()),
        }
    }

    /// Stops the VMM and reaps it, then releases its cgroup.
    pub async fn kill(self) -> Result<()> {
        self.0.kill().await
    }
}
