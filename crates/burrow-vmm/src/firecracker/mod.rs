//! Firecracker microVM supervision: spawn the VMM, configure it over its API
//! socket, boot it, and drive pause/resume/snapshot.

mod api;
mod cpu_config;
#[cfg(target_os = "linux")]
mod guestmem;
mod metrics;
mod model;
mod process;
#[cfg(target_os = "linux")]
pub mod uffd;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub use api::FcApi;
pub use metrics::{METRICS_FIFO, Throttled};
pub use model::{InstanceInfo, NetworkOverride, SnapshotType, VmState};
pub use process::Jail;
#[cfg(target_os = "linux")]
pub use uffd::UffdBackend;

#[cfg(target_os = "linux")]
type MemoryHold = uffd::Hold;
#[cfg(not(target_os = "linux"))]
type MemoryHold = ();

use tokio::io::AsyncWriteExt as _;
use tokio::net::unix::pipe;

use crate::cgroup::Cgroup;
use crate::driver::Driver;
use crate::error::{Error, Result};
use crate::process::VmmProcess;
use crate::{DriveSpec, MachineSpec};
use model::*;

/// How this node runs Firecracker.
#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    pub bin: PathBuf,
    /// The jail the VMM runs in: a chroot, an unprivileged uid, and network
    /// and PID namespaces of its own.
    pub jail: Jail,
    /// How Firecracker serves its drives' requests.
    pub io_engine: IoEngine,
    /// Serve lazily restored memory a huge page at a time.
    pub is_huge_page_fill_enabled: bool,
    /// Put virtio devices on a PCI bus instead of MMIO.
    ///
    /// Required for hotplug, which is the only way to attach a volume to a
    /// sandbox restored from a warm snapshot: a snapshot restores only into
    /// the drive set it was captured with, and the warm snapshot is shared by
    /// every sandbox restored from it. MMIO boots faster, with no bus to
    /// enumerate. A snapshot keeps the transport it was taken with (see
    /// [`transport_version`]).
    pub is_pci_enabled: bool,
}

/// What saved state written by Firecracker `version` with its devices on
/// PCI or MMIO is recorded as. A snapshot keeps the transport it was taken
/// with, so state from one does not restore where the other is expected.
pub fn transport_version(version: &str, is_pci_enabled: bool) -> String {
    match is_pci_enabled {
        true => version.to_string(),
        false => format!("{version}.mmio"),
    }
}

/// The first build of Firecracker's cav-re fork that maps a restored
/// guest's memory into KVM's page tables before its first resume when asked
/// to: the series' eighth commit.
pub const PREFAULT_PATCHES: u32 = 8;

/// The first build of the fork that writes a snapshot's state without its
/// memory: the series' ninth commit.
pub const STATE_ONLY_PATCHES: u32 = 9;

/// The first build of the fork whose drives report their drive id as their
/// serial: the series' tenth commit.
pub const DRIVE_SERIAL_PATCHES: u32 = 10;

/// Whether the Firecracker that reports `version` is the fork's build from
/// its `patches`th commit on.
fn has_patches(version: &str, patches: u32) -> bool {
    version
        .rsplit_once("-burrow.")
        .and_then(|(_, series)| series.split_once('+'))
        .and_then(|(count, _)| count.parse::<u32>().ok())
        .is_some_and(|count| count >= patches)
}

/// Whether the Firecracker that reports `version` pre-faults restored memory
/// on request ([`PREFAULT_PATCHES`]).
pub fn is_prefault_supported(version: &str) -> bool {
    has_patches(version, PREFAULT_PATCHES)
}

/// Whether the Firecracker that reports `version` snapshots a VM's state
/// alone ([`STATE_ONLY_PATCHES`]).
pub fn is_state_only_snapshot_supported(version: &str) -> bool {
    has_patches(version, STATE_ONLY_PATCHES)
}

/// Whether a guest of the Firecracker that reports `version` reads each
/// drive's id as its serial, as under Cloud Hypervisor
/// ([`DRIVE_SERIAL_PATCHES`]).
pub fn are_drive_serials_supported(version: &str) -> bool {
    has_patches(version, DRIVE_SERIAL_PATCHES)
}

/// Firecracker's block I/O engine.
///
/// `Async` submits a drive's requests through io_uring, so the guest's queue
/// depth reaches the host disk. `Sync` handles one request at a time on the
/// VMM thread. Under either, Burrow's Firecracker (its cav-re fork) serves
/// 4 KiB aligned requests through an `O_DIRECT` handle on the image, so guest
/// data stays out of the host page cache, takes requests of many segments in
/// indirect descriptor tables, punches discarded ranges out of the image and
/// gives each drive a queue per vCPU (`num_queues`). Under `Async` each queue
/// of a drive present at boot or restore has a thread and a ring of its own,
/// which polls for the guest's next request for [`crate::DISK_POLL_US`]
/// after completing some; a drive attached later is served on the VMM
/// thread. A snapshot restores with the engine it was taken with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub enum IoEngine {
    Sync,
    #[default]
    Async,
}

/// The kernel, initramfs and command line a spec boots: Firecracker boots
/// nothing else.
fn kernel(spec: &MachineSpec) -> Result<(&str, Option<&str>, &str)> {
    match &spec.boot {
        crate::Boot::Kernel {
            kernel,
            initramfs,
            cmdline,
        } => Ok((kernel, initramfs.as_deref(), cmdline)),
        _ => Err(Error::Unsupported {
            hypervisor: crate::Hypervisor::Firecracker,
            what: "boot anything but a kernel",
        }),
    }
}

/// Refuses a spec Firecracker cannot run.
pub(crate) fn check(spec: &MachineSpec) -> Result<()> {
    kernel(spec).map(drop)
}

/// A memory file that is still being filled in while a guest runs from it.
///
/// The page-fault handler maps the file as usual, but a page may not have
/// arrived yet, so before serving one it asks the source to make it present.
/// Which ranges hold data comes from the source as well: a file being written
/// out of order has holes that are not yet data, and `SEEK_DATA` cannot tell
/// those apart from the guest's own zero pages.
pub trait PageSource: Send + Sync {
    /// Byte ranges of the finished file that hold data, sorted.
    fn extents(&self) -> Vec<(u64, u64)>;
    /// Blocks until `[offset, offset + len)` of the file holds its contents.
    fn ensure(&self, offset: u64, len: u64) -> std::io::Result<()>;
    /// As [`Self::ensure`], for pages wanted ahead of the guest rather than
    /// by a vCPU stalled on them.
    fn ensure_ahead(&self, offset: u64, len: u64) -> std::io::Result<()> {
        self.ensure(offset, len)
    }
    /// Makes many pages present at once, before the guest runs. Fetching them
    /// one fault at a time would pay a round trip per page.
    fn ensure_all(&self, offsets: &[u64], page_size: u64) -> std::io::Result<()> {
        offsets
            .iter()
            .try_for_each(|&offset| self.ensure(offset, page_size))
    }
}

/// The source of a restore's base memory file, when it is still arriving.
#[derive(Clone)]
pub struct MemorySource(pub std::sync::Arc<dyn PageSource>);

impl std::fmt::Debug for MemorySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemorySource")
    }
}

/// Conventional filenames inside a VM's working directory. Keeping these
/// identical for every sandbox is what makes snapshot restore portable across
/// sandboxes on a node.
pub const API_SOCK: &str = "fc.sock";
pub use crate::guest::VSOCK_UDS;
pub const SNAPSHOT_FILE: &str = "snapshot.vmstate";
pub const SNAPSHOT_MEM_FILE: &str = "snapshot.mem";
/// The guest's one NIC.
const IFACE_ID: &str = "eth0";

pub use crate::guest::GUEST_CID;

/// A running (or paused) Firecracker VM.
pub struct MicroVm {
    process: VmmProcess,
    /// Firecracker's stdin, which is wired to the guest serial port, giving a
    /// way to drive a guest that has no agent yet (dev and rescue only).
    console_in: pipe::Sender,
    api: FcApi,
    spec: MachineSpec,
    config: FirecrackerConfig,
    /// Time from process spawn to a successful `InstanceStart`.
    boot_latency: Duration,
    phases: crate::Phases,
    /// Where the VMM writes its metrics, read for the NIC limiters' counts.
    metrics: metrics::MetricsPipe,
    console: crate::console::Capture,
    /// Serves this VM's page faults when restored with lazy memory. Dropped
    /// only after the VMM is gone, because a live guest whose faults stop being
    /// answered hangs instead of failing.
    #[cfg(target_os = "linux")]
    memory: Option<UffdBackend>,
    /// What filling a restore's memory before it ran cost, once the handler
    /// that filled it has stopped.
    #[cfg(target_os = "linux")]
    filled: Option<std::sync::Arc<crate::probe::FaultStats>>,
    /// Where a filled restore's memory lies in the VMM, kept from the
    /// handler that filled it.
    #[cfg(target_os = "linux")]
    regions: Option<Vec<guestmem::GuestRegion>>,
}

/// Unlinks the files a snapshot is about to be written to (see
/// [`crate::snapfile`]).
async fn detach_snapshot_targets(workdir: &Path, mem_file: &str) -> Result<()> {
    for name in [SNAPSHOT_FILE, mem_file] {
        crate::snapfile::replace_target(&workdir.join(name)).await?;
    }
    Ok(())
}

/// Starts the VMM inside the VM's cgroup, made first so the VMM joins it
/// before it execs and never runs outside its caps.
async fn spawn(
    spec: &MachineSpec,
    config: &FirecrackerConfig,
    phases: &mut crate::Phases,
) -> Result<(
    VmmProcess,
    pipe::Sender,
    metrics::MetricsPipe,
    crate::console::Capture,
)> {
    let cgroup = Cgroup::for_vm(
        spec.cgroup_root.as_deref(),
        &spec.vm_id,
        &spec.limits,
        spec.is_limits_required,
    )?;
    if let Some(cgroup) = &cgroup {
        cgroup.forbid_swap()?;
    }
    phases.mark("cgroup");
    let scratch = match spec.seal {
        Some(_) => Some(crate::scratch::mount(
            &spec.workdir,
            Some((config.jail.uid, config.jail.gid)),
            u64::from(spec.memory.mib + spec.memory.hotplug_mib) + 64,
        )?),
        None => None,
    };
    let metrics =
        metrics::MetricsPipe::create(&spec.workdir, Some((config.jail.uid, config.jail.gid)))?;
    let (mut process, console_in, console) = process::spawn(
        &config.bin,
        &spec.vm_id,
        &spec.workdir,
        API_SOCK,
        &config.jail,
        crate::rlimit::file_size_limit(spec),
        config.is_pci_enabled,
        cgroup,
        phases,
    )
    .await?;
    let api = FcApi::new(spec.workdir.join(API_SOCK));
    let configured = async {
        api.set_metrics(METRICS_FIFO).await?;
        api.set_serial_limit(&model::SERIAL_LIMIT).await
    };
    if let Err(err) = configured.await {
        let _ = process.kill().await;
        return Err(err);
    }
    if let Some(scratch) = scratch {
        scratch.keep();
    }
    Ok((process, console_in, metrics, console))
}

impl MicroVm {
    /// Spawns the VMM, applies the configuration, and starts the instance.
    pub async fn boot(spec: MachineSpec, config: FirecrackerConfig) -> Result<Self> {
        check(&spec)?;
        let start = Instant::now();
        let mut phases = crate::Phases::start();
        if spec.devices.is_vsock_enabled {
            crate::guest::clear_stale_sockets(&spec.workdir).await?;
        }
        let (process, console_in, metrics, console) = spawn(&spec, &config, &mut phases).await?;
        let api = FcApi::new(spec.workdir.join(API_SOCK));

        // Configure, then start. Any failure here kills the VMM so we never
        // leak a half-configured firecracker process.
        let mut vm = Self {
            process,
            console_in,
            api,
            spec,
            config,
            boot_latency: Duration::ZERO,
            phases,
            metrics,
            console,
            #[cfg(target_os = "linux")]
            memory: None,
            #[cfg(target_os = "linux")]
            filled: None,
            #[cfg(target_os = "linux")]
            regions: None,
        };
        if let Err(err) = vm.configure().await {
            vm.discard().await;
            return Err(err);
        }
        vm.phases.mark("configure");
        let pit = crate::pit::Window::open();
        if let Err(err) = vm.api.start_instance().await {
            vm.discard().await;
            return Err(cpu_config::name_refused_msrs(err, &vm.spec.cpu.template));
        }
        vm.adopt_pit(pit);
        vm.phases.mark("start");
        vm.boot_latency = start.elapsed();
        tracing::info!(
            vm_id = vm.spec.vm_id,
            pid = vm.process.pid(),
            latency_ms = vm.boot_latency.as_millis() as u64,
            "microvm started"
        );
        Ok(vm)
    }

    /// Kills a VMM that did not come up and unmounts its tmpfs, which
    /// would otherwise keep its working directory from being moved or
    /// removed.
    async fn discard(&mut self) {
        let _ = self.process.kill().await;
        crate::scratch::unmount(&self.spec.workdir);
    }

    async fn configure(&self) -> Result<()> {
        self.api
            .set_machine_config(&MachineConfig {
                vcpu_count: self.spec.cpu.ceiling(),
                mem_size_mib: self.spec.memory.mib,
                smt: None,
                // A booted guest's memory is anonymous, so firecracker finds
                // its dirty pages with mincore. KVM's dirty log would instead
                // trap the first write to every page.
                is_dirty_pages_tracked: false,
            })
            .await?;
        if cfg!(target_arch = "x86_64") {
            let mut template = self.spec.cpu.template.clone();
            if !self.spec.is_nested_virt_enabled {
                template.hide_virtualization();
            }
            cpu_config::check(&template, crate::host_arch_capabilities())?;
            if let Some(cpu_config) = cpu_config::of(&template) {
                self.api.set_cpu_config(&cpu_config).await?;
            }
        }

        if self.spec.memory.hotplug_mib > 0 {
            self.api
                .set_memory_hotplug(&MemoryHotplug {
                    total_size_mib: self.spec.memory.hotplug_mib,
                })
                .await?;
        }

        let (kernel, initramfs, cmdline) = kernel(&self.spec)?;
        let boot_args = match self.spec.cpu.boot_arg() {
            Some(arg) => format!("{cmdline} {arg}"),
            None => cmdline.to_string(),
        };
        self.api
            .set_boot_source(&BootSource {
                kernel_image_path: kernel.into(),
                boot_args,
                initrd_path: initramfs.map(str::to_string),
            })
            .await?;

        for drive in &self.spec.devices.drives {
            self.api
                .add_drive(&Drive::from_spec(
                    drive,
                    self.config.io_engine,
                    self.spec.cpu.vcpus,
                    &self.spec.devices.disk_io,
                ))
                .await?;
        }

        if let Some(net) = &self.spec.devices.net {
            self.api
                .add_network_interface(&NetworkInterface {
                    iface_id: IFACE_ID.into(),
                    host_dev_name: net.tap.clone(),
                    guest_mac: net.guest_mac.clone(),
                    rx_rate_limiter: RateLimiter::for_limit(&net.bandwidth.ingress),
                    tx_rate_limiter: RateLimiter::for_limit(&net.bandwidth.egress),
                })
                .await?;
        }

        if self.spec.devices.is_vsock_enabled {
            self.api
                .set_vsock(&Vsock {
                    guest_cid: GUEST_CID,
                    uds_path: VSOCK_UDS.into(),
                })
                .await?;
        }

        if let Some(display) = &self.spec.devices.display {
            self.api
                .set_display(&Display {
                    width: display.width,
                    height: display.height,
                    socket: crate::DISPLAY_UDS.into(),
                })
                .await?;
        }

        Ok(())
    }

    pub fn api(&self) -> &FcApi {
        &self.api
    }

    pub fn spec(&self) -> &MachineSpec {
        &self.spec
    }

    pub fn console_log_path(&self) -> PathBuf {
        self.spec.workdir.join(crate::console::LOG)
    }

    /// Waits for a marker string in the guest's serial output. Until the guest
    /// agent exists this is how we know a guest reached userspace.
    pub async fn wait_for_console(&self, marker: &str, timeout: Duration) -> Result<Duration> {
        let console_log = self.console_log_path();
        let start = Instant::now();
        let deadline = start + timeout;
        loop {
            if let Ok(text) = crate::beneath::read(&console_log)
                && String::from_utf8_lossy(&text).contains(marker)
            {
                return Ok(start.elapsed());
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout {
                    what: format!("console marker {marker:?}"),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub async fn instance_info(&self) -> Result<InstanceInfo> {
        self.api.instance_info().await
    }

    /// Snapshots a **paused** VM, writing memory to `mem_file`.
    ///
    /// A diff snapshot must go to its own file: it records only the pages
    /// touched since the last snapshot, so writing it over the base would
    /// destroy everything it does not contain.
    ///
    /// `below` is the chain a diff is layered over, oldest first.
    pub async fn snapshot_to(
        &self,
        kind: SnapshotType,
        mem_file: &str,
        below: &[String],
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let (SnapshotType::Diff, Some(sealer), Some(memory)) =
            (kind, &self.spec.seal, self.guest_memory().await)
        {
            detach_snapshot_targets(&self.spec.workdir, mem_file).await?;
            return self.seal_in_place(memory, mem_file, sealer, below).await;
        }
        self.write_snapshot(kind, mem_file, below)
            .await?
            .finish()
            .await
    }

    /// The guest memory of this VM, for a snapshot to read from the paused
    /// VMM: known for a restored VM, whose regions its page-fault handler was
    /// sent, under a Firecracker that snapshots state alone.
    #[cfg(target_os = "linux")]
    async fn guest_memory(&self) -> Option<guestmem::GuestMemory> {
        let regions = match &self.memory {
            Some(memory) => memory.regions(),
            None => self.regions.clone(),
        }?;
        let pid = self.process.pid()?;
        let info = self.api.instance_info().await.ok()?;
        is_state_only_snapshot_supported(&info.vmm_version)
            .then(|| guestmem::GuestMemory::new(pid, regions))
    }

    /// Writes a diff of a **paused** VM sealed, without a plain copy of its
    /// memory: Firecracker writes the state alone, and every page the VMM
    /// holds is read from it and sealed into `mem_file`, leaving out those
    /// that read as the layers below. The VM must stay paused until this
    /// returns.
    #[cfg(target_os = "linux")]
    async fn seal_in_place(
        &self,
        memory: guestmem::GuestMemory,
        mem_file: &str,
        sealer: &crate::sealed::Sealer,
        below: &[String],
    ) -> Result<()> {
        let mut phases = crate::Phases::start();
        let _held = self.hold_memory(SnapshotType::Diff);
        self.api
            .create_snapshot(&CreateSnapshot {
                snapshot_type: SnapshotType::Diff,
                snapshot_path: SNAPSHOT_FILE.into(),
                mem_file_path: None,
            })
            .await?;
        crate::snapfile::restrict(&self.spec.workdir.join(SNAPSHOT_FILE)).await?;
        phases.mark("write");
        let below = self.open_below(below, sealer).ok();
        let (to, sealer) = (self.spec.workdir.join(mem_file), sealer.clone());
        let pages = tokio::task::spawn_blocking(move || {
            let map = memory.present()?;
            let zeroes = match &below {
                Some(layers) => crate::sealed::Zeroes::Below(layers),
                None => crate::sealed::Zeroes::Kept,
            };
            let read = |buf: &mut [u8], offset: u64| memory.read(buf, offset);
            crate::sealed::seal_from(&read, &map, &to, &sealer, &zeroes).map(|()| map.count())
        })
        .await
        .map_err(std::io::Error::other)??;
        phases.mark("seal");
        tracing::debug!(vm_id = self.spec.vm_id, pages, %phases, "sealed diff read from the vmm");
        Ok(())
    }

    /// [`Self::snapshot_to`], returning once Firecracker has written the
    /// snapshot, with what is left of putting its memory in place: the VM
    /// may be resumed before that is finished.
    pub async fn write_snapshot(
        &self,
        kind: SnapshotType,
        mem_file: &str,
        below: &[String],
    ) -> Result<crate::Sealing> {
        // Only what is about to be written is unlinked. A diff is layered over
        // the memory file it was taken against, so removing that base, as
        // detaching everything would, leaves a chain pointing at nothing.
        detach_snapshot_targets(&self.spec.workdir, mem_file).await?;
        if let Some(sealer) = &self.spec.seal {
            return self.write_sealed(kind, mem_file, sealer, below).await;
        }
        let _held = self.hold_memory(kind);
        self.api
            .create_snapshot(&CreateSnapshot {
                snapshot_type: kind,
                snapshot_path: SNAPSHOT_FILE.into(),
                mem_file_path: Some(mem_file.into()),
            })
            .await?;
        for name in [SNAPSHOT_FILE, mem_file] {
            crate::snapfile::restrict(&self.spec.workdir.join(name)).await?;
        }
        if kind == SnapshotType::Full {
            crate::memfile::punch_zero_pages_behind(self.spec.workdir.join(mem_file)).await;
        }
        if kind == SnapshotType::Diff {
            let path = self.spec.workdir.join(mem_file);
            let map = self.diff_pages(&path)?;
            tracing::debug!(
                vm_id = self.spec.vm_id,
                pages = map.count(),
                "diff snapshot written"
            );
            crate::memfile::append_map(&path, &map)?;
        }
        Ok(crate::Sealing::done())
    }

    /// [`Self::write_snapshot`] with the memory sealed: Firecracker writes it
    /// to the VM's tmpfs, under a memory ceiling raised by the guest's size
    /// until it is gone, and it is sealed from there into the working
    /// directory once the VM may run again.
    async fn write_sealed(
        &self,
        kind: SnapshotType,
        mem_file: &str,
        sealer: &crate::sealed::Sealer,
        below: &[String],
    ) -> Result<crate::Sealing> {
        let relative = format!("{}/{mem_file}", crate::scratch::DIR);
        // The tmpfs is the VMM's, so it is held open and named through.
        let at = crate::beneath::Dir::open(&self.spec.workdir)?.at(&relative)?;
        let plain = at.path().to_path_buf();
        crate::snapfile::replace_target(&plain).await?;
        let guest_mib = self.spec.memory.mib + self.spec.memory.hotplug_mib;
        let raised = self
            .process
            .cgroup()
            .and_then(|cgroup| cgroup.raise_memory(guest_mib));
        let mut phases = crate::Phases::start();
        let written = async {
            let _held = self.hold_memory(kind);
            self.api
                .create_snapshot(&CreateSnapshot {
                    snapshot_type: kind,
                    snapshot_path: SNAPSHOT_FILE.into(),
                    mem_file_path: Some(relative.clone()),
                })
                .await?;
            crate::snapfile::restrict(&self.spec.workdir.join(SNAPSHOT_FILE)).await?;
            let map = match kind {
                SnapshotType::Diff => self.served_or_extents(&plain)?,
                SnapshotType::Full => crate::sealed::full_map(&plain)?,
            };
            Ok::<_, Error>(map)
        }
        .await;
        let map = match written {
            Ok(map) => map,
            Err(err) => {
                let _ = tokio::fs::remove_file(&plain).await;
                return Err(err);
            }
        };
        phases.mark("write");
        let pages = map.count();
        let (to, sealer) = (self.spec.workdir.join(mem_file), sealer.clone());
        // A layer gone from under a diff, flattened since it was named, leaves
        // every page kept.
        let below = match kind {
            SnapshotType::Full => None,
            SnapshotType::Diff => Some(self.open_below(below, &sealer).ok()),
        };
        let vm_id = self.spec.vm_id.clone();
        Ok(crate::Sealing::pending(async move {
            let sealed = tokio::task::spawn_blocking({
                let plain = plain.clone();
                move || {
                    let zeroes = match &below {
                        None => crate::sealed::Zeroes::All,
                        Some(Some(layers)) => crate::sealed::Zeroes::Below(layers),
                        Some(None) => crate::sealed::Zeroes::Kept,
                    };
                    crate::sealed::seal(&plain, &map, &to, &sealer, &zeroes)
                }
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|sealed| sealed);
            phases.mark("seal");
            tracing::debug!(vm_id, ?kind, pages, %phases, "sealed snapshot written");
            let _ = tokio::fs::remove_file(&plain).await;
            drop((raised, at));
            sealed.map_err(Error::from)
        }))
    }

    /// The layers of `names` a diff is taken over, opened to be read, with
    /// this VM's own key beside those it was restored with: the diffs it has
    /// written since are sealed with it.
    fn open_below(
        &self,
        names: &[String],
        sealer: &crate::sealed::Sealer,
    ) -> Result<Vec<crate::sealed::LayerFile>> {
        let mut keys = self.spec.restore.memory.keys.clone();
        keys.insert(sealer.owner.clone(), sealer.key.clone());
        names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                crate::sealed::LayerFile::open(&self.spec.workdir.join(name), index, &keys)
                    .map_err(Error::from)
            })
            .collect()
    }

    /// The pages a diff just written to the tmpfs holds: every page the
    /// page-fault handler served, or else its extents, which a tmpfs reports
    /// page by page.
    fn served_or_extents(&self, path: &Path) -> Result<crate::memfile::PageMap> {
        #[cfg(target_os = "linux")]
        if let Some(memory) = &self.memory {
            return Ok(memory.served_pages());
        }
        let file = crate::beneath::open(path)?;
        let mut map = crate::memfile::PageMap::new(file.metadata()?.len() / crate::memfile::PAGE);
        for (start, end) in crate::memfile::Extents::extents(&crate::memfile::Seek, &file)? {
            map.insert_bytes(start, end);
        }
        Ok(map)
    }

    /// Keeps the page-fault handler from filling pages ahead of the guest
    /// while a diff is written, which takes what it served as what the diff
    /// holds.
    fn hold_memory(&self, kind: SnapshotType) -> Option<MemoryHold> {
        #[cfg(target_os = "linux")]
        if let (SnapshotType::Diff, Some(memory)) = (kind, &self.memory) {
            return Some(memory.hold());
        }
        let _ = kind;
        None
    }

    /// Which pages the diff just written to `path` holds. Through the
    /// page-fault handler, every page it served; otherwise the diff's extents,
    /// which only a data directory that reports holes exactly can give.
    fn diff_pages(&self, path: &Path) -> Result<crate::memfile::PageMap> {
        #[cfg(target_os = "linux")]
        if let Some(memory) = &self.memory {
            return Ok(memory.served_pages());
        }
        Ok(crate::memfile::map_from_extents(path)?)
    }

    /// Starts a fresh VMM process and restores a snapshot from `workdir`
    /// instead of cold-booting. `spec` must describe the same resources
    /// (tap name, drive paths) as the snapshotted VM.
    pub async fn restore(
        spec: MachineSpec,
        config: FirecrackerConfig,
        resume: bool,
    ) -> Result<Self> {
        Self::launch(spec, config).await?.load(resume).await
    }

    /// Starts the VMM a restore loads its snapshot into. Nothing in the
    /// working directory is read until [`Self::load`], so the snapshot's files
    /// may still be arriving while this runs.
    pub async fn launch(spec: MachineSpec, config: FirecrackerConfig) -> Result<Self> {
        check(&spec)?;
        let start = Instant::now();
        let mut phases = crate::Phases::start();
        if spec.devices.is_vsock_enabled {
            crate::guest::clear_stale_sockets(&spec.workdir).await?;
        }
        phases.mark("sockets");
        let (process, console_in, metrics, console) = spawn(&spec, &config, &mut phases).await?;
        let api = FcApi::new(spec.workdir.join(API_SOCK));
        Ok(Self {
            process,
            console_in,
            api,
            spec,
            config,
            boot_latency: start.elapsed(),
            phases,
            metrics,
            console,
            #[cfg(target_os = "linux")]
            memory: None,
            #[cfg(target_os = "linux")]
            filled: None,
            #[cfg(target_os = "linux")]
            regions: None,
        })
    }

    /// Loads the snapshot into a VMM from [`Self::launch`].
    pub async fn load(mut self, resume: bool) -> Result<Self> {
        let start = Instant::now();
        self.phases.restart();
        // A chain has no single file for the kernel to map, so lazy memory is
        // not optional there. Started before `load_snapshot`, because
        // firecracker connects to it while handling that request and fails
        // outright if nothing is listening.
        let mem_backend = match self.start_lazy_memory() {
            Ok(Some(backend_path)) => MemBackend {
                backend_type: "Uffd".into(),
                backend_path,
            },
            Ok(None) => MemBackend {
                backend_type: "File".into(),
                backend_path: SNAPSHOT_MEM_FILE.into(),
            },
            Err(err) => {
                self.discard().await;
                return Err(err);
            }
        };
        self.phases.mark("uffd");
        // The drives a restore staged while the VMM started are all in place.
        if let Err(err) = self.raise_file_size(crate::rlimit::file_size_limit(&self.spec)) {
            self.discard().await;
            return Err(err);
        }
        // The memory present when the guest first runs, filled or the head
        // of its prefetch plan, is mapped into KVM's tables too, so the guest
        // takes no second-level fault on it either.
        let is_memory_prefaulted = self.is_lazy_memory_active()
            && self
                .api
                .instance_info()
                .await
                .is_ok_and(|info| is_prefault_supported(&info.vmm_version));
        let req = LoadSnapshot {
            snapshot_path: SNAPSHOT_FILE.into(),
            mem_backend,
            // Pages the handler serves are what mincore reports, so only a
            // restore mapping the memory file itself needs KVM's dirty log.
            is_diff_snapshots_enabled: self.spec.restore.is_dirty_pages_tracked
                && !self.is_lazy_memory_active(),
            // Resumed only once the NIC and the drives have this VM's
            // limiters, not the snapshot's.
            is_vm_resumed: false,
            // Point the snapshotted interface at this sandbox's own tap.
            network_overrides: self
                .spec
                .devices
                .net
                .as_ref()
                .map(|net| {
                    vec![NetworkOverride {
                        iface_id: IFACE_ID.into(),
                        host_dev_name: net.tap.clone(),
                    }]
                })
                .unwrap_or_default(),
            is_memory_prefaulted,
        };
        let pit = crate::pit::Window::open();
        if let Err(err) = self.api.load_snapshot(&req).await {
            self.discard().await;
            return Err(err);
        }
        self.adopt_pit(pit);
        // The snapshot brings its own devices, and a display binds its
        // socket while it loads.
        let has_display = std::fs::symlink_metadata(self.spec.workdir.join(crate::DISPLAY_UDS))
            .is_ok_and(|meta| std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()));
        if has_display != self.spec.devices.display.is_some() {
            self.discard().await;
            return Err(Error::Snapshot(format!(
                "the snapshot's guest {} a display and this VM {}",
                if has_display { "has" } else { "does not have" },
                if has_display {
                    "does not"
                } else {
                    "asks for one"
                }
            )));
        }
        // Every page is in place before the guest runs, and the memory the
        // kernel's from then on. Not resumed part way: a guest faulting
        // while the fill runs leaves blocks on small pages and slows the
        // fill, and took a 5.5 GiB working set 36 s to get back, not 3 to 6.
        #[cfg(target_os = "linux")]
        if self.spec.restore.memory.is_filled
            && let Some(memory) = &self.memory
            && memory.filled().await == uffd::Filled::Handed
            && let Some(memory) = self.memory.take()
        {
            self.filled = Some(memory.stats());
            self.regions = memory.regions();
            // The stopped handler writes the working set it recorded while
            // the guest runs, rather than before.
            tokio::task::spawn_blocking(move || drop(memory));
        }
        self.phases.mark("fill");
        let limited = async {
            self.limit_restored().await?;
            if !resume {
                return Ok(());
            }
            // The pages the guest wakes on go in before it runs, so it takes
            // no fault on its way to the agent, and blocks are filled from
            // then on. A VM loaded to wait paused is restored, for its
            // handler, once it runs: its first moments follow the resume.
            #[cfg(target_os = "linux")]
            if let Some(memory) = &self.memory {
                memory.primed(uffd::PRIME_WAIT).await;
                memory.restored();
            }
            self.api.set_vm_state(VmState::Resumed).await
        };
        if let Err(err) = limited.await {
            self.discard().await;
            return Err(err);
        }
        self.phases.mark("load");
        // The VMM's own time, not the time it spent waiting to be loaded.
        self.boot_latency += start.elapsed();
        tracing::info!(
            vm_id = self.spec.vm_id,
            latency_ms = self.boot_latency.as_millis() as u64,
            lazy_memory = self.is_lazy_memory_active(),
            "microvm restored from snapshot"
        );
        Ok(self)
    }

    /// Brings up this VM's page-fault handler, returning the path firecracker
    /// should be pointed at.
    #[cfg(target_os = "linux")]
    fn start_lazy_memory(&mut self) -> Result<Option<String>> {
        let chained = self.spec.restore.memory.chain.len() > 1;
        // A prefetch plan can only be served by the handler, so asking for one
        // is asking for lazy memory.
        let prefetching = self.spec.restore.memory.prefetch.is_some()
            || self.spec.restore.memory.record_prefetch.is_some()
            || self.spec.restore.memory.record_early.is_some();
        let is_filled =
            self.spec.restore.memory.is_filled && self.spec.restore.memory.source.is_none();
        if !is_filled
            && !chained
            && !prefetching
            && self.spec.restore.memory.source.is_none()
            && !self.is_base_unreadable()
        {
            return Ok(None);
        }
        let chain: Vec<PathBuf> = if self.spec.restore.memory.chain.is_empty() {
            vec![self.spec.workdir.join(SNAPSHOT_MEM_FILE)]
        } else {
            self.spec
                .restore
                .memory
                .chain
                .iter()
                .map(|name| self.spec.workdir.join(name))
                .collect()
        };
        let backend = UffdBackend::start(
            &self.spec.workdir,
            &uffd::MemoryPlan {
                chain,
                owner: Some((self.config.jail.uid, self.config.jail.gid)),
                prefetch: self
                    .spec
                    .restore
                    .memory
                    .prefetch
                    .as_ref()
                    .map(|name| self.spec.workdir.join(name)),
                head: self
                    .spec
                    .restore
                    .memory
                    .head
                    .iter()
                    .map(|name| self.spec.workdir.join(name))
                    .collect(),
                record_to: self
                    .spec
                    .restore
                    .memory
                    .record_prefetch
                    .as_ref()
                    .map(|name| self.spec.workdir.join(name)),
                record_early_to: self
                    .spec
                    .restore
                    .memory
                    .record_early
                    .as_ref()
                    .map(|name| self.spec.workdir.join(name)),
                base_source: self
                    .spec
                    .restore
                    .memory
                    .source
                    .as_ref()
                    .map(|s| s.0.clone()),
                keys: self.spec.restore.memory.keys.clone(),
                record_resident_to: Some(self.spec.workdir.join(crate::RESIDENT_PLAN)),
                is_huge_page_fill_enabled: self.config.is_huge_page_fill_enabled,
                fault_threads: self.spec.cpu.ceiling() as usize,
                is_filled,
            },
        )?;
        self.memory = Some(backend);
        Ok(Some(UffdBackend::backend_path().to_string()))
    }

    /// Whether the base memory file is one the VMM cannot map itself, so the
    /// page-fault handler serves it: sealed, or not the jailed VMM's own, as a
    /// warm snapshot's is, which every sandbox restored from it shares and
    /// which only burrowd may open.
    #[cfg(target_os = "linux")]
    fn is_base_unreadable(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let base = match self.spec.restore.memory.chain.first() {
            Some(name) => self.spec.workdir.join(name),
            None => self.spec.workdir.join(SNAPSHOT_MEM_FILE),
        };
        let is_foreign =
            std::fs::symlink_metadata(&base).is_ok_and(|meta| meta.uid() != self.config.jail.uid);
        is_foreign || crate::sealed::is_sealed(&base).unwrap_or(false)
    }

    #[cfg(not(target_os = "linux"))]
    fn start_lazy_memory(&mut self) -> Result<Option<String>> {
        Ok(None)
    }

    /// Moves the VM's `kvm-pit` thread into its cgroup, off the start's path.
    fn adopt_pit(&self, pit: crate::pit::Window) {
        if let Some(cgroup) = self.process.cgroup() {
            let cgroup = cgroup.path().to_path_buf();
            tokio::task::spawn_blocking(move || pit.adopt(&cgroup));
        }
    }

    /// Lets the VMM write files of up to `bytes`.
    fn raise_file_size(&self, bytes: u64) -> Result<()> {
        match self.process.pid() {
            Some(pid) => Ok(crate::rlimit::raise_file_size(pid, bytes)?),
            None => Ok(()),
        }
    }

    /// Whether this VM's memory is being served lazily.
    pub fn is_lazy_memory_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.memory.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Gives every drive the VM has, attached since a restore or not, the
    /// limiter `disk_io` describes.
    /// Gives a restored VM's interface and drives this VM's limiters,
    /// skipping each that has none and is to have none, which a create
    /// without limits from a snapshot without them is throughout.
    async fn limit_restored(&self) -> Result<()> {
        let config = self.api.vm_config().await?;
        if let Some(net) = &self.spec.devices.net {
            let update = NetworkInterfaceUpdate::new(IFACE_ID, &net.bandwidth);
            let is_limited = config.network_interfaces.iter().any(|iface| {
                iface.iface_id == IFACE_ID
                    && (LimiterConfig::is_on(&iface.rx_rate_limiter)
                        || LimiterConfig::is_on(&iface.tx_rate_limiter))
            });
            if update.is_on() || is_limited {
                self.api.update_network_interface(&update).await?;
            }
        }
        let limiter = DriveRateLimiter::new(&self.spec.devices.disk_io);
        for drive in &config.drives {
            if limiter.is_on() || LimiterConfig::is_on(&drive.rate_limiter) {
                self.api
                    .update_drive_rate_limiter(&drive.drive_id, &limiter)
                    .await?;
            }
        }
        Ok(())
    }

    async fn limit_drives(&self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        let limiter = DriveRateLimiter::new(disk_io);
        for id in self.api.drive_ids().await? {
            self.api.update_drive_rate_limiter(&id, &limiter).await?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl crate::driver::Launched for MicroVm {
    async fn load(self: Box<Self>, resume: bool) -> Result<Box<dyn Driver>> {
        Ok(Box::new((*self).load(resume).await?))
    }

    async fn abandon(self: Box<Self>) {
        let _ = self.kill().await;
    }
}

#[async_trait::async_trait]
impl Driver for MicroVm {
    fn hypervisor(&self) -> crate::Hypervisor {
        crate::Hypervisor::Firecracker
    }

    fn workdir(&self) -> &Path {
        &self.spec.workdir
    }

    fn display(&self) -> Option<PathBuf> {
        self.spec
            .devices
            .display
            .as_ref()
            .map(|_| self.spec.workdir.join(crate::DISPLAY_UDS))
    }

    fn boot_latency(&self) -> Duration {
        self.boot_latency
    }

    async fn pause(&self) -> Result<()> {
        self.api.set_vm_state(VmState::Paused).await
    }

    async fn resume(&self) -> Result<()> {
        self.api.set_vm_state(VmState::Resumed).await?;
        #[cfg(target_os = "linux")]
        if let Some(memory) = &self.memory {
            memory.restored();
        }
        Ok(())
    }

    async fn snapshot(&self) -> Result<()> {
        self.snapshot_to(SnapshotType::Full, SNAPSHOT_MEM_FILE, &[])
            .await
    }

    async fn throttled(&self) -> Option<Throttled> {
        self.api.flush_metrics().await.ok()?;
        Some(self.metrics.read())
    }

    /// The drives' counts as of the last flush, asking for the next one
    /// without waiting for it: a VMM slow to answer delays the figures by a
    /// read, never the read.
    async fn drive_io(&self) -> Option<Vec<crate::DriveIo>> {
        if let Some(flushing) = self.metrics.claim_flush() {
            let api = FcApi::new(self.api.socket_path());
            tokio::spawn(async move {
                let _ = api.flush_metrics().await;
                flushing.store(false, std::sync::atomic::Ordering::Release);
            });
        }
        Some(self.metrics.drives())
    }

    async fn set_bandwidth(
        &mut self,
        bandwidth: &burrow_common::bandwidth::Bandwidth,
    ) -> Result<()> {
        let Some(net) = self.spec.devices.net.as_mut() else {
            return Err(Error::Unsupported {
                hypervisor: crate::Hypervisor::Firecracker,
                what: "limit a guest without a network",
            });
        };
        self.api
            .update_network_interface(&NetworkInterfaceUpdate::new(IFACE_ID, bandwidth))
            .await?;
        net.bandwidth = *bandwidth;
        Ok(())
    }

    async fn set_disk_io(&mut self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        self.limit_drives(disk_io).await?;
        self.spec.devices.disk_io = *disk_io;
        Ok(())
    }

    async fn kill(mut self: Box<Self>) -> Result<()> {
        let result = self.process.kill().await;
        // Strictly after the VMM is reaped: stopping the handler while a guest
        // is still running would stall it on its next fault rather than fail.
        // Joining its thread blocks, and may write a prefetch plan.
        #[cfg(target_os = "linux")]
        if let Some(memory) = self.memory.take() {
            let _ = tokio::task::spawn_blocking(move || drop(memory)).await;
        }
        crate::scratch::unmount(&self.spec.workdir);
        // Only removable once it holds no processes, so this must follow the
        // reap rather than accompany it.
        self.process.release_cgroup();
        result
    }

    fn phases(&self) -> crate::Phases {
        self.phases.clone()
    }

    async fn console_tail(&self, lines: usize) -> String {
        crate::console::tail(&self.spec.workdir, lines).await
    }

    /// Writes to the guest serial console. Only useful for guests running a
    /// getty/shell on ttyS0; the supported control path is the guest agent.
    async fn console_write(&mut self, input: &str) -> Result<()> {
        self.console_in.write_all(input.as_bytes()).await?;
        self.console_in.flush().await?;
        Ok(())
    }

    /// Whether a diff taken now can record exactly which pages it holds.
    fn can_map_diff(&self) -> bool {
        self.spec.seal.is_some()
            || self.is_lazy_memory_active()
            || crate::memfile::are_holes_exact()
    }

    /// Attaches a drive to a running VM.
    ///
    /// Only possible with `is_pci_enabled`, and the guest sees nothing until it
    /// rescans its PCI bus: firecracker has no way to notify it. This is how a
    /// volume reaches a sandbox restored from a warm snapshot, which was
    /// captured without it.
    async fn attach_drive(&self, drive: &DriveSpec) -> Result<()> {
        self.raise_file_size(crate::rlimit::file_size_limit_with(
            &self.spec,
            &[drive.path.as_str()],
        ))?;
        self.api
            .add_drive(&Drive::from_spec(
                drive,
                self.config.io_engine,
                self.spec.cpu.vcpus,
                &self.spec.devices.disk_io,
            ))
            .await
    }

    /// Tells the running guest that a drive's file changed size, which the
    /// caller has already changed; the size is the file's.
    async fn resize_disk(&self, id: &str, _bytes: u64) -> Result<()> {
        let drive = self
            .spec
            .devices
            .drives
            .iter()
            .find(|drive| drive.id == id)
            .ok_or_else(|| crate::Error::NoDrive(id.to_string()))?;
        self.raise_file_size(crate::rlimit::file_size_limit(&self.spec))?;
        self.api.update_drive(id, &drive.path).await
    }

    async fn request_memory(&self, plugged_mib: u32) -> Result<()> {
        self.api.request_memory(plugged_mib).await
    }

    async fn plugged_memory(&self) -> Result<u32> {
        Ok(self.api.memory_hotplug().await?.plugged_size_mib)
    }

    async fn snapshot_diff(&self, mem_file: &str, below: &[String]) -> Result<()> {
        self.snapshot_to(SnapshotType::Diff, mem_file, below).await
    }

    async fn write_diff(&self, mem_file: &str, below: &[String]) -> Result<crate::Sealing> {
        self.write_snapshot(SnapshotType::Diff, mem_file, below)
            .await
    }

    /// Hands this VM to sandbox `vm_id`, whose working directory its own was
    /// just renamed to, with its key for the snapshots the VM writes.
    fn move_to(
        &mut self,
        workdir: PathBuf,
        vm_id: String,
        seal: Option<crate::sealed::Sealer>,
    ) -> Result<()> {
        self.api = FcApi::new(workdir.join(API_SOCK));
        self.process.move_console(&workdir);
        self.console.move_to(&workdir);
        #[cfg(target_os = "linux")]
        if let Some(memory) = &mut self.memory {
            memory.move_to(&workdir);
        }
        self.spec.workdir = workdir;
        self.spec.vm_id = vm_id;
        self.spec.seal = seal;
        Ok(())
    }

    fn process(&self) -> Option<&VmmProcess> {
        Some(&self.process)
    }

    fn process_mut(&mut self) -> Option<&mut VmmProcess> {
        Some(&mut self.process)
    }

    #[cfg(target_os = "linux")]
    fn fault_stats(&self) -> Option<std::sync::Arc<crate::probe::FaultStats>> {
        self.memory
            .as_ref()
            .map(UffdBackend::stats)
            .or_else(|| self.filled.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefaulting_is_asked_of_cavs_build_from_its_eighth_commit() {
        assert!(is_prefault_supported("v1.16.2-burrow.8+0123abcd"));
        assert!(is_prefault_supported("v1.17.0-burrow.12+0123abcd"));
        assert!(!is_prefault_supported("v1.16.2-burrow.7+9453d60f"));
        assert!(!is_prefault_supported("v1.16.2"));
    }

    #[test]
    fn state_only_snapshots_and_drive_serials_need_the_ninth_and_tenth_commits() {
        assert!(!is_state_only_snapshot_supported(
            "v1.16.2-burrow.8+f7279c9d"
        ));
        assert!(is_state_only_snapshot_supported(
            "v1.16.2-burrow.9+0123abcd"
        ));
        assert!(!are_drive_serials_supported("v1.16.2-burrow.9+0123abcd"));
        assert!(are_drive_serials_supported(
            "v1.16.2-burrow.10+0123abcd.mmio"
        ));
        assert!(!are_drive_serials_supported("v1.16.2"));
    }

    #[test]
    fn mmio_state_is_recorded_apart_from_pci_state() {
        let version = "v1.16.1-burrow.1+f99c85ae";
        assert_eq!(transport_version(version, true), version);
        assert_eq!(
            transport_version(version, false),
            "v1.16.1-burrow.1+f99c85ae.mmio"
        );
    }

    #[test]
    fn nested_virtualization_is_given_on_x86_64_only() {
        let config = FirecrackerConfig {
            bin: "firecracker".into(),
            jail: Jail {
                jailer: "jailer".into(),
                layout: crate::JailLayout {
                    chroot_base: "/tmp".into(),
                },
                uid: 1_400_000,
                gid: 1_400_000,
                netns: None,
            },
            io_engine: IoEngine::Sync,
            is_huge_page_fill_enabled: true,
            is_pci_enabled: true,
        };
        let backend = crate::Backend::Firecracker(config);
        let mut vm = MachineSpec::new("sbx_1", "/tmp/sbx_1", backend);
        let capabilities = vm.capabilities();
        assert!(capabilities.check(&vm, None).is_ok());
        vm.is_nested_virt_enabled = true;
        match cfg!(target_arch = "x86_64") {
            true => assert!(capabilities.check(&vm, None).is_ok()),
            false => assert!(matches!(
                capabilities.check(&vm, None),
                Err(crate::Error::Unsupported { .. })
            )),
        }
    }

    /// A warm-created sandbox shares its snapshot files with the template by
    /// hard link. Writing a new snapshot through that link would publish the
    /// sandbox's memory as the template, so the link must be broken first.
    #[tokio::test]
    async fn snapshot_targets_are_detached_from_the_template() {
        let dir = std::env::temp_dir().join(format!("burrow-detach-{}", std::process::id()));
        let template = dir.join("template");
        tokio::fs::create_dir_all(&template).await.unwrap();

        let warm_mem = template.join("warm.mem");
        tokio::fs::write(&warm_mem, b"pristine template memory")
            .await
            .unwrap();
        tokio::fs::hard_link(&warm_mem, dir.join(SNAPSHOT_MEM_FILE))
            .await
            .unwrap();
        tokio::fs::write(dir.join(SNAPSHOT_FILE), b"state")
            .await
            .unwrap();

        detach_snapshot_targets(&dir, SNAPSHOT_MEM_FILE)
            .await
            .unwrap();

        // Firecracker now creates its own files; the template is untouched.
        assert!(
            !tokio::fs::try_exists(dir.join(SNAPSHOT_MEM_FILE))
                .await
                .unwrap()
        );
        assert!(
            !tokio::fs::try_exists(dir.join(SNAPSHOT_FILE))
                .await
                .unwrap()
        );
        assert_eq!(
            tokio::fs::read(&warm_mem).await.unwrap(),
            b"pristine template memory"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn detaching_a_workdir_with_no_snapshot_is_not_an_error() {
        let dir = std::env::temp_dir().join(format!("burrow-detach-empty-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        detach_snapshot_targets(&dir, SNAPSHOT_MEM_FILE)
            .await
            .unwrap();
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// A diff is layered over the memory file it was taken against, so that
    /// base must survive being written alongside.
    #[tokio::test]
    async fn writing_a_diff_leaves_the_base_it_layers_over() {
        let dir = std::env::temp_dir().join(format!("burrow-diff-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();

        tokio::fs::write(dir.join(SNAPSHOT_MEM_FILE), b"base memory")
            .await
            .unwrap();
        tokio::fs::write(dir.join(SNAPSHOT_FILE), b"state")
            .await
            .unwrap();
        tokio::fs::write(dir.join("snapshot.diff1.mem"), b"old diff")
            .await
            .unwrap();

        detach_snapshot_targets(&dir, "snapshot.diff1.mem")
            .await
            .unwrap();

        assert_eq!(
            tokio::fs::read(dir.join(SNAPSHOT_MEM_FILE)).await.unwrap(),
            b"base memory",
            "the base a diff layers over must not be removed"
        );
        // The vmstate is always rewritten, and the diff target is cleared.
        assert!(
            !tokio::fs::try_exists(dir.join(SNAPSHOT_FILE))
                .await
                .unwrap()
        );
        assert!(
            !tokio::fs::try_exists(dir.join("snapshot.diff1.mem"))
                .await
                .unwrap()
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
