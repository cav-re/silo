//! Cloud Hypervisor as a [`crate::Vm`] backend.
//!
//! Driven the way Firecracker is: the VMM is started with only its API
//! socket, the machine is created and booted over the REST API, and pause,
//! resume, snapshot and hotplug are API calls too. The machine is the same one
//! Firecracker builds from a template (its kernel, its ext4 rootfs, virtio-blk
//! disks in the same order, the sandbox's own tap, hybrid vsock behind the same
//! socket name), so a Linux template boots under either backend unchanged.
//!
//! A snapshot is Cloud Hypervisor's own (`config.json`, `state.json` and
//! `memory-ranges`), packed into the two files of its [`crate::Layout`]: the
//! config and device state together as the state half, guest memory as the
//! other. A restore unpacks them into a directory of their own, refuses a
//! config that differs from this sandbox's spec, and restores into a fresh
//! VMM over the API, handing it this sandbox's tap.
//! Where [`CloudHypervisorConfig::is_memory_on_demand`], the VMM fills guest
//! memory from the memory file as the guest touches it and in the background,
//! through a userfaultfd, and the guest runs before all of it is in;
//! otherwise it copies the whole file in first.
//!
//! The VMM is handed its tap as descriptors, one per queue pair, rather than
//! opening it by name, at boot and on a restore alike: a jailed VMM lacks
//! `CAP_NET_ADMIN`, and Cloud Hypervisor opening a multi-queue tap by name
//! refuses it to a NIC of one queue pair. With a [`ChJail`] the VMM runs
//! confined, as [`jail`] describes.

mod config;
pub mod jail;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cgroup::Cgroup;
use crate::driver::Driver;
use crate::error::{Error, Result};
use crate::http::UnixHttp;
use crate::process::{Output, VmmProcess};
use crate::{DriveSpec, Guest, MachineSpec, VSOCK_UDS};

pub use jail::ChJail;

/// The VM's config and device state, as one JSON document.
pub const STATE_FILE: &str = "snapshot.ch-state";
/// Guest memory, Cloud Hypervisor's `memory-ranges` under the layout's name.
pub const MEMORY_FILE: &str = "snapshot.ch-memory";
const API_SOCK: &str = "ch.sock";
/// What the VMM writes the guest's console to: a FIFO the node copies into
/// the bounded console log.
const CONSOLE_PIPE: &str = "console.pipe";
/// Where an interactive console listens, in the working directory.
const CONSOLE_SOCK: &str = "console.sock";
/// Where a snapshot is written, and where one is unpacked to restore from.
/// Both are emptied before use and removed after.
const SNAPSHOT_DIR: &str = "snapshot.ch";
const RESTORE_DIR: &str = "restore.ch";

/// How long the VMM gets to open its API socket.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(2);
/// How long a restore gets to load the VM's state: device state, and where
/// memory is copied in, about a second for 512 MiB of it.
const RESTORE_TIMEOUT: Duration = Duration::from_secs(30);
/// The first build of Cloud Hypervisor's cav-re fork whose on-demand restore
/// fills guest memory in runs and huge pages and lets a snapshot wait for it
/// rather than refusing: the series' tenth commit.
const ON_DEMAND_PATCHES: u32 = 10;
/// The first build of the fork whose snapshot writes only the guest memory
/// resident in the host, leaving the rest of the memory file as holes: the
/// series' fifteenth commit.
const RESIDENT_SNAPSHOT_PATCHES: u32 = 15;
/// The host port Cloud Hypervisor gives the first host-initiated vsock
/// connection, and the next one each after it. A fresh VMM starts here again.
const FIRST_HOST_PORT: u32 = 1 << 30;

/// Cloud Hypervisor's edk2 build, where the node image installs it.
pub const DEFAULT_FIRMWARE: &str = "/usr/local/share/cloud-hypervisor/CLOUDHV_EFI.fd";

/// How this node runs Cloud Hypervisor.
#[derive(Debug, Clone)]
pub struct CloudHypervisorConfig {
    pub bin: PathBuf,
    /// The edk2 build a guest without a kernel boots, Windows included.
    pub firmware: PathBuf,
    /// The jail the VMM runs in.
    pub jail: ChJail,
    /// A restore fills guest memory on demand rather than copying it all in
    /// before the guest runs: [`is_on_demand_restore_supported`].
    pub is_memory_on_demand: bool,
    /// A snapshot writes only the guest memory resident in the host
    /// ([`is_snapshot_resident_only`]), so the VM's memory is kept out of
    /// swap.
    pub is_snapshot_resident_only: bool,
}

/// Whether the Cloud Hypervisor that reports `version` can restore guest
/// memory on demand here: Burrow's build from [`ON_DEMAND_PATCHES`] on, and,
/// as the jailed VMM has no privilege to make a userfaultfd that serves KVM's
/// faults itself, `/dev/userfaultfd` (Linux 6.1 and later) to bind in.
pub fn is_on_demand_restore_supported(version: &str) -> bool {
    patches(version).is_some_and(|count| count >= ON_DEMAND_PATCHES)
        && Path::new(jail::USERFAULTFD).exists()
}

/// Whether the Cloud Hypervisor that reports `version` writes only the guest
/// memory resident in the host into a snapshot: Burrow's build from
/// [`RESIDENT_SNAPSHOT_PATCHES`] on.
pub fn is_snapshot_resident_only(version: &str) -> bool {
    patches(version).is_some_and(|count| count >= RESIDENT_SNAPSHOT_PATCHES)
}

/// The number of commits in the fork's series that `version` names.
fn patches(version: &str) -> Option<u32> {
    version
        .rsplit_once("-burrow.")
        .and_then(|(_, series)| series.split_once('+'))
        .and_then(|(count, _)| count.parse::<u32>().ok())
}

/// What the API's `vm.restore` calls each way of restoring guest memory. Both
/// put it in anonymous RAM. `CopyOnWrite` maps the memory file instead, and a
/// guest restored that way doing a few hundred MiB of I/O after a resume read
/// corrupt memory: a soft lockup in the slab allocator freeing a vsock buffer,
/// the agent gone, the guest spinning.
#[cfg(target_os = "linux")]
fn memory_restore_mode(is_on_demand: bool) -> &'static str {
    match is_on_demand {
        true => "OnDemand",
        false => "Copy",
    }
}

/// What a snapshot's state half holds.
#[derive(Serialize, Deserialize)]
struct Packed {
    config: Value,
    state: Value,
    /// The highest host port the VMM had handed out, or 0 if none was seen.
    last_host_port: u32,
}

/// A running (or paused) Cloud Hypervisor VM.
pub struct ChVm {
    process: VmmProcess,
    api: UnixHttp,
    workdir: PathBuf,
    /// [`Self::workdir`] as the VMM sees it.
    vmm_workdir: PathBuf,
    jail: ChJail,
    /// What [`config::disk`] opens a hotplugged drive for, queues it on and
    /// limits it to.
    guest: Guest,
    vcpus: u32,
    disk_io: burrow_common::diskio::DiskIo,
    boot_latency: Duration,
    /// The input side of an interactive console.
    console_in: Option<tokio::net::unix::OwnedWriteHalf>,
    /// Copies the console into its log, until the VM is stopped.
    console: Option<crate::console::Capture>,
    /// Copies the VMM's own output into its log.
    vmm_log: crate::console::Capture,
    /// The guest's TPM emulator, stopped with the VMM.
    tpm: Option<crate::TpmSpec>,
    is_display_enabled: bool,
    /// The memory the guest booted with, in bytes, which the hotplug region
    /// sits above.
    boot_mem: u64,
    /// The drives' counts the VMM last reported, and whether a request for
    /// the next report is in flight.
    drive_counts: Arc<std::sync::Mutex<Option<Vec<crate::DriveIo>>>>,
    is_counting: Arc<std::sync::atomic::AtomicBool>,
    /// What its snapshots' memory is sealed for, through the tmpfs.
    seal: Option<crate::sealed::Sealer>,
    /// The most memory a snapshot of it holds, in MiB.
    snapshot_mib: u32,
    phases: crate::Phases,
    /// The highest host port the VMM it was restored from handed out, which
    /// the first resume skips past.
    stale_ports: std::sync::atomic::AtomicU32,
}

impl Drop for ChVm {
    fn drop(&mut self) {
        if let Some(console) = &self.console {
            console.abort();
        }
        crate::vsock::untrack_ports(&self.workdir.join(VSOCK_UDS));
    }
}

impl ChVm {
    pub(crate) async fn boot(spec: MachineSpec, config: CloudHypervisorConfig) -> Result<Self> {
        let started = Instant::now();
        let mut phases = crate::Phases::start();
        let scratch = mount_scratch(&spec, &config)?;
        let mut vm_config = config::vm_config(&spec, &config, std::env::consts::ARCH)?;
        jail::set_landlock(&mut vm_config);
        // NICs are added once the VMM exists, each with its tap opened here.
        let nics = vm_config
            .as_object_mut()
            .and_then(|vm| vm.remove("net"))
            .and_then(|nics| nics.as_array().cloned())
            .unwrap_or_default();
        let read_only = jail::absolute_paths(&vm_config);
        if let Some(tpm) = &spec.devices.tpm {
            crate::swtpm::start(tpm, true).await?;
        }
        let spawned = Self::spawn(&spec, &config, read_only, false, &mut phases).await;
        let mut vm = without_tpm_on_error(&spec, spawned).await?;
        // Unmounted from here on by the VM's own teardown.
        if let Some(scratch) = scratch {
            scratch.keep();
        }
        let booted = async {
            vm.api.put("/api/v1/vm.create", &vm_config).await?;
            phases.mark("create");
            for nic in nics {
                vm.add_net(nic).await?;
            }
            phases.mark("net");
            vm.api.put_empty("/api/v1/vm.boot").await?;
            phases.mark("boot");
            if spec.devices.console == crate::ConsoleSpec::Interactive {
                vm.attach_console().await?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = booted {
            vm.stop().await;
            return Err(vm.explain(err).await);
        }
        vm.boot_latency = started.elapsed();
        vm.phases = phases;
        tracing::info!(
            vm_id = spec.vm_id,
            pid = vm.pid(),
            latency_ms = vm.boot_latency.as_millis() as u64,
            "cloud hypervisor vm started"
        );
        Ok(vm)
    }

    pub(crate) async fn restore(
        spec: MachineSpec,
        config: CloudHypervisorConfig,
        resume: bool,
    ) -> Result<Self> {
        let started = Instant::now();
        let mut phases = crate::Phases::start();
        let scratch = mount_scratch(&spec, &config)?;
        let (restore_dir, vm_config, last_host_port, grant) = unpack(&spec, &config.jail).await?;
        phases.mark("unpack");
        let read_only = jail::absolute_paths(&vm_config);
        if let Some(tpm) = &spec.devices.tpm {
            crate::swtpm::start(tpm, false).await?;
        }
        let source = Path::new(jail::VMM_WORKDIR).join(&restore_dir);
        let source_url = format!("file://{}", source.display());
        let is_on_demand = config.is_memory_on_demand && !spec.restore.memory.is_filled;
        let spawned = Self::spawn(&spec, &config, read_only, is_on_demand, &mut phases).await;
        let mut vm = without_tpm_on_error(&spec, spawned).await?;
        // Unmounted from here on by the VM's own teardown.
        if let Some(scratch) = scratch {
            scratch.keep();
        }
        let loaded = async {
            let tap = spec.devices.net.as_ref().map(|net| net.tap.as_str());
            vm.restore_with_taps(&source_url, &vm_config, tap, is_on_demand)
                .await?;
            vm.wait_until_loaded().await?;
            phases.mark("load");
            if spec.devices.console == crate::ConsoleSpec::Interactive {
                vm.attach_console().await?;
            }
            vm.stale_ports
                .store(last_host_port, std::sync::atomic::Ordering::Relaxed);
            if resume {
                vm.resume().await?;
            }
            Ok::<_, Error>(())
        }
        .await;
        // Config and state were read in at startup, and memory was too or is
        // read through the descriptor the VMM holds until all of it is in.
        drop(grant);
        let _ = crate::beneath::Dir::open(&spec.workdir)
            .and_then(|workdir| workdir.remove_dir_all(&restore_dir));
        if let Err(err) = loaded {
            vm.stop().await;
            return Err(vm.explain(err).await);
        }
        vm.boot_latency = started.elapsed();
        vm.phases = phases;
        tracing::info!(
            vm_id = spec.vm_id,
            latency_ms = vm.boot_latency.as_millis() as u64,
            "cloud hypervisor vm restored from snapshot"
        );
        Ok(vm)
    }

    /// Starts the VMM with its API socket, inside the VM's cgroup from
    /// before it execs: the cgroup is made first and the child cloned into it,
    /// so the VMM (jailed, its helper, and the VMM that inherits it) never
    /// runs outside its caps. `read_only` are the host files the VM config names
    /// absolutely, which a jail has to bind in.
    async fn spawn(
        spec: &MachineSpec,
        config: &CloudHypervisorConfig,
        read_only: Vec<PathBuf>,
        is_userfaultfd_needed: bool,
        phases: &mut crate::Phases,
    ) -> Result<Self> {
        if !config.bin.exists() {
            return Err(Error::BinaryNotFound(config.bin.clone()));
        }
        tokio::fs::create_dir_all(&spec.workdir).await?;
        crate::guest::clear_stale_sockets(&spec.workdir).await?;
        remove_if_present(&spec.workdir.join(CONSOLE_SOCK)).await?;
        let console = capture_console(&spec.workdir, &config.jail).await?;
        let socket = spec.workdir.join(API_SOCK);
        remove_if_present(&socket).await?;
        crate::vsock::track_ports(&spec.workdir.join(VSOCK_UDS), 0);

        let api_socket = format!("path={API_SOCK}");
        let vmm_args: Vec<String> = vec!["--api-socket".into(), api_socket];
        let args = jail::Plan {
            workdir: std::path::absolute(&spec.workdir)?,
            uid: config.jail.uid,
            gid: config.jail.gid,
            read_only,
            file_size: crate::rlimit::file_size_limit(spec),
            is_userfaultfd_needed,
            program: config.bin.clone(),
            args: vmm_args,
        }
        .helper_args();
        let cgroup = Cgroup::for_vm(
            spec.cgroup_root.as_deref(),
            &spec.vm_id,
            &spec.limits,
            spec.is_limits_required,
        )?;
        // Such a snapshot counts a page swapped out as absent.
        if config.is_snapshot_resident_only
            && let Some(cgroup) = &cgroup
        {
            cgroup.forbid_swap()?;
        }
        phases.mark("prespawn");
        let spawned = crate::child::spawn_piped(
            &config.jail.helper,
            &args,
            &spec.workdir,
            cgroup.as_ref().map(Cgroup::path),
        )
        .await?;
        let vmm_log = crate::console::capture_to(
            &spec.workdir,
            (crate::console::VMM_LOG, crate::console::VMM_ROTATED),
            vec![
                tokio::net::unix::pipe::Receiver::from_owned_fd(spawned.stdout)?,
                tokio::net::unix::pipe::Receiver::from_owned_fd(spawned.stderr)?,
            ],
        )?;
        let mut vm = Self {
            api: UnixHttp::new(socket.clone()),
            process: VmmProcess::new(spawned.child, Output::Log(spec.workdir.clone()), cgroup),
            vmm_log,
            workdir: spec.workdir.clone(),
            vmm_workdir: jail::VMM_WORKDIR.into(),
            jail: config.jail.clone(),
            guest: spec.guest,
            vcpus: spec.cpu.vcpus,
            disk_io: spec.devices.disk_io,
            boot_latency: Duration::ZERO,
            console_in: None,
            console,
            tpm: spec.devices.tpm.clone(),
            is_display_enabled: spec.devices.display.is_some(),
            boot_mem: u64::from(spec.memory.mib) * 1024 * 1024,
            drive_counts: Default::default(),
            is_counting: Default::default(),
            seal: spec.seal.clone(),
            snapshot_mib: spec.memory.mib + spec.memory.hotplug_mib,
            phases: crate::Phases::default(),
            stale_ports: Default::default(),
        };
        phases.mark("spawn");
        if let Err(err) = vm.process.wait_for_socket(&socket).await {
            vm.stop().await;
            return Err(err);
        }
        phases.mark("api_ready");
        Ok(vm)
    }

    /// Kills the VMM and reaps it. A jailed one is asked through its helper,
    /// which kills and reaps the VMM before exiting itself: killing the
    /// helper outright would leave the VMM to be reaped by whatever adopts
    /// orphans, which in a container is burrowd, and it never would.
    async fn stop(&mut self) {
        if let Some(console) = &self.console {
            console.abort();
        }
        match self.process.pid() {
            Some(pid) => {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid as i32),
                    nix::sys::signal::Signal::SIGTERM,
                );
                let _ = self.process.wait().await;
            }
            None => {
                let _ = self.process.kill().await;
            }
        }
        if let Some(tpm) = &self.tpm {
            crate::swtpm::stop(tpm, true).await;
        }
        if self.seal.is_some() {
            crate::scratch::unmount(&self.workdir);
        }
    }

    /// Lets the VMM, the helper's one child, write `bytes` more.
    fn grow_file_size(&self, bytes: u64) -> Result<()> {
        if let Some(helper) = self.process.pid() {
            crate::rlimit::grow_file_size(crate::rlimit::only_child(helper)?, bytes)?;
        }
        Ok(())
    }

    /// Adds a NIC to a VM that exists but has not booted, handing over its
    /// tap already open, a descriptor per queue pair.
    #[cfg(target_os = "linux")]
    async fn add_net(&self, mut nic: Value) -> Result<()> {
        use std::os::fd::AsRawFd as _;
        let tap = nic
            .as_object_mut()
            .and_then(|nic| nic.remove("tap"))
            .and_then(|tap| tap.as_str().map(str::to_string))
            .unwrap_or_default();
        let fds = jail::open_tap(&tap, queue_pairs(&nic))?;
        let raw: Vec<_> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
        self.api
            .put_with_fds("/api/v1/vm.add-net", &nic, &raw)
            .await
    }

    /// Restores into a fresh VMM, handing its one NIC this sandbox's `tap`,
    /// a descriptor per queue pair the checked config gives it.
    #[cfg(target_os = "linux")]
    async fn restore_with_taps(
        &self,
        source_url: &str,
        vm_config: &Value,
        tap: Option<&str>,
        is_memory_on_demand: bool,
    ) -> Result<()> {
        use std::os::fd::AsRawFd as _;
        let nics: Vec<(&str, Vec<std::os::fd::OwnedFd>)> = match tap {
            Some(tap) => vec![(
                config::NET_ID,
                jail::open_tap(tap, queue_pairs(&vm_config["net"][0]))?,
            )],
            None => Vec::new(),
        };
        let body = json!({
            "source_url": source_url,
            "memory_restore_mode": memory_restore_mode(is_memory_on_demand),
            "net_fds": nics
                .iter()
                .map(|(id, fds)| json!({ "id": id, "num_fds": fds.len() }))
                .collect::<Vec<_>>(),
        });
        let fds: Vec<_> = nics
            .iter()
            .flat_map(|(_, fds)| fds.iter().map(|fd| fd.as_raw_fd()))
            .collect();
        self.api
            .put_with_fds("/api/v1/vm.restore", &body, &fds)
            .await
    }

    #[cfg(not(target_os = "linux"))]
    async fn add_net(&self, _nic: Value) -> Result<()> {
        Err(Error::Unsupported {
            hypervisor: crate::Hypervisor::CloudHypervisor,
            what: "attach a tap off Linux",
        })
    }

    #[cfg(not(target_os = "linux"))]
    async fn restore_with_taps(
        &self,
        _source_url: &str,
        _vm_config: &Value,
        _tap: Option<&str>,
        _is_memory_on_demand: bool,
    ) -> Result<()> {
        self.add_net(Value::Null).await
    }

    /// Waits for a restore to finish loading. The API answers once the
    /// VMM is up, and reports the VM paused once its state is in.
    async fn wait_until_loaded(&mut self) -> Result<()> {
        wait_until_loaded(&mut self.process, &self.api, RESTORE_TIMEOUT).await
    }

    /// An API failure with what the VMM logged about it, which is where Cloud
    /// Hypervisor says why.
    async fn explain(&self, err: Error) -> Error {
        match err {
            Error::Api {
                method,
                path,
                status,
                body,
            } => Error::Api {
                method,
                path,
                status,
                body: format!("{body}\n{}", self.process.output_tail(10).await),
            },
            err => err,
        }
    }

    /// Connects to an interactive console once the VMM listens on it, and
    /// copies what the guest writes there to the console log.
    async fn attach_console(&mut self) -> Result<()> {
        let path = self.workdir.join(CONSOLE_SOCK);
        let deadline = Instant::now() + SOCKET_TIMEOUT;
        let stream = loop {
            match crate::beneath::connect_async(&path).await {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < deadline => tokio::time::sleep(POLL).await,
                Err(err) => return Err(err.into()),
            }
        };
        let (output, input) = stream.into_split();
        if let Some(console) = self.console.take() {
            console.abort();
        }
        self.console = Some(crate::console::capture(&self.workdir, vec![output])?);
        self.console_in = Some(input);
        Ok(())
    }
}

#[async_trait::async_trait]
impl Driver for ChVm {
    fn hypervisor(&self) -> crate::Hypervisor {
        crate::Hypervisor::CloudHypervisor
    }

    fn workdir(&self) -> &Path {
        &self.workdir
    }

    fn display(&self) -> Option<std::path::PathBuf> {
        self.is_display_enabled
            .then(|| self.workdir.join(crate::DISPLAY_UDS))
    }

    fn boot_latency(&self) -> Duration {
        self.boot_latency
    }

    fn phases(&self) -> crate::Phases {
        self.phases.clone()
    }

    async fn pause(&self) -> Result<()> {
        self.api.put_empty("/api/v1/vm.pause").await
    }

    async fn power_button(&self) -> Result<()> {
        self.api.put_empty("/api/v1/vm.power-button").await
    }

    /// Resumes the guest, which after a restore first takes up the host
    /// ports the snapshotted VMM handed out.
    async fn resume(&self) -> Result<()> {
        self.api.put_empty("/api/v1/vm.resume").await?;
        let stale = self
            .stale_ports
            .swap(0, std::sync::atomic::Ordering::Relaxed);
        crate::vsock::skip_stale_ports(&self.workdir.join(VSOCK_UDS), FIRST_HOST_PORT, stale).await;
        Ok(())
    }

    /// Snapshots the **paused** VM into its layout.
    ///
    /// Both files are replaced by rename rather than written in place, so a
    /// sandbox restored from a warm snapshot, which holds them as hard links
    /// to the template's, never writes through a link (see
    /// [`crate::snapfile`]).
    ///
    /// A VM that seals its memory writes the snapshot to its tmpfs, under a
    /// memory ceiling raised by the guest's size for the while, and the
    /// memory is sealed from there into the working directory.
    async fn snapshot(&self) -> Result<()> {
        let relative = match self.seal {
            Some(_) => format!("{}/{SNAPSHOT_DIR}", crate::scratch::DIR),
            None => SNAPSHOT_DIR.to_string(),
        };
        let workdir = crate::beneath::Dir::open(&self.workdir)?;
        workdir.remove_dir_all(&relative)?;
        workdir.create_dir(&relative, 0o700)?;
        workdir.own(&relative, Some((self.jail.uid, self.jail.gid)), 0o700)?;
        let raised = self
            .seal
            .as_ref()
            .and_then(|_| self.process.cgroup())
            .and_then(|cgroup| cgroup.raise_memory(self.snapshot_mib));
        let mut phases = crate::Phases::start();
        let written = async {
            let destination = self.vmm_workdir.join(&relative);
            self.api
                .put(
                    "/api/v1/vm.snapshot",
                    &json!({ "destination_url": format!("file://{}", destination.display()) }),
                )
                .await?;
            phases.mark("write");
            // What the VMM wrote is read beneath the directory it wrote it to.
            let dumped = workdir.dir(&relative)?;
            let packed = Packed {
                config: serde_json::from_slice(&read_capped(&dumped, "config.json")?)?,
                state: serde_json::from_slice(&read_capped(&dumped, "state.json")?)?,
                last_host_port: crate::vsock::highest_port(&self.workdir.join(VSOCK_UDS)),
            };
            let state = format!("{STATE_FILE}.next");
            workdir.remove_file(&state)?;
            workdir.write(&state, &serde_json::to_vec(&packed)?)?;
            workdir.rename(&state, STATE_FILE)?;
            let ranges = dumped.at("memory-ranges")?;
            let memory = self.workdir.join(MEMORY_FILE);
            match &self.seal {
                Some(sealer) => {
                    let sealer = sealer.clone();
                    tokio::task::spawn_blocking(move || {
                        let map = crate::sealed::full_map(ranges.path())?;
                        crate::sealed::seal(
                            ranges.path(),
                            &map,
                            &memory,
                            &sealer,
                            &crate::sealed::Zeroes::All,
                        )
                    })
                    .await
                    .map_err(std::io::Error::other)??;
                }
                None => {
                    tokio::fs::rename(ranges.path(), &memory).await?;
                    crate::memfile::punch_zero_pages_behind(memory).await;
                }
            }
            phases.mark("seal");
            for name in [STATE_FILE, MEMORY_FILE] {
                crate::snapfile::restrict(&self.workdir.join(name)).await?;
            }
            Ok::<_, Error>(())
        }
        .await;
        let _ = workdir.remove_dir_all(&relative);
        drop(raised);
        tracing::debug!(%phases, "snapshot written");
        written
    }

    /// Hands this VM, restored to wait paused, to the sandbox whose working
    /// directory its own was just renamed to, with its key for the snapshots
    /// the VM writes. The jailed VMM sees the directory at the same path
    /// whatever it is called.
    fn move_to(
        &mut self,
        workdir: PathBuf,
        _vm_id: String,
        seal: Option<crate::sealed::Sealer>,
    ) -> Result<()> {
        let uds = self.workdir.join(VSOCK_UDS);
        let highest = crate::vsock::highest_port(&uds);
        crate::vsock::untrack_ports(&uds);
        crate::vsock::track_ports(&workdir.join(VSOCK_UDS), highest);
        self.api = UnixHttp::new(workdir.join(API_SOCK));
        self.process.move_console(&workdir);
        if let Some(console) = &self.console {
            console.move_to(&workdir);
        }
        self.vmm_log.move_to(&workdir);
        self.vmm_workdir = jail::VMM_WORKDIR.into();
        self.workdir = workdir;
        self.seal = seal;
        Ok(())
    }

    async fn kill(mut self: Box<Self>) -> Result<()> {
        self.stop().await;
        let _ = tokio::fs::remove_file(self.workdir.join(API_SOCK)).await;
        // Only removable once it holds no processes, so this follows the reap.
        self.process.release_cgroup();
        Ok(())
    }

    async fn console_tail(&self, lines: usize) -> String {
        crate::console::tail(&self.workdir, lines).await
    }

    async fn console_write(&mut self, input: &str) -> Result<()> {
        use tokio::io::AsyncWriteExt as _;
        let console = self.console_in.as_mut().ok_or(Error::ConsoleUnavailable)?;
        Ok(console.write_all(input.as_bytes()).await?)
    }

    /// Attaches a drive to the running guest, which sees it once it rescans
    /// its PCI bus.
    async fn attach_drive(&self, drive: &DriveSpec) -> Result<()> {
        let size = std::fs::metadata(self.workdir.join(&drive.path))?.len();
        self.grow_file_size(size)?;
        self.api
            .call(
                Method::PUT,
                "/api/v1/vm.add-disk",
                Some(&config::disk(drive, self.guest, self.vcpus, &self.disk_io)),
            )
            .await
            .map(|_| ())
    }

    /// Resizes a disk under the running guest, which Cloud Hypervisor tells
    /// it of with a config change.
    async fn resize_disk(&self, id: &str, bytes: u64) -> Result<()> {
        self.grow_file_size(bytes)?;
        self.api
            .put(
                "/api/v1/vm.resize-disk",
                &json!({ "id": id, "desired_size": bytes }),
            )
            .await
    }

    /// Gives the NIC's receive and transmit limiters new buckets.
    async fn set_bandwidth(
        &mut self,
        bandwidth: &burrow_common::bandwidth::Bandwidth,
    ) -> Result<()> {
        self.api
            .put(
                "/api/v1/vm.update-net-rate-limiter",
                &json!({
                    "id": config::NET_ID,
                    "rx_rate_limiter_config": config::net_rate_limiter(&bandwidth.ingress),
                    "tx_rate_limiter_config": config::net_rate_limiter(&bandwidth.egress),
                }),
            )
            .await
    }

    /// Gives every disk the VM has, attached at boot or since, new buckets.
    async fn set_disk_io(&mut self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        let info: Value = self.api.get_json("/api/v1/vm.info").await?;
        let limiter = config::rate_limiter(disk_io);
        for id in info["config"]["disks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|disk| disk["id"].as_str())
        {
            self.api
                .put(
                    "/api/v1/vm.update-disk-rate-limiter",
                    &json!({ "id": id, "rate_limiter_config": limiter }),
                )
                .await?;
        }
        self.disk_io = *disk_io;
        Ok(())
    }

    /// Hotplugs or unplugs vCPUs.
    async fn resize_vcpus(&self, vcpus: u32) -> Result<()> {
        self.api
            .put("/api/v1/vm.resize", &json!({ "desired_vcpus": vcpus }))
            .await
    }

    /// Sets the guest's memory to its boot memory plus `plugged_mib`, which
    /// its virtio-mem driver then works towards; an ACPI hotplug adds it at
    /// once.
    async fn request_memory(&self, plugged_mib: u32) -> Result<()> {
        self.api
            .put(
                "/api/v1/vm.resize",
                &json!({ "desired_ram": self.boot_mem + u64::from(plugged_mib) * 1024 * 1024 }),
            )
            .await
    }

    /// `memory_actual_size` counts what the virtio-mem device has plugged,
    /// not what it was asked for. An ACPI hotplug moves the recorded memory
    /// size itself, which it counts.
    async fn plugged_memory(&self) -> Result<u32> {
        let info: Value = self.api.get_json("/api/v1/vm.info").await?;
        let actual = info["memory_actual_size"].as_u64().unwrap_or(self.boot_mem);
        Ok((actual.saturating_sub(self.boot_mem) / (1024 * 1024)) as u32)
    }

    /// The drives' counts the VMM last reported, asking for the next report
    /// without waiting for it: a VMM slow to answer delays the figures by a
    /// read, never the read.
    async fn drive_io(&self) -> Option<Vec<crate::DriveIo>> {
        use std::sync::atomic::Ordering;
        if !self.is_counting.swap(true, Ordering::AcqRel) {
            let api = UnixHttp::new(self.api.socket_path());
            let (counts, is_counting) = (
                Arc::clone(&self.drive_counts),
                Arc::clone(&self.is_counting),
            );
            tokio::spawn(async move {
                if let Ok(counters) = api.get_json::<Value>("/api/v1/vm.counters").await {
                    *counts.lock().unwrap() = Some(drives_of(&counters));
                }
                is_counting.store(false, Ordering::Release);
            });
        }
        self.drive_counts.lock().unwrap().clone()
    }

    fn process(&self) -> Option<&VmmProcess> {
        Some(&self.process)
    }

    fn process_mut(&mut self) -> Option<&mut VmmProcess> {
        Some(&mut self.process)
    }
}

/// Stops the TPM emulator started for a VMM that did not start, and moves
/// it into the cgroup of one that did.
async fn without_tpm_on_error(spec: &MachineSpec, spawned: Result<ChVm>) -> Result<ChVm> {
    let Some(tpm) = &spec.devices.tpm else {
        return spawned;
    };
    match &spawned {
        Err(_) => crate::swtpm::stop(tpm, false).await,
        Ok(vm) => {
            if let (Some(cgroup), Some(pid)) = (vm.process.cgroup(), crate::swtpm::pid(tpm))
                && let Err(err) = cgroup.add(pid)
            {
                tracing::warn!(%err, pid, "could not move swtpm into the VM's cgroup");
            }
        }
    }
    spawned
}

/// Lays a packed snapshot out the way a restore reads one, addressed to this
/// sandbox, and returns the directory, relative to the working directory, the
/// config as written there, the highest host port the snapshotted VMM used,
/// open or not, and the VMM's read access to a warm snapshot's memory.
///
/// Sealed memory is opened into the tmpfs, so it reaches no disk in the
/// clear. Memory in the clear, a warm snapshot's, is on disk already.
///
/// Landlock follows this VMM rather than the one snapshotted: its rules name
/// the jail's paths.
async fn unpack(
    spec: &MachineSpec,
    jail: &ChJail,
) -> Result<(String, Value, u32, Option<crate::acl::Grant>)> {
    let workdir = crate::beneath::Dir::open(&spec.workdir)?;
    let packed: Packed = serde_json::from_slice(&read_capped(&workdir, STATE_FILE)?)?;
    let last_host_port = last_host_port(&packed);
    let mut state = packed.state;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    restamp_clock(&mut state, now.map_or(0, |now| now.as_nanos() as u64));
    let mut vm_config = packed.config;
    config::retarget(&mut vm_config, spec)?;
    jail::set_landlock(&mut vm_config);
    let mut written = vm_config.clone();
    jail::address_nics(&mut written);
    let memory = spec.workdir.join(MEMORY_FILE);
    let is_sealed = crate::sealed::is_sealed(&memory)?;
    if is_sealed && spec.seal.is_none() {
        return Err(Error::Io(std::io::Error::other(
            "the memory is sealed and the restore was given no key for it",
        )));
    }
    let relative = match is_sealed {
        true => format!("{}/{RESTORE_DIR}", crate::scratch::DIR),
        false => RESTORE_DIR.to_string(),
    };
    workdir.remove_dir_all(&relative)?;
    workdir.create_dir(&relative, 0o700)?;
    let dir = workdir.dir(&relative)?;
    dir.write("config.json", &serde_json::to_vec(&written)?)?;
    dir.write("state.json", &serde_json::to_vec(&state)?)?;
    let ranges = dir.at("memory-ranges")?;
    // A warm snapshot's memory is shared by every sandbox restored from it,
    // and only burrowd may open it.
    let memory_file = workdir.pin(MEMORY_FILE)?;
    let is_shared =
        !is_sealed && std::os::unix::fs::MetadataExt::uid(&memory_file.metadata()?) != jail.uid;
    if is_sealed {
        let (memory, ranges) = (memory.clone(), ranges.path().to_path_buf());
        let keys = spec.restore.memory.keys.clone();
        tokio::task::spawn_blocking(move || crate::sealed::unseal(&memory, &keys, &ranges))
            .await
            .map_err(std::io::Error::other)??;
    } else if !is_shared {
        memory_file.link_to(ranges.path())?;
    }
    own(&dir, jail)?;
    let grant = match is_shared {
        true => share(memory, memory_file, ranges, jail).await?,
        false => None,
    };
    Ok((relative, vm_config, last_host_port, grant))
}

/// Links a warm snapshot's memory into a restore and lets the VMM read it
/// until the restore has, so every restore reads the one page cache. On a
/// filesystem without ACLs the VMM is given a copy of its own, which shares
/// the file's blocks where the filesystem can.
async fn share(
    memory: PathBuf,
    file: crate::beneath::Pinned,
    ranges: crate::beneath::At,
    jail: &ChJail,
) -> Result<Option<crate::acl::Grant>> {
    let (uid, gid) = (jail.uid, jail.gid);
    let grant = tokio::task::spawn_blocking(move || {
        let ranges = ranges.path();
        file.link_to(ranges)?;
        match crate::acl::Grant::read(&memory, uid) {
            Ok(grant) => Ok(Some(grant)),
            Err(err) if err.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                std::fs::remove_file(ranges)?;
                crate::memfile::copy_preserving_holes(&memory, ranges)?;
                crate::beneath::own(ranges, Some((uid, gid)), 0o600)?;
                Ok(None)
            }
            Err(err) => {
                let _ = std::fs::remove_file(ranges);
                Err(err)
            }
        }
    })
    .await
    .map_err(std::io::Error::other)??;
    Ok(grant)
}

/// Mounts the tmpfs a VM sealing its memory snapshots into and restores
/// from, before the VMM or a restore needs it.
fn mount_scratch(
    spec: &MachineSpec,
    config: &CloudHypervisorConfig,
) -> Result<Option<crate::scratch::Mounted>> {
    Ok(match spec.seal {
        Some(_) => Some(crate::scratch::mount(
            &spec.workdir,
            Some((config.jail.uid, config.jail.gid)),
            u64::from(spec.memory.mib + spec.memory.hotplug_mib) + 64,
        )?),
        None => None,
    })
}

/// Hands a directory the daemon wrote, and everything in it, to the jailed
/// VMM: it alone may enter it, and read and write what is in it.
fn own(dir: &crate::beneath::Dir, jail: &ChJail) -> Result<()> {
    let owner = Some((jail.uid, jail.gid));
    dir.own_self(owner, 0o700)?;
    for name in dir.names()? {
        dir.own(&name, owner, 0o600)?;
    }
    Ok(())
}

/// `KVM_CLOCK_REALTIME`, on the kvmclock an x86 snapshot saves.
const KVM_CLOCK_REALTIME: u32 = 1 << 2;

/// Stamps the guest clock a snapshot saved as taken at `now_ns`, so the guest
/// resumes with its clock where it stopped.
///
/// Cloud Hypervisor advances a restored guest's clock by the host wall time
/// since the snapshot: kvmclock through `KVM_CLOCK_REALTIME` on x86, the
/// virtual counter on aarch64. A warm snapshot restored hours after it was
/// built then jumps its guest's scheduler clock by hours under the running
/// task, and the EEVDF arithmetic of a 7.x guest kernel overflows on that
/// runtime and crashes in `pick_task_fair`. The handshake sets the wall clock.
fn restamp_clock(state: &mut Value, now_ns: u64) {
    let Some(text) = state["snapshot_data"]["state"].as_str() else {
        return;
    };
    let Ok(mut vm) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let Some(clock) = vm.get_mut("clock") else {
        return;
    };
    if let Some(bytes) = clock.get_mut("Kvm").and_then(Value::as_array_mut) {
        if bytes.len() < 24 {
            return;
        }
        let flags = (8..12).fold(0u32, |flags, i| {
            flags | ((bytes[i].as_u64().unwrap_or(0) as u32) << (8 * (i - 8)))
        });
        if flags & KVM_CLOCK_REALTIME == 0 {
            return;
        }
        for (byte, value) in bytes[16..24].iter_mut().zip(now_ns.to_le_bytes()) {
            *byte = value.into();
        }
    } else if let Some(stamp) = clock.get_mut("host_realtime_ns") {
        *stamp = now_ns.into();
    } else {
        return;
    }
    state["snapshot_data"]["state"] = vm.to_string().into();
}

/// The highest host port the snapshotted VMM was seen to hand out, or that a
/// connection still open in its state holds.
fn last_host_port(packed: &Packed) -> u32 {
    vsock_connections(&packed.state)
        .into_iter()
        .map(|(host, _)| host)
        .fold(packed.last_host_port, u32::max)
}

/// The (host port, guest port) of each vsock connection open when the state
/// was taken.
fn vsock_connections(state: &Value) -> Vec<(u32, u32)> {
    state["snapshots"]["device-manager"]["snapshots"]["vsock"]["snapshot_data"]["state"]
        .as_str()
        .and_then(|vsock| serde_json::from_str::<Value>(vsock).ok())
        .and_then(|vsock| serde_json::from_value(vsock["connections"].clone()).ok())
        .unwrap_or_default()
}

/// The queue pairs a NIC's config asks for, each of which takes a descriptor
/// of its tap.
#[cfg(target_os = "linux")]
fn queue_pairs(nic: &Value) -> usize {
    nic["num_queues"]
        .as_u64()
        .map_or(1, |queues| (queues / 2).max(1) as usize)
}

/// The drives in `vm.counters`: every device that counts read requests.
fn drives_of(counters: &Value) -> Vec<crate::DriveIo> {
    counters
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, device)| device.get("read_ops").is_some())
        .map(|(id, device)| {
            let count = |name: &str| device[name].as_u64().unwrap_or(0);
            crate::DriveIo {
                id: id.clone(),
                read_bytes: count("read_bytes"),
                write_bytes: count("write_bytes"),
                reads: count("read_ops"),
                writes: count("write_ops"),
            }
        })
        .collect()
}

/// Polls `vm.info` until the VM reports its state loaded, the VMM exits, or
/// `timeout` passes. A restore that stalls would otherwise hold the resume,
/// adopt, fork or warm create that asked for it forever; the caller kills the
/// VMM on any error.
async fn wait_until_loaded(
    process: &mut VmmProcess,
    api: &UnixHttp,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        process.check_running().await?;
        let last = match api.get_json::<Value>("/api/v1/vm.info").await {
            Ok(info) if matches!(info["state"].as_str(), Some("Paused" | "Running")) => {
                return Ok(());
            }
            Ok(info) => format!("the vm is {}", info["state"]),
            Err(err) => err.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(Error::Timeout {
                what: format!("the restored vm to load (last vm.info: {last})"),
                timeout_ms: timeout.as_millis() as u64,
            });
        }
        tokio::time::sleep(POLL).await;
    }
}

/// The most a VM's config or device state may take, which the VMM writes
/// and burrowd reads into memory.
const MAX_STATE_BYTES: u64 = 64 << 20;

/// `name` beneath `dir`, refused past [`MAX_STATE_BYTES`].
fn read_capped(dir: &crate::beneath::Dir, name: &str) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    dir.file(name)?
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(Error::Snapshot(format!(
            "{name} is larger than {} MiB",
            MAX_STATE_BYTES >> 20
        )));
    }
    Ok(bytes)
}

async fn remove_if_present(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

/// Last `n` lines of a log, for diagnostics.
/// Makes the FIFO the VMM writes the guest's console to, owned by the jail,
/// and starts copying it into the console log. Opened for
/// writing too, so the copy does not end each time a VMM closes its end.
#[cfg(target_os = "linux")]
async fn capture_console(workdir: &Path, jail: &ChJail) -> Result<Option<crate::console::Capture>> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = workdir.join(CONSOLE_PIPE);
    remove_if_present(&path).await?;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|err| Error::Io(std::io::Error::other(err)))?;
    // SAFETY: `name` is a valid NUL-terminated path.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let dir = crate::beneath::Dir::open(workdir)?;
    dir.own(CONSOLE_PIPE, Some((jail.uid, jail.gid)), 0o600)?;
    let fifo = dir.open_with(
        CONSOLE_PIPE,
        nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_NONBLOCK,
        0,
    )?;
    let pipe = tokio::net::unix::pipe::Receiver::from_file(fifo)?;
    Ok(Some(crate::console::capture(workdir, vec![pipe])?))
}

#[cfg(not(target_os = "linux"))]
async fn capture_console(
    _workdir: &Path,
    _jail: &ChJail,
) -> Result<Option<crate::console::Capture>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest restored over a copy-on-write mapping of its memory file read
    /// corrupt memory after a resume and heavy I/O. Neither way of restoring
    /// maps it.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_restore_puts_guest_memory_in_anonymous_ram() {
        assert_eq!(memory_restore_mode(true), "OnDemand");
        assert_eq!(memory_restore_mode(false), "Copy");
    }

    /// Only a build carrying the patch that lets a VM restored on demand be
    /// snapshotted is asked to restore that way; upstream's refuses the
    /// snapshot until all of guest memory is in.
    #[test]
    fn on_demand_restores_need_burrows_build_from_the_patch_on() {
        for (version, is_supported) in [
            ("v54.1-burrow.10+0123abcd", true),
            ("v55.0-burrow.12+0123abcd", true),
            ("v54.1-burrow.9+0123abcd", false),
            ("v54.1", false),
            ("v54.1-burrow.x+0123abcd", false),
            ("", false),
        ] {
            assert_eq!(
                is_on_demand_restore_supported(version),
                is_supported && Path::new("/dev/userfaultfd").exists(),
                "{version}"
            );
        }
    }

    #[test]
    fn resident_snapshots_come_from_the_fifteenth_patch_on() {
        for (version, is_resident) in [
            ("v54.1-burrow.15+0123abcd", true),
            ("v55.0-burrow.17+0123abcd", true),
            ("v54.1-burrow.14+0123abcd", false),
            ("v54.1", false),
        ] {
            assert_eq!(is_snapshot_resident_only(version), is_resident, "{version}");
        }
    }

    #[test]
    fn the_connections_a_snapshot_held_are_read_from_its_vsock_state() {
        let vsock = json!({ "connections": [[FIRST_HOST_PORT, 1024]] }).to_string();
        let state = json!({ "snapshots": { "device-manager": { "snapshots": {
            "vsock": { "snapshot_data": { "state": vsock } }
        } } } });
        assert_eq!(vsock_connections(&state), [(FIRST_HOST_PORT, 1024)]);
        assert!(vsock_connections(&json!({})).is_empty());
    }

    #[test]
    fn the_drives_are_the_counters_with_read_requests() {
        let counters = json!({
            "rootfs": { "read_bytes": 4096, "read_ops": 1, "write_bytes": 512, "write_ops": 2 },
            "net0": { "rx_bytes": 10, "tx_bytes": 20 },
            "_vsock0": {},
        });
        assert_eq!(
            drives_of(&counters),
            [crate::DriveIo {
                id: "rootfs".into(),
                read_bytes: 4096,
                write_bytes: 512,
                reads: 1,
                writes: 2,
            }]
        );
    }

    fn vm_state(clock: Value) -> Value {
        let vm = json!({ "clock": clock, "common_cpuid": [] }).to_string();
        json!({ "snapshots": {}, "snapshot_data": { "state": vm } })
    }

    fn clock_of(state: &Value) -> Value {
        serde_json::from_str::<Value>(state["snapshot_data"]["state"].as_str().unwrap()).unwrap()
            ["clock"]
            .clone()
    }

    /// A kvmclock saved with the host's wall time is advanced by the wall time
    /// since on restore, which jumped a warm guest's clock by the hours since
    /// its snapshot was built. Its wall time becomes the restore's.
    #[test]
    fn a_restore_moves_the_saved_kvmclock_wall_time_to_now() {
        let mut saved = [0u8; 48];
        saved[..8].copy_from_slice(&5_000_000_000u64.to_le_bytes());
        saved[8..12].copy_from_slice(&(KVM_CLOCK_REALTIME | 1 << 3).to_le_bytes());
        saved[16..24].copy_from_slice(&1_000u64.to_le_bytes());
        let mut state = vm_state(json!({ "Kvm": saved.to_vec() }));
        let now = 1_795_165_474_106_746_855u64;
        restamp_clock(&mut state, now);
        let mut want = saved;
        want[16..24].copy_from_slice(&now.to_le_bytes());
        assert_eq!(clock_of(&state), json!({ "Kvm": want.to_vec() }));

        let mut unstamped = saved;
        unstamped[8..12].copy_from_slice(&0u32.to_le_bytes());
        let mut state = vm_state(json!({ "Kvm": unstamped.to_vec() }));
        restamp_clock(&mut state, now);
        assert_eq!(clock_of(&state), json!({ "Kvm": unstamped.to_vec() }));
    }

    #[test]
    fn a_restore_moves_the_saved_counter_wall_time_to_now() {
        let mut state = vm_state(json!({
            "cntvct": 123, "host_realtime_ns": 1_000, "cntfrq": 1_000_000_000
        }));
        restamp_clock(&mut state, 9_000);
        assert_eq!(
            clock_of(&state),
            json!({ "cntvct": 123, "host_realtime_ns": 9_000, "cntfrq": 1_000_000_000 })
        );
        let mut clockless = json!({ "snapshots": {} });
        restamp_clock(&mut clockless, 9_000);
        assert_eq!(clockless, json!({ "snapshots": {} }));
    }

    #[test]
    fn the_last_host_port_is_the_highest_used_open_or_closed() {
        let vsock = json!({ "connections": [[FIRST_HOST_PORT + 1, 1024]] }).to_string();
        let state = json!({ "snapshots": { "device-manager": { "snapshots": {
            "vsock": { "snapshot_data": { "state": vsock } }
        } } } });
        let packed: Packed = serde_json::from_value(json!({
            "config": {}, "state": state, "last_host_port": FIRST_HOST_PORT + 4
        }))
        .unwrap();
        assert_eq!(last_host_port(&packed), FIRST_HOST_PORT + 4);
        let packed: Packed = serde_json::from_value(json!({
            "config": {}, "state": state, "last_host_port": 0
        }))
        .unwrap();
        assert_eq!(last_host_port(&packed), FIRST_HOST_PORT + 1);
    }

    /// A restore whose VMM never reports the state loaded used to be polled
    /// forever. It gives up at the deadline and says what the VMM last said.
    #[tokio::test]
    async fn a_restore_that_never_loads_times_out_with_the_last_error() {
        let dir = std::env::temp_dir().join(format!("burrow-ch-wait-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let spawned =
            crate::child::spawn_piped(Path::new("/bin/sleep"), &["30".into()], &dir, None)
                .await
                .unwrap();
        let mut process = VmmProcess::new(spawned.child, Output::Log(dir.clone()), None);
        let api = UnixHttp::new(dir.join(API_SOCK));
        let err = wait_until_loaded(&mut process, &api, Duration::from_millis(50))
            .await
            .unwrap_err();
        let _ = tokio::fs::remove_dir_all(&dir).await;
        let Error::Timeout { what, .. } = err else {
            panic!("expected a timeout, got {err}");
        };
        assert!(what.contains("last vm.info"), "{what}");
    }
}
