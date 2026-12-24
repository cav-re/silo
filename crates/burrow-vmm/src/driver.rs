//! What every backend's VM answers to, and the one place a backend's driver
//! is picked. [`crate::Vm`] holds a `Box<dyn Driver>`; a backend leaves out
//! what it cannot do, and the default refuses it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::process::VmmProcess;
use crate::{Backend, DriveSpec, Hypervisor, MachineSpec, Phases, Sealing};

#[async_trait::async_trait]
pub(crate) trait Driver: Send + Sync {
    fn hypervisor(&self) -> Hypervisor;

    fn workdir(&self) -> &Path;

    fn boot_latency(&self) -> Duration;

    async fn pause(&self) -> Result<()>;

    async fn resume(&self) -> Result<()>;

    /// Snapshots a **paused** VM in full, into its layout.
    async fn snapshot(&self) -> Result<()>;

    /// Stops the VMM and reaps it, then releases its cgroup.
    async fn kill(self: Box<Self>) -> Result<()>;

    /// The display socket, for a VM given a display.
    fn display(&self) -> Option<PathBuf> {
        None
    }

    /// Tells the display which way the guest scrolls, for a display that
    /// turns its wheel events around to match the other guests'.
    fn set_scroll_inverted(&self, _is_inverted: bool) {}

    /// The VMM process, where this node spawned one.
    fn process(&self) -> Option<&VmmProcess> {
        None
    }

    fn process_mut(&mut self) -> Option<&mut VmmProcess> {
        None
    }

    fn pid(&self) -> Option<u32> {
        self.process()?.pid()
    }

    fn cpu_usage_usec(&self) -> Option<u64> {
        self.process()?.cpu_usage_usec()
    }

    fn resident_bytes(&self) -> Option<u64> {
        self.process()?.cgroup()?.memory_current()
    }

    async fn drive_io(&self) -> Option<Vec<crate::DriveIo>> {
        None
    }

    /// What serving the guest's memory on demand has cost, for a VM whose
    /// memory is served that way.
    fn fault_stats(&self) -> Option<std::sync::Arc<crate::probe::FaultStats>> {
        None
    }

    fn phases(&self) -> Phases {
        Phases::default()
    }

    async fn console_tail(&self, _lines: usize) -> String {
        String::new()
    }

    async fn console_write(&mut self, _input: &str) -> Result<()> {
        Err(Error::ConsoleUnavailable)
    }

    async fn snapshot_diff(&self, _mem_file: &str, _below: &[String]) -> Result<()> {
        Err(self.unsupported("take a diff snapshot"))
    }

    /// [`Self::snapshot_diff`], returning once the VMM has written it, with
    /// what is left of putting its memory in place.
    async fn write_diff(&self, mem_file: &str, below: &[String]) -> Result<Sealing> {
        self.snapshot_diff(mem_file, below)
            .await
            .map(|()| Sealing::done())
    }

    fn can_map_diff(&self) -> bool {
        false
    }

    /// Hands a VM loaded to wait paused to sandbox `vm_id`, whose working
    /// directory its own was just renamed to.
    fn move_to(
        &mut self,
        _workdir: PathBuf,
        _vm_id: String,
        _seal: Option<crate::sealed::Sealer>,
    ) -> Result<()> {
        Err(self.unsupported("hand a paused machine to another sandbox"))
    }

    async fn attach_drive(&self, _drive: &DriveSpec) -> Result<()> {
        Err(self.unsupported("attach a drive to a running guest"))
    }

    async fn resize_disk(&self, _id: &str, _bytes: u64) -> Result<()> {
        Err(self.unsupported("grow a disk the guest has mounted"))
    }

    async fn resize_vcpus(&self, _vcpus: u32) -> Result<()> {
        Err(self.unsupported("change a running guest's vcpus"))
    }

    async fn request_memory(&self, _plugged_mib: u32) -> Result<()> {
        Err(self.unsupported("change a running guest's memory"))
    }

    /// How often the NIC's and the drives' limiters have held the guest back
    /// since the VM started, where the backend counts it.
    async fn throttled(&self) -> Option<crate::firecracker::Throttled> {
        None
    }

    async fn set_bandwidth(
        &mut self,
        _bandwidth: &burrow_common::bandwidth::Bandwidth,
    ) -> Result<()> {
        Err(self.unsupported("change a running guest's bandwidth limits"))
    }

    async fn set_disk_io(&mut self, _disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        Err(self.unsupported("change a running guest's disk I/O limits"))
    }

    async fn plugged_memory(&self) -> Result<u32> {
        Ok(0)
    }

    /// Presses the machine's ACPI power button, which asks the guest to shut
    /// down.
    async fn power_button(&self) -> Result<()> {
        Err(self.unsupported("press a guest's power button"))
    }

    /// Waits for the guest to shut itself down, as after a `shutdown -h` in
    /// it.
    async fn wait_stopped(&self, _timeout: Duration) -> Result<()> {
        Err(self.unsupported("wait for a guest to shut down"))
    }

    fn unsupported(&self, what: &'static str) -> Error {
        Error::Unsupported {
            hypervisor: self.hypervisor(),
            what,
        }
    }
}

/// A VMM started for a restore whose snapshot is not yet loaded, from a
/// backend that starts and loads apart.
#[async_trait::async_trait]
pub(crate) trait Launched: Send {
    async fn load(self: Box<Self>, resume: bool) -> Result<Box<dyn Driver>>;

    /// Stops a VMM that will not be loaded.
    async fn abandon(self: Box<Self>);
}

/// Starts a VM under `spec.backend` and boots its guest.
pub(crate) async fn boot(spec: MachineSpec) -> Result<Box<dyn Driver>> {
    Ok(match spec.backend.clone() {
        Backend::Firecracker(config) => {
            Box::new(crate::firecracker::MicroVm::boot(spec, config).await?)
        }
        Backend::CloudHypervisor(config) => {
            Box::new(crate::cloud_hypervisor::ChVm::boot(spec, config).await?)
        }
        #[cfg(target_os = "macos")]
        Backend::Vz(config) => Box::new(crate::vz::VzVm::boot(spec, config).await?),
    })
}

/// Starts a VM under `spec.backend` from the snapshot in its working
/// directory.
pub(crate) async fn restore(spec: MachineSpec, resume: bool) -> Result<Box<dyn Driver>> {
    Ok(match spec.backend.clone() {
        Backend::Firecracker(config) => {
            Box::new(crate::firecracker::MicroVm::restore(spec, config, resume).await?)
        }
        Backend::CloudHypervisor(config) => {
            Box::new(crate::cloud_hypervisor::ChVm::restore(spec, config, resume).await?)
        }
        #[cfg(target_os = "macos")]
        Backend::Vz(config) => Box::new(crate::vz::VzVm::restore(spec, config, resume).await?),
    })
}

/// Whether `backend` starts its VMM before the snapshot it loads is in
/// place, through [`launch`].
pub(crate) fn launches_apart(backend: &Backend) -> bool {
    matches!(backend, Backend::Firecracker(_))
}

/// Starts the VMM of a backend that [`launches_apart`].
pub(crate) async fn launch(spec: MachineSpec) -> Result<Box<dyn Launched>> {
    match spec.backend.clone() {
        Backend::Firecracker(config) => Ok(Box::new(
            crate::firecracker::MicroVm::launch(spec, config).await?,
        )),
        _ => Err(Error::Unsupported {
            hypervisor: spec.hypervisor(),
            what: "start a VMM apart from loading its snapshot",
        }),
    }
}
