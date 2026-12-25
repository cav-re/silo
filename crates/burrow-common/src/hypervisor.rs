//! The hypervisors and guest operating systems burrow names, as every
//! component spells them: records, templates, placement and the API all
//! carry these names, so one definition serves them all. Which of them a
//! node can actually run is the node's to say.

mod migrate_0_4;

/// A hypervisor burrow can run a guest under.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hypervisor {
    /// What a Linux sandbox gets when nothing says otherwise.
    #[default]
    Firecracker,
    CloudHypervisor,
    /// Apple's Virtualization.framework, for macOS guests on a Mac node.
    Vz,
}

impl Hypervisor {
    pub const ALL: [Hypervisor; 3] = [
        Hypervisor::Firecracker,
        Hypervisor::CloudHypervisor,
        Hypervisor::Vz,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::CloudHypervisor => "cloud-hypervisor",
            Self::Vz => "vz",
        }
    }

    /// The name a record carries. Every record names one.
    pub fn from_record(name: &str) -> Option<Self> {
        name.parse().ok()
    }

    /// The boot methods this hypervisor offers. A guest boots the same way
    /// under every hypervisor that offers its method.
    pub fn boots(self) -> &'static [BootMethod] {
        match self {
            Self::Firecracker => &[BootMethod::Kernel],
            Self::CloudHypervisor => &[BootMethod::Kernel, BootMethod::Firmware],
            Self::Vz => &[BootMethod::Vz],
        }
    }
}

/// The most macOS guests a Mac runs at once under vz: Apple's licence allows
/// two macOS virtual machines per Mac.
pub const VZ_MAX_SANDBOXES: u32 = 2;

/// The snapshot format a VMM version names. Burrow builds each VMM from a
/// tag of its cav-re fork, an upstream release with a series of commits on
/// top, which reports `<release>-burrow.<commits>+<commit>.snapshot.<n>`:
/// `n` is the format of the saved state the build writes and reads, which the
/// fork raises with every change to it. Firecracker's devices on MMIO add
/// `.mmio` (`burrow_vmm::firecracker::transport_version`), as state from one
/// transport does not restore on the other. The format is everything after
/// the commit.
pub fn snapshot_format(version: &str) -> Option<&str> {
    let (_, build) = version.rsplit_once('+')?;
    let (_, format) = build.split_once('.')?;
    format.starts_with("snapshot.").then_some(format)
}

/// Whether a VMM reporting version `running` restores a snapshot that one
/// reporting `written` took: the same version, or one of the same snapshot
/// format.
pub fn restores_under(written: &str, running: &str) -> bool {
    if written == running {
        return true;
    }
    let written = migrate_0_4::with_format(written);
    matches!(
        (snapshot_format(&written), snapshot_format(running)),
        (Some(written), Some(running)) if written == running
    )
}

/// Host page tables over guest memory, per GiB of guest: KVM's stage-2
/// tables and the VMM's own mapping of it, 8 bytes per 4 KiB page each.
/// Measured 4 MiB per GiB under Firecracker, which tracks dirty pages and so
/// maps 4 KiB pages, and 2.3 under Cloud Hypervisor.
const PAGE_TABLE_MIB_PER_GIB: u32 = 4;

impl Hypervisor {
    /// Host memory this hypervisor's VMM holds beyond its guest and the page
    /// tables over it: the VMM's own heap and device buffers, slab and kernel
    /// stacks. A node can set its own (`--vmm-memory-overhead-mib`).
    ///
    /// Measured on the arm64 dev harness (2026-11-12) as what a 512 MiB
    /// guest's cgroup holds beyond guest RAM once the guest has touched all
    /// of it. Cloud Hypervisor v54.0 holds about 49 MiB: 6 MiB of its own,
    /// 9 MiB of kernel memory and 33 MiB of page cache for its binary and the
    /// guest kernel. A warm restore touches all guest memory at once, so a
    /// tighter ceiling is hit before the guest runs. Its default is that with
    /// room for more vCPUs and queues. Firecracker v1.16.2 holds less of its
    /// own, but its disks go through host page cache.
    pub fn default_vmm_overhead_mib(self) -> u32 {
        match self {
            Self::Firecracker => 64,
            Self::CloudHypervisor => 64,
            Self::Vz => 0,
        }
    }

    /// The host memory a guest of `guest_mib` may hold under this hypervisor
    /// with a VMM needing `overhead_mib` beyond it: its cgroup's
    /// `memory.high`, and what placement charges a node for it. Page cache
    /// the VMM fills past it, from its snapshot writes or its guest's disk
    /// I/O, is reclaimed as it is written back, under a `memory.max` that
    /// only a runaway VMM reaches.
    pub fn memory_ceiling_mib(self, guest_mib: u32, overhead_mib: u32) -> u32 {
        match self {
            Self::Firecracker | Self::CloudHypervisor => {
                guest_mib + overhead_mib + guest_mib.div_ceil(1024) * PAGE_TABLE_MIB_PER_GIB
            }
            // No cgroup on a Mac node, and the framework's own footprint is
            // the host's to absorb.
            Self::Vz => guest_mib,
        }
    }
}

impl std::fmt::Display for Hypervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Hypervisor {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|h| h.as_str() == name)
            .ok_or_else(|| {
                let names: Vec<_> = Self::ALL.iter().map(|h| h.as_str()).collect();
                format!(
                    "unknown hypervisor {name:?}: expected one of {}",
                    names.join(", ")
                )
            })
    }
}

/// Where a template comes from, and so how its guests boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TemplateKind {
    /// A container image, booted on Burrow's kernel with the agent as init.
    #[default]
    Image,
    /// A whole operating system on its own disk, with the agent installed as
    /// a service.
    Disk,
}

impl TemplateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Disk => "disk",
        }
    }

    /// The root disk is a bare ext4 filesystem, which the host fills to the
    /// disk with `resize2fs`, reads, and puts the node's agent in.
    pub fn is_root_ext4(self) -> bool {
        match self {
            Self::Image => true,
            Self::Disk => false,
        }
    }
}

impl std::fmt::Display for TemplateKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a guest's machine starts, the same under every hypervisor that
/// offers it ([`Hypervisor::boots`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BootMethod {
    /// A kernel of the node's, started directly with Burrow's command line.
    #[default]
    Kernel,
    /// UEFI firmware, which starts the disk's own bootloader and kernel.
    Firmware,
    /// Virtualization.framework, which starts macOS through Apple's boot loader.
    Vz,
}

impl BootMethod {
    /// The method's name, as records and the API carry it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Firmware => "firmware",
            Self::Vz => "vz",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "kernel" => Some(Self::Kernel),
            "firmware" => Some(Self::Firmware),
            "vz" => Some(Self::Vz),
            _ => None,
        }
    }
}

impl std::fmt::Display for BootMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The operating system a guest runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum GuestOs {
    #[default]
    Linux,
    Windows,
    MacOs,
}

impl GuestOs {
    /// The OS's name, as records and the API carry it beside the kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
        }
    }

    /// The OS a record names. An empty name is Linux.
    pub fn from_record(name: &str) -> Option<Self> {
        match name {
            "" | "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            "macos" => Some(Self::MacOs),
            _ => None,
        }
    }

    /// The smallest machine, as vCPUs and MiB of memory, a guest of this OS
    /// boots on. Windows 11's Setup and OOBE refuse less.
    pub fn min_machine(self) -> (u32, u32) {
        match self {
            Self::Windows => (2, 4096),
            Self::Linux | Self::MacOs => (1, 0),
        }
    }

    /// A template of this OS is an installed machine, which a Mac node
    /// clones and boots cold, with no warm pool.
    pub fn is_machine(self) -> bool {
        match self {
            Self::MacOs => true,
            Self::Linux | Self::Windows => false,
        }
    }

    /// The agent can give the guest's Administrator a fresh password, turn
    /// Remote Desktop on and activate the OS.
    pub fn sets_up_remote_desktop(self) -> bool {
        match self {
            Self::Windows => true,
            Self::Linux | Self::MacOs => false,
        }
    }

    /// What a guest of this OS formats a volume with.
    pub fn volume_filesystem(self) -> VolumeFilesystem {
        match self {
            Self::Linux => VolumeFilesystem::Ext4,
            Self::Windows => VolumeFilesystem::Ntfs,
            Self::MacOs => VolumeFilesystem::HfsPlus,
        }
    }
}

impl std::fmt::Display for GuestOs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A filesystem a guest formats its volumes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeFilesystem {
    Ext4,
    Ntfs,
    HfsPlus,
}

impl VolumeFilesystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Ntfs => "NTFS",
            Self::HfsPlus => "HFS+",
        }
    }
}

/// What a guest is: its OS, the kind of template it comes from and how it
/// boots. Only the combinations a node can run are made: Linux from an image
/// on a kernel, Linux from a disk on a kernel or on firmware, Windows from a
/// disk on firmware, and macOS from a disk on its own boot loader. How a node
/// treats a guest follows from these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guest {
    os: GuestOs,
    kind: TemplateKind,
    boot: BootMethod,
}

impl Guest {
    pub const LINUX: Self = Self {
        os: GuestOs::Linux,
        kind: TemplateKind::Image,
        boot: BootMethod::Kernel,
    };
    /// Linux from a disk template, booted on a kernel of the node's.
    pub const LINUX_DISK: Self = Self {
        os: GuestOs::Linux,
        kind: TemplateKind::Disk,
        boot: BootMethod::Kernel,
    };
    /// Linux from a disk template, booted by UEFI firmware on its own kernel.
    pub const LINUX_DISK_FIRMWARE: Self = Self {
        os: GuestOs::Linux,
        kind: TemplateKind::Disk,
        boot: BootMethod::Firmware,
    };
    pub const WINDOWS: Self = Self {
        os: GuestOs::Windows,
        kind: TemplateKind::Disk,
        boot: BootMethod::Firmware,
    };
    pub const MACOS: Self = Self {
        os: GuestOs::MacOs,
        kind: TemplateKind::Disk,
        boot: BootMethod::Vz,
    };

    /// The guest `os` from a template of `kind` booted by `boot`, if a node
    /// can run one.
    pub fn new(os: GuestOs, kind: TemplateKind, boot: BootMethod) -> Option<Self> {
        match (os, kind, boot) {
            (GuestOs::Linux, TemplateKind::Image, BootMethod::Kernel)
            | (GuestOs::Linux, TemplateKind::Disk, BootMethod::Kernel | BootMethod::Firmware)
            | (GuestOs::Windows, TemplateKind::Disk, BootMethod::Firmware)
            | (GuestOs::MacOs, TemplateKind::Disk, BootMethod::Vz) => Some(Self { os, kind, boot }),
            (GuestOs::Linux, TemplateKind::Image, BootMethod::Firmware | BootMethod::Vz)
            | (GuestOs::Linux, TemplateKind::Disk, BootMethod::Vz)
            | (GuestOs::Windows | GuestOs::MacOs, TemplateKind::Image, _)
            | (GuestOs::Windows, TemplateKind::Disk, BootMethod::Kernel | BootMethod::Vz)
            | (GuestOs::MacOs, TemplateKind::Disk, BootMethod::Kernel | BootMethod::Firmware) => {
                None
            }
        }
    }

    /// The guest a record names by OS, kind and boot method. An empty OS is
    /// Linux and an empty kind an image; Windows and macOS are always disks.
    /// An empty boot method is the OS's own: a kernel for Linux, firmware for
    /// Windows and the macOS boot loader for macOS.
    pub fn from_record(name: &str, kind: &str, boot: &str) -> Option<Self> {
        let os = GuestOs::from_record(name)?;
        let kind = match (os, kind) {
            (GuestOs::Linux, "" | "image") => TemplateKind::Image,
            (GuestOs::Linux, "disk") => TemplateKind::Disk,
            (GuestOs::Linux, _) => return None,
            (GuestOs::Windows | GuestOs::MacOs, _) => TemplateKind::Disk,
        };
        let boot = match (os, boot) {
            (GuestOs::Linux, "") => BootMethod::Kernel,
            (GuestOs::Windows, "") => BootMethod::Firmware,
            (GuestOs::MacOs, "") => BootMethod::Vz,
            (GuestOs::Linux | GuestOs::Windows | GuestOs::MacOs, name) => BootMethod::parse(name)?,
        };
        Self::new(os, kind, boot)
    }

    pub fn os(self) -> GuestOs {
        self.os
    }

    pub fn kind(self) -> TemplateKind {
        self.kind
    }

    pub fn boot(self) -> BootMethod {
        self.boot
    }

    /// The OS's name, as records and the API carry it beside the kind.
    pub fn as_str(self) -> &'static str {
        self.os.as_str()
    }

    /// How long a sandbox of this guest gets for its agent to answer after
    /// its VMM starts. Windows Server 2022 under Cloud Hypervisor answered
    /// 11 s in at 4 vCPUs and 25-30 s at 2 vCPUs with its image in the page
    /// cache, and later than 30 s without it, so it gets four times the worst
    /// seen. macOS 27 under Virtualization.framework answered 8-17 s in on an
    /// idle Mac and up to 117 s on one swapping heavily, so it gets twice
    /// that. A Linux disk starts the image's own services before the agent's
    /// unit, after firmware and a bootloader where it boots those, so it gets
    /// what Windows does.
    pub fn agent_timeout(self) -> std::time::Duration {
        match self.os {
            GuestOs::Linux => match self.kind {
                TemplateKind::Image => std::time::Duration::from_secs(30),
                TemplateKind::Disk => std::time::Duration::from_secs(120),
            },
            GuestOs::Windows => std::time::Duration::from_secs(120),
            GuestOs::MacOs => std::time::Duration::from_secs(240),
        }
    }

    /// [`Self::agent_timeout`], raised to `at_least` where that is longer: what
    /// an operator's override can do to it.
    pub fn agent_timeout_at_least(self, at_least: std::time::Duration) -> std::time::Duration {
        at_least.max(self.agent_timeout())
    }

    /// How the node treats this guest.
    pub fn profile(self) -> GuestProfile {
        match self.os {
            GuestOs::Linux => match self.kind {
                TemplateKind::Image => GuestProfile {
                    flush_command: &["sync"],
                    warm_command: &["sh", "-c", "true"],
                    shutdown_command: &[],
                    is_network_in_handshake: false,
                    is_root_freezable: true,
                    memory_hotplug: Some(MemoryHotplug::VirtioMem),
                    vcpu_resize: Some(VcpuResize::Online),
                    can_shrink_running: true,
                    can_shrink_disk: true,
                    can_reshape_restored: true,
                    restarts_for_name: false,
                    settles_after_boot: false,
                    is_network_clearable: true,
                    is_disk_only_snapshot: false,
                    is_restored_whole: false,
                },
                // Its root is a partition the host cannot resize, and the
                // image's own kernel, booted by firmware, brings up only the
                // vCPUs it boots with. A disk on the node's kernel is treated
                // the same, so a template keeps one behaviour.
                TemplateKind::Disk => GuestProfile {
                    flush_command: &["sync"],
                    warm_command: &["sh", "-c", "true"],
                    shutdown_command: &[],
                    is_network_in_handshake: true,
                    is_root_freezable: true,
                    memory_hotplug: None,
                    vcpu_resize: None,
                    can_shrink_running: false,
                    can_shrink_disk: false,
                    can_reshape_restored: false,
                    restarts_for_name: false,
                    settles_after_boot: false,
                    is_network_clearable: true,
                    is_disk_only_snapshot: false,
                    is_restored_whole: false,
                },
            },
            GuestOs::Windows => GuestProfile {
                flush_command: &[
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-Volume | Where-Object FileSystem -eq NTFS | Write-VolumeCache -ErrorAction SilentlyContinue",
                ],
                warm_command: &["cmd.exe", "/c", "rem"],
                shutdown_command: &["shutdown.exe", "/s", "/t", "0", "/f", "/d", "p:0:0"],
                is_network_in_handshake: true,
                is_root_freezable: false,
                memory_hotplug: Some(MemoryHotplug::Acpi),
                vcpu_resize: Some(VcpuResize::Acpi),
                can_shrink_running: false,
                can_shrink_disk: false,
                can_reshape_restored: true,
                restarts_for_name: true,
                settles_after_boot: true,
                is_network_clearable: false,
                is_disk_only_snapshot: false,
                is_restored_whole: true,
            },
            // The node's own network stack gives it its address.
            GuestOs::MacOs => GuestProfile {
                flush_command: &["sync"],
                warm_command: &["sh", "-c", "true"],
                shutdown_command: &[],
                is_network_in_handshake: false,
                is_root_freezable: false,
                memory_hotplug: None,
                vcpu_resize: None,
                can_shrink_running: true,
                can_shrink_disk: true,
                can_reshape_restored: false,
                restarts_for_name: false,
                settles_after_boot: false,
                is_network_clearable: false,
                is_disk_only_snapshot: true,
                is_restored_whole: false,
            },
        }
    }

    /// The hypervisor a template of this guest gets when its build names
    /// none: the first that offers its boot method.
    pub fn default_hypervisor(self) -> Hypervisor {
        match self.boot {
            BootMethod::Kernel => Hypervisor::Firecracker,
            BootMethod::Firmware => Hypervisor::CloudHypervisor,
            BootMethod::Vz => Hypervisor::Vz,
        }
    }
}

impl Default for Guest {
    fn default() -> Self {
        Self::LINUX
    }
}

impl std::fmt::Display for Guest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the node treats a guest of one OS, beyond what its hypervisor can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestProfile {
    /// What has the guest write what it holds in memory back to its disks.
    pub flush_command: &'static [&'static str],
    /// What a warm build runs once, so a clone's first exec does not fault
    /// in the agent's spawn path one page at a time.
    pub warm_command: &'static [&'static str],
    /// What has the guest shut itself down cleanly, for a stop that powers
    /// it off rather than killing its VMM; empty where a kill after the
    /// flush leaves the disk as a shutdown would.
    pub shutdown_command: &'static [&'static str],
    /// Every boot's handshake carries the guest's address: its agent is not
    /// init, and reads no kernel command line of Burrow's.
    pub is_network_in_handshake: bool,
    /// The root filesystem can be frozen through the agent.
    pub is_root_freezable: bool,
    /// How memory reaches the running guest, if it can.
    pub memory_hotplug: Option<MemoryHotplug>,
    /// How the running guest's vCPUs change, if they can.
    pub vcpu_resize: Option<VcpuResize>,
    /// vCPUs and memory can be taken from the running guest.
    pub can_shrink_running: bool,
    /// The disk can be shrunk while the guest is shut down.
    pub can_shrink_disk: bool,
    /// A fork or restore can take a shape other than its source's.
    pub can_reshape_restored: bool,
    /// The guest may restart to take its name, which boots it again inside
    /// the first handshake: a Windows disk the node could not name before
    /// its first boot.
    pub restarts_for_name: bool,
    /// The guest is busy for minutes after a boot, which a warm snapshot
    /// waits out.
    pub settles_after_boot: bool,
    /// The agent can drop the guest's address before a warm snapshot.
    pub is_network_clearable: bool,
    /// A snapshot holds the disk alone: the guest's memory stays with the
    /// machine.
    pub is_disk_only_snapshot: bool,
    /// A warm create copies all of the guest's memory in before it runs: it
    /// touches most of it within seconds of resuming, which faulting it in
    /// page by page makes slower than the copy.
    pub is_restored_whole: bool,
}

/// How memory is plugged into a running guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryHotplug {
    /// Into a virtio-mem region, and out of it again.
    VirtioMem,
    /// As ACPI DIMMs, which the guest never gives back.
    Acpi,
}

/// How a running guest's vCPUs change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuResize {
    /// The guest boots with every vCPU up to its ceiling and those above its
    /// count offline, and its agent brings them online and offline.
    Online,
    /// The VMM hotplugs them through ACPI, and the guest never gives one
    /// back.
    Acpi,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_restores_under_every_build_of_its_format() {
        let built = "v54.2.0-burrow.36+0123abcd.snapshot.1";
        assert_eq!(snapshot_format(built), Some("snapshot.1"));
        assert!(restores_under(built, built));
        assert!(restores_under(
            built,
            "v54.2.0-burrow.37+4567cdef.snapshot.1"
        ));
        assert!(restores_under(
            built,
            "v55.0.0-burrow.40+89abcdef.snapshot.1"
        ));
        assert!(!restores_under(
            built,
            "v54.2.0-burrow.38+4567cdef.snapshot.2"
        ));
        assert!(!restores_under("v54.2.0", built));
        assert!(!restores_under("v54.2.0-burrow.35+0123abcd", built));
        assert!(restores_under("26.1", "26.1"));
        assert!(!restores_under("26.1", "26.2"));
    }

    #[test]
    fn a_firecracker_snapshot_restores_only_on_its_transport() {
        let pci = "v1.16.2-burrow.20+0123abcd.snapshot.2";
        let mmio = "v1.16.2-burrow.20+0123abcd.snapshot.2.mmio";
        assert_eq!(snapshot_format(mmio), Some("snapshot.2.mmio"));
        assert!(restores_under(
            mmio,
            "v1.16.2-burrow.21+4567cdef.snapshot.2.mmio"
        ));
        assert!(!restores_under(mmio, pci));
        assert!(!restores_under(pci, mmio));
    }

    #[test]
    fn an_override_only_raises_a_guests_agent_timeout() {
        use std::time::Duration;
        let linux = Guest::LINUX;
        assert_eq!(
            linux.agent_timeout_at_least(Duration::ZERO),
            Duration::from_secs(30)
        );
        assert_eq!(
            linux.agent_timeout_at_least(Duration::from_secs(5)),
            Duration::from_secs(30)
        );
        assert_eq!(
            linux.agent_timeout_at_least(Duration::from_secs(90)),
            Duration::from_secs(90)
        );
        assert_eq!(
            Guest::WINDOWS.agent_timeout_at_least(Duration::from_secs(90)),
            Duration::from_secs(120)
        );
    }

    const ALL_GUESTS: [Guest; 5] = [
        Guest::LINUX,
        Guest::LINUX_DISK,
        Guest::LINUX_DISK_FIRMWARE,
        Guest::WINDOWS,
        Guest::MACOS,
    ];

    #[test]
    fn a_guest_is_named_by_its_os_kind_and_boot_method() {
        for guest in ALL_GUESTS {
            assert_eq!(
                Guest::from_record(guest.as_str(), guest.kind().as_str(), guest.boot().as_str()),
                Some(guest)
            );
            assert_eq!(
                Guest::new(guest.os(), guest.kind(), guest.boot()),
                Some(guest)
            );
        }
        assert_eq!(Guest::from_record("", "", ""), Some(Guest::LINUX));
        assert_eq!(
            Guest::from_record("linux", "disk", ""),
            Some(Guest::LINUX_DISK)
        );
        assert_eq!(Guest::from_record("windows", "", ""), Some(Guest::WINDOWS));
        assert_eq!(Guest::from_record("macos", "image", ""), Some(Guest::MACOS));
        assert_eq!(Guest::from_record("linux", "iso", ""), None);
        assert_eq!(Guest::from_record("plan9", "", ""), None);
        assert_eq!(Guest::from_record("linux", "disk", "bios"), None);
        assert_eq!(Guest::from_record("linux", "", "firmware"), None);
        assert_eq!(Guest::from_record("windows", "disk", "kernel"), None);
        assert_eq!(Guest::from_record("macos", "", "firmware"), None);
    }

    /// Five combinations of OS, kind and boot method are guests, and no
    /// others.
    #[test]
    fn only_the_combinations_a_node_runs_are_guests() {
        let mut made = Vec::new();
        for os in [GuestOs::Linux, GuestOs::Windows, GuestOs::MacOs] {
            for kind in [TemplateKind::Image, TemplateKind::Disk] {
                for boot in [BootMethod::Kernel, BootMethod::Firmware, BootMethod::Vz] {
                    made.extend(Guest::new(os, kind, boot));
                }
            }
        }
        assert_eq!(made.len(), ALL_GUESTS.len());
        assert!(ALL_GUESTS.iter().all(|guest| made.contains(guest)));
    }

    /// Firecracker boots kernels alone, Cloud Hypervisor kernels and
    /// firmware, and vz macOS; a guest defaults to the first hypervisor
    /// offering its boot method.
    #[test]
    fn each_hypervisor_offers_its_boot_methods() {
        assert_eq!(Hypervisor::Firecracker.boots(), &[BootMethod::Kernel]);
        assert_eq!(
            Hypervisor::CloudHypervisor.boots(),
            &[BootMethod::Kernel, BootMethod::Firmware]
        );
        assert_eq!(Hypervisor::Vz.boots(), &[BootMethod::Vz]);
        for guest in ALL_GUESTS {
            assert!(guest.default_hypervisor().boots().contains(&guest.boot()));
        }
        assert_eq!(
            Guest::LINUX_DISK.default_hypervisor(),
            Hypervisor::Firecracker
        );
        assert_eq!(
            Guest::LINUX_DISK_FIRMWARE.default_hypervisor(),
            Hypervisor::CloudHypervisor
        );
    }

    /// A disk's agent is a service, so its address comes in the handshake
    /// however the disk boots, and the boot method changes nothing else.
    #[test]
    fn a_linux_disk_is_treated_alike_on_either_boot_method() {
        assert!(!Guest::LINUX.profile().is_network_in_handshake);
        assert!(Guest::LINUX_DISK.profile().is_network_in_handshake);
        assert_eq!(
            Guest::LINUX_DISK.profile(),
            Guest::LINUX_DISK_FIRMWARE.profile()
        );
    }

    #[test]
    fn a_ceiling_is_the_guest_its_vmm_and_the_page_tables_over_it() {
        let fc = Hypervisor::Firecracker;
        assert_eq!(fc.memory_ceiling_mib(512, 40), 512 + 40 + 4);
        assert_eq!(fc.memory_ceiling_mib(8192, 40), 8192 + 40 + 32);
        assert_eq!(fc.memory_ceiling_mib(1025, 40), 1025 + 40 + 8);
        assert_eq!(Hypervisor::Vz.memory_ceiling_mib(8192, 40), 8192);
    }
}
