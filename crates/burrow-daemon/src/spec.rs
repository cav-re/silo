//! The machine description of every guest the node starts from a template:
//! a sandbox, a template's warm snapshot, and the restore that profiles it.

use std::path::Path;

use burrow_net::Lease;
use burrow_proto::common::v1 as common;
use burrow_vmm::{DriveSpec, Hypervisor, MachineSpec, NetSpec, TpmSpec};

use crate::sandbox::NodeConfig;
use crate::warm::Shape;

/// Who the guest is and where it runs.
pub(crate) struct Guest<'a> {
    pub id: &'a str,
    pub workdir: &'a Path,
    pub hypervisor: Hypervisor,
    pub guest_os: burrow_vmm::Guest,
    /// The root partition of a disk booted on a kernel, empty for any other
    /// guest, and a disk template's data disks.
    pub root: Root<'a>,
    pub lease: &'a Lease,
    pub tap: &'a str,
}

/// The root partition of a disk booted on a kernel, and the data disks of a
/// disk template, as its template records them.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Root<'a> {
    /// Its PARTUUID.
    pub partuuid: &'a str,
    /// Its filesystem, as `rootfstype=` names it, which the node's initramfs
    /// mounts it as.
    pub fstype: &'a str,
    /// The node's initramfs delivers the agent into it.
    pub is_agent_delivered: bool,
    /// The template's data disks, attached after the root disk.
    pub data_disks: &'a [crate::datadisk::DataDisk],
}

/// What a sandbox's VM is described with.
///
/// Shared by creation and recovery: a restored VM has to be described with
/// the same resources it was snapshotted with, so the two paths must not be
/// able to drift apart.
pub(crate) struct Sandbox<'a> {
    pub resources: &'a common::ResourcePolicy,
    pub volumes: &'a [common::VolumeMount],
    pub systemd: Option<&'a crate::oci::SystemdBoot>,
    pub is_console_verbose: bool,
    pub is_tpm: bool,
    pub display: Option<crate::oci::Display>,
    pub bandwidth: burrow_common::bandwidth::Bandwidth,
    pub disk_io: burrow_common::diskio::DiskIo,
}

pub(crate) fn sandbox(config: &NodeConfig, guest: &Guest, sandbox: &Sandbox) -> MachineSpec {
    let Guest {
        id,
        hypervisor,
        guest_os,
        lease,
        ..
    } = *guest;
    let resources = sandbox.resources;
    let mut spec = base(config, guest);
    spec.devices.display = sandbox.display.map(crate::oci::Display::spec);
    spec.devices.disk_io = sandbox.disk_io;
    if let Some(net) = spec.devices.net.as_mut() {
        net.bandwidth = sandbox.bandwidth;
    }
    spec.cpu.vcpus = resources.vcpus.max(1);
    // What the VM booted with, which a restore must describe too.
    spec.cpu.max_vcpus = resources.max_vcpus;
    let mem_mib = if resources.mem_mib == 0 {
        crate::sandbox::DEFAULT_MEM_MIB
    } else {
        resources.mem_mib
    };
    // What the VM booted with, which a restore must describe; what has
    // been plugged since sits in the hotplug region above it.
    spec.memory.mib = match resources.boot_mem_mib {
        0 => mem_mib,
        boot => boot.min(mem_mib),
    };
    spec.memory.plugged_mib = mem_mib - spec.memory.mib;
    spec.memory.hotplug_mib = crate::sandbox::hotplug_region(
        hypervisor,
        guest_os,
        spec.memory.mib,
        resources.max_mem_mib,
    );
    confine(&mut spec, config, resources, mem_mib);
    // Required for diff snapshots, and only useful for them. It costs a
    // little guest write performance, which is a good trade against
    // writing the whole of memory on every suspend.
    spec.restore.is_dirty_pages_tracked = true;

    // After the sandbox's own disks, so the guest devices follow them and
    // match what the handshake tells the agent to mount.
    for (index, mount) in crate::volume::block_mounts(sandbox.volumes) {
        spec.devices.drives.push(DriveSpec {
            id: crate::volume::drive_id(index, guest_os),
            path: crate::sandbox::volume_image(index),
            is_root: false,
            is_read_only: mount.is_read_only,
            partuuid: None,
        });
    }
    spec.is_nested_virt_enabled = resources.is_nested_virt_enabled;
    boot(
        &mut spec,
        guest.root,
        format!(
            "{} burrow.dns={} {}",
            lease.boot_args(),
            burrow_net::ipam::GATEWAY,
            crate::sandbox::guest_mode_arg(sandbox.systemd, hypervisor, false),
        ),
        crate::sandbox::guest_boot_args(
            &config.extra_boot_args,
            sandbox.is_console_verbose || config.is_console_verbose,
        ),
    );
    if sandbox.is_tpm {
        spec.devices.tpm = Some(config.tpm(id, lease.index));
    }
    if guest_os.os().is_machine()
        && let Err(err) = crate::macnode::apply(&mut spec, resources)
    {
        // Booting the unchanged spec fails with the backend's own
        // refusal; this says why it got there.
        tracing::warn!(
            sandbox = id,
            err = err.message(),
            "cannot describe the macOS machine"
        );
    }
    spec
}

/// The VM a template's warm snapshot is taken of. Its shape is baked into
/// the snapshot: a restore takes its machine configuration from here, not
/// from what a later caller asks for.
pub(crate) fn warm(
    config: &NodeConfig,
    guest: &Guest,
    shape: Shape,
    systemd: Option<&crate::oci::SystemdBoot>,
    tpm: Option<TpmSpec>,
    display: Option<crate::oci::Display>,
) -> MachineSpec {
    let mut spec = shaped(config, guest, shape, display);
    boot(
        &mut spec,
        guest.root,
        format!(
            "{} {}",
            guest.lease.boot_args(),
            crate::sandbox::guest_mode_arg(systemd, guest.hypervisor, true),
        ),
        crate::sandbox::guest_boot_args(&config.extra_boot_args, config.is_console_verbose),
    );
    spec.devices.tpm = tpm;
    spec
}

/// The restore of a warm snapshot that records which pages a create faults
/// on, with the devices the snapshot was taken with.
pub(crate) fn profile(
    config: &NodeConfig,
    guest: &Guest,
    shape: Shape,
    display: Option<crate::oci::Display>,
) -> MachineSpec {
    let mut spec = shaped(config, guest, shape, display);
    spec.restore.memory.record_prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
    // Every page the guest touches faults, rather than only the first of
    // each block, so the plan names all of them, and a create installs them
    // before its guest runs.
    spec.backend.fault_every_page();
    spec
}

/// What a Windows install boots: its firmware, the empty disk Windows is
/// installed on and the install disk after it, vsock for the agent Setup
/// installs, and no network.
pub(crate) struct Install<'a> {
    pub id: &'a str,
    pub workdir: &'a Path,
    pub lease_index: u32,
    pub media: &'a str,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub tpm: Option<TpmSpec>,
    pub display: Option<crate::oci::Display>,
}

pub(crate) fn install(config: &NodeConfig, install: &Install) -> MachineSpec {
    let hypervisor = Hypervisor::CloudHypervisor;
    let mut spec = MachineSpec::new(
        install.id.to_string(),
        install.workdir,
        config.backend(hypervisor, install.lease_index),
    );
    spec.guest = burrow_vmm::Guest::WINDOWS;
    spec.boot = crate::boot::firmware_boot();
    spec.devices.drives = crate::rootdisk::drives();
    spec.devices.drives.push(DriveSpec {
        id: "media".into(),
        path: install.media.to_string(),
        is_root: false,
        is_read_only: false,
        partuuid: None,
    });
    spec.devices.is_vsock_enabled = true;
    spec.devices.tpm = install.tpm.clone();
    spec.devices.display = install.display.map(crate::oci::Display::spec);
    spec.cpu.vcpus = install.vcpus;
    spec.memory.mib = install.mem_mib;
    let resources = common::ResourcePolicy {
        vcpus: install.vcpus,
        ..Default::default()
    };
    confine(&mut spec, config, &resources, install.mem_mib);
    spec
}

/// The devices every template guest has: its root disk, vsock to its agent,
/// and its tap.
fn base(config: &NodeConfig, guest: &Guest) -> MachineSpec {
    let mut spec = MachineSpec::new(
        guest.id.to_string(),
        guest.workdir,
        config.backend(guest.hypervisor, guest.lease.index),
    );
    spec.guest = guest.guest_os;
    spec.devices.drives = crate::rootdisk::drives();
    spec.devices
        .drives
        .extend(crate::datadisk::drives(guest.root.data_disks));
    spec.devices.is_vsock_enabled = true;
    // Firecracker opens its tap by name inside the namespace that holds it,
    // where it has the same name for every VM.
    let tap = match &mut spec.backend {
        burrow_vmm::Backend::Firecracker(firecracker) => {
            firecracker.jail.netns = burrow_net::netns::handle(guest.tap);
            burrow_net::netns::TAP
        }
        _ => guest.tap,
    };
    spec.devices.net = Some(NetSpec {
        tap: tap.to_string(),
        guest_mac: Some(guest.lease.guest_mac()),
        bandwidth: Default::default(),
    });
    spec
}

/// [`base`] at a warm snapshot's shape, capped as one.
fn shaped(
    config: &NodeConfig,
    guest: &Guest,
    shape: Shape,
    display: Option<crate::oci::Display>,
) -> MachineSpec {
    let mut spec = base(config, guest);
    spec.devices.display = display.map(crate::oci::Display::spec);
    spec.cpu.vcpus = shape.vcpus;
    spec.cpu.max_vcpus = shape.max_vcpus;
    spec.memory.mib = shape.mem_mib;
    spec.memory.hotplug_mib = crate::sandbox::hotplug_region(
        guest.hypervisor,
        guest.guest_os,
        shape.mem_mib,
        shape.max_mem_mib,
    );
    let resources = common::ResourcePolicy {
        vcpus: shape.vcpus,
        max_vcpus: shape.max_vcpus,
        ..Default::default()
    };
    confine(&mut spec, config, &resources, shape.mem_mib);
    spec
}

/// The VMM's cgroup, capped for `resources` and a guest of `mem_mib`, with
/// room for the display's frame where it has one.
fn confine(
    spec: &mut MachineSpec,
    config: &NodeConfig,
    resources: &common::ResourcePolicy,
    mem_mib: u32,
) {
    let display_mib = match spec.devices.display {
        Some(_) => burrow_vmm::DISPLAY_OVERHEAD_MIB,
        None => 0,
    };
    spec.limits = crate::sandbox::cgroup_limits(
        resources,
        config.memory_ceiling_mib(spec.hypervisor(), mem_mib) + display_mib,
    );
    spec.cgroup_root = config.cgroup_root.clone();
    spec.is_limits_required = config.is_resource_limits_required;
}

/// Boots the guest as its boot method says: its firmware, or the template's
/// kernel. On a kernel an image's root disk boots into the agent, told its
/// network and mode by `agent_args`, and a disk's root partition, `root`,
/// into the image's own init through the node's initramfs; `console_args`,
/// the node's own, go to either.
fn boot(spec: &mut MachineSpec, root: Root, agent_args: String, console_args: String) {
    spec.boot = match spec.guest.boot() {
        burrow_vmm::BootMethod::Firmware => crate::boot::firmware_boot(),
        burrow_vmm::BootMethod::Kernel | burrow_vmm::BootMethod::Vz => {
            let (args, initramfs) = match spec.guest.kind() {
                burrow_vmm::TemplateKind::Image => (
                    format!(
                        "{} init=/usr/bin/burrow-guest {agent_args}",
                        crate::rootdisk::BOOT_ARGS
                    ),
                    None,
                ),
                burrow_vmm::TemplateKind::Disk => {
                    if let Some(drive) = spec.devices.drives.iter_mut().find(|d| d.is_root) {
                        drive.partuuid = Some(root.partuuid.to_string());
                    }
                    (
                        crate::rootdisk::partition_boot_args(root),
                        Some(crate::boot::INITRAMFS.to_string()),
                    )
                }
            };
            burrow_vmm::Boot::Kernel {
                kernel: crate::boot::KERNEL.into(),
                initramfs,
                cmdline: format!("{} {args} {console_args}", burrow_vmm::DEFAULT_BOOT_ARGS),
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARTUUID: &str = "f0a5ad09-8f2d-4c9b-9f5b-0d7a5e6b1c2d";

    fn booted(guest: burrow_vmm::Guest, backend: burrow_vmm::Backend) -> MachineSpec {
        booted_from(
            guest,
            backend,
            Root {
                partuuid: PARTUUID,
                fstype: "ext4",
                ..Default::default()
            },
        )
    }

    fn booted_from(
        guest: burrow_vmm::Guest,
        backend: burrow_vmm::Backend,
        root: Root,
    ) -> MachineSpec {
        let mut spec = MachineSpec::new("sbx", "/nonexistent", backend);
        spec.guest = guest;
        spec.devices.drives = crate::rootdisk::drives();
        boot(
            &mut spec,
            root,
            "burrow.ip4=10.0.0.2/32".into(),
            "quiet".into(),
        );
        spec
    }

    fn initramfs(spec: &MachineSpec) -> Option<&str> {
        match &spec.boot {
            burrow_vmm::Boot::Kernel { initramfs, .. } => initramfs.as_deref(),
            other => panic!("not a kernel boot: {other:?}"),
        }
    }

    /// A disk whose agent the node delivers boots the node's initramfs,
    /// told the root's filesystem and that cloud-init stays off, alike
    /// under both hypervisors.
    #[test]
    fn a_disk_the_agent_is_delivered_into_boots_the_initramfs() {
        let root = Root {
            partuuid: PARTUUID,
            fstype: "xfs",
            is_agent_delivered: true,
            data_disks: &[],
        };
        let [fc, ch] =
            backends().map(|backend| booted_from(burrow_vmm::Guest::LINUX_DISK, backend, root));
        assert_eq!(cmdline(&fc), cmdline(&ch));
        assert_eq!(
            cmdline(&fc),
            format!(
                "{} root=PARTUUID={PARTUUID} rootfstype=xfs rw net.ifnames=0 \
                 cloud-init=disabled quiet",
                burrow_vmm::DEFAULT_BOOT_ARGS
            )
        );
        for spec in [&fc, &ch] {
            assert_eq!(initramfs(spec), Some(crate::boot::INITRAMFS));
        }
        let image = booted_from(burrow_vmm::Guest::LINUX, backends()[0].clone(), root);
        assert_eq!(initramfs(&image), None);
        let own = booted_from(
            burrow_vmm::Guest::LINUX_DISK,
            backends()[1].clone(),
            Root {
                fstype: "btrfs",
                is_agent_delivered: false,
                ..root
            },
        );
        assert_eq!(initramfs(&own), Some(crate::boot::INITRAMFS));
        assert_eq!(
            cmdline(&own),
            format!(
                "{} root=PARTUUID={PARTUUID} rootfstype=btrfs rw net.ifnames=0 \
                 burrow.agent=image quiet",
                burrow_vmm::DEFAULT_BOOT_ARGS
            )
        );
    }

    fn backends() -> [burrow_vmm::Backend; 2] {
        [
            burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                bin: "/nonexistent/firecracker".into(),
                jail: burrow_vmm::Jail {
                    jailer: "/nonexistent/jailer".into(),
                    layout: burrow_vmm::JailLayout {
                        chroot_base: "/nonexistent/jail".into(),
                    },
                    uid: 1_400_000,
                    gid: 1_400_000,
                    netns: None,
                },
                io_engine: Default::default(),
                is_huge_page_fill_enabled: false,
                is_pci_enabled: true,
            }),
            burrow_vmm::Backend::CloudHypervisor(burrow_vmm::CloudHypervisorConfig {
                bin: "/nonexistent/cloud-hypervisor".into(),
                firmware: "/nonexistent/firmware.fd".into(),
                jail: burrow_vmm::ChJail {
                    helper: "/proc/self/exe".into(),
                    uid: 1_400_000,
                    gid: 1_400_000,
                },
                is_memory_on_demand: false,
                is_snapshot_resident_only: false,
            }),
        ]
    }

    fn cmdline(spec: &MachineSpec) -> &str {
        match &spec.boot {
            burrow_vmm::Boot::Kernel { cmdline, .. } => cmdline,
            other => panic!("not a kernel boot: {other:?}"),
        }
    }

    /// A Linux disk on a kernel boots the image's own init from its root
    /// partition through the node's initramfs, with the same command line
    /// and root drive under either hypervisor, and none of the agent's
    /// arguments.
    #[test]
    fn a_kernel_disk_boots_its_root_partition_alike_under_both_hypervisors() {
        let [fc, ch] = backends().map(|backend| booted(burrow_vmm::Guest::LINUX_DISK, backend));
        assert_eq!(cmdline(&fc), cmdline(&ch));
        assert_eq!(
            cmdline(&fc),
            format!(
                "{} root=PARTUUID={PARTUUID} rootfstype=ext4 rw net.ifnames=0 \
                 burrow.agent=image quiet",
                burrow_vmm::DEFAULT_BOOT_ARGS
            )
        );
        for spec in [&fc, &ch] {
            assert_eq!(spec.devices.drives[0].partuuid.as_deref(), Some(PARTUUID));
            assert_eq!(initramfs(spec), Some(crate::boot::INITRAMFS));
        }
    }

    /// An image boots the agent as init from the whole root disk, and a
    /// firmware guest boots firmware with no partition named.
    #[test]
    fn an_image_boots_the_agent_and_firmware_names_no_partition() {
        for backend in backends() {
            let image = booted(burrow_vmm::Guest::LINUX, backend.clone());
            assert_eq!(
                cmdline(&image),
                format!(
                    "{} {} init=/usr/bin/burrow-guest burrow.ip4=10.0.0.2/32 quiet",
                    burrow_vmm::DEFAULT_BOOT_ARGS,
                    crate::rootdisk::BOOT_ARGS
                )
            );
            assert_eq!(image.devices.drives[0].partuuid, None);
            let firmware = booted(burrow_vmm::Guest::LINUX_DISK_FIRMWARE, backend);
            assert!(matches!(firmware.boot, burrow_vmm::Boot::Firmware { .. }));
            assert_eq!(firmware.devices.drives[0].partuuid, None);
        }
    }
}
