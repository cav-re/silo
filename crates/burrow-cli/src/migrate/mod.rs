//! Migrating a VM from libvirt or KubeVirt into a disk template.
//!
//! Each source reads its VM's definition with the tool its operators already
//! use, `virsh` or `kubectl`, so every connection and credential they have
//! configured works unchanged, and maps it to a [`Vm`]. The boot disk then
//! becomes a disk source: a containerDisk image the node pulls, or the disk's
//! contents streamed to the node, flattened from its qcow2 backing chain and
//! without its zeros. The VM's other disks become the template's data disks
//! the same way, in the order the VM attaches them, unless they are skipped.
//! What does not carry over is reported, never dropped silently.

use std::fmt::Write as _;

use burrow_proto::api::v1 as api;

use crate::client::Client;

use api::build_template_request::Source;

pub mod kubevirt;
pub mod libvirt;
mod upload;

pub use upload::{Feed, import};

/// The operating system on a VM's disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
}

impl Os {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// How a template boots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    Kernel,
    Firmware,
}

impl Boot {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Firmware => "firmware",
        }
    }
}

/// The firmware a VM boots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firmware {
    Bios,
    Uefi { is_secure_boot: bool },
}

/// A source VM, as far as a template takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vm {
    /// Where the VM is, for the summary: `libvirt domain web01`.
    pub what: String,
    /// The VM's name, the template's when none is given.
    pub name: String,
    /// The OS the VM's metadata names, and where that came from.
    pub os: Option<(Os, String)>,
    pub firmware: Firmware,
    pub is_tpm: bool,
    pub vcpus: u32,
    pub mem_mib: u64,
    /// The VM runs, so its disk is in use.
    pub is_running: bool,
    /// The boot disk, for the summary, and the bus the guest sees it on.
    pub boot_disk: String,
    pub boot_bus: String,
    /// Whether every network interface is virtio, if the VM has any.
    pub is_virtio_net: Option<bool>,
    /// The disks carried over beside the boot disk, in order: the serial
    /// each gets, empty for the template's default, and what it is.
    pub data_disks: Vec<(String, String)>,
    /// What the template does not carry over, one line each.
    pub dropped: Vec<String>,
}

/// Data disks a template has at most.
pub const MAX_DATA_DISKS: usize = 8;

/// Serials a data disk may not have: the node's own disks'.
const RESERVED_SERIALS: [&str; 3] = ["rootfs", "scratch", "media"];

/// The serial a data disk gets from the first of `names` that makes one:
/// lowercased, its other characters `_`, at most 20 characters, and not one
/// the node's own disks use or `taken` holds. Empty when none does, for the
/// template's default.
pub fn serial_for(names: &[&str], taken: &[String]) -> String {
    names
        .iter()
        .map(|name| {
            name.to_ascii_lowercase()
                .chars()
                .map(|c| match c.is_ascii_alphanumeric() {
                    true => c,
                    false => '_',
                })
                .collect::<String>()
        })
        .find(|serial| {
            !serial.is_empty()
                && serial.len() <= 20
                && !serial.starts_with("volume")
                && !RESERVED_SERIALS.contains(&serial.as_str())
                && !taken.contains(serial)
        })
        .unwrap_or_default()
}

/// What the command line says about the template, over what the VM says.
#[derive(Debug, Clone, Copy, Default)]
pub struct Choices {
    pub os: Option<Os>,
    pub boot: Option<Boot>,
    pub is_agent_installed: bool,
    pub is_tpm: bool,
}

/// What the template is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    pub os: Os,
    pub boot: Boot,
    pub is_tpm: bool,
    pub is_agent_installed: bool,
    /// What a sandbox of the template may need done, one line each.
    pub warnings: Vec<String>,
}

/// Decides the template `vm` makes with `choices`, refusing a VM that could
/// not boot as one.
pub fn decide(vm: &Vm, choices: Choices) -> anyhow::Result<Decided> {
    let Some(os) = choices.os.or(vm.os.as_ref().map(|(os, _)| *os)) else {
        anyhow::bail!(
            "the {} names no operating system; give it with --os linux|windows",
            vm.what
        );
    };
    let boot = choices.boot.unwrap_or(match os {
        Os::Linux => Boot::Kernel,
        Os::Windows => Boot::Firmware,
    });
    let mut warnings = Vec::new();
    match (os, boot, vm.firmware) {
        (Os::Windows, Boot::Kernel, _) => {
            anyhow::bail!("a Windows template boots by firmware; --boot kernel is for Linux")
        }
        (Os::Windows, Boot::Firmware, Firmware::Bios) => anyhow::bail!(
            "the {} boots Windows by BIOS, and a Windows template boots by UEFI firmware; \
             convert its disk to GPT with mbr2gpt and boot it by UEFI first",
            vm.what
        ),
        (Os::Linux, Boot::Firmware, Firmware::Bios) => anyhow::bail!(
            "the {} boots by BIOS, and firmware boot is UEFI; boot it by kernel, the default, \
             which needs no bootloader",
            vm.what
        ),
        (
            _,
            Boot::Firmware,
            Firmware::Uefi {
                is_secure_boot: true,
            },
        ) => warnings
            .push("the VM boots with Secure Boot; sandboxes boot its bootloader without it".into()),
        _ => {}
    }
    if os == Os::Windows {
        if vm.boot_bus != "virtio" {
            anyhow::bail!(
                "the {} boots Windows from a {} disk, and a sandbox's disk is virtio; install the \
                 virtio-win drivers in the VM, move its boot disk to the virtio bus, and \
                 migrate it again",
                vm.what,
                vm.boot_bus
            );
        }
        if vm.is_virtio_net == Some(false) {
            warnings.push(
                "the VM's network interfaces are not virtio; sandboxes have no network until \
                 the virtio-win network driver is installed"
                    .into(),
            );
        }
    }
    Ok(Decided {
        os,
        boot,
        is_tpm: vm.is_tpm || choices.is_tpm,
        is_agent_installed: choices.is_agent_installed,
        warnings,
    })
}

/// What the migration maps and what it leaves behind, for the operator to
/// read before anything is copied. `sandbox` is the shape, vCPUs and MiB,
/// of the sandbox created from the template, if one is.
pub fn summary(vm: &Vm, decided: &Decided, sandbox: Option<(u32, u32)>) -> String {
    let mut text = format!("migrating the {}\n", vm.what);
    let mut line = |key: &str, value: String| {
        let _ = writeln!(text, "  {key:<9} {value}");
    };
    line(
        "os",
        match &vm.os {
            Some((os, from)) if *os == decided.os => format!("{} ({from})", os.as_str()),
            _ => format!("{} (as given)", decided.os.as_str()),
        },
    );
    let firmware = match vm.firmware {
        Firmware::Bios => "BIOS",
        Firmware::Uefi {
            is_secure_boot: false,
        } => "UEFI",
        Firmware::Uefi {
            is_secure_boot: true,
        } => "UEFI with Secure Boot",
    };
    line(
        "boot",
        match decided.boot {
            Boot::Kernel => format!("{firmware} VM, booted by the node's kernel"),
            Boot::Firmware => format!("{firmware} VM, booted by UEFI firmware"),
        },
    );
    line("disk", format!("{} on {}", vm.boot_disk, vm.boot_bus));
    for (index, (serial, disk)) in vm.data_disks.iter().enumerate() {
        let serial = match serial.is_empty() {
            true => format!("data{}", index + 1),
            false => serial.clone(),
        };
        line("data", format!("{disk}, serial {serial}"));
    }
    line(
        "agent",
        match (decided.is_agent_installed, decided.os, decided.boot) {
            (true, _, _) => "already installed in the disk".into(),
            (false, Os::Linux, Boot::Kernel) => {
                "delivered by the node at each boot, with cloud-init disabled".into()
            }
            (false, Os::Linux, Boot::Firmware) => {
                "installed by the build, which disables cloud-init".into()
            }
            (false, Os::Windows, _) => "installed by the build as the burrow-guest service".into(),
        },
    );
    if decided.is_tpm {
        line("tpm", "a TPM 2.0 for each sandbox".into());
    }
    line(
        "shape",
        match sandbox {
            None => format!(
                "{} vCPUs, {} MiB; templates have no shape, so create with --vcpus {} --mem-mib {}",
                vm.vcpus, vm.mem_mib, vm.vcpus, vm.mem_mib
            ),
            Some((vcpus, mem_mib)) => format!(
                "{} vCPUs, {} MiB; the sandbox gets {vcpus} vCPUs, {mem_mib} MiB",
                vm.vcpus, vm.mem_mib
            ),
        },
    );
    for warning in &decided.warnings {
        let _ = writeln!(text, "  warning: {warning}");
    }
    if !vm.dropped.is_empty() {
        text.push_str("not migrated:\n");
        for dropped in &vm.dropped {
            let _ = writeln!(text, "  - {dropped}");
        }
    }
    text
}

/// The disk source `decided` describes, naming no disk yet.
pub fn disk_source(decided: &Decided) -> api::DiskSource {
    api::DiskSource {
        guest_os: decided.os.as_str().into(),
        boot: decided.boot.as_str().into(),
        is_agent_installed: decided.is_agent_installed,
        ..Default::default()
    }
}

/// The VM a migration reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum From {
    Libvirt {
        domain: String,
        uri: String,
        /// Its disks other than the boot disk are left behind.
        is_data_skipped: bool,
    },
    Kubevirt {
        namespace: String,
        name: String,
        kubeconfig: Option<String>,
        context: Option<String>,
        is_data_skipped: bool,
    },
}

/// A VM read and decided, its disk not copied yet.
pub struct Migration {
    pub vm: Vm,
    pub decided: Decided,
    disk: Disk,
}

enum Disk {
    Libvirt {
        virsh: libvirt::Virsh,
        disk: libvirt::BootDisk,
        data: Vec<libvirt::BootDisk>,
        domain: String,
        uri: String,
    },
    Kubevirt {
        kubectl: kubevirt::Kubectl,
        disk: kubevirt::BootDisk,
        data: Vec<kubevirt::DataDisk>,
        namespace: String,
        name: String,
    },
}

/// Moves `vm`'s data disks to what it leaves behind, as skipped.
fn skip_data(vm: &mut Vm) {
    for (_, disk) in vm.data_disks.drain(..) {
        vm.dropped
            .push(format!("{disk}: skipped with --no-data-disks"));
    }
}

/// Reads the VM `from` names and decides the template it makes with what
/// `request`, a disk template naming no disk, says.
pub fn read(request: &api::BuildTemplateRequest, from: From) -> anyhow::Result<Migration> {
    let Some(Source::Disk(given)) = &request.source else {
        anyhow::bail!("a migration builds a disk template");
    };
    let choices = Choices {
        os: match given.guest_os.as_str() {
            "linux" => Some(Os::Linux),
            "windows" => Some(Os::Windows),
            _ => None,
        },
        boot: match given.boot.as_str() {
            "kernel" => Some(Boot::Kernel),
            "firmware" => Some(Boot::Firmware),
            _ => None,
        },
        is_agent_installed: given.is_agent_installed,
        is_tpm: request.is_tpm,
    };
    let (mut vm, disk, is_data_skipped) = match from {
        From::Libvirt {
            domain,
            uri,
            is_data_skipped,
        } => {
            let virsh = libvirt::Virsh::new(&uri);
            let (xml, is_running) = virsh.domain(&domain)?;
            let (vm, disk, data) = libvirt::parse(&xml, is_running)?;
            let disk = Disk::Libvirt {
                virsh,
                disk,
                data: match is_data_skipped {
                    true => Vec::new(),
                    false => data,
                },
                domain,
                uri,
            };
            (vm, disk, is_data_skipped)
        }
        From::Kubevirt {
            namespace,
            name,
            kubeconfig,
            context,
            is_data_skipped,
        } => {
            let kubectl = kubevirt::Kubectl::new(kubeconfig, context);
            let (vm, disk, data) =
                kubevirt::parse(&kubevirt::read_vm(&kubectl, &namespace, &name)?)?;
            let disk = Disk::Kubevirt {
                kubectl,
                disk,
                data: match is_data_skipped {
                    true => Vec::new(),
                    false => data,
                },
                namespace,
                name,
            };
            (vm, disk, is_data_skipped)
        }
    };
    if is_data_skipped {
        skip_data(&mut vm);
    }
    let decided = decide(&vm, choices)?;
    Ok(Migration { vm, decided, disk })
}

/// Reads the VM `from` names, prints what it maps to, and returns
/// `request`, whose disk source names no disk, building a template of it.
pub async fn prepare(
    client: &mut Client,
    request: api::BuildTemplateRequest,
    from: From,
) -> anyhow::Result<api::BuildTemplateRequest> {
    let migration = read(&request, from)?;
    print!("{}", summary(&migration.vm, &migration.decided, None));
    migration.send(client, request).await
}

impl Migration {
    /// `request`, whose disk source names no disk, building a template of
    /// the VM: its disks streamed to a node, or containerDisk images any
    /// node pulls. A disk streamed to a node puts the build there, and every
    /// other disk streamed is sent to the same node.
    pub async fn send(
        self,
        client: &mut Client,
        mut request: api::BuildTemplateRequest,
    ) -> anyhow::Result<api::BuildTemplateRequest> {
        let Some(Source::Disk(given)) = request.source.clone() else {
            anyhow::bail!("a migration builds a disk template");
        };
        let Self { vm, decided, disk } = self;
        let serials: Vec<String> = vm
            .data_disks
            .iter()
            .map(|(serial, _)| serial.clone())
            .collect();
        match disk {
            Disk::Libvirt {
                virsh,
                disk,
                data,
                domain,
                uri,
            } => {
                if vm.is_running {
                    anyhow::bail!(
                        "the {} is running, so its disk is in use; shut it down (virsh -c {uri} \
                         shutdown {domain}) and migrate it again",
                        vm.what
                    );
                }
                fill(&mut request, &vm, &decided, disk_source(&decided));
                let imported = import_libvirt(client, &request, &virsh, &disk, true).await?;
                let mut request = uploaded(request, imported)?;
                let mut data_disks = Vec::new();
                for (disk, serial) in data.iter().zip(serials) {
                    let imported = import_libvirt(client, &request, &virsh, disk, false).await?;
                    data_disks.push(api::DataDiskSource {
                        serial,
                        upload: imported.upload,
                        ..Default::default()
                    });
                }
                set_data_disks(&mut request, data_disks);
                Ok(request)
            }
            Disk::Kubevirt {
                kubectl,
                disk,
                data,
                namespace,
                name,
            } => {
                let is_image = matches!(disk, kubevirt::BootDisk::Image(_));
                let is_claimed = !is_image
                    || data
                        .iter()
                        .any(|data| matches!(data, kubevirt::DataDisk::Claim(_)));
                if is_image && !request.node_id.is_empty() {
                    anyhow::bail!(
                        "--node names the node holding a disk, and a containerDisk is pulled by \
                         the node the build is placed on; use --node-label"
                    );
                }
                if is_claimed && vm.is_running {
                    anyhow::bail!(
                        "the {} is running, so its disks are in use; stop it (virtctl stop {name} \
                         -n {namespace}) and migrate it again",
                        vm.what
                    );
                }
                let is_pulled = is_image
                    || data
                        .iter()
                        .any(|data| matches!(data, kubevirt::DataDisk::Image(_)));
                if !given.registry_secrets.is_empty() && !is_pulled {
                    anyhow::bail!(
                        "--registry-secret is for a containerDisk, and the {} has none",
                        vm.what
                    );
                }
                let base = api::DiskSource {
                    registry_secrets: given.registry_secrets.clone(),
                    ..disk_source(&decided)
                };
                let mut request = match disk {
                    kubevirt::BootDisk::Image(image) => {
                        fill(
                            &mut request,
                            &vm,
                            &decided,
                            api::DiskSource { image, ..base },
                        );
                        request
                    }
                    kubevirt::BootDisk::Claim(claim) => {
                        fill(&mut request, &vm, &decided, base);
                        let imported =
                            import_claim(client, &request, &kubectl, &namespace, &claim, true)
                                .await?;
                        uploaded(request, imported)?
                    }
                };
                let mut data_disks = Vec::new();
                for (data, serial) in data.into_iter().zip(serials) {
                    let source = match data {
                        kubevirt::DataDisk::Image(image) => api::DataDiskSource {
                            image,
                            ..Default::default()
                        },
                        kubevirt::DataDisk::Empty(bytes) => api::DataDiskSource {
                            size_mib: u32::try_from(bytes.div_ceil(1 << 20)).unwrap_or(u32::MAX),
                            ..Default::default()
                        },
                        kubevirt::DataDisk::Claim(claim) => {
                            let imported =
                                import_claim(client, &request, &kubectl, &namespace, &claim, false)
                                    .await?;
                            request.node_id = imported.node_id;
                            api::DataDiskSource {
                                upload: imported.upload,
                                ..Default::default()
                            }
                        }
                    };
                    data_disks.push(api::DataDiskSource { serial, ..source });
                }
                set_data_disks(&mut request, data_disks);
                Ok(request)
            }
        }
    }
}

/// Streams a libvirt disk to the node `request` is placed on or names: its
/// boot disk, or with `is_boot` false one of its data disks.
async fn import_libvirt(
    client: &mut Client,
    request: &api::BuildTemplateRequest,
    virsh: &libvirt::Virsh,
    disk: &libvirt::BootDisk,
    is_boot: bool,
) -> anyhow::Result<api::ImportDiskResponse> {
    let scratch = std::env::temp_dir().join(format!("cav-silo-migrate-{}", uuid::Uuid::new_v4()));
    let opened = {
        let (scratch, virsh, disk) = (scratch.clone(), virsh.clone(), disk.clone());
        tokio::task::spawn_blocking(move || libvirt::open_disk(&virsh, &disk, &scratch)).await?
    };
    let imported = match opened {
        Ok(image) => import(client, &import_build(request), Feed::Image(image), is_boot).await,
        Err(err) => Err(err),
    };
    let _ = std::fs::remove_dir_all(&scratch);
    imported
}

/// Exports a KubeVirt claim and streams it to the node `request` is placed
/// on or names.
async fn import_claim(
    client: &mut Client,
    request: &api::BuildTemplateRequest,
    kubectl: &kubevirt::Kubectl,
    namespace: &str,
    claim: &str,
    is_boot: bool,
) -> anyhow::Result<api::ImportDiskResponse> {
    let size = kubevirt::claim_bytes(kubectl, namespace, claim);
    eprintln!("exporting claim {claim}");
    let export = kubevirt::Export::create(kubectl, namespace, claim)?;
    let body = export.open(std::time::Duration::from_secs(2))?;
    let imported = import(
        client,
        &import_build(request),
        Feed::Stream(body, size),
        is_boot,
    )
    .await;
    drop(export);
    imported
}

/// The build an import is placed for: `request`, whose disk source names no
/// disk, data disks included.
pub(crate) fn import_build(request: &api::BuildTemplateRequest) -> api::BuildTemplateRequest {
    let mut build = request.clone();
    if let Some(Source::Disk(disk)) = &mut build.source {
        *disk = api::DiskSource {
            guest_os: disk.guest_os.clone(),
            boot: disk.boot.clone(),
            is_agent_installed: disk.is_agent_installed,
            ..Default::default()
        };
    }
    build
}

fn set_data_disks(request: &mut api::BuildTemplateRequest, data_disks: Vec<api::DataDiskSource>) {
    if let Some(Source::Disk(disk)) = &mut request.source {
        disk.data_disks = data_disks;
    }
}

/// Names the template after the VM unless it is named, and gives it
/// `disk` and the TPM decided.
fn fill(
    request: &mut api::BuildTemplateRequest,
    vm: &Vm,
    decided: &Decided,
    disk: api::DiskSource,
) {
    if request.name.is_empty() {
        request.name = template_name(&vm.name);
    }
    request.is_tpm = decided.is_tpm;
    request.source = Some(Source::Disk(disk));
}

/// `request` building from the disk `imported` names.
fn uploaded(
    mut request: api::BuildTemplateRequest,
    imported: api::ImportDiskResponse,
) -> anyhow::Result<api::BuildTemplateRequest> {
    if let Some(Source::Disk(disk)) = &mut request.source {
        disk.upload = imported.upload;
    }
    request.node_id = imported.node_id;
    Ok(request)
}

/// A template name made from a VM's, whose other characters become dashes.
pub fn template_name(vm: &str) -> String {
    let name: String = vm
        .chars()
        .map(
            |c| match c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                true => c,
                false => '-',
            },
        )
        .collect();
    name.trim_start_matches('.').to_string()
}

/// A sandbox name made from a VM's: lowercased, its other characters
/// dashes, at most 63 of them.
pub fn sandbox_name(vm: &str) -> String {
    let name: String = vm
        .to_ascii_lowercase()
        .chars()
        .map(|c| match c.is_ascii_alphanumeric() {
            true => c,
            false => '-',
        })
        .collect();
    let name = name.trim_matches('-');
    name[..name.len().min(63)].trim_end_matches('-').to_string()
}

/// Gives `request` the VM's name, vCPUs and memory where it names none, and
/// returns the shape it then has.
pub fn take_vm_defaults(vm: &Vm, request: &mut api::CreateSandboxRequest) -> (u32, u32) {
    if request.name.is_empty() {
        request.name = sandbox_name(&vm.name);
    }
    let resources = request
        .policy
        .get_or_insert_default()
        .resources
        .get_or_insert_default();
    if resources.vcpus == 0 {
        resources.vcpus = vm.vcpus;
    }
    if resources.mem_mib == 0 {
        resources.mem_mib = u32::try_from(vm.mem_mib).unwrap_or(u32::MAX);
    }
    (resources.vcpus, resources.mem_mib)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn vm() -> Vm {
        Vm {
            what: "libvirt domain web01".into(),
            name: "web01".into(),
            os: Some((Os::Linux, "libosinfo http://ubuntu.com/ubuntu/24.04".into())),
            firmware: Firmware::Bios,
            is_tpm: false,
            vcpus: 2,
            mem_mib: 4096,
            is_running: false,
            boot_disk: "vda".into(),
            boot_bus: "virtio".into(),
            is_virtio_net: Some(true),
            data_disks: Vec::new(),
            dropped: Vec::new(),
        }
    }

    #[test]
    fn a_linux_vm_boots_by_kernel_whatever_its_firmware() {
        let decided = decide(&vm(), Choices::default()).unwrap();
        assert_eq!((decided.os, decided.boot), (Os::Linux, Boot::Kernel));
        assert!(!decided.is_agent_installed);
        let uefi = Vm {
            firmware: Firmware::Uefi {
                is_secure_boot: true,
            },
            ..vm()
        };
        assert_eq!(
            decide(&uefi, Choices::default()).unwrap().boot,
            Boot::Kernel
        );
        let firmware = Choices {
            boot: Some(Boot::Firmware),
            ..Default::default()
        };
        let decided = decide(&uefi, firmware).unwrap();
        assert_eq!(decided.boot, Boot::Firmware);
        assert_eq!(decided.warnings.len(), 1);
        assert!(decide(&vm(), firmware).is_err());
    }

    #[test]
    fn a_vm_naming_no_os_needs_one_given() {
        let unknown = Vm { os: None, ..vm() };
        assert!(decide(&unknown, Choices::default()).is_err());
        let given = Choices {
            os: Some(Os::Linux),
            ..Default::default()
        };
        assert_eq!(decide(&unknown, given).unwrap().os, Os::Linux);
    }

    #[test]
    fn a_windows_vm_needs_uefi_and_a_virtio_disk() {
        let windows = Vm {
            os: Some((Os::Windows, "libosinfo http://microsoft.com/win/11".into())),
            firmware: Firmware::Uefi {
                is_secure_boot: false,
            },
            is_tpm: true,
            is_virtio_net: Some(false),
            ..vm()
        };
        let decided = decide(&windows, Choices::default()).unwrap();
        assert_eq!((decided.os, decided.boot), (Os::Windows, Boot::Firmware));
        assert!(decided.is_tpm);
        assert!(!decided.is_agent_installed);
        assert_eq!(decided.warnings.len(), 1, "{:?}", decided.warnings);
        assert!(summary(&windows, &decided, None).contains("burrow-guest service"));
        let agent = Choices {
            is_agent_installed: true,
            ..Default::default()
        };
        assert!(decide(&windows, agent).unwrap().is_agent_installed);
        for refused in [
            (
                Vm {
                    firmware: Firmware::Bios,
                    ..windows.clone()
                },
                agent,
            ),
            (
                Vm {
                    boot_bus: "sata".into(),
                    ..windows.clone()
                },
                agent,
            ),
            (
                windows.clone(),
                Choices {
                    boot: Some(Boot::Kernel),
                    ..agent
                },
            ),
        ] {
            assert!(decide(&refused.0, refused.1).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_summary_names_what_is_mapped_and_what_is_not() {
        let vm = Vm {
            dropped: vec!["disk vdb (/var/lib/libvirt/images/data.qcow2)".into()],
            ..vm()
        };
        let decided = decide(&vm, Choices::default()).unwrap();
        let text = summary(&vm, &decided, None);
        assert!(
            text.contains("libosinfo http://ubuntu.com/ubuntu/24.04"),
            "{text}"
        );
        assert!(text.contains("--vcpus 2 --mem-mib 4096"), "{text}");
        assert!(text.contains("not migrated:\n  - disk vdb"), "{text}");
        let text = summary(&vm, &decided, Some((4, 4096)));
        assert!(
            text.contains("2 vCPUs, 4096 MiB; the sandbox gets 4 vCPUs, 4096 MiB"),
            "{text}"
        );
        assert!(text.contains("not migrated:\n  - disk vdb"), "{text}");
    }

    /// Data disks are listed with their serials, the default where none
    /// was made, and skipping them reports each as left behind.
    #[test]
    fn data_disks_are_summarised_or_skipped() {
        let mut vm = Vm {
            data_disks: vec![
                ("db".into(), "vdb: /srv/db.qcow2 (qcow2)".into()),
                (String::new(), "vdc: /srv/x.raw (raw)".into()),
            ],
            ..vm()
        };
        let decided = decide(&vm, Choices::default()).unwrap();
        let text = summary(&vm, &decided, None);
        assert!(
            text.contains("data      vdb: /srv/db.qcow2 (qcow2), serial db"),
            "{text}"
        );
        assert!(
            text.contains("vdc: /srv/x.raw (raw), serial data2"),
            "{text}"
        );
        skip_data(&mut vm);
        assert!(vm.data_disks.is_empty());
        assert_eq!(
            vm.dropped,
            [
                "vdb: /srv/db.qcow2 (qcow2): skipped with --no-data-disks",
                "vdc: /srv/x.raw (raw): skipped with --no-data-disks"
            ]
        );
    }

    #[test]
    fn serials_are_made_from_the_first_name_that_makes_one() {
        assert_eq!(serial_for(&["Logs-01", "sdb"], &[]), "logs_01");
        assert_eq!(serial_for(&["", "vdb"], &[]), "vdb");
        assert_eq!(serial_for(&["scratch", "volume1"], &[]), "");
        assert_eq!(serial_for(&["vdb"], &["vdb".into()]), "");
        assert_eq!(serial_for(&["a_name_longer_than_twenty"], &[]), "");
    }

    /// An import is placed by the build with its disks taken out, so the
    /// orchestrator places it as a build naming no disk.
    #[test]
    fn an_import_is_placed_by_a_build_naming_no_disk() {
        let request = api::BuildTemplateRequest {
            node_id: "n1".into(),
            source: Some(Source::Disk(api::DiskSource {
                guest_os: "linux".into(),
                upload: "u".into(),
                image: "i".into(),
                data_disks: vec![api::DataDiskSource {
                    size_mib: 1,
                    ..Default::default()
                }],
                ..Default::default()
            })),
            ..Default::default()
        };
        let build = import_build(&request);
        assert_eq!(build.node_id, "n1");
        let Some(Source::Disk(disk)) = build.source else {
            panic!("not a disk");
        };
        assert_eq!(disk.guest_os, "linux");
        assert!(disk.upload.is_empty() && disk.image.is_empty() && disk.data_disks.is_empty());
    }

    #[test]
    fn a_sandbox_takes_the_vms_name_and_shape_unless_given() {
        let mut request = api::CreateSandboxRequest::default();
        assert_eq!(take_vm_defaults(&vm(), &mut request), (2, 4096));
        assert_eq!(request.name, "web01");
        let resources = |vcpus, mem_mib| {
            Some(burrow_proto::common::v1::Policy {
                resources: Some(burrow_proto::common::v1::ResourcePolicy {
                    vcpus,
                    mem_mib,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        let mut request = api::CreateSandboxRequest {
            name: "web".into(),
            policy: resources(8, 0),
            ..Default::default()
        };
        assert_eq!(take_vm_defaults(&vm(), &mut request), (8, 4096));
        assert_eq!(request.name, "web");
        let mut request = api::CreateSandboxRequest {
            policy: resources(0, 1024),
            ..Default::default()
        };
        assert_eq!(take_vm_defaults(&vm(), &mut request), (2, 1024));
    }

    #[test]
    fn a_sandbox_name_is_made_from_the_vms() {
        assert_eq!(sandbox_name("Web01_Prod"), "web01-prod");
        assert_eq!(sandbox_name("_my vm/1."), "my-vm-1");
        assert_eq!(sandbox_name(&"a".repeat(70)).len(), 63);
    }

    #[test]
    fn a_template_is_named_after_its_vm() {
        assert_eq!(template_name("Web01_Prod"), "Web01_Prod");
        assert_eq!(template_name("my vm/1"), "my-vm-1");
        assert_eq!(template_name(".hidden"), "hidden");
    }
}
