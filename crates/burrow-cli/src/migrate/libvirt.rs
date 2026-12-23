//! A libvirt domain, read with `virsh`.
//!
//! `virsh` is the one client every libvirt host has, and it reaches any
//! connection URI the host's configuration can, `qemu+ssh://` included, with
//! the operator's own keys. The domain's XML gives everything a template
//! takes. Its boot disk is read in place where the libvirt host is this
//! machine, and otherwise copied here with `virsh vol-download`, each layer
//! of a qcow2 backing chain in turn.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Firmware, Os, Vm};

/// The connection used when none is given.
pub const DEFAULT_URI: &str = "qemu:///system";

/// libosinfo's namespace in a domain's metadata.
const LIBOSINFO: &str = "http://libosinfo.org/xmlns/libvirt/domain/1.0";

/// Where a disk's contents are on the libvirt host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskSource {
    /// A file or block device, by its path.
    Path(String),
    /// A volume in a storage pool.
    Volume { pool: String, volume: String },
}

/// A disk of the domain: its boot disk, or one carried over as a data disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootDisk {
    pub source: DiskSource,
    /// "raw" or "qcow2", as the domain's driver names it.
    pub format: Option<String>,
}

fn attr<'a>(node: Option<roxmltree::Node<'a, '_>>, name: &str) -> Option<&'a str> {
    node.and_then(|node| node.attribute(name))
}

fn child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children().find(|child| child.has_tag_name(name))
}

fn children<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &'a str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.has_tag_name(name))
}

/// A size in libvirt's units, in MiB.
fn mib(value: &str, unit: Option<&str>) -> anyhow::Result<u64> {
    let value: u64 = value
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("{value:?} is not a size"))?;
    let bytes_per = match unit.unwrap_or("KiB") {
        "b" | "bytes" => 1,
        "KB" => 1000,
        "k" | "KiB" => 1 << 10,
        "MB" => 1_000_000,
        "M" | "MiB" => 1 << 20,
        "GB" => 1_000_000_000,
        "G" | "GiB" => 1 << 30,
        "TB" => 1_000_000_000_000,
        "T" | "TiB" => 1 << 40,
        other => anyhow::bail!("{other:?} is not a libvirt unit"),
    };
    Ok(value * bytes_per / (1 << 20))
}

/// The OS a libosinfo id names.
fn os_of_libosinfo(id: &str) -> Os {
    match id.contains("microsoft.com/win") {
        true => Os::Windows,
        false => Os::Linux,
    }
}

/// The buses a data disk may be on in the domain. Each becomes virtio in a
/// sandbox, which every guest the template boots has a driver for, since its
/// boot disk is virtio there too.
const DATA_BUSES: [&str; 4] = ["virtio", "scsi", "sata", "ide"];

/// Where a disk's contents are, or why it is not read.
fn disk_source(disk: roxmltree::Node) -> Result<DiskSource, String> {
    let source = child(disk, "source");
    match disk.attribute("type").unwrap_or("file") {
        "file" | "block" => attr(source, "file")
            .or(attr(source, "dev"))
            .map(|path| DiskSource::Path(path.to_string()))
            .ok_or_else(|| "it has no source".to_string()),
        "volume" => Ok(DiskSource::Volume {
            pool: attr(source, "pool").unwrap_or_default().to_string(),
            volume: attr(source, "volume").unwrap_or_default().to_string(),
        }),
        kind => Err(format!(
            "it is a {kind} disk; only a file, block device or volume is read"
        )),
    }
}

/// Maps a domain's XML, `xml`, and whether it runs: the VM, its boot disk
/// and the disks carried over as data disks, in the domain's order.
pub fn parse(xml: &str, is_running: bool) -> anyhow::Result<(Vm, BootDisk, Vec<BootDisk>)> {
    let document = roxmltree::Document::parse(xml)?;
    let domain = document.root_element();
    if !domain.has_tag_name("domain") {
        anyhow::bail!("the XML is not a libvirt domain");
    }
    let name = child(domain, "name")
        .and_then(|name| name.text())
        .unwrap_or_default()
        .to_string();
    let what = format!("libvirt domain {name}");
    let vcpus = child(domain, "vcpu")
        .and_then(|vcpu| vcpu.text())
        .map(|text| text.trim().parse())
        .transpose()?
        .unwrap_or(1);
    let mem_mib = match child(domain, "memory") {
        Some(memory) => mib(memory.text().unwrap_or("0"), memory.attribute("unit"))?,
        None => 0,
    };
    let os = child(domain, "os");
    let loader = os.and_then(|os| child(os, "loader"));
    let is_uefi = attr(os, "firmware") == Some("efi")
        || attr(loader, "type") == Some("pflash")
        || loader.and_then(|loader| loader.text()).is_some_and(|path| {
            ["OVMF", "AAVMF", "edk2", "QEMU_EFI"]
                .iter()
                .any(|n| path.contains(n))
        });
    let is_secure_boot = attr(loader, "secure") == Some("yes")
        || os
            .and_then(|os| child(os, "firmware"))
            .is_some_and(|firmware| {
                children(firmware, "feature").any(|feature| {
                    feature.attribute("name") == Some("secure-boot")
                        && feature.attribute("enabled") == Some("yes")
                })
            });
    let firmware = match is_uefi {
        true => Firmware::Uefi { is_secure_boot },
        false => Firmware::Bios,
    };
    let libosinfo = domain
        .descendants()
        .find(|node| {
            node.tag_name().namespace() == Some(LIBOSINFO) && node.tag_name().name() == "os"
        })
        .and_then(|node| node.attribute("id"));
    let is_hyperv =
        child(domain, "features").is_some_and(|features| child(features, "hyperv").is_some());
    let os_hint = match (libosinfo, is_hyperv) {
        (Some(id), _) => Some((os_of_libosinfo(id), format!("libosinfo {id}"))),
        (None, true) => Some((Os::Windows, "Hyper-V enlightenments".into())),
        (None, false) => None,
    };
    let devices =
        child(domain, "devices").ok_or_else(|| anyhow::anyhow!("the {what} has no devices"))?;
    let disks: Vec<_> = children(devices, "disk")
        .filter(|disk| disk.attribute("device").unwrap_or("disk") == "disk")
        .collect();
    let boot_order = |disk: &roxmltree::Node| {
        attr(child(*disk, "boot"), "order")
            .and_then(|order| order.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    };
    let boot = disks
        .iter()
        .enumerate()
        .min_by_key(|(index, disk)| (boot_order(disk), *index))
        .map(|(_, disk)| *disk)
        .ok_or_else(|| anyhow::anyhow!("the {what} has no disk"))?;
    let target = |disk: roxmltree::Node| {
        attr(child(disk, "target"), "dev")
            .unwrap_or("?")
            .to_string()
    };
    let describe = |disk: roxmltree::Node| {
        let source = child(disk, "source");
        match (
            attr(source, "file").or(attr(source, "dev")),
            attr(source, "pool"),
            attr(source, "volume"),
            attr(source, "protocol"),
        ) {
            (Some(path), _, _, _) => path.to_string(),
            (None, Some(pool), Some(volume), _) => format!("volume {volume} in pool {pool}"),
            (None, _, _, Some(protocol)) => {
                format!("{protocol} {}", attr(source, "name").unwrap_or_default())
            }
            _ => "no source".into(),
        }
    };
    let boot_source = disk_source(boot).map_err(|why| {
        anyhow::anyhow!(
            "the {what}'s boot disk ({}) is not read: {why}",
            describe(boot)
        )
    })?;
    let format = attr(child(boot, "driver"), "type").map(str::to_string);
    if let Some(format) = format.as_deref()
        && !matches!(format, "raw" | "qcow2")
    {
        anyhow::bail!("the {what}'s boot disk is {format}; only raw and qcow2 are read");
    }
    let boot_bus = attr(child(boot, "target"), "bus")
        .unwrap_or("virtio")
        .to_string();
    let boot_disk = format!(
        "{}: {} ({})",
        target(boot),
        describe(boot),
        format.as_deref().unwrap_or("format unnamed")
    );

    let mut dropped = Vec::new();
    let mut data = Vec::new();
    let mut data_disks: Vec<(String, String)> = Vec::new();
    for disk in children(devices, "disk") {
        let device = disk.attribute("device").unwrap_or("disk");
        if disk == boot || (device == "cdrom" && child(disk, "source").is_none()) {
            continue;
        }
        let bus = attr(child(disk, "target"), "bus").unwrap_or("virtio");
        let format = attr(child(disk, "driver"), "type").map(str::to_string);
        let refused = match (device, disk_source(disk)) {
            ("disk", Ok(_)) if !DATA_BUSES.contains(&bus) => {
                Some(format!("it is on the {bus} bus"))
            }
            ("disk", Ok(_))
                if format
                    .as_deref()
                    .is_some_and(|f| !matches!(f, "raw" | "qcow2")) =>
            {
                Some(format!(
                    "it is {}; only raw and qcow2 are read",
                    format.as_deref().unwrap_or("?")
                ))
            }
            ("disk", Ok(_)) if data.len() == super::MAX_DATA_DISKS => Some(format!(
                "a template has at most {} data disks",
                super::MAX_DATA_DISKS
            )),
            ("disk", Ok(source)) => {
                let taken: Vec<String> = data_disks
                    .iter()
                    .map(|(serial, _)| serial.clone())
                    .collect();
                let names = [
                    child(disk, "serial")
                        .and_then(|serial| serial.text())
                        .unwrap_or_default(),
                    attr(child(disk, "target"), "dev").unwrap_or_default(),
                ];
                data_disks.push((
                    super::serial_for(&names, &taken),
                    format!(
                        "{}: {} ({})",
                        target(disk),
                        describe(disk),
                        format.as_deref().unwrap_or("format unnamed")
                    ),
                ));
                data.push(BootDisk { source, format });
                None
            }
            ("disk", Err(why)) => Some(why),
            (device, _) => Some(format!("a {device} is not carried over")),
        };
        if let Some(why) = refused {
            dropped.push(format!(
                "{device} {}: {}: {why}; attach a volume for its data",
                target(disk),
                describe(disk)
            ));
        }
    }
    let interfaces: Vec<_> = children(devices, "interface").collect();
    for interface in &interfaces {
        let source = child(*interface, "source");
        dropped.push(format!(
            "network interface {} on {} ({}): each sandbox gets its own network",
            attr(child(*interface, "mac"), "address").unwrap_or("with no MAC"),
            attr(source, "network")
                .or(attr(source, "bridge"))
                .or(attr(source, "dev"))
                .unwrap_or(interface.attribute("type").unwrap_or("?")),
            attr(child(*interface, "model"), "type").unwrap_or("default model")
        ));
    }
    let is_virtio_net = (!interfaces.is_empty()).then(|| {
        interfaces
            .iter()
            .all(|interface| attr(child(*interface, "model"), "type") == Some("virtio"))
    });
    for (tag, why) in [
        ("hostdev", "host devices are not passed through"),
        (
            "filesystem",
            "shared directories are not carried over; use a volume",
        ),
        ("graphics", "give the template a display with --display"),
    ] {
        for _ in children(devices, tag) {
            dropped.push(format!("{tag}: {why}"));
        }
    }
    Ok((
        Vm {
            what,
            name,
            os: os_hint,
            firmware,
            is_tpm: child(devices, "tpm").is_some(),
            vcpus,
            mem_mib,
            is_running,
            boot_disk,
            boot_bus,
            is_virtio_net,
            data_disks,
            dropped,
        },
        BootDisk {
            source: boot_source,
            format,
        },
        data,
    ))
}

/// Whether `uri` names a hypervisor on this machine.
pub fn is_local(uri: &str) -> bool {
    uri.split_once("://")
        .is_some_and(|(_, rest)| rest.starts_with('/'))
}

/// `virsh` on a connection.
#[derive(Clone)]
pub struct Virsh {
    uri: String,
    program: PathBuf,
}

impl Virsh {
    pub fn new(uri: &str) -> Self {
        Self {
            uri: uri.into(),
            program: "virsh".into(),
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(["--quiet", "-c", &self.uri]);
        command
    }

    fn run(&self, args: &[&str]) -> anyhow::Result<String> {
        let output = self
            .command()
            .args(args)
            .output()
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => anyhow::anyhow!(
                    "virsh is not installed; a libvirt migration reads the domain with it (the \
                 libvirt-clients or libvirt package)"
                ),
                _ => anyhow::anyhow!("running virsh: {err}"),
            })?;
        if !output.status.success() {
            anyhow::bail!(
                "virsh {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8(output.stdout)?)
    }

    /// The domain's XML and whether it runs.
    pub fn domain(&self, domain: &str) -> anyhow::Result<(String, bool)> {
        let state = self.run(&["domstate", domain])?;
        let xml = self.run(&["dumpxml", domain])?;
        Ok((xml, state.trim() != "shut off"))
    }

    /// The path of a volume in a pool.
    pub fn volume_path(&self, pool: &str, volume: &str) -> anyhow::Result<String> {
        Ok(self
            .run(&["vol-path", "--pool", pool, volume])?
            .trim()
            .to_string())
    }

    /// Copies the volume at `path` on the libvirt host to `dest` here.
    fn download(&self, path: &str, dest: &Path) -> anyhow::Result<()> {
        eprintln!("copying {path} from {}", self.uri);
        let dest = dest
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("{} is not UTF-8", dest.display()))?;
        self.run(&["vol-download", "--sparse", path, dest])
            .map(drop)
    }
}

/// The path, on the libvirt host, a backing file `name` of the image at
/// `of` names.
fn backing_path(of: &str, name: &str) -> String {
    match name.starts_with('/') {
        true => name.to_string(),
        false => Path::new(of)
            .parent()
            .unwrap_or(Path::new("/"))
            .join(name)
            .to_string_lossy()
            .into_owned(),
    }
}

/// The boot disk, opened as the guest sees it: read in place on this
/// machine, or each layer copied into `scratch` from a remote host.
pub fn open_disk(
    virsh: &Virsh,
    disk: &BootDisk,
    scratch: &Path,
) -> anyhow::Result<burrow_qcow2::Image> {
    let path = match &disk.source {
        DiskSource::Path(path) => path.clone(),
        DiskSource::Volume { pool, volume } => virsh.volume_path(pool, volume)?,
    };
    if is_local(&virsh.uri) && Path::new(&path).exists() {
        return Ok(burrow_qcow2::Image::open_chain(
            Path::new(&path),
            disk.format.as_deref(),
            &mut |from, backing| {
                Ok(PathBuf::from(backing_path(
                    &from.to_string_lossy(),
                    &backing.name,
                )))
            },
        )?);
    }
    std::fs::create_dir_all(scratch)?;
    // Each copy, by the path on the libvirt host it was copied from.
    let mut remote: HashMap<PathBuf, String> = HashMap::new();
    let copy = |remote: &mut HashMap<PathBuf, String>, path: &str| {
        let local = scratch.join(format!("layer-{}", remote.len()));
        virsh.download(path, &local)?;
        remote.insert(local.clone(), path.to_string());
        anyhow::Ok(local)
    };
    let top = copy(&mut remote, &path)?;
    let image =
        burrow_qcow2::Image::open_chain(&top, disk.format.as_deref(), &mut |from, backing| {
            let of = remote.get(from).cloned().unwrap_or_default();
            copy(&mut remote, &backing_path(&of, &backing.name)).map_err(std::io::Error::other)
        })?;
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UEFI: &str = r#"<domain type='kvm'>
  <name>web01</name>
  <metadata>
    <libosinfo:libosinfo xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0">
      <libosinfo:os id="http://ubuntu.com/ubuntu/24.04"/>
    </libosinfo:libosinfo>
  </metadata>
  <memory unit='GiB'>8</memory>
  <vcpu placement='static'>4</vcpu>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-8.2'>hvm</type>
    <firmware>
      <feature enabled='yes' name='secure-boot'/>
    </firmware>
    <loader readonly='yes' secure='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.ms.fd</loader>
  </os>
  <devices>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <target dev='sda' bus='sata'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/data.qcow2'/>
      <target dev='vdb' bus='virtio'/>
      <boot order='2'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/web01.qcow2'/>
      <backingStore type='file'>
        <format type='qcow2'/>
        <source file='/var/lib/libvirt/images/noble-base.qcow2'/>
      </backingStore>
      <target dev='vda' bus='virtio'/>
      <boot order='1'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:12:34:56'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
    <tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>
    <graphics type='spice' autoport='yes'/>
  </devices>
</domain>"#;

    const BIOS_WINDOWS: &str = r#"<domain type='kvm'>
  <name>win2022</name>
  <memory>4194304</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64' machine='pc'>hvm</type><boot dev='hd'/></os>
  <features><acpi/><hyperv mode='custom'><relaxed state='on'/></hyperv></features>
  <devices>
    <disk type='volume' device='disk'>
      <driver name='qemu' type='raw'/>
      <source pool='default' volume='win2022.img'/>
      <target dev='sda' bus='sata'/>
    </disk>
    <disk type='network' device='disk'>
      <source protocol='rbd' name='pool/scratch'/>
      <target dev='sdb' bus='scsi'/>
    </disk>
    <interface type='bridge'>
      <mac address='52:54:00:aa:bb:cc'/>
      <source bridge='br0'/>
      <model type='e1000e'/>
    </interface>
    <hostdev mode='subsystem' type='pci'/>
  </devices>
</domain>"#;

    #[test]
    fn a_uefi_domain_maps_its_shape_firmware_and_boot_disk() {
        let (vm, disk, data) = parse(UEFI, false).unwrap();
        assert_eq!(vm.name, "web01");
        assert_eq!((vm.vcpus, vm.mem_mib), (4, 8192));
        assert_eq!(
            vm.firmware,
            Firmware::Uefi {
                is_secure_boot: true
            }
        );
        assert_eq!(
            vm.os,
            Some((Os::Linux, "libosinfo http://ubuntu.com/ubuntu/24.04".into()))
        );
        assert!(vm.is_tpm);
        assert_eq!(vm.boot_bus, "virtio");
        assert_eq!(vm.is_virtio_net, Some(true));
        assert_eq!(
            disk,
            BootDisk {
                source: DiskSource::Path("/var/lib/libvirt/images/web01.qcow2".into()),
                format: Some("qcow2".into()),
            }
        );
        assert_eq!(
            data,
            [BootDisk {
                source: DiskSource::Path("/var/lib/libvirt/images/data.qcow2".into()),
                format: Some("qcow2".into()),
            }]
        );
        assert_eq!(
            vm.data_disks,
            [(
                "vdb".to_string(),
                "vdb: /var/lib/libvirt/images/data.qcow2 (qcow2)".to_string()
            )]
        );
        assert_eq!(vm.dropped.len(), 2, "{:?}", vm.dropped);
        assert!(vm.dropped[0].contains("52:54:00:12:34:56 on default (virtio)"));
        assert!(vm.dropped[1].starts_with("graphics"));
    }

    #[test]
    fn a_bios_domain_maps_its_volume_and_hints_at_windows() {
        let (vm, disk, data) = parse(BIOS_WINDOWS, true).unwrap();
        assert!(data.is_empty());
        assert_eq!((vm.vcpus, vm.mem_mib), (2, 4096));
        assert_eq!(vm.firmware, Firmware::Bios);
        assert_eq!(vm.os, Some((Os::Windows, "Hyper-V enlightenments".into())));
        assert!(vm.is_running);
        assert_eq!(vm.boot_bus, "sata");
        assert_eq!(vm.is_virtio_net, Some(false));
        assert_eq!(
            disk.source,
            DiskSource::Volume {
                pool: "default".into(),
                volume: "win2022.img".into()
            }
        );
        assert_eq!(disk.format.as_deref(), Some("raw"));
        assert!(
            vm.dropped
                .iter()
                .any(|line| line.contains("rbd pool/scratch"))
        );
        assert!(vm.dropped.iter().any(|line| line.starts_with("hostdev")));
    }

    #[test]
    fn a_domain_booting_from_the_network_or_an_unread_format_is_refused() {
        let network = BIOS_WINDOWS.replace(
            "<disk type='volume' device='disk'>\n      <driver name='qemu' type='raw'/>\n      <source pool='default' volume='win2022.img'/>\n      <target dev='sda' bus='sata'/>\n    </disk>",
            "",
        );
        assert!(parse(&network, false).is_err());
        let vmdk = UEFI.replace(
            "type='qcow2'/>\n      <source file='/var/lib/libvirt/images/web01",
            "type='vmdk'/>\n      <source file='/var/lib/libvirt/images/web01",
        );
        assert!(parse(&vmdk, false).is_err());
        assert!(parse("<network/>", false).is_err());
    }

    /// Every disk beside the boot disk is a data disk, in the domain's
    /// order and under its serial or its target, unless it is a CD-ROM, a
    /// LUN or on a bus a sandbox has no counterpart of.
    #[test]
    fn other_disks_are_carried_over_unless_a_sandbox_cannot_attach_them() {
        let extra = r#"
    <disk type='file' device='cdrom'>
      <source file='/iso/tools.iso'/>
      <target dev='sdc' bus='sata'/>
    </disk>
    <disk type='block' device='disk'>
      <driver name='qemu' type='raw'/>
      <source dev='/dev/vg0/logs'/>
      <serial>Logs-01</serial>
      <target dev='sdd' bus='scsi'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='/srv/stick.img'/>
      <target dev='sde' bus='usb'/>
    </disk>
    <disk type='block' device='lun'>
      <source dev='/dev/sdz'/>
      <target dev='sdf' bus='scsi'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='vmdk'/>
      <source file='/srv/old.vmdk'/>
      <target dev='vdg' bus='virtio'/>
    </disk>
  </devices>"#;
        let xml = UEFI.replacen("\n  </devices>", extra, 1);
        let (vm, _, data) = parse(&xml, false).unwrap();
        assert_eq!(
            data.iter().map(|disk| &disk.source).collect::<Vec<_>>(),
            [
                &DiskSource::Path("/var/lib/libvirt/images/data.qcow2".into()),
                &DiskSource::Path("/dev/vg0/logs".into()),
            ]
        );
        assert_eq!(
            vm.data_disks
                .iter()
                .map(|(serial, _)| serial.as_str())
                .collect::<Vec<_>>(),
            ["vdb", "logs_01"]
        );
        for refused in [
            "cdrom sdc: /iso/tools.iso: a cdrom is not carried over",
            "disk sde: /srv/stick.img: it is on the usb bus",
            "lun sdf: /dev/sdz: a lun is not carried over",
            "disk vdg: /srv/old.vmdk: it is vmdk",
        ] {
            assert!(
                vm.dropped.iter().any(|line| line.starts_with(refused)),
                "{refused}: {:?}",
                vm.dropped
            );
        }
    }

    #[test]
    fn local_uris_have_no_host() {
        assert!(is_local("qemu:///system"));
        assert!(is_local("qemu:///session"));
        assert!(!is_local("qemu+ssh://root@kvm1/system"));
        assert!(!is_local("qemu+tcp://kvm1/system"));
    }

    #[test]
    fn a_relative_backing_file_is_next_to_its_image() {
        assert_eq!(
            backing_path("/var/lib/libvirt/images/top.qcow2", "base.qcow2"),
            "/var/lib/libvirt/images/base.qcow2"
        );
        assert_eq!(
            backing_path("/var/lib/libvirt/images/top.qcow2", "/srv/base.qcow2"),
            "/srv/base.qcow2"
        );
    }

    /// A local domain's disk is read in place through its backing chain,
    /// and a remote one's layers are each copied with vol-download, which a
    /// stand-in for virsh serves here.
    #[test]
    fn a_backing_chain_is_read_in_place_or_copied_layer_by_layer() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        std::fs::create_dir_all(&images).unwrap();
        let qemu_img = |args: &[&str]| {
            std::process::Command::new("qemu-img")
                .args(args)
                .current_dir(&images)
                .status()
                .is_ok_and(|status| status.success())
        };
        let mut base = vec![0u8; 4 << 20];
        base[510] = 0x55;
        base[511] = 0xaa;
        base[1 << 20] = 1;
        std::fs::write(images.join("base.raw"), &base).unwrap();
        if !qemu_img(&[
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "raw",
            "-b",
            "base.raw",
            "top.qcow2",
        ]) {
            eprintln!("qemu-img is not installed; skipping");
            return;
        }
        let top = images.join("top.qcow2").to_string_lossy().into_owned();
        let disk = BootDisk {
            source: DiskSource::Path(top.clone()),
            format: Some("qcow2".into()),
        };
        let read = |image: &mut burrow_qcow2::Image| {
            let mut bytes = vec![0u8; image.size() as usize];
            image.read_at(&mut bytes, 0).unwrap();
            bytes
        };
        let local = Virsh::new("qemu:///system");
        let mut image = open_disk(&local, &disk, &dir.path().join("unused")).unwrap();
        assert_eq!(read(&mut image), base);

        // A virsh that answers vol-download by copying the file it names.
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = bin.join("virsh");
        std::fs::write(
            &script,
            "#!/bin/sh\nwhile [ \"$1\" != vol-download ]; do shift; done\ncp \"$3\" \"$4\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let remote = Virsh {
            program: script,
            ..Virsh::new("qemu+ssh://kvm1/system")
        };
        let scratch = dir.path().join("scratch");
        let mut image = open_disk(&remote, &disk, &scratch).unwrap();
        assert_eq!(read(&mut image), base);
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 2);
    }
}
