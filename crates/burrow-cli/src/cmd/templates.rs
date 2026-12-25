use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Subcommand;

use crate::client::Client;
use crate::format::{or_dash, rfc3339_from_unix_ms, short_digest, truncate};
use crate::parse::{parse_pairs, parse_resolution, parse_size_mib};

pub async fn run(mut client: Client, command: TemplatesCommand) -> anyhow::Result<()> {
    match command {
        TemplatesCommand::Ls { warm: false } => list_templates(&mut client).await?,
        TemplatesCommand::Ls { warm: true } => list_warm_shapes(&mut client).await?,
        TemplatesCommand::Show { name } => show_template(&mut client, name).await?,
        TemplatesCommand::Build(args) => {
            let (request, migration) = args.request()?;
            let request = match migration {
                Some(from) => crate::migrate::prepare(&mut client, request, from).await?,
                None => send_local_data_disks(&mut client, request).await?,
            };
            build_template(&mut client, request).await?;
        }
        TemplatesCommand::Rm { name } => {
            client
                .delete_template(api::DeleteTemplateRequest { name: name.clone() })
                .await?;
            println!("removed {name}");
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum TemplatesCommand {
    /// List templates: each tag and the build it resolves to, with the
    /// shapes (VCPUSxMEM_MIB) it is warm at.
    Ls {
        /// One row per warm snapshot instead: node, shape, disk and last use.
        #[arg(long)]
        warm: bool,
    },
    /// Show a template's builds, its tag history and which nodes hold each
    /// build.
    Show { name: String },
    /// Build a template from a source: an OCI image, an installed operating
    /// system's disk, a libvirt or KubeVirt VM, another template with steps,
    /// a macOS restore image or Microsoft's Windows installer. Each source
    /// takes only the options that apply to it.
    Build(Box<BuildArgs>),
    /// Remove a template, or one tag of it as `name:tag`. Builds no tag
    /// keeps are dropped once nothing uses them.
    Rm { name: String },
}

/// What `templates build` makes a template from, as `--from KIND:REFERENCE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildSource {
    /// `image:REF`: an OCI image, `[registry/]repository[:tag|@digest]`.
    Image(String),
    /// `disk:FILE|URL`: a raw or qcow2 GPT disk, a file in `--node`'s imports
    /// directory or an https URL.
    Disk(String),
    /// `template:NAME[:TAG|@sha256:DIGEST]`.
    Template(String),
    /// `ipsw:PATH|latest`: a macOS restore image on the Mac node, or Apple's
    /// newest.
    Ipsw(String),
    /// `windows:EDITION`.
    Windows(String),
    /// `libvirt:DOMAIN`: a libvirt domain, migrated as a disk template.
    Libvirt(String),
    /// `kubevirt:NAMESPACE/VM`: a KubeVirt VirtualMachine, migrated as a disk
    /// template.
    Kubevirt(String),
}

const SOURCE_KINDS: &str = "image:REF, disk:FILE|URL, template:NAME[:TAG], ipsw:PATH|latest, \
                            windows:EDITION, libvirt:DOMAIN or kubevirt:NAMESPACE/VM";

fn parse_build_source(text: &str) -> Result<BuildSource, String> {
    let (kind, reference) = text.split_once(':').unwrap_or(("", text));
    let make = match kind {
        "image" => BuildSource::Image,
        "disk" => BuildSource::Disk,
        "template" => BuildSource::Template,
        "ipsw" => BuildSource::Ipsw,
        "windows" => BuildSource::Windows,
        "libvirt" => BuildSource::Libvirt,
        "kubevirt" => BuildSource::Kubevirt,
        _ => {
            return Err(format!(
                "{text:?} names no source kind; give one of {SOURCE_KINDS} (an OCI image is \
                 image:{text})"
            ));
        }
    };
    match reference.is_empty() {
        true => Err(format!("{kind}: names nothing; give {kind}:REFERENCE")),
        false => Ok(make(reference.to_string())),
    }
}

/// `templates build`.
#[derive(clap::Args)]
pub struct BuildArgs {
    /// Template to publish the build under, `name` or `name:tag`. Required,
    /// except for an image source: one image defaults to its repository and
    /// tag (`image:python:3.12-slim` is template `python`, tag `3.12-slim`),
    /// and a Kit set to a name derived from its digests.
    name: Option<String>,
    /// What the template is made from: image:REF, disk:FILE|URL,
    /// template:NAME[:TAG], ipsw:PATH|latest, windows:EDITION,
    /// libvirt:DOMAIN or kubevirt:NAMESPACE/VM. Repeat image: sources to
    /// compose a Docker Sandbox Kit set. A libvirt or KubeVirt VM is
    /// migrated: its boot disk becomes a disk template, named after the VM
    /// unless NAME is given.
    #[arg(id = "from", long = "from", required = true, value_parser = parse_build_source)]
    sources: Vec<BuildSource>,
    /// Shell command to run in the build, in order, on an image or template
    /// source. Repeatable.
    #[arg(long = "step")]
    steps: Vec<String>,
    /// Domain the steps may reach. Repeatable; none means any.
    #[arg(long = "allow-domain")]
    allow_domains: Vec<String>,
    /// Boot the image's own systemd under the agent, for an image or
    /// template source. The image has to ship systemd. An image whose
    /// entrypoint runs systemd, or that sets `dev.burrow.systemd=true`, boots
    /// it without this.
    #[arg(long)]
    systemd: bool,
    #[command(flatten)]
    disk: DiskFlags,
    /// SHA-256 of the disk source or of the Windows --iso. The node checks
    /// the file against it, and keeps a download for later builds naming it.
    #[arg(long)]
    sha256: Option<String>,
    /// A data disk of a disk: source, after its boot disk, as
    /// `[SERIAL=]SOURCE`. SOURCE is a file name in --node's imports
    /// directory, an https URL, `image:REF` for a containerDisk image,
    /// `empty:SIZE` for an empty disk of a size like 20g, or `local:PATH`
    /// for a raw or qcow2 file here, which is streamed to the node. SERIAL
    /// is what the guest finds the disk by: lowercase letters, digits and
    /// `_`, at most 20, `data<N>` when not given. Repeatable, at most 8, in
    /// the order the guest finds them.
    #[arg(long = "data-disk", value_parser = parse_data_disk)]
    data_disks: Vec<api::DataDiskSource>,
    /// Windows installer ISO in place of the edition's evaluation media: an
    /// https URL, or a file name in --node's imports directory.
    #[arg(long)]
    iso: Option<String>,
    /// Image in the Windows installer's install.wim to install, by name or
    /// part of it. Defaults to the edition's.
    #[arg(long = "install-image")]
    install_image: Option<String>,
    /// Product key for the Windows installer. Evaluation media takes none.
    #[arg(long = "product-key")]
    product_key: Option<String>,
    /// The Windows Administrator's password in the image. Without it the
    /// node generates one and prints it once.
    #[arg(long = "admin-password")]
    admin_password: Option<String>,
    /// Turn Remote Desktop on in the Windows image.
    #[arg(long)]
    rdp: bool,
    /// Log Administrator on at every boot, so Windows sandboxes start at the
    /// desktop.
    #[arg(long)]
    autologon: bool,
    /// Hypervisor every sandbox from the template runs under:
    /// `firecracker`, `cloud-hypervisor` or `vz`. Defaults to a template
    /// source's own, else the first offering the template's boot method:
    /// Firecracker for a kernel, Cloud Hypervisor for firmware, vz for macOS.
    #[arg(long)]
    hypervisor: Option<String>,
    /// Guest kernel for a template booted on a kernel, by the node's name
    /// for it (`burrow nodes kernels`). Defaults to a template source's own,
    /// else the node's default for the hypervisor.
    #[arg(long)]
    kernel: Option<String>,
    /// Give each sandbox of the template a display of this resolution, as
    /// WIDTHxHEIGHT, with a keyboard and a tablet. Defaults to a template
    /// source's display.
    #[arg(long, value_parser = parse_resolution)]
    display: Option<common::Display>,
    /// The CPU the template's sandboxes are shown: `auto`, their pool's CPU
    /// baseline, or `host`, their node's own CPU. A build on a `host`
    /// template stays `host`.
    #[arg(long = "cpu-baseline", value_enum, default_value_t = CpuBaselineChoice::Auto)]
    cpu_baseline: CpuBaselineChoice,
    /// vCPUs of the machine the build runs in; sandboxes name their own.
    /// Defaults to 1 for steps, 4 for a Windows install and the restore
    /// image's minimum for macOS.
    #[arg(long = "build-vcpus", default_value_t = 0)]
    build_vcpus: u32,
    /// Memory of the machine the build runs in, as 8g, 512m or MiB;
    /// sandboxes name their own. Defaults to 1024 MiB for steps, 6144 for a
    /// Windows install and the restore image's minimum for macOS.
    #[arg(long = "build-mem-mib", value_parser = parse_size_mib)]
    build_mem_mib: Option<u32>,
    /// The template's disk, as 20g, 512m or MiB, which every sandbox's root
    /// disk starts from. Defaults to the base plus 1024 MiB for steps,
    /// 65536 for macOS, which needs 28672 to install, and 32768 for Windows,
    /// which needs as much. A disk source keeps its disk's size.
    #[arg(long = "disk-mib", value_parser = parse_size_mib)]
    disk_mib: Option<u32>,
    /// The lessee the build runs for: its VM holds a slot on a node leased
    /// to this lessee while it runs. Required for a macOS build.
    #[arg(long)]
    lessee: Option<String>,
    /// Only run the build on a node carrying this key=value label.
    /// Repeatable; every one must match. The template it makes is not bound
    /// to them.
    #[arg(long = "node-label")]
    node_labels: Vec<String>,
}

impl BuildArgs {
    /// The request these arguments describe, and the VM it migrates, whose
    /// disk the request's disk source does not name yet. A flag the source
    /// does not take is refused here, naming the source; the rest is checked
    /// by the orchestrator.
    fn request(self) -> anyhow::Result<(api::BuildTemplateRequest, Option<crate::migrate::From>)> {
        use api::build_template_request::Source;
        let refuse = |flag: &str, kinds: &str| -> anyhow::Result<()> {
            anyhow::bail!("{flag} goes with {kinds} source")
        };
        let mut sources = self.sources;
        let source = match sources.len() {
            1 => sources.remove(0),
            _ if sources
                .iter()
                .all(|source| matches!(source, BuildSource::Image(_))) =>
            {
                BuildSource::Image(String::new())
            }
            _ => anyhow::bail!("a build has one source; only image: sources combine, as a Kit set"),
        };
        self.disk.check(&source)?;
        let is_disk = matches!(source, BuildSource::Disk(_));
        let is_windows = matches!(source, BuildSource::Windows(_));
        if !self.data_disks.is_empty() && !is_disk {
            refuse("--data-disk", "a disk:")?;
        }
        for (set, flag) in [
            (self.iso.is_some(), "--iso"),
            (self.install_image.is_some(), "--install-image"),
            (self.product_key.is_some(), "--product-key"),
            (self.admin_password.is_some(), "--admin-password"),
            (self.rdp, "--rdp"),
            (self.autologon, "--autologon"),
        ] {
            if set && !is_windows {
                refuse(flag, "a windows:")?;
            }
        }
        if self.sha256.is_some() && !is_disk && !is_windows {
            refuse("--sha256", "a disk: or windows:")?;
        }
        let split = |reference: String| match reference.starts_with("https://") {
            true => (reference, String::new()),
            false => (String::new(), reference),
        };
        let mut name = self.name;
        let mut migration = None;
        let source = match source {
            BuildSource::Image(_) if sources.len() > 1 => Source::Image(api::ImageSource {
                refs: sources
                    .into_iter()
                    .map(|source| match source {
                        BuildSource::Image(reference) => reference,
                        _ => unreachable!("checked to be images"),
                    })
                    .collect(),
                registry_secrets: self.disk.registry_secrets,
            }),
            BuildSource::Image(reference) => {
                name.get_or_insert_with(|| template_name_for(&reference));
                Source::Image(api::ImageSource {
                    refs: vec![reference],
                    registry_secrets: self.disk.registry_secrets,
                })
            }
            BuildSource::Disk(reference) => {
                let Some(os) = self.disk.os else {
                    anyhow::bail!("a disk: source names the OS on it with --os linux|windows");
                };
                let (url, file) = split(reference);
                Source::Disk(api::DiskSource {
                    file,
                    url,
                    sha256: self.sha256.unwrap_or_default(),
                    guest_os: os.as_str().to_string(),
                    boot: self
                        .disk
                        .boot
                        .map(DiskBoot::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    is_agent_installed: self.disk.agent_installed,
                    registry_secrets: self.disk.registry_secrets,
                    data_disks: self.data_disks,
                    ..Default::default()
                })
            }
            BuildSource::Template(reference) => {
                Source::Template(api::TemplateSource { name: reference })
            }
            vm @ (BuildSource::Libvirt(_) | BuildSource::Kubevirt(_)) => {
                let (source, from) = self.disk.migrated(vm)?;
                migration = Some(from);
                source
            }
            BuildSource::Ipsw(reference) => Source::Ipsw(match reference.as_str() {
                "latest" => api::IpswSource {
                    path: String::new(),
                    is_latest: true,
                },
                _ => api::IpswSource {
                    path: reference,
                    is_latest: false,
                },
            }),
            BuildSource::Windows(edition) => {
                let (iso_url, iso_file) = split(self.iso.unwrap_or_default());
                Source::Windows(api::WindowsSource {
                    edition,
                    iso_url,
                    iso_sha256: self.sha256.unwrap_or_default(),
                    iso_file,
                    install_image: self.install_image.unwrap_or_default(),
                    product_key: self.product_key.unwrap_or_default(),
                    admin_password: self.admin_password.unwrap_or_default(),
                    is_rdp: self.rdp,
                    is_autologon: self.autologon,
                })
            }
        };
        let is_kit_set = matches!(&source, Source::Image(image) if image.refs.len() > 1);
        if name.is_none() && !is_kit_set && migration.is_none() {
            anyhow::bail!("name the template: burrow templates build NAME --from ...");
        }
        let request = api::BuildTemplateRequest {
            name: name.unwrap_or_default(),
            source: Some(source),
            steps: self
                .steps
                .into_iter()
                .map(|run| api::BuildStep { run })
                .collect(),
            allow_domains: self.allow_domains,
            build_vcpus: self.build_vcpus,
            build_mem_mib: self.build_mem_mib.unwrap_or(0),
            disk_mib: self.disk_mib.unwrap_or(0),
            hypervisor: self.hypervisor.unwrap_or_default(),
            kernel: self.kernel.unwrap_or_default(),
            display: self.display,
            is_tpm: self.disk.tpm,
            is_systemd: self.systemd,
            is_host_cpu: self.cpu_baseline == CpuBaselineChoice::Host,
            lessee: self.lessee.unwrap_or_default(),
            node_labels: parse_pairs("--node-label", &self.node_labels)?,
            node_id: self.disk.node.unwrap_or_default(),
        };
        Ok((request, migration))
    }
}

/// The flags of a disk source and of a migrated VM, which `create --from`
/// takes too.
#[derive(clap::Args)]
pub struct DiskFlags {
    /// Pull an image source, or a KubeVirt VM's containerDisk, with the
    /// registry credential in this secret, stored with `burrow secret
    /// set-registry` for the build's lessee. Repeatable, one per registry.
    #[arg(long = "registry-secret", requires = "from")]
    registry_secrets: Vec<String>,
    /// The operating system on a disk source. Required with one; a
    /// migrated VM's is taken from its metadata where it names one.
    #[arg(long = "os", value_enum, requires = "from")]
    os: Option<DiskOs>,
    /// How a disk template boots. `kernel`, the default for Linux, boots the
    /// node's kernel on the disk's ext4, XFS or Btrfs root partition, with
    /// the image's own init. `firmware` boots UEFI firmware, which starts the
    /// disk's own bootloader and kernel, and needs Cloud Hypervisor; it is
    /// the only boot method for Windows.
    #[arg(long, value_enum, requires = "from")]
    boot: Option<DiskBoot>,
    /// The disk source or migrated VM already runs the agent as a service,
    /// so the build does not give it the node's. Without it a Linux disk
    /// gets the node's agent and its cloud-init is disabled: delivered at
    /// each boot on the `kernel` boot method, leaving the disk as it is, or
    /// installed into an ext4 root on `firmware`; a Windows disk gets it
    /// installed as the burrow-guest service, replacing the agent it runs.
    #[arg(long = "agent-installed", requires = "from")]
    agent_installed: bool,
    /// Leave a migrated VM's disks other than its boot disk behind, as a
    /// template of the boot disk alone. Without it each becomes a data disk
    /// of the template.
    #[arg(long = "no-data-disks", requires = "from")]
    no_data_disks: bool,
    /// Give each sandbox of a disk or Windows template a TPM 2.0 of its own,
    /// as Windows 11 expects.
    #[arg(long, requires = "from")]
    tpm: bool,
    /// The node holding a disk or --iso file in its imports directory
    /// (`<data-dir>/imports`), which runs the build, or the node a migrated
    /// VM's disk is sent to.
    #[arg(long, requires = "from")]
    node: Option<String>,
    /// The libvirt connection a libvirt: domain is read from, as virsh takes
    /// it: qemu:///system, the default, or qemu+ssh://HOST/system.
    #[arg(long = "libvirt-uri", requires = "from")]
    libvirt_uri: Option<String>,
    /// The kubeconfig a kubevirt: VM is read with, as kubectl takes it.
    /// Defaults to kubectl's own.
    #[arg(long, requires = "from")]
    kubeconfig: Option<String>,
    /// The kubeconfig context a kubevirt: VM is read with. Defaults to the
    /// current one.
    #[arg(long, requires = "from")]
    context: Option<String>,
}

impl DiskFlags {
    /// Refuses a flag `source` does not take, naming the source.
    fn check(&self, source: &BuildSource) -> anyhow::Result<()> {
        let refuse = |flag: &str, kinds: &str| -> anyhow::Result<()> {
            anyhow::bail!("{flag} goes with {kinds} source")
        };
        let is_disk = matches!(source, BuildSource::Disk(_));
        let is_libvirt = matches!(source, BuildSource::Libvirt(_));
        let is_kubevirt = matches!(source, BuildSource::Kubevirt(_));
        for (set, flag) in [
            (self.os.is_some(), "--os"),
            (self.boot.is_some(), "--boot"),
            (self.agent_installed, "--agent-installed"),
        ] {
            if set && !is_disk && !is_libvirt && !is_kubevirt {
                refuse(flag, "a disk:, libvirt: or kubevirt:")?;
            }
        }
        if self.libvirt_uri.is_some() && !is_libvirt {
            refuse("--libvirt-uri", "a libvirt:")?;
        }
        if self.no_data_disks && !is_libvirt && !is_kubevirt {
            refuse("--no-data-disks", "a libvirt: or kubevirt:")?;
        }
        for (set, flag) in [
            (self.kubeconfig.is_some(), "--kubeconfig"),
            (self.context.is_some(), "--context"),
        ] {
            if set && !is_kubevirt {
                refuse(flag, "a kubevirt:")?;
            }
        }
        if !self.registry_secrets.is_empty()
            && !matches!(source, BuildSource::Image(_))
            && !is_kubevirt
            && !is_disk
        {
            refuse("--registry-secret", "an image:, disk: or kubevirt:")?;
        }
        Ok(())
    }

    /// The disk source migrating the libvirt: or kubevirt: VM `source`
    /// names, which names no disk yet, and the VM.
    fn migrated(
        &self,
        source: BuildSource,
    ) -> anyhow::Result<(api::build_template_request::Source, crate::migrate::From)> {
        let from = match source {
            BuildSource::Libvirt(domain) => crate::migrate::From::Libvirt {
                domain,
                uri: self
                    .libvirt_uri
                    .clone()
                    .unwrap_or_else(|| crate::migrate::libvirt::DEFAULT_URI.into()),
                is_data_skipped: self.no_data_disks,
            },
            BuildSource::Kubevirt(reference) => {
                let Some((namespace, vm)) = reference
                    .split_once('/')
                    .filter(|(namespace, vm)| !namespace.is_empty() && !vm.is_empty())
                else {
                    anyhow::bail!("name the VM as kubevirt:NAMESPACE/VM, not {reference:?}");
                };
                crate::migrate::From::Kubevirt {
                    namespace: namespace.into(),
                    name: vm.into(),
                    kubeconfig: self.kubeconfig.clone(),
                    context: self.context.clone(),
                    is_data_skipped: self.no_data_disks,
                }
            }
            _ => anyhow::bail!("only a libvirt: or kubevirt: VM is migrated"),
        };
        let source = api::build_template_request::Source::Disk(api::DiskSource {
            guest_os: self.os.map(DiskOs::as_str).unwrap_or_default().into(),
            boot: self.boot.map(DiskBoot::as_str).unwrap_or_default().into(),
            is_agent_installed: self.agent_installed,
            registry_secrets: self.registry_secrets.clone(),
            ..Default::default()
        });
        Ok((source, from))
    }

    /// The request building a template of the VM `source` names, for
    /// `create --from`, placed as the sandbox is, and the VM.
    pub fn migration(
        self,
        source: BuildSource,
        sandbox: &api::CreateSandboxRequest,
    ) -> anyhow::Result<(api::BuildTemplateRequest, crate::migrate::From)> {
        self.check(&source)?;
        let (source, from) = self.migrated(source)?;
        let request = api::BuildTemplateRequest {
            source: Some(source),
            is_tpm: self.tpm,
            lessee: sandbox.lessee.clone(),
            node_labels: sandbox.node_labels.clone(),
            node_id: self.node.unwrap_or_default(),
            ..Default::default()
        };
        Ok((request, from))
    }
}

/// `create --from`: a libvirt: or kubevirt: VM, the only sources a sandbox
/// is migrated from.
pub fn parse_vm_source(text: &str) -> Result<BuildSource, String> {
    match parse_build_source(text)? {
        source @ (BuildSource::Libvirt(_) | BuildSource::Kubevirt(_)) => Ok(source),
        _ => Err(format!(
            "{text:?} is not a VM; give libvirt:DOMAIN or kubevirt:NAMESPACE/VM, or build a \
             template of it with `burrow templates build` and create with --template"
        )),
    }
}

/// A `--data-disk` value, `[SERIAL=]SOURCE`. A `local:PATH` disk is named
/// by its path as its upload until it is streamed to the node.
fn parse_data_disk(text: &str) -> Result<api::DataDiskSource, String> {
    let (serial, source) = match text.split_once('=') {
        Some((serial, source))
            if !serial.is_empty()
                && serial
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            (serial.to_string(), source)
        }
        _ => (String::new(), text),
    };
    let disk = if source.starts_with("https://") {
        api::DataDiskSource {
            url: source.into(),
            ..Default::default()
        }
    } else if let Some(image) = source.strip_prefix("image:") {
        api::DataDiskSource {
            image: image.into(),
            ..Default::default()
        }
    } else if let Some(size) = source.strip_prefix("empty:") {
        api::DataDiskSource {
            size_mib: parse_size_mib(size)?,
            ..Default::default()
        }
    } else if let Some(path) = source.strip_prefix("local:") {
        api::DataDiskSource {
            upload: format!("{LOCAL}{path}"),
            ..Default::default()
        }
    } else if source.is_empty() || source.contains(':') {
        return Err(format!(
            "{text:?} is not [SERIAL=]FILE, an https URL, image:REF, empty:SIZE or local:PATH"
        ));
    } else {
        api::DataDiskSource {
            file: source.into(),
            ..Default::default()
        }
    };
    Ok(api::DataDiskSource { serial, ..disk })
}

/// How a `local:PATH` data disk is named until it is streamed.
const LOCAL: &str = "local:";

/// Streams each `local:PATH` data disk of `request` to the node the build
/// is placed on, or that it names, and names it by its upload.
async fn send_local_data_disks(
    client: &mut Client,
    mut request: api::BuildTemplateRequest,
) -> anyhow::Result<api::BuildTemplateRequest> {
    use api::build_template_request::Source;
    let Some(Source::Disk(disk)) = &request.source else {
        return Ok(request);
    };
    let locals: Vec<(usize, String)> = disk
        .data_disks
        .iter()
        .enumerate()
        .filter_map(|(index, data)| {
            data.upload
                .strip_prefix(LOCAL)
                .map(|path| (index, path.to_string()))
        })
        .collect();
    for (index, path) in locals {
        let image = burrow_qcow2::Image::open_chain(
            std::path::Path::new(&path),
            None,
            &mut |from, backing| {
                Ok(from
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join(&backing.name))
            },
        )
        .map_err(|err| anyhow::anyhow!("opening data disk {path}: {err}"))?;
        let build = crate::migrate::import_build(&request);
        let imported =
            crate::migrate::import(client, &build, crate::migrate::Feed::Image(image), false)
                .await?;
        request.node_id = imported.node_id;
        if let Some(Source::Disk(disk)) = &mut request.source {
            disk.data_disks[index].upload = imported.upload;
        }
    }
    Ok(request)
}

/// The operating system on a disk to import.
#[derive(Clone, Copy, clap::ValueEnum)]
enum DiskOs {
    Linux,
    Windows,
}

impl DiskOs {
    fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// How a disk template boots.
#[derive(Clone, Copy, clap::ValueEnum)]
enum DiskBoot {
    Kernel,
    Firmware,
}

impl DiskBoot {
    fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Firmware => "firmware",
        }
    }
}

/// The CPU a template's sandboxes are shown.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CpuBaselineChoice {
    Auto,
    Host,
}

async fn list_templates(client: &mut Client) -> anyhow::Result<()> {
    let resp = client
        .list_templates(api::ListTemplatesRequest {})
        .await?
        .into_inner();
    if resp.templates.is_empty() {
        println!("no templates");
        return Ok(());
    }
    println!(
        "{:<24} {:<16} {:<19}  {:<8} {:<5}  {:<7}  {:<8}  {:>10}  {:<7}  {:<16}  WARM",
        "TEMPLATE", "TAG", "BUILD", "STATUS", "KIND", "OS", "BOOT", "SIZE", "INIT", "HYPERVISOR"
    );
    for template in resp.templates {
        let warm = warm_column(&template.warm_shapes);
        println!(
            "{:<24} {:<16} {:<19}  {:<8} {:<5}  {:<7}  {:<8}  {:>9}M  {:<7}  {:<16}  {}",
            truncate(&template.name, 24),
            or_dash(&template.tag),
            or_dash(&short_digest(&template.digest)),
            template.status,
            or_dash(&template.kind),
            or_dash(&template.guest_os),
            or_dash(&template.boot),
            template.size_bytes / (1024 * 1024),
            init_column(&template),
            or_dash(&template.hypervisor),
            warm,
        );
    }
    Ok(())
}

/// What runs as the guest's init: the agent alone or systemd under it for
/// an image, the guest's own for a disk.
fn init_column(template: &api::TemplateInfo) -> &'static str {
    match (template.kind.as_str(), template.is_systemd) {
        ("disk", _) => "os",
        (_, true) => "systemd",
        (_, false) => "agent",
    }
}

/// The ready shapes, then a word for the most pressing build of a shape not
/// ready yet: one warming, else one queued, else one failed.
fn warm_column(shapes: &[common::WarmShape]) -> String {
    let shape_of = |shape: &common::WarmShape| {
        let resources = shape.resources.clone().unwrap_or_default();
        (resources.vcpus, resources.mem_mib)
    };
    let mut ready: Vec<(u32, u32)> = shapes
        .iter()
        .filter(|shape| shape.state() == common::WarmState::Ready)
        .map(shape_of)
        .collect();
    ready.sort_unstable();
    ready.dedup();
    let pending: Vec<common::WarmState> = shapes
        .iter()
        .filter(|shape| !ready.contains(&shape_of(shape)))
        .map(|shape| shape.state())
        .collect();
    let mut words: Vec<String> = ready
        .iter()
        .map(|(vcpus, mem_mib)| format!("{vcpus}x{mem_mib}"))
        .collect();
    if let Some(state) = [
        common::WarmState::Warming,
        common::WarmState::Queued,
        common::WarmState::Failed,
    ]
    .into_iter()
    .find(|state| pending.contains(state))
    {
        words.push(warm_state_name(state).to_string());
    }
    match words.is_empty() {
        true => "-".to_string(),
        false => words.join(","),
    }
}

fn warm_state_name(state: common::WarmState) -> &'static str {
    match state {
        common::WarmState::Ready => "ready",
        common::WarmState::Queued => "queued",
        common::WarmState::Warming => "warming",
        common::WarmState::Failed => "failed",
        common::WarmState::Unspecified => "-",
    }
}

async fn show_template(client: &mut Client, name: String) -> anyhow::Result<()> {
    let detail = client
        .get_template(api::GetTemplateRequest { name })
        .await?
        .into_inner();
    println!("template {}", detail.name);
    println!();
    println!(
        "{:<19}  {:<8} {:<20} {:<24} {:<5}  {:<7}  {:<8}  {:>10}  {:<16}  NODES",
        "BUILD", "STATUS", "TAGS", "CREATED", "KIND", "OS", "BOOT", "SIZE", "HYPERVISOR"
    );
    for build in &detail.builds {
        let tags = build.tags.join(",");
        let nodes = build.node_ids.join(",");
        println!(
            "{:<19}  {:<8} {:<20} {:<24} {:<5}  {:<7}  {:<8}  {:>9}M  {:<16}  {}",
            or_dash(&short_digest(&build.digest)),
            build.status,
            or_dash(&tags),
            rfc3339_from_unix_ms(build.created_at_unix_ms),
            or_dash(&build.kind),
            or_dash(&build.guest_os),
            or_dash(&build.boot),
            build.size_bytes / (1024 * 1024),
            or_dash(&build.hypervisor),
            or_dash(&nodes),
        );
        if !build.error.is_empty() {
            println!("    failed: {}", crate::safe::out(&build.error));
        }
        for shape in &build.warm_shapes {
            let resources = shape.resources.clone().unwrap_or_default();
            let what = match shape.state() {
                common::WarmState::Ready => "warm",
                state => warm_state_name(state),
            };
            let error = match shape.error.is_empty() {
                true => String::new(),
                false => format!(": {}", crate::safe::out(&shape.error)),
            };
            println!(
                "    {what} on {} at {}x{}{error}",
                shape.node_id, resources.vcpus, resources.mem_mib
            );
        }
    }
    println!();
    println!("{:<16} {:<19}  ASSIGNED", "TAG", "BUILD");
    for assignment in &detail.tag_history {
        println!(
            "{:<16} {:<19}  {}",
            assignment.tag,
            short_digest(&assignment.digest),
            rfc3339_from_unix_ms(assignment.assigned_at_unix_ms),
        );
    }
    Ok(())
}

async fn list_warm_shapes(client: &mut Client) -> anyhow::Result<()> {
    let resp = client
        .list_templates(api::ListTemplatesRequest {})
        .await?
        .into_inner();
    let mut shapes: Vec<_> = resp
        .templates
        .into_iter()
        .flat_map(|template| template.warm_shapes)
        .collect();
    if shapes.is_empty() {
        println!("no warm snapshots");
        return Ok(());
    }
    shapes.sort_by_key(|shape| {
        let resources = shape.resources.clone().unwrap_or_default();
        (
            shape.template.clone(),
            shape.build_digest.clone(),
            shape.node_id.clone(),
            resources.vcpus,
            resources.mem_mib,
        )
    });
    println!(
        "{:<24} {:<19}  {:<16} {:<10} {:<8} {:>8} {:>8}  {:<24}  PINNED",
        "TEMPLATE", "BUILD", "NODE", "SHAPE", "STATE", "DISK", "SIZE", "LAST USED"
    );
    for shape in shapes {
        let resources = shape.resources.clone().unwrap_or_default();
        let is_ready = shape.state() == common::WarmState::Ready;
        println!(
            "{:<24} {:<19}  {:<16} {:<10} {:<8} {:>8} {:>8}  {:<24}  {}",
            truncate(&shape.template, 24),
            short_digest(&shape.build_digest),
            shape.node_id,
            format!("{}x{}", resources.vcpus, resources.mem_mib),
            warm_state_name(shape.state()),
            match is_ready {
                true => format!("{}M", resources.disk_mib),
                false => "-".to_string(),
            },
            match is_ready {
                true => format!("{}M", shape.size_bytes / (1024 * 1024)),
                false => "-".to_string(),
            },
            match is_ready {
                true => rfc3339_from_unix_ms(shape.last_used_at_unix_ms),
                false => "-".to_string(),
            },
            if shape.is_pinned { "yes" } else { "no" },
        );
        if !shape.error.is_empty() {
            println!("    {}", crate::safe::out(&shape.error));
        }
    }
    Ok(())
}

/// Template and tag for an image reference that did not come with `--name`.
///
/// The last path segment is the template and the image's tag its tag, so
/// `python:3.12-slim` and `python:3.13` are two tags of one template rather
/// than the second moving the first. `latest` is the default tag and is left
/// off.
///
/// A digest reference keeps the bare segment: a tag carrying 64 hex
/// characters is not one anybody would type, and `--name` is the answer when
/// two digests of one repository have to coexist.
fn template_name_for(image: &str) -> String {
    let last = image.rsplit('/').next().unwrap_or(image);
    // A digest has its own delimiter, and everything after it is not a tag.
    let (before_digest, has_digest) = match last.split_once('@') {
        Some((before, _)) => (before, true),
        None => (last, false),
    };
    let (repo, tag) = match before_digest.rsplit_once(':') {
        Some((repo, tag)) => (repo, Some(tag)),
        None => (before_digest, None),
    };
    let repo = if repo.is_empty() { "imported" } else { repo };
    match tag {
        Some(tag) if !has_digest && !tag.is_empty() && tag != "latest" => {
            format!("{repo}:{tag}")
        }
        _ => repo.to_string(),
    }
}

/// Builds the template `request` describes, printing its log, and returns
/// the template's name.
pub async fn build_template(
    client: &mut Client,
    request: api::BuildTemplateRequest,
) -> anyhow::Result<String> {
    let started = std::time::Instant::now();
    let mut stream = client.build_template(request).await?.into_inner();
    let mut template = None;
    let stdout = std::io::stdout();
    let is_filtered = crate::safe::is_filtered(&stdout);
    let mut output = crate::safe::Sink::new(stdout, is_filtered);
    while let Some(log) = stream.message().await? {
        match log.event {
            Some(api::build_log::Event::Step(step)) => {
                println!("==> {}", crate::safe::out(&step))
            }
            Some(api::build_log::Event::Stdout(bytes))
            | Some(api::build_log::Event::Stderr(bytes)) => output.write(&bytes)?,
            Some(api::build_log::Event::Layer(layer)) => println!("==> kept {}", layer.digest),
            Some(api::build_log::Event::Done(done)) => {
                println!(
                    "built template {} ({}MiB) in {}s\n{}",
                    done.template,
                    done.size_bytes / (1024 * 1024),
                    started.elapsed().as_secs(),
                    done.digest
                );
                template = Some(done.template);
            }
            None => {}
        }
    }
    template.ok_or_else(|| anyhow::anyhow!("the build ended without a template"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Args, Command};
    use clap::Parser;

    /// An image's tag is the template's tag, so `python:3.12-slim` and
    /// `python:3.13` are two tags of one template rather than the second
    /// moving the first.
    #[test]
    fn an_imported_template_is_named_after_its_repository_and_tag() {
        let name = super::template_name_for;
        assert_eq!(name("python:3.12-slim"), "python:3.12-slim");
        assert_eq!(name("python:3.13"), "python:3.13");
        assert_eq!(name("ghcr.io/org/tool:v1"), "tool:v1");

        // `latest` says nothing, and is what most people type first.
        assert_eq!(name("alpine:latest"), "alpine");
        assert_eq!(name("alpine"), "alpine");
        assert_eq!(name("ghcr.io/org/tool"), "tool");

        // A digest is not a tag, and is not readable as a name.
        assert_eq!(name("ghcr.io/org/tool@sha256:abc123"), "tool");
        assert_eq!(name("tool:v1@sha256:abc123"), "tool");

        // A registry with a port is a host, not a tag on the last segment.
        assert_eq!(name("localhost:5000/tool:v2"), "tool:v2");
        assert_eq!(name("localhost:5000/tool"), "tool");
    }

    #[test]
    fn the_warm_column_names_builds_not_ready_yet() {
        let shape = |vcpus, state: common::WarmState| common::WarmShape {
            resources: Some(common::ResourcePolicy {
                vcpus,
                mem_mib: 4096,
                ..Default::default()
            }),
            state: state.into(),
            ..Default::default()
        };
        use common::WarmState::{Failed, Queued, Ready, Warming};
        assert_eq!(warm_column(&[]), "-");
        assert_eq!(warm_column(&[shape(2, Ready)]), "2x4096");
        assert_eq!(
            warm_column(&[shape(2, Ready), shape(4, Warming)]),
            "2x4096,warming"
        );
        assert_eq!(warm_column(&[shape(2, Failed), shape(4, Queued)]), "queued");
        assert_eq!(warm_column(&[shape(2, Failed)]), "failed");
        assert_eq!(warm_column(&[shape(2, Ready), shape(2, Queued)]), "2x4096");
    }

    /// The request `templates build ARGS...` sends, and the VM it migrates,
    /// or why it is refused.
    fn prepared(
        args: &[&str],
    ) -> anyhow::Result<(api::BuildTemplateRequest, Option<crate::migrate::From>)> {
        let argv = ["burrow", "templates", "build"].iter().chain(args);
        let Command::Templates(TemplatesCommand::Build(build)) = Args::try_parse_from(argv)
            .map_err(anyhow::Error::from)?
            .command
        else {
            panic!("not a build");
        };
        build.request()
    }

    fn build(args: &[&str]) -> anyhow::Result<api::BuildTemplateRequest> {
        prepared(args).map(|(request, _)| request)
    }

    /// A VM is named with its connection, and the request carries what the
    /// command line says about its disk; the VM fills in the rest.
    #[test]
    fn a_vm_is_migrated_with_its_connection_and_disk_flags() {
        use api::build_template_request::Source;
        let (request, from) = prepared(&[
            "--from",
            "libvirt:web01",
            "--libvirt-uri",
            "qemu+ssh://kvm1/system",
            "--boot",
            "firmware",
        ])
        .unwrap();
        assert_eq!(
            from,
            Some(crate::migrate::From::Libvirt {
                domain: "web01".into(),
                uri: "qemu+ssh://kvm1/system".into(),
                is_data_skipped: false,
            })
        );
        assert!(request.name.is_empty());
        let Some(Source::Disk(disk)) = request.source else {
            panic!("not a disk");
        };
        assert_eq!(
            (disk.guest_os.as_str(), disk.boot.as_str()),
            ("", "firmware")
        );
        let (_, from) = prepared(&["--from", "libvirt:web01"]).unwrap();
        assert!(
            matches!(from, Some(crate::migrate::From::Libvirt { uri, .. }) if uri == "qemu:///system")
        );

        let (request, from) = prepared(&[
            "fedora",
            "--from",
            "kubevirt:apps/fedora",
            "--context",
            "prod",
            "--registry-secret",
            "quay",
            "--os",
            "linux",
            "--agent-installed",
        ])
        .unwrap();
        assert_eq!(
            from,
            Some(crate::migrate::From::Kubevirt {
                namespace: "apps".into(),
                name: "fedora".into(),
                kubeconfig: None,
                context: Some("prod".into()),
                is_data_skipped: false,
            })
        );
        assert_eq!(request.name, "fedora");
        let Some(Source::Disk(disk)) = request.source else {
            panic!("not a disk");
        };
        assert_eq!(disk.registry_secrets, ["quay"]);
        assert_eq!(disk.guest_os, "linux");
        assert!(disk.is_agent_installed);

        for args in [
            &["--from", "kubevirt:fedora"][..],
            &["--from", "kubevirt:apps/"],
            &["--from", "libvirt:web01", "--context", "prod"],
            &[
                "--from",
                "kubevirt:apps/fedora",
                "--libvirt-uri",
                "qemu:///system",
            ],
            &["--from", "libvirt:web01", "--registry-secret", "quay"],
            &[
                "t",
                "--from",
                "disk:noble.raw",
                "--os",
                "linux",
                "--kubeconfig",
                "k",
            ],
        ] {
            assert!(prepared(args).is_err(), "{args:?}");
        }
    }

    /// Each --data-disk is a data disk of the disk source, in order, under
    /// the serial it is given; a local one is named by its path until it is
    /// sent; another source refuses them, and a migration skips its VM's
    /// with --no-data-disks.
    #[test]
    fn data_disks_are_given_in_order_with_their_serials() {
        use api::build_template_request::Source;
        let request = build(&[
            "noble",
            "--from",
            "disk:noble.raw",
            "--os",
            "linux",
            "--node",
            "n1",
            "--data-disk",
            "db=empty:20g",
            "--data-disk",
            "logs.raw",
            "--data-disk",
            "https://example.com/seed.qcow2",
            "--data-disk",
            "tools=image:quay.io/acme/tools:1",
            "--data-disk",
            "local:/tmp/a=b.qcow2",
            "--registry-secret",
            "quay",
        ])
        .unwrap();
        let Some(Source::Disk(disk)) = request.source else {
            panic!("not a disk");
        };
        let disks: Vec<_> = disk
            .data_disks
            .iter()
            .map(|d| {
                (
                    d.serial.as_str(),
                    d.file.as_str(),
                    d.url.as_str(),
                    d.image.as_str(),
                    d.upload.as_str(),
                    d.size_mib,
                )
            })
            .collect();
        assert_eq!(
            disks,
            [
                ("db", "", "", "", "", 20 * 1024),
                ("", "logs.raw", "", "", "", 0),
                ("", "", "https://example.com/seed.qcow2", "", "", 0),
                ("tools", "", "", "quay.io/acme/tools:1", "", 0),
                ("", "", "", "", "local:/tmp/a=b.qcow2", 0),
            ]
        );
        assert_eq!(disk.registry_secrets, ["quay"]);
        for args in [
            &["t", "--from", "image:alpine", "--data-disk", "empty:1g"][..],
            &["--from", "libvirt:web01", "--data-disk", "empty:1g"],
            &[
                "t",
                "--from",
                "disk:noble.raw",
                "--os",
                "linux",
                "--data-disk",
                "ftp:x",
            ],
            &[
                "t",
                "--from",
                "disk:noble.raw",
                "--os",
                "linux",
                "--no-data-disks",
            ],
        ] {
            assert!(prepared(args).is_err(), "{args:?}");
        }
        let (_, from) = prepared(&["--from", "libvirt:web01", "--no-data-disks"]).unwrap();
        assert!(matches!(
            from,
            Some(crate::migrate::From::Libvirt {
                is_data_skipped: true,
                ..
            })
        ));
    }

    #[test]
    fn a_source_is_named_by_its_kind() {
        use BuildSource::*;
        for (text, source) in [
            ("image:python:3.13", Image("python:3.13".into())),
            (
                "image:ghcr.io/org/app@sha256:ab",
                Image("ghcr.io/org/app@sha256:ab".into()),
            ),
            ("disk:noble.raw", Disk("noble.raw".into())),
            (
                "disk:https://cloud.debian.org/d.qcow2",
                Disk("https://cloud.debian.org/d.qcow2".into()),
            ),
            ("template:python:dev", Template("python:dev".into())),
            ("ipsw:latest", Ipsw("latest".into())),
            ("ipsw:/Users/me/r.ipsw", Ipsw("/Users/me/r.ipsw".into())),
            ("windows:server-2022", Windows("server-2022".into())),
        ] {
            assert_eq!(parse_build_source(text).unwrap(), source, "{text}");
        }
        // A bare reference is ambiguous: an image may be called `disk` or
        // `template`, so the kind is always written.
        for bare in ["python:3.13", "alpine", "docker:27", "image:", ""] {
            let err = parse_build_source(bare).unwrap_err();
            assert!(
                err.contains("image:") || err.contains("names nothing"),
                "{err}"
            );
        }
    }

    /// Each source maps to its own message, with only the fields it takes.
    #[test]
    fn each_source_maps_to_its_request() {
        use api::build_template_request::Source;
        let image = build(&[
            "--from",
            "image:python:3.12-slim",
            "--registry-secret",
            "ghcr",
        ])
        .unwrap();
        assert_eq!(image.name, "python:3.12-slim");
        assert_eq!(
            image.source,
            Some(Source::Image(api::ImageSource {
                refs: vec!["python:3.12-slim".into()],
                registry_secrets: vec!["ghcr".into()],
            }))
        );
        let kits = build(&["--from", "image:kit/a", "--from", "image:kit/b"]).unwrap();
        assert_eq!(kits.name, "");
        assert!(matches!(kits.source, Some(Source::Image(ref i)) if i.refs.len() == 2));

        let on = build(&[
            "tools",
            "--from",
            "template:alpine:3.20",
            "--step",
            "apk add git",
            "--allow-domain",
            "dl-cdn.alpinelinux.org",
            "--build-vcpus",
            "2",
            "--build-mem-mib",
            "2g",
            "--disk-mib",
            "4096",
            "--systemd",
            "--cpu-baseline",
            "host",
        ])
        .unwrap();
        assert_eq!(
            on.source,
            Some(Source::Template(api::TemplateSource {
                name: "alpine:3.20".into()
            }))
        );
        assert_eq!(on.steps.len(), 1);
        assert_eq!(
            (on.build_vcpus, on.build_mem_mib, on.disk_mib),
            (2, 2048, 4096)
        );
        assert!(on.is_systemd && on.is_host_cpu);

        let url = build(&[
            "bookworm",
            "--from",
            "disk:https://cloud.debian.org/d.qcow2",
            "--os",
            "linux",
            "--sha256",
            "ab",
        ])
        .unwrap();
        assert_eq!(
            url.source,
            Some(Source::Disk(api::DiskSource {
                url: "https://cloud.debian.org/d.qcow2".into(),
                sha256: "ab".into(),
                guest_os: "linux".into(),
                ..Default::default()
            }))
        );
        let file = build(&[
            "win",
            "--from",
            "disk:win.raw",
            "--os",
            "windows",
            "--boot",
            "firmware",
            "--agent-installed",
            "--node",
            "n1",
            "--tpm",
        ])
        .unwrap();
        assert_eq!(file.node_id, "n1");
        assert!(file.is_tpm);
        assert_eq!(
            file.source,
            Some(Source::Disk(api::DiskSource {
                file: "win.raw".into(),
                guest_os: "windows".into(),
                boot: "firmware".into(),
                is_agent_installed: true,
                ..Default::default()
            }))
        );

        let ipsw = build(&["macos", "--from", "ipsw:latest", "--lessee", "acme"]).unwrap();
        assert_eq!(
            ipsw.source,
            Some(Source::Ipsw(api::IpswSource {
                path: String::new(),
                is_latest: true
            }))
        );
        assert_eq!(ipsw.lessee, "acme");

        let windows = build(&[
            "win11",
            "--from",
            "windows:win11-iot-ltsc",
            "--iso",
            "https://example.com/win11.iso",
            "--sha256",
            "ab",
            "--install-image",
            "Windows 11 IoT Enterprise LTSC",
            "--product-key",
            "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
            "--rdp",
            "--autologon",
            "--tpm",
            "--display",
            "1920x1080",
        ])
        .unwrap();
        assert_eq!(
            windows.source,
            Some(Source::Windows(api::WindowsSource {
                edition: "win11-iot-ltsc".into(),
                iso_url: "https://example.com/win11.iso".into(),
                iso_sha256: "ab".into(),
                install_image: "Windows 11 IoT Enterprise LTSC".into(),
                product_key: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE".into(),
                is_rdp: true,
                is_autologon: true,
                ..Default::default()
            }))
        );
        assert!(windows.is_tpm);
        assert_eq!(
            windows.display.map(|d| (d.width, d.height)),
            Some((1920, 1080))
        );
        let iso_file = build(&[
            "w",
            "--from",
            "windows:server-2022",
            "--iso",
            "w.iso",
            "--node",
            "n",
        ])
        .unwrap();
        assert!(
            matches!(iso_file.source, Some(Source::Windows(ref w)) if w.iso_file == "w.iso" && w.iso_url.is_empty())
        );
    }

    /// A flag that belongs to another source is refused, naming the source
    /// it goes with.
    #[test]
    fn a_flag_goes_only_with_its_source() {
        for (refused, says) in [
            (
                &["w", "--from", "image:alpine", "--os", "linux"][..],
                "disk:",
            ),
            (&["w", "--from", "template:a", "--agent-installed"], "disk:"),
            (&["w", "--from", "image:alpine", "--rdp"], "windows:"),
            (
                &["w", "--from", "disk:d.raw", "--os", "linux", "--iso", "x"],
                "windows:",
            ),
            (
                &["w", "--from", "template:a", "--registry-secret", "s"],
                "image:",
            ),
            (&["w", "--from", "template:a", "--sha256", "ab"], "disk:"),
            (&["w", "--from", "disk:d.raw"], "--os"),
            (&["--from", "template:a"], "name the template"),
            (
                &["w", "--from", "image:a", "--from", "template:b"],
                "one source",
            ),
        ] {
            let err = build(refused).unwrap_err().to_string();
            assert!(err.contains(says), "{refused:?}: {err}");
        }
        assert!(build(&["w"]).is_err());
        assert!(build(&["w", "--from", "alpine"]).is_err());
    }

    /// Templates come from one command: the import spellings are gone.
    #[test]
    fn a_template_is_made_only_by_templates_build() {
        for gone in [
            &["burrow", "pull", "alpine"][..],
            &["burrow", "images"],
            &["burrow", "templates", "import", "alpine"],
            &["burrow", "templates", "import-disk", "w", "--disk", "d.raw"],
            &[
                "burrow",
                "templates",
                "build",
                "w",
                "--from-image",
                "alpine",
            ],
            &[
                "burrow",
                "templates",
                "build",
                "w",
                "--from",
                "image:a",
                "--vcpus",
                "2",
            ],
            &[
                "burrow",
                "templates",
                "build",
                "w",
                "--from",
                "image:a",
                "--mem",
                "2048",
            ],
        ] {
            assert!(Args::try_parse_from(gone).is_err(), "{gone:?}");
        }
    }
}
