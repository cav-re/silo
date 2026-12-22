use burrow_proto::api::v1 as api;
use burrow_proto::api::v1::burrow_client::BurrowClient;
use burrow_proto::common::v1 as common;
use clap::{Args as ClapArgs, Parser, Subcommand};
use tokio_stream::StreamExt;

use crate::client::{BearerAuth, Client, INSECURE, RELAYED, connect, load_api_key};
use crate::cmd::access::TokenCommand;
use crate::cmd::cluster::UpgradeCommand;
use crate::cmd::config::ConfigCommand;
use crate::cmd::display::RecordCommand;
use crate::cmd::leases::LeasesCommand;
use crate::cmd::nodes::NodesCommand;
use crate::cmd::secrets::SecretCommand;
use crate::cmd::users::{GroupCommand, UserCommand};
use crate::format::{
    bytes, duration_ms, or_dash, pairs_json, rfc3339_from_unix_ms, sanitize, short_digest, truncate,
};
use crate::parse::{parse_mib, parse_pairs, parse_resolution, parse_size_mib, unix_ms_from_utc};

mod client;
mod cmd;
mod display;
mod exit;
mod format;
mod parse;
mod term;
mod timing;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(name = "burrow", about = "Cav Silo sandbox CLI")]
struct Args {
    /// Orchestrator gRPC endpoint.
    #[arg(
        long,
        global = true,
        default_value = "http://127.0.0.1:7070",
        env = "BURROW_ORCHESTRATOR"
    )]
    orchestrator: String,
    /// Bearer token, when the orchestrator requires one.
    #[arg(long, global = true, env = "BURROW_API_KEY", hide_env_values = true)]
    api_key: Option<String>,
    /// Read the bearer token from a file instead: the first non-blank,
    /// non-`#` line. Preferred on a shared machine, where a token on the
    /// command line is visible in `ps` to every user on the host.
    #[arg(long, global = true, env = "BURROW_API_KEY_FILE")]
    api_key_file: Option<std::path::PathBuf>,
    /// Allow a plaintext `http://` endpoint that is not on this machine.
    ///
    /// The api key travels in a header, so plaintext to a remote orchestrator
    /// hands it to anything on the path.
    #[arg(long = "insecure", global = true, env = "BURROW_INSECURE")]
    is_insecure: bool,
    /// Where exec, attach and file traffic goes. `direct`, the default, calls
    /// the node holding the sandbox with a short-lived token from the
    /// orchestrator, which the node has to be reachable for. `orchestrator`
    /// sends it through the orchestrator, which relays it. Neither falls back
    /// to the other.
    #[arg(
        long,
        global = true,
        default_value = "direct",
        value_parser = ["direct", "orchestrator"],
        env = "BURROW_ROUTE"
    )]
    route: String,
    /// Print to stderr how long connecting to the orchestrator and the
    /// command after it took.
    #[arg(long = "timing", global = true, env = "BURROW_TIMING")]
    is_timed: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check orchestrator health.
    Health,
    /// The cluster at a glance: each node's version, readiness and
    /// migration passes, and the orchestrator replicas' versions.
    Status(cmd::cluster::StatusArgs),
    /// Checks before an upgrade.
    #[command(subcommand)]
    Upgrade(UpgradeCommand),
    /// Node operations.
    #[command(subcommand)]
    Nodes(NodesCommand),
    /// Node leases: which lessee a node is given to, and the slots each
    /// lessee holds. Granting and releasing are for operators.
    #[command(subcommand)]
    Leases(LeasesCommand),
    /// Create a sandbox.
    Create(cmd::sandbox::CreateArgs),
    /// List sandboxes.
    ///
    /// Running sandboxes only, as `docker ps` does. Everything the fleet holds,
    /// suspended and lost records included, needs --all.
    #[command(visible_aliases = ["list", "ls"])]
    Ps(cmd::sandbox::PsArgs),
    /// List the commands a sandbox has run, running and finished alike.
    Top(cmd::exec::TopArgs),
    /// Print one sandbox's whole record.
    Inspect(cmd::sandbox::InspectArgs),
    /// Show sandboxes' live usage, as `docker stats` does: CPU, host
    /// resident memory against the VM's memory, and network and disk rates.
    Stats(cmd::stats::StatsArgs),
    /// Save a sandbox's state as a snapshot. The sandbox keeps running.
    Commit {
        /// Sandbox to snapshot, by id or name.
        sandbox: String,
        /// Seconds from last use before the snapshot is swept. Omitted falls
        /// back to the sandbox's --snapshot-expiration-secs, and to no expiry
        /// when that is unset too.
        #[arg(long, default_value_t = 0)]
        expiration_secs: u64,
    },
    /// Create a sandbox from another's current state.
    Fork(cmd::sandbox::ForkArgs),
    /// Move a sandbox to another node through the object store. A running
    /// sandbox is suspended, carried over and resumed; it keeps its id, name
    /// and policy, and gets a new address on the new node. Needs the nodes
    /// to share an object store. The volumes it mounts move with it.
    Move(cmd::sandbox::MoveArgs),
    /// Run a command in an existing sandbox.
    Exec(cmd::exec::ExecArgs),
    /// Open an interactive shell in a sandbox.
    #[command(visible_aliases = ["ssh", "shell"])]
    Connect(cmd::exec::ConnectArgs),
    /// Replay and follow a command's output.
    ///
    /// Every byte is kept on the node until `burrow prune`, so this replays
    /// from the start unless the command asked for its log to rotate.
    Logs(cmd::exec::LogsArgs),
    /// Remove finished commands and their output logs, as `docker container
    /// prune`. Running commands are left alone.
    Prune(cmd::exec::PruneArgs),
    /// Signal a running command.
    Kill(cmd::exec::KillArgs),
    /// Guest user operations.
    #[command(subcommand)]
    User(UserCommand),
    /// Set a guest account's password: root, or Administrator on Windows,
    /// unless --user names another. Prints a generated password once, or
    /// takes one from stdin with --stdin.
    Passwd(cmd::users::PasswdArgs),
    /// Guest group operations.
    #[command(subcommand)]
    Group(GroupCommand),
    /// Create a sandbox, run a command in it, and leave it running.
    ///
    /// With --name this is get-or-create: the named sandbox is reused when it
    /// exists, resumed when it is suspended, and created when it is not there.
    Run(cmd::exec::RunArgs),
    /// Copy a file between the local filesystem and a sandbox.
    ///
    /// Exactly one side is a sandbox path, written as <id>:<path>. A local
    /// destination of - writes the file to stdout.
    #[command(visible_alias = "cp")]
    Copy(cmd::files::CopyArgs),
    /// Snapshot sandboxes to disk and stop their VMs.
    #[command(visible_alias = "pause")]
    Stop(cmd::lifecycle::StopArgs),
    /// Restore a stopped sandbox from its snapshot.
    #[command(visible_alias = "resume")]
    Start(cmd::lifecycle::StartArgs),
    /// Shut a sandbox's VM down, keeping its disks. Unlike `stop`, nothing
    /// in memory survives: `boot` starts the image's init again on the same
    /// writable disk, and a kit's startup hooks run again.
    Shutdown(cmd::lifecycle::ShutdownArgs),
    /// Cold-boot a shut-down sandbox on its existing disks, and on the
    /// kernel an earlier `boot --kernel` chose, else its template's current
    /// one.
    Boot(cmd::lifecycle::BootArgs),
    /// Replace a sandbox's root disk, discarding everything written to it
    /// but the paths kept, while keeping its id, address, name and volumes.
    /// The old disk is let go only once the new one has booted.
    Recreate(cmd::lifecycle::RecreateArgs),
    /// Credentials kits ask for by service name.
    #[command(subcommand)]
    Secret(SecretCommand),
    /// List the VMs a sandbox has run, newest first.
    Sessions(cmd::sandbox::SessionsArgs),
    /// Open a sandbox's display: listens on a local port and relays each
    /// connection to the node that holds the sandbox. The same port serves a
    /// VNC client at its vnc:// address, a WebSocket VNC client such as
    /// noVNC, and at its http:// address a page that streams the display to
    /// the browser as H.264.
    Display(cmd::display::DisplayArgs),
    /// Write a sandbox's screen, or a region of it, to a PNG, or to a JPEG
    /// when the file is named .jpg or .jpeg.
    Screenshot(cmd::display::ScreenshotArgs),
    /// Wait until a sandbox's screen has stopped changing, and optionally
    /// write it to an image then. Fails if it is still changing at the
    /// timeout.
    Settle(cmd::display::SettleArgs),
    /// Click, drag, scroll and type on a sandbox's screen. Coordinates are
    /// pixels of the current resolution, as in a screenshot. Each command
    /// returns once its events reach the display, before the guest redraws,
    /// so `burrow settle` is the way to wait for the result.
    Input(cmd::display::InputArgs),
    /// Record a sandbox's screen to an MP4 file inside the sandbox.
    #[command(subcommand)]
    Record(RecordCommand),
    /// Tokens for calling a sandbox's node directly, without the orchestrator.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Destroy sandboxes.
    #[command(visible_alias = "rm")]
    Remove(cmd::lifecycle::RemoveArgs),
    /// Read and replace a sandbox's configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Publish a guest port on the node's address.
    Expose(cmd::ports::ExposeArgs),
    /// List published ports for a sandbox.
    #[command(visible_alias = "ports")]
    Port(cmd::ports::PortArgs),
    /// Withdraw a published port.
    Unexpose(cmd::ports::UnexposeArgs),
    /// Share a sandbox through a tailcat address: a WireGuard tunnel over a
    /// DERP relay that any `tailcat` client can dial, with no host port and
    /// no edge. The address is the credential, so treat it as a secret.
    Share(cmd::ports::ShareArgs),
    /// Revoke a sandbox's share.
    Unshare(cmd::ports::UnshareArgs),
    /// List a directory inside a sandbox.
    Dir(cmd::files::DirArgs),
    /// Template operations.
    #[command(subcommand, visible_alias = "template")]
    Templates(TemplatesCommand),
    /// Snapshot operations.
    #[command(subcommand, visible_alias = "snapshots")]
    Snapshot(SnapshotCommand),
    /// Volume operations.
    #[command(subcommand, visible_alias = "volumes")]
    Volume(VolumeCommand),
    /// Dedicated public IPs: allocate, attach, release, reverse DNS, pools.
    #[command(subcommand, visible_alias = "ips")]
    Ip(IpCommand),
    /// Show what happened to sandboxes, in order, and optionally follow it.
    Events {
        /// Restrict to one sandbox.
        #[arg(long)]
        sandbox: Option<String>,
        /// Start after this position, from a previous listing's SEQ column.
        #[arg(long, default_value_t = 0)]
        after: u64,
        /// Keep printing new events as they happen.
        #[arg(long, short = 'f')]
        follow: bool,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
    /// Show what sandboxes consumed, from the usage ledger, including
    /// sandboxes that no longer exist.
    Usage {
        /// Start of the window, UTC: `2026-10-01` or `2026-10-01T12:00:00Z`.
        /// An interval belongs to the window it started in.
        #[arg(long)]
        from: Option<String>,
        /// End of the window, exclusive, in the same form.
        #[arg(long)]
        to: Option<String>,
        /// Restrict to one sandbox, by id or by the name of one that exists.
        #[arg(long)]
        sandbox: Option<String>,
        /// Only sandboxes that carried this key=value tag. Repeatable.
        #[arg(long = "tag", value_name = "KEY=VALUE")]
        tags: Vec<String>,
        /// Only sandboxes run for this lessee.
        #[arg(long)]
        lessee: Option<String>,
        /// Sum by `sandbox`, `template`, `node`, `state`, `lessee` or
        /// `tag:<key>`, per state. Omitted lists the intervals themselves.
        #[arg(long)]
        group_by: Option<String>,
        #[arg(long, value_enum, default_value_t = UsageFormat::Table)]
        format: UsageFormat,
        /// Leave out the stretch since each open interval began.
        #[arg(long = "closed")]
        is_closed_only: bool,
        /// Continue an export after this interval id, from a previous
        /// page's `next_after`. Open intervals are never included with one.
        #[arg(long, default_value_t = 0)]
        after: u64,
        /// Intervals per page; sums are never paged.
        #[arg(long, default_value_t = 1000)]
        limit: u32,
    },
    /// Show recorded egress attempts and DNS lookups.
    Audit {
        /// Restrict to one sandbox.
        #[arg(long)]
        sandbox: Option<String>,
        /// Only attempts the proxy refused.
        #[arg(long = "denied")]
        is_denied_only: bool,
        /// UTC lower bound, e.g. 2026-08-27 or 2026-08-27T00:00:00Z.
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum UsageFormat {
    Table,
    Json,
}

/// Parses repeated `--mount name:/path[:ro|rw]` and
/// `--mount tmpfs:/path[:size=512m][:mode=1777]` flags.
///
/// The options are last so the common case reads as `name:/path`, and a path
/// may itself contain colons: the volume name is taken up to the first colon,
/// and a trailing `:ro`, `:rw`, `:size=` or `:mode=` off the end.
fn parse_mounts(mounts: &[String]) -> anyhow::Result<Vec<common::VolumeMount>> {
    let mut out = Vec::new();
    for raw in mounts {
        let (volume, rest) = raw.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("--mount {raw:?} must be name:/path, optionally with :ro or :rw")
        })?;
        if volume == "tmpfs" {
            out.push(parse_tmpfs_mount(raw, rest)?);
            continue;
        }
        let (path, read_only) = match rest.rsplit_once(':') {
            Some((path, "ro" | "read-only")) => (path, true),
            Some((path, "rw" | "read-write")) => (path, false),
            // No mode, or a colon that is part of the path.
            _ => (rest, false),
        };
        if volume.is_empty() || path.is_empty() {
            anyhow::bail!("--mount {raw:?} must be name:/path, optionally with :ro or :rw");
        }
        out.push(common::VolumeMount {
            volume: volume.to_string(),
            path: path.to_string(),
            is_read_only: read_only,
            ..Default::default()
        });
    }
    Ok(out)
}

/// The `/path[:size=512m][:mode=1777]` part of a tmpfs mount, in either order.
fn parse_tmpfs_mount(raw: &str, mut rest: &str) -> anyhow::Result<common::VolumeMount> {
    let usage = || {
        anyhow::anyhow!(
            "--mount {raw:?} must be tmpfs:/path, optionally with :size=512m or :mode=1777"
        )
    };
    let mut size_mib = 0;
    let mut mode = String::new();
    while let Some((path, option)) = rest.rsplit_once(':') {
        if let Some(size) = option.strip_prefix("size=") {
            size_mib = parse_mib(size).ok_or_else(usage)?;
        } else if let Some(octal) = option.strip_prefix("mode=") {
            mode = octal.to_string();
        } else {
            // A colon that is part of the path.
            break;
        }
        rest = path;
    }
    if rest.is_empty() {
        return Err(usage());
    }
    Ok(common::VolumeMount {
        path: rest.to_string(),
        is_tmpfs: true,
        size_mib,
        mode,
        ..Default::default()
    })
}

#[derive(Subcommand)]
enum TemplatesCommand {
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
    /// system's disk, another template with steps, a macOS restore image or
    /// Microsoft's Windows installer. Each source takes only the options
    /// that apply to it.
    Build(Box<BuildArgs>),
    /// Remove a template, or one tag of it as `name:tag`. Builds no tag
    /// keeps are dropped once nothing uses them.
    Rm { name: String },
}

/// What `templates build` makes a template from, as `--from KIND:REFERENCE`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BuildSource {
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
}

const SOURCE_KINDS: &str =
    "image:REF, disk:FILE|URL, template:NAME[:TAG], ipsw:PATH|latest or windows:EDITION";

fn parse_build_source(text: &str) -> Result<BuildSource, String> {
    let (kind, reference) = text.split_once(':').unwrap_or(("", text));
    let make = match kind {
        "image" => BuildSource::Image,
        "disk" => BuildSource::Disk,
        "template" => BuildSource::Template,
        "ipsw" => BuildSource::Ipsw,
        "windows" => BuildSource::Windows,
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
struct BuildArgs {
    /// Template to publish the build under, `name` or `name:tag`. Required,
    /// except for an image source: one image defaults to its repository and
    /// tag (`image:python:3.12-slim` is template `python`, tag `3.12-slim`),
    /// and a Kit set to a name derived from its digests.
    name: Option<String>,
    /// What the template is made from: image:REF, disk:FILE|URL,
    /// template:NAME[:TAG], ipsw:PATH|latest or windows:EDITION. Repeat
    /// image: sources to compose a Docker Sandbox Kit set.
    #[arg(long = "from", required = true, value_parser = parse_build_source)]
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
    /// Pull an image source with the registry credential in this secret,
    /// stored with `burrow secret set-registry` for the build's lessee.
    /// Repeatable, one per registry.
    #[arg(long = "registry-secret")]
    registry_secrets: Vec<String>,
    /// The operating system on a disk source. Required with one.
    #[arg(long = "os", value_enum)]
    os: Option<DiskOs>,
    /// How a disk template boots. `kernel`, the default for Linux, boots the
    /// node's kernel on the disk's root partition, the largest ext4
    /// partition, with the image's own init. `firmware` boots UEFI firmware,
    /// which starts the disk's own bootloader and kernel, and needs Cloud
    /// Hypervisor; it is the only boot method for Windows.
    #[arg(long, value_enum)]
    boot: Option<DiskBoot>,
    /// The disk source already runs the agent as a service, so the node
    /// leaves it as it is. Without it the node installs its agent into a
    /// Linux disk's root filesystem and disables the image's cloud-init. A
    /// Windows disk has to run the agent already.
    #[arg(long = "agent-installed")]
    agent_installed: bool,
    /// SHA-256 of the disk source or of the Windows --iso. The node checks
    /// the file against it, and keeps a download for later builds naming it.
    #[arg(long)]
    sha256: Option<String>,
    /// The node holding a disk or --iso file in its imports directory
    /// (`<data-dir>/imports`), which runs the build.
    #[arg(long)]
    node: Option<String>,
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
    /// Give each sandbox of a disk or Windows template a TPM 2.0 of its own,
    /// as Windows 11 expects.
    #[arg(long)]
    tpm: bool,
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
    /// The request these arguments describe. A flag the source does not take
    /// is refused here, naming the source; the rest is checked by the
    /// orchestrator.
    fn request(self) -> anyhow::Result<api::BuildTemplateRequest> {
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
        let is_disk = matches!(source, BuildSource::Disk(_));
        let is_windows = matches!(source, BuildSource::Windows(_));
        let is_image = matches!(source, BuildSource::Image(_));
        for (set, flag) in [
            (self.os.is_some(), "--os"),
            (self.boot.is_some(), "--boot"),
            (self.agent_installed, "--agent-installed"),
        ] {
            if set && !is_disk {
                refuse(flag, "a disk:")?;
            }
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
        if !self.registry_secrets.is_empty() && !is_image {
            refuse("--registry-secret", "an image:")?;
        }
        if self.sha256.is_some() && !is_disk && !is_windows {
            refuse("--sha256", "a disk: or windows:")?;
        }
        let split = |reference: String| match reference.starts_with("https://") {
            true => (reference, String::new()),
            false => (String::new(), reference),
        };
        let mut name = self.name;
        let source = match source {
            BuildSource::Image(_) if sources.len() > 1 => Source::Image(api::ImageSource {
                refs: sources
                    .into_iter()
                    .map(|source| match source {
                        BuildSource::Image(reference) => reference,
                        _ => unreachable!("checked to be images"),
                    })
                    .collect(),
                registry_secrets: self.registry_secrets,
            }),
            BuildSource::Image(reference) => {
                name.get_or_insert_with(|| template_name_for(&reference));
                Source::Image(api::ImageSource {
                    refs: vec![reference],
                    registry_secrets: self.registry_secrets,
                })
            }
            BuildSource::Disk(reference) => {
                let Some(os) = self.os else {
                    anyhow::bail!("a disk: source names the OS on it with --os linux|windows");
                };
                let (url, file) = split(reference);
                Source::Disk(api::DiskSource {
                    file,
                    url,
                    sha256: self.sha256.unwrap_or_default(),
                    guest_os: os.as_str().to_string(),
                    boot: self
                        .boot
                        .map(DiskBoot::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    is_agent_installed: self.agent_installed,
                })
            }
            BuildSource::Template(reference) => {
                Source::Template(api::TemplateSource { name: reference })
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
        if name.is_none() && !is_kit_set {
            anyhow::bail!("name the template: burrow templates build NAME --from ...");
        }
        Ok(api::BuildTemplateRequest {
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
            is_tpm: self.tpm,
            is_systemd: self.systemd,
            is_host_cpu: self.cpu_baseline == CpuBaselineChoice::Host,
            lessee: self.lessee.unwrap_or_default(),
            node_labels: parse_pairs("--node-label", &self.node_labels)?,
            node_id: self.node.unwrap_or_default(),
        })
    }
}

#[derive(Subcommand)]
enum SnapshotCommand {
    /// Save a sandbox's state as a snapshot. The sandbox keeps running.
    Create {
        /// Sandbox to snapshot, by id or name.
        sandbox: String,
        /// Seconds from last use before the snapshot is swept. Omitted falls
        /// back to the sandbox's --snapshot-expiration-secs, and to no expiry
        /// when that is unset too.
        #[arg(long, default_value_t = 0)]
        expiration_secs: u64,
    },
    /// List snapshots, newest first.
    #[command(alias = "list")]
    Ls {
        /// Only snapshots taken of this sandbox.
        sandbox: Option<String>,
        /// Only snapshots of this lessee's sandboxes.
        #[arg(long)]
        lessee: Option<String>,
    },
    /// Delete snapshots, freeing their disk on the node holding them.
    #[command(alias = "delete")]
    Rm {
        #[arg(required = true)]
        ids: Vec<String>,
    },
}

#[derive(Subcommand)]
enum VolumeCommand {
    /// Create a volume on one node, which is then where it lives.
    Create {
        name: String,
        /// Size in MiB.
        #[arg(long, default_value_t = 1024)]
        size_mib: u64,
        /// Labels the node holding it must carry, as key=value. Repeatable.
        /// Only a durable volume, on a node with an object store, ever moves:
        /// with a sandbox that mounts it, or to another node once its own is
        /// written off. Any other volume stays where this places it.
        #[arg(long = "node-label")]
        node_labels: Vec<String>,
        /// The lessee the volume belongs to: it is placed only on a node
        /// leased to this lessee, and only its sandboxes mount it.
        #[arg(long)]
        lessee: Option<String>,
    },
    /// List volumes.
    #[command(alias = "list")]
    Ls {
        /// Only volumes on this node.
        #[arg(long)]
        node: Option<String>,
        /// Emit the list as JSON, labels included.
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Show one volume, including which sandbox holds it writable.
    Inspect { name: String },
    /// Delete volumes and everything stored in them.
    #[command(alias = "delete")]
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Subcommand)]
enum IpCommand {
    /// Take an address from a pool, within this credential's quota.
    Allocate {
        /// The pool to take from; the first that can serve when left out.
        #[arg(long)]
        pool: Option<String>,
        /// An IPv6 subnet rather than an IPv4 address.
        #[arg(long = "v6")]
        is_v6: bool,
        /// Take one that reaches this sandbox's node, and attach it there.
        #[arg(long = "for")]
        sandbox: Option<String>,
    },
    /// Give an address back. It is quarantined before anyone gets it again.
    Release { address: String },
    /// Route an address to a sandbox.
    Attach { address: String, sandbox: String },
    /// Take an address off its sandbox, keeping it allocated.
    Detach { address: String },
    /// List the addresses this credential holds.
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        pool: Option<String>,
        /// Only those attached to this sandbox.
        #[arg(long)]
        sandbox: Option<String>,
        /// Quarantined addresses too (operators only).
        #[arg(long = "quarantined")]
        is_quarantine_included: bool,
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Address pools, operator credentials only.
    #[command(subcommand)]
    Pool(IpPoolCommand),
}

#[derive(Subcommand)]
enum IpPoolCommand {
    /// Define a pool on one node or on the nodes carrying a set of labels.
    Create(IpPoolFlags),
    /// Replace a pool's definition; its allocated addresses must stay in it.
    Update(IpPoolFlags),
    /// List pools with how much of each is allocated.
    #[command(alias = "list")]
    Ls {
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Remove a pool with nothing allocated from it.
    #[command(alias = "delete")]
    Rm { name: String },
}

#[derive(ClapArgs)]
struct IpPoolFlags {
    name: String,
    /// The one node the pool's addresses reach.
    #[arg(long)]
    node: Option<String>,
    /// Labels every node the pool covers carries, as key=value. Repeatable.
    #[arg(long = "node-label")]
    node_labels: Vec<String>,
    /// IPv4 addresses, as first-last. Repeatable.
    #[arg(long = "range")]
    ranges: Vec<String>,
    /// Single IPv4 addresses. Repeatable.
    #[arg(long = "address")]
    addresses: Vec<String>,
    /// The uplink gateway these addresses route through.
    #[arg(long)]
    gateway: Option<String>,
    /// The prefix of the gateway's network, e.g. 24.
    #[arg(long, default_value_t = 0)]
    prefix: u32,
    /// Resolvers to hand out with the addresses. Repeatable.
    #[arg(long = "nameserver")]
    nameservers: Vec<String>,
    /// An IPv6 prefix to carve per-sandbox subnets from, e.g. 2001:db8::/48.
    #[arg(long)]
    prefix6: Option<String>,
    /// The size of each sandbox's IPv6 share, e.g. 64 or 128.
    #[arg(long, default_value_t = 64)]
    per_sandbox: u32,
    /// The upstream looks addresses up on the uplink (ARP, NDP), so the node
    /// answers for them there.
    #[arg(long = "on-link")]
    is_on_link: bool,
    /// Allow outbound TCP 25 from these addresses.
    #[arg(long = "allow-smtp")]
    is_smtp_allowed: bool,
    /// Resume a suspended holder on its first admitted packet.
    #[arg(long = "wake-on-traffic")]
    is_wake_on_traffic: bool,
    /// Seconds a released address waits; the orchestrator's default when 0.
    #[arg(long, default_value_t = 0)]
    quarantine_secs: i64,
}

impl IpPoolFlags {
    fn pool(self) -> anyhow::Result<common::IpPool> {
        Ok(common::IpPool {
            name: self.name,
            node_id: self.node.unwrap_or_default(),
            node_labels: parse_pairs("--node-label", &self.node_labels)?,
            ranges: self.ranges,
            addresses: self.addresses,
            gateway: self.gateway.unwrap_or_default(),
            prefix_len: self.prefix,
            nameservers: self.nameservers,
            prefix6: self.prefix6.clone().unwrap_or_default(),
            per_sandbox: if self.prefix6.is_some() {
                self.per_sandbox
            } else {
                0
            },
            is_on_link: self.is_on_link,
            is_smtp_allowed: self.is_smtp_allowed,
            is_wake_on_traffic: self.is_wake_on_traffic,
            quarantine_secs: self.quarantine_secs,
            ..Default::default()
        })
    }
}

/// One address as `ip ls` prints it.
fn ip_line(ip: &common::PublicIp) -> String {
    let address = match ip.family {
        6 => format!("{}/{}", ip.address, ip.prefix_len),
        _ => ip.address.clone(),
    };
    let state = if ip.state() == common::PublicIpState::Quarantined {
        "quarantined"
    } else if ip.sandbox_id.is_empty() {
        "detached"
    } else {
        "attached"
    };
    format!(
        "{:<40} {:<14} {:<12} {:<20} {}",
        truncate(&address, 40),
        truncate(&ip.pool, 14),
        state,
        if ip.sandbox_id.is_empty() {
            "-"
        } else {
            &ip.sandbox_id
        },
        if ip.node_id.is_empty() {
            "-"
        } else {
            &ip.node_id
        },
    )
}

fn ip_json(ip: &common::PublicIp) -> serde_json::Value {
    serde_json::json!({
        "address": ip.address,
        "family": ip.family,
        "prefix_len": ip.prefix_len,
        "pool": ip.pool,
        "sandbox": ip.sandbox_id,
        "node": ip.node_id,
        "quarantined_until_unix_ms": ip.quarantined_until_unix_ms,
    })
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

/// The command line is parsed before the runtime exists, so `--help` and a
/// mistyped flag start none, and the runtime has one thread: a command waits
/// on a call or two, and a worker per core cost more to start than anything
/// here does.
fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(args))
}

async fn run(args: Args) -> anyhow::Result<()> {
    let api_key = load_api_key(args.api_key.as_deref(), args.api_key_file.as_deref())?;
    let _ = INSECURE.set(args.is_insecure);
    let _ = RELAYED.set(args.route == "orchestrator");
    let begun = std::time::Instant::now();
    let channel = connect(&args.orchestrator, args.is_insecure).await?;
    let connected = std::time::Instant::now();
    let is_timed = args.is_timed;
    let mut client = BurrowClient::with_interceptor(channel, BearerAuth(api_key))
        .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
        .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES);

    match args.command {
        Command::Health => cmd::cluster::health(client).await?,
        Command::Nodes(command) => cmd::nodes::run(client, command).await?,
        Command::Status(args) => cmd::cluster::status(client, args).await?,
        Command::Upgrade(command) => cmd::cluster::upgrade(client, command).await?,
        Command::Leases(command) => cmd::leases::leases(&mut client, command).await?,
        Command::Create(args) => cmd::sandbox::create(client, args).await?,
        Command::Ps(args) => cmd::sandbox::ps(client, args).await?,
        Command::Top(args) => cmd::exec::top(client, args).await?,
        Command::Inspect(args) => cmd::sandbox::inspect(client, args).await?,
        Command::Stats(args) => cmd::stats::stats(client, args).await?,
        Command::Commit {
            sandbox,
            expiration_secs,
        } => create_snapshot(&mut client, sandbox, expiration_secs).await?,
        Command::Fork(args) => cmd::sandbox::fork(client, args).await?,
        Command::Move(args) => cmd::sandbox::move_sandbox(client, args).await?,
        Command::Exec(args) => cmd::exec::exec(client, args).await?,
        Command::Connect(args) => cmd::exec::connect_sandbox(client, args).await?,
        Command::Logs(args) => cmd::exec::logs(client, args).await?,
        Command::Prune(args) => cmd::exec::prune(client, args).await?,
        Command::Kill(args) => cmd::exec::kill(client, args).await?,
        Command::Passwd(args) => cmd::users::passwd(client, args).await?,
        Command::User(command) => cmd::users::user(client, command).await?,
        Command::Group(command) => cmd::users::group(client, command).await?,
        Command::Run(args) => cmd::exec::run(client, args).await?,
        Command::Copy(args) => cmd::files::cp(client, args).await?,
        Command::Stop(args) => cmd::lifecycle::stop(client, args).await?,
        Command::Start(args) => cmd::lifecycle::start(client, args).await?,
        Command::Shutdown(args) => cmd::lifecycle::shutdown(client, args).await?,
        Command::Boot(args) => cmd::lifecycle::boot(client, args).await?,
        Command::Recreate(args) => cmd::lifecycle::recreate(client, args).await?,
        Command::Secret(command) => cmd::secrets::run(client, command).await?,
        Command::Sessions(args) => cmd::sandbox::sessions(client, args).await?,
        Command::Display(args) => cmd::display::display(client, args).await?,
        Command::Screenshot(args) => cmd::display::screenshot(client, args).await?,
        Command::Settle(args) => cmd::display::settle(client, args).await?,
        Command::Input(args) => cmd::display::input(client, args).await?,
        Command::Record(command) => cmd::display::record(client, command).await?,
        Command::Token(command) => cmd::access::token(client, command).await?,
        Command::Remove(args) => cmd::lifecycle::remove(client, args).await?,
        Command::Config(command) => cmd::config::run(client, command).await?,
        Command::Expose(args) => cmd::ports::expose(client, args).await?,
        Command::Port(args) => cmd::ports::port(client, args).await?,
        Command::Unexpose(args) => cmd::ports::unexpose(client, args).await?,
        Command::Share(args) => cmd::ports::share(client, args).await?,
        Command::Unshare(args) => cmd::ports::unshare(client, args).await?,
        Command::Templates(TemplatesCommand::Ls { warm: false }) => {
            list_templates(&mut client).await?
        }
        Command::Templates(TemplatesCommand::Ls { warm: true }) => {
            list_warm_shapes(&mut client).await?
        }
        Command::Templates(TemplatesCommand::Show { name }) => {
            show_template(&mut client, name).await?
        }
        Command::Templates(TemplatesCommand::Build(args)) => {
            build_template(&mut client, args.request()?).await?
        }
        Command::Templates(TemplatesCommand::Rm { name }) => {
            client
                .delete_template(api::DeleteTemplateRequest { name: name.clone() })
                .await?;
            println!("removed {name}");
        }
        Command::Volume(VolumeCommand::Create {
            name,
            size_mib,
            node_labels,
            lessee,
        }) => {
            let volume = client
                .create_volume(api::CreateVolumeRequest {
                    name,
                    size_mib,
                    node_labels: parse_pairs("--node-label", &node_labels)?,
                    labels: Default::default(),
                    lessee: lessee.unwrap_or_default(),
                })
                .await?
                .into_inner();
            println!(
                "{} ({}MiB) on {}",
                volume.name, volume.size_mib, volume.node_id
            );
        }
        Command::Volume(VolumeCommand::Ls {
            node,
            is_json_requested: json,
        }) => {
            let resp = client
                .list_volumes(api::ListVolumesRequest {
                    node_id: node.unwrap_or_default(),
                })
                .await?
                .into_inner();
            if json {
                println!("{}", volumes_json(&resp.volumes));
            } else if resp.volumes.is_empty() {
                println!("no volumes");
            } else {
                println!(
                    "{:<24} {:<22} {:>8}  {:<21} ATTACHED TO",
                    "VOLUME", "NODE", "SIZE", "CREATED"
                );
                for volume in resp.volumes {
                    println!(
                        "{:<24} {:<22} {:>7}M  {:<21} {}",
                        truncate(&volume.name, 24),
                        truncate(&display_volume_node(&volume), 22),
                        volume.size_mib,
                        rfc3339_from_unix_ms(volume.created_at_unix_ms),
                        if volume.attached_to.is_empty() {
                            "-"
                        } else {
                            &volume.attached_to
                        },
                    );
                }
            }
        }
        Command::Ip(command) => run_ip(&mut client, command).await?,
        Command::Volume(VolumeCommand::Inspect { name }) => {
            let volume = client
                .get_volume(api::VolumeRef { name })
                .await?
                .into_inner();
            println!("name        {}", volume.name);
            println!("node        {}", display_volume_node(&volume));
            println!("size        {}MiB", volume.size_mib);
            println!(
                "stored      {}",
                match volume.uploaded_at_unix_ms {
                    0 => "no".to_string(),
                    at => rfc3339_from_unix_ms(at),
                }
            );
            println!(
                "created     {}",
                rfc3339_from_unix_ms(volume.created_at_unix_ms)
            );
            println!(
                "attached to {}",
                if volume.attached_to.is_empty() {
                    "nothing"
                } else {
                    &volume.attached_to
                }
            );
        }
        Command::Volume(VolumeCommand::Rm { names }) => {
            let mut failed = false;
            for name in names {
                match client
                    .delete_volume(api::VolumeRef { name: name.clone() })
                    .await
                {
                    Ok(_) => println!("deleted {name}"),
                    Err(err) => {
                        eprintln!("{name}: {}", err.message());
                        failed = true;
                    }
                }
            }
            if failed {
                std::process::exit(1);
            }
        }
        Command::Snapshot(SnapshotCommand::Create {
            sandbox,
            expiration_secs,
        }) => create_snapshot(&mut client, sandbox, expiration_secs).await?,
        Command::Snapshot(SnapshotCommand::Ls { sandbox, lessee }) => {
            let resp = client
                .list_snapshots(api::ListSnapshotsRequest {
                    sandbox_id: sandbox.unwrap_or_default(),
                    lessee: lessee.unwrap_or_default(),
                })
                .await?
                .into_inner();
            if resp.snapshots.is_empty() {
                println!("no snapshots");
            } else {
                println!(
                    "{:<38} {:<24} {:<16} {:>8}  {:<21} {:<21} {:<16} EXPIRES",
                    "SNAPSHOT", "SANDBOX", "TEMPLATE", "SIZE", "CREATED", "WHERE", "LESSEE"
                );
                for snapshot in resp.snapshots {
                    let location = match (snapshot.node_id.is_empty(), snapshot.is_durable) {
                        (false, true) => format!("{} +store", snapshot.node_id),
                        (false, false) => snapshot.node_id.clone(),
                        (true, _) => "object store".to_string(),
                    };
                    println!(
                        "{:<38} {:<24} {:<16} {:>7}M  {:<21} {:<21} {:<16} {}",
                        snapshot.id,
                        truncate(&snapshot.sandbox_id, 24),
                        truncate(&snapshot.template, 16),
                        snapshot.size_bytes / (1024 * 1024),
                        rfc3339_from_unix_ms(snapshot.created_at_unix_ms),
                        truncate(&location, 21),
                        match snapshot.lessee.as_str() {
                            "" => "-".to_string(),
                            lessee => truncate(&sanitize(lessee), 16),
                        },
                        match snapshot.expires_at_unix_ms {
                            0 => "never".to_string(),
                            at => rfc3339_from_unix_ms(at),
                        },
                    );
                }
            }
        }
        Command::Snapshot(SnapshotCommand::Rm { ids }) => {
            let mut failed = false;
            for id in ids {
                match client
                    .delete_snapshot(api::SnapshotRef { id: id.clone() })
                    .await
                {
                    Ok(_) => println!("deleted {id}"),
                    Err(err) => {
                        eprintln!("{id}: {}", err.message());
                        failed = true;
                    }
                }
            }
            if failed {
                std::process::exit(1);
            }
        }
        Command::Events {
            sandbox,
            after,
            follow,
            limit,
        } => {
            println!(
                "{:>6} {:<24} {:<24} {:<17} {:<10} DETAIL",
                "SEQ", "AT", "SANDBOX", "EVENT", "STATE"
            );
            // The log is resumable by position, so a follow whose connection
            // drops, as it does when the replica serving it goes away,
            // reconnects and carries on from the last event it printed.
            let mut last = after;
            loop {
                let opened = client
                    .tail_events(api::TailEventsRequest {
                        after_seq: last,
                        sandbox_id: sandbox.clone().unwrap_or_default(),
                        is_follow: follow,
                        limit,
                    })
                    .await;
                let mut stream = match opened {
                    Ok(stream) => stream.into_inner(),
                    Err(status) if follow && is_transient(&status) => {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        continue;
                    }
                    Err(status) => return Err(status.into()),
                };
                let ended = loop {
                    match stream.next().await {
                        Some(Ok(event)) => {
                            last = event.seq;
                            let state = common::SandboxState::try_from(event.state)
                                .map(|s| {
                                    s.as_str_name()
                                        .trim_start_matches("SANDBOX_STATE_")
                                        .to_lowercase()
                                })
                                .unwrap_or_default();
                            println!(
                                "{:>6} {:<24} {:<24} {:<17} {:<10} {}",
                                event.seq,
                                rfc3339_from_unix_ms(event.at_unix_ms),
                                truncate(&sanitize(&event.sandbox_id), 24),
                                common::EventKind::try_from(event.kind)
                                    .unwrap_or_default()
                                    .label(),
                                state,
                                sanitize(&event.detail),
                            );
                        }
                        Some(Err(status)) => break Some(status),
                        None => break None,
                    }
                };
                match ended {
                    Some(status) if follow && is_transient(&status) => {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                    Some(status) => return Err(status.into()),
                    None => break,
                }
            }
        }
        Command::Usage {
            from,
            to,
            sandbox,
            tags,
            lessee,
            group_by,
            format,
            is_closed_only,
            after,
            limit,
        } => {
            let bound = |value: Option<String>, flag: &str| -> anyhow::Result<i64> {
                match value {
                    None => Ok(0),
                    Some(text) => unix_ms_from_utc(&text).ok_or_else(|| {
                        anyhow::anyhow!(
                            "--{flag} {text:?} is not a UTC date like 2026-10-01 or 2026-10-01T12:00:00Z"
                        )
                    }),
                }
            };
            let tags = tags
                .iter()
                .map(|tag| {
                    tag.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .ok_or_else(|| anyhow::anyhow!("--tag {tag:?} is not KEY=VALUE"))
                })
                .collect::<anyhow::Result<_>>()?;
            let (group, group_by_tag) = match group_by.as_deref() {
                None => (api::UsageGroup::Unspecified, String::new()),
                Some("sandbox") => (api::UsageGroup::Sandbox, String::new()),
                Some("template") => (api::UsageGroup::Template, String::new()),
                Some("node") => (api::UsageGroup::Node, String::new()),
                Some("state") => (api::UsageGroup::State, String::new()),
                Some("lessee") => (api::UsageGroup::Lessee, String::new()),
                Some(other) => match other.strip_prefix("tag:") {
                    Some(key) => (api::UsageGroup::Tag, key.to_string()),
                    None => anyhow::bail!(
                        "--group-by {other:?} is not sandbox, template, node, state, lessee or \
                         tag:<key>"
                    ),
                },
            };
            let resp = client
                .query_usage(api::QueryUsageRequest {
                    from_unix_ms: bound(from, "from")?,
                    to_unix_ms: bound(to, "to")?,
                    sandbox_id: sandbox.unwrap_or_default(),
                    tags,
                    group_by: group as i32,
                    group_by_tag,
                    after_id: after,
                    limit,
                    is_open_included: !is_closed_only,
                    lessee: lessee.unwrap_or_default(),
                })
                .await?
                .into_inner();
            match (format, group_by.is_some()) {
                (UsageFormat::Json, true) => {
                    let sums: Vec<_> = resp.sums.iter().map(usage_sum_json).collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({ "sums": sums }))
                            .expect("a value renders")
                    );
                }
                (UsageFormat::Json, false) => {
                    let intervals: Vec<_> =
                        resp.intervals.iter().map(usage_interval_json).collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "intervals": intervals,
                            "next_after": resp.next_after_id,
                        }))
                        .expect("a value renders")
                    );
                }
                (UsageFormat::Table, true) => {
                    println!(
                        "{:<24} {:<10} {:>5} {:>12} {:>9} {:>9} {:>10} {:>10} {:>10}",
                        "GROUP", "STATE", "ROWS", "DURATION", "VCPU-H", "GIB-H", "CPU", "RX", "TX"
                    );
                    for sum in &resp.sums {
                        println!(
                            "{:<24} {:<10} {:>5} {:>12} {:>9.3} {:>9.3} {:>10} {:>10} {:>10}",
                            truncate(&sanitize(&sum.group), 24),
                            usage_state(sum.state),
                            sum.intervals,
                            duration_ms(sum.duration_ms),
                            sum.vcpu_ms as f64 / 3_600_000.0,
                            sum.mem_mib_ms as f64 / 1024.0 / 3_600_000.0,
                            cpu_secs(sum.cpu_usage_usec),
                            bytes(sum.rx_bytes),
                            bytes(sum.tx_bytes),
                        );
                    }
                }
                (UsageFormat::Table, false) => {
                    println!(
                        "{:>6} {:<24} {:<10} {:>4} {:>6} {:<20} {:>12} {:>10} {:>10} {:>10} CLOSED",
                        "ID",
                        "SANDBOX",
                        "STATE",
                        "VCPU",
                        "MEM",
                        "STARTED",
                        "DURATION",
                        "CPU",
                        "RX",
                        "TX"
                    );
                    for interval in &resp.intervals {
                        println!(
                            "{:>6} {:<24} {:<10} {:>4} {:>6} {:<20} {:>12} {:>10} {:>10} {:>10} {}",
                            if interval.is_open {
                                "open".to_string()
                            } else {
                                interval.id.to_string()
                            },
                            truncate(&sanitize(&interval.sandbox_id), 24),
                            usage_state(interval.state),
                            interval.vcpus,
                            interval.mem_mib,
                            rfc3339_from_unix_ms(interval.started_at_unix_ms),
                            duration_ms(
                                (interval.ended_at_unix_ms - interval.started_at_unix_ms).max(0)
                                    as u64
                            ),
                            cpu_secs(interval.cpu_usage_usec),
                            bytes(interval.rx_bytes),
                            bytes(interval.tx_bytes),
                            sanitize(&interval.closed_by),
                        );
                    }
                    if resp.next_after_id != 0 {
                        eprintln!("more intervals follow: --after {}", resp.next_after_id);
                    }
                }
            }
        }
        Command::Audit {
            sandbox,
            is_denied_only: denied,
            since,
            limit,
        } => {
            let mut stream = client
                .query_audit(api::AuditQuery {
                    sandbox_id: sandbox.unwrap_or_default(),
                    is_denied_only: denied,
                    since_unix_ms: match since {
                        None => 0,
                        Some(text) => unix_ms_from_utc(&text).ok_or_else(|| {
                            anyhow::anyhow!(
                                "--since {text:?} is not a UTC date like 2026-10-01 or 2026-10-01T12:00:00Z"
                            )
                        })?,
                    },
                    limit,
                })
                .await?
                .into_inner();
            println!(
                "{:<21} {:<24} {:<7} {:<28} REASON",
                "AT", "SANDBOX", "ALLOWED", "HOST",
            );
            while let Some(event) = stream.next().await {
                let event = event?;
                println!(
                    "{:<21} {:<24} {:<7} {:<28} {}",
                    rfc3339_from_unix_ms(event.at_unix_ms),
                    truncate(&sanitize(&event.sandbox_id), 24),
                    if event.is_allowed { "yes" } else { "no" },
                    truncate(
                        &sanitize(if event.host.is_empty() {
                            &event.destination
                        } else {
                            &event.host
                        }),
                        28
                    ),
                    sanitize(&event.reason),
                );
            }
        }
        Command::Dir(args) => cmd::files::dir(client, args).await?,
    }
    if is_timed {
        let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
        eprintln!(
            "connect {:.2} ms, command {:.2} ms",
            ms(connected - begun),
            ms(connected.elapsed())
        );
    }
    Ok(())
}

async fn run_ip(client: &mut Client, command: IpCommand) -> anyhow::Result<()> {
    const HEADER: &str = "ADDRESS                                  POOL           STATE        SANDBOX              NODE";
    match command {
        IpCommand::Allocate {
            pool,
            is_v6,
            sandbox,
        } => {
            let ip = client
                .allocate_ip(api::AllocateIpRequest {
                    pool: pool.unwrap_or_default(),
                    family: if is_v6 { 6 } else { 4 },
                    sandbox_id: sandbox.unwrap_or_default(),
                })
                .await?
                .into_inner();
            match ip.sandbox_id.is_empty() {
                true => println!("{}", ip.address),
                false => println!("{} attached to {}", ip.address, ip.sandbox_id),
            }
        }
        IpCommand::Release { address } => {
            client
                .release_ip(api::IpRef {
                    address: address.clone(),
                })
                .await?;
            println!("released {address}; quarantined before it is handed out again");
        }
        IpCommand::Attach { address, sandbox } => {
            let ip = client
                .attach_ip(api::AttachIpRequest {
                    address,
                    sandbox_id: sandbox,
                })
                .await?
                .into_inner();
            println!(
                "{} attached to {} on {}",
                ip.address, ip.sandbox_id, ip.node_id
            );
        }
        IpCommand::Detach { address } => {
            let ip = client.detach_ip(api::IpRef { address }).await?.into_inner();
            println!("{} detached", ip.address);
        }
        IpCommand::Ls {
            pool,
            sandbox,
            is_quarantine_included,
            is_json_requested,
        } => {
            let ips = client
                .list_ips(api::ListIpsRequest {
                    pool: pool.unwrap_or_default(),
                    sandbox_id: sandbox.unwrap_or_default(),
                    is_quarantine_included,
                })
                .await?
                .into_inner()
                .ips;
            if is_json_requested {
                let items: Vec<_> = ips.iter().map(ip_json).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).expect("a value renders")
                );
            } else if ips.is_empty() {
                println!("no public ips");
            } else {
                println!("{HEADER}");
                for ip in &ips {
                    println!("{}", ip_line(ip));
                }
            }
        }
        IpCommand::Pool(IpPoolCommand::Create(flags)) => {
            let pool = client.create_ip_pool(flags.pool()?).await?.into_inner();
            println!("{} ({} addresses)", pool.name, pool.total);
        }
        IpCommand::Pool(IpPoolCommand::Update(flags)) => {
            let pool = client.update_ip_pool(flags.pool()?).await?.into_inner();
            println!("{} ({} addresses)", pool.name, pool.total);
        }
        IpCommand::Pool(IpPoolCommand::Rm { name }) => {
            client
                .delete_ip_pool(api::IpPoolRef { name: name.clone() })
                .await?;
            println!("removed {name}");
        }
        IpCommand::Pool(IpPoolCommand::Ls { is_json_requested }) => {
            let pools = client
                .list_ip_pools(api::ListIpPoolsRequest {})
                .await?
                .into_inner()
                .pools;
            if is_json_requested {
                let items: Vec<_> = pools
                    .iter()
                    .map(|pool| {
                        serde_json::json!({
                            "name": pool.name,
                            "node": pool.node_id,
                            "node_labels": pairs_json(&pool.node_labels),
                            "total": pool.total,
                            "allocated": pool.allocated,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).expect("a value renders")
                );
            } else if pools.is_empty() {
                println!("no ip pools");
            } else {
                println!(
                    "{:<16} {:<24} {:>9}  ADDRESSES",
                    "POOL", "SCOPE", "ALLOCATED"
                );
                for pool in &pools {
                    let scope = match pool.node_id.is_empty() {
                        false => pool.node_id.clone(),
                        true => {
                            let mut labels: Vec<String> = pool
                                .node_labels
                                .iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect();
                            labels.sort();
                            labels.join(",")
                        }
                    };
                    let addresses = match pool.prefix6.is_empty() {
                        false => format!("{} per /{}", pool.prefix6, pool.per_sandbox),
                        true => pool
                            .ranges
                            .iter()
                            .chain(&pool.addresses)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(","),
                    };
                    println!(
                        "{:<16} {:<24} {:>4}/{:<4}  {}",
                        truncate(&pool.name, 16),
                        truncate(&scope, 24),
                        pool.allocated,
                        pool.total,
                        addresses
                    );
                }
            }
        }
    }
    Ok(())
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
            println!("    failed: {}", build.error);
        }
        for shape in &build.warm_shapes {
            let resources = shape.resources.clone().unwrap_or_default();
            let what = match shape.state() {
                common::WarmState::Ready => "warm",
                state => warm_state_name(state),
            };
            let error = match shape.error.is_empty() {
                true => String::new(),
                false => format!(": {}", shape.error),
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
            println!("    {}", shape.error);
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

async fn build_template(
    client: &mut Client,
    request: api::BuildTemplateRequest,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let mut stream = client.build_template(request).await?.into_inner();
    while let Some(log) = stream.message().await? {
        match log.event {
            Some(api::build_log::Event::Step(step)) => println!("==> {step}"),
            Some(api::build_log::Event::Stdout(bytes))
            | Some(api::build_log::Event::Stderr(bytes)) => {
                print!("{}", String::from_utf8_lossy(&bytes));
            }
            Some(api::build_log::Event::Layer(layer)) => println!("==> kept {}", layer.digest),
            Some(api::build_log::Event::Done(done)) => println!(
                "built template {} ({}MiB) in {}s\n{}",
                done.template,
                done.size_bytes / (1024 * 1024),
                started.elapsed().as_secs(),
                done.digest
            ),
            None => {}
        }
    }
    Ok(())
}

async fn create_snapshot(
    client: &mut Client,
    sandbox: String,
    expiration_secs: u64,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let snapshot = client
        .create_snapshot(api::CreateSnapshotRequest {
            sandbox_id: sandbox,
            expiration_secs,
        })
        .await?
        .into_inner();
    println!(
        "{} ({}M) in {}ms",
        snapshot.id,
        snapshot.size_bytes / (1024 * 1024),
        started.elapsed().as_millis()
    );
    Ok(())
}

/// Where a volume is, in the terms `ps -a` uses: `+store` once it is in the
/// object store, and the store alone for one no node holds, which the next
/// sandbox to mount it places.
fn display_volume_node(volume: &common::Volume) -> String {
    match (volume.node_id.is_empty(), volume.is_durable) {
        (false, true) => format!("{} +store", volume.node_id),
        (false, false) => volume.node_id.clone(),
        (true, _) => "object store".to_string(),
    }
}

fn volumes_json(volumes: &[common::Volume]) -> String {
    let items: Vec<_> = volumes
        .iter()
        .map(|volume| {
            serde_json::json!({
                "name": volume.name,
                "node": volume.node_id,
                "size_mib": volume.size_mib,
                "created_at": rfc3339_from_unix_ms(volume.created_at_unix_ms),
                "attached_to": volume.attached_to,
                "labels": pairs_json(&volume.labels),
                "lessee": volume.lessee,
                "durable": volume.is_durable,
                "uploaded_at": match volume.uploaded_at_unix_ms {
                    0 => serde_json::Value::Null,
                    at => rfc3339_from_unix_ms(at).into(),
                },
            })
        })
        .collect();
    serde_json::to_string_pretty(&items).expect("a value renders")
}

/// Whether a failed call is worth repeating: the server went away or the
/// connection did, rather than the request being refused.
fn is_transient(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::Internal
    ) && (status.code() == tonic::Code::Unavailable
        || status.message().contains("transport")
        || status.message().contains("broken pipe")
        || status.message().contains("h2 protocol"))
}

fn usage_interval_json(interval: &api::UsageInterval) -> serde_json::Value {
    serde_json::json!({
        "id": interval.id,
        "sandbox_id": interval.sandbox_id,
        "node_id": interval.node_id,
        "template": interval.template,
        "tags": interval.tags,
        "state": usage_state(interval.state),
        "vcpus": interval.vcpus,
        "mem_mib": interval.mem_mib,
        "started_at_unix_ms": interval.started_at_unix_ms.max(0),
        "ended_at_unix_ms": interval.ended_at_unix_ms.max(0),
        "cpu_usage_usec": interval.cpu_usage_usec,
        "rx_bytes": interval.rx_bytes,
        "tx_bytes": interval.tx_bytes,
        "closed_by": interval.closed_by,
        "is_open": interval.is_open,
        "lessee": interval.lessee,
    })
}

fn usage_sum_json(sum: &api::UsageSum) -> serde_json::Value {
    serde_json::json!({
        "group": sum.group,
        "state": usage_state(sum.state),
        "intervals": sum.intervals,
        "duration_ms": sum.duration_ms,
        "vcpu_ms": sum.vcpu_ms,
        "mem_mib_ms": sum.mem_mib_ms,
        "cpu_usage_usec": sum.cpu_usage_usec,
        "rx_bytes": sum.rx_bytes,
        "tx_bytes": sum.tx_bytes,
    })
}

fn cpu_secs(usec: u64) -> String {
    format!("{:.1}s", usec as f64 / 1e6)
}

fn usage_state(state: i32) -> &'static str {
    api::UsageState::try_from(state).unwrap_or_default().label()
}

#[cfg(test)]
mod tests {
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
    fn a_mount_is_read_write_unless_it_says_otherwise() {
        let parsed = super::parse_mounts(&[
            "cache:/data".into(),
            "shared:/ro:ro".into(),
            "other:/rw:read-write".into(),
        ])
        .unwrap();
        assert_eq!(parsed[0].volume, "cache");
        assert_eq!(parsed[0].path, "/data");
        assert!(!parsed[0].is_read_only, "read-write is the default");
        assert!(parsed[1].is_read_only);
        assert_eq!(parsed[1].path, "/ro");
        assert!(!parsed[2].is_read_only);

        // A colon that is part of the path is not a mode.
        let odd = super::parse_mounts(&["v:/data/a:b".into()]).unwrap();
        assert_eq!(odd[0].path, "/data/a:b");
        assert!(!odd[0].is_read_only);

        for bad in ["cache", "", ":/data", "cache:"] {
            assert!(
                super::parse_mounts(&[bad.into()]).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn a_tmpfs_mount_takes_a_size_and_a_mode() {
        let parsed = super::parse_mounts(&[
            "tmpfs:/scratch".into(),
            "tmpfs:/big:size=2g".into(),
            "tmpfs:/shared:mode=1777:size=512m".into(),
            "tmpfs:/odd:x:size=64".into(),
        ])
        .unwrap();
        assert!(parsed.iter().all(|m| m.is_tmpfs && m.volume.is_empty()));
        assert_eq!(parsed[0].path, "/scratch");
        assert_eq!(parsed[0].size_mib, 0);
        assert_eq!(parsed[1].size_mib, 2048);
        assert_eq!(parsed[2].path, "/shared");
        assert_eq!(parsed[2].size_mib, 512);
        assert_eq!(parsed[2].mode, "1777");
        assert_eq!(parsed[3].path, "/odd:x");
        assert_eq!(parsed[3].size_mib, 64);

        for bad in [
            "tmpfs:",
            "tmpfs:/x:size=",
            "tmpfs:/x:size=0",
            "tmpfs:/x:size=lots",
        ] {
            assert!(
                super::parse_mounts(&[bad.into()]).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    use super::*;

    use clap::CommandFactory;

    #[test]
    fn every_flag_is_named_once() {
        Args::command().debug_assert();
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

    pub fn parse(args: &[&str]) -> Args {
        Args::try_parse_from(args).unwrap()
    }

    /// The request `templates build ARGS...` sends, or why it is refused.
    fn build(args: &[&str]) -> anyhow::Result<api::BuildTemplateRequest> {
        let argv = ["burrow", "templates", "build"].iter().chain(args);
        let Command::Templates(TemplatesCommand::Build(build)) = Args::try_parse_from(argv)
            .map_err(anyhow::Error::from)?
            .command
        else {
            panic!("not a build");
        };
        build.request()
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
    /// A rename nobody can find is a rename that breaks scripts silently.
    #[test]
    fn every_alias_is_listed_in_help() {
        let help = Args::command().render_long_help().to_string();
        for alias in ["list", "ls", "resume", "ports", "pause", "rm", "cp"] {
            assert!(help.contains(alias), "{alias} is missing from --help");
        }
    }
}
