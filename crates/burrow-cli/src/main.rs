use burrow_proto::api::v1::burrow_client::BurrowClient;
use clap::{Parser, Subcommand};

use crate::client::{BearerAuth, INSECURE, RELAYED, connect, load_api_key};
use crate::cmd::access::TokenCommand;
use crate::cmd::cluster::UpgradeCommand;
use crate::cmd::config::ConfigCommand;
use crate::cmd::display::RecordCommand;
use crate::cmd::ips::IpCommand;
use crate::cmd::leases::LeasesCommand;
use crate::cmd::nodes::NodesCommand;
use crate::cmd::secrets::SecretCommand;
use crate::cmd::snapshots::SnapshotCommand;
use crate::cmd::templates::TemplatesCommand;
use crate::cmd::users::{GroupCommand, UserCommand};
use crate::cmd::volumes::VolumeCommand;

mod client;
mod cmd;
mod display;
mod exit;
mod format;
mod migrate;
mod parse;
mod safe;
mod term;
mod timing;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    name = "burrow",
    about = "Cav Silo sandbox CLI",
    after_help = "A sandbox is named by its id, a short id (sbx_ and at least 8 hex digits) or \
                  its name; a snapshot by its id or a short id (snap_ and at least 8 hex \
                  digits); a template by name, name:tag, name@sha256:<hex> or sha256:<hex>, \
                  where the hex may be shortened to at least 12 digits. A short form that \
                  more than one object starts with is refused with the candidates."
)]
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
    /// Print what a sandbox's guest wrote, command output, consoles, logs
    /// and names it reported, exactly as written. Without it, such output
    /// shown on a terminal has its escape sequences and control characters
    /// removed; output to a pipe or a file, and an interactive session, are
    /// always exact.
    #[arg(long = "raw", global = true, env = "BURROW_RAW")]
    is_raw: bool,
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
    /// Save sandboxes' memory and disks and end their VMs. `resume` carries
    /// on from the saved instant. A macOS sandbox's saved memory restores
    /// only on the Mac that wrote it.
    Suspend(cmd::lifecycle::SuspendArgs),
    /// Restore a suspended sandbox's memory, so its processes carry on.
    Resume(cmd::lifecycle::ResumeArgs),
    /// Shut sandboxes' VMs down, keeping their disks and volumes. Unlike
    /// `suspend`, nothing in memory survives: `start` boots the image's init
    /// again on the same writable disk, and a kit's startup hooks run again.
    Stop(cmd::lifecycle::StopArgs),
    /// Cold-boot a stopped sandbox on its kept disks, and on the kernel an
    /// earlier `start --kernel` chose, else its template's current one.
    Start(cmd::lifecycle::StartArgs),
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
    /// Delete sandboxes in any state, with their disks, saved memory and
    /// stored state.
    #[command(visible_alias = "rm")]
    Delete(cmd::lifecycle::DeleteArgs),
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
    Events(cmd::events::EventsArgs),
    /// Show what sandboxes consumed, from the usage ledger, including
    /// sandboxes that no longer exist.
    Usage(cmd::usage::UsageArgs),
    /// Show recorded egress attempts and DNS lookups.
    Audit(cmd::events::AuditArgs),
}

/// The command line is parsed before the runtime exists, so `--help` and a
/// mistyped flag start none, and the runtime has one thread: a command waits
/// on a call or two, and a worker per core cost more to start than anything
/// here does. An error can carry what a guest wrote, so it is shown as guest
/// output is ([`safe`]).
fn main() -> std::process::ExitCode {
    let args = Args::parse();
    let ran = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| runtime.block_on(run(args)));
    match ran {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {}", safe::err(&format!("{err:?}")));
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> anyhow::Result<()> {
    let api_key = load_api_key(args.api_key.as_deref(), args.api_key_file.as_deref())?;
    let _ = INSECURE.set(args.is_insecure);
    let _ = RELAYED.set(args.route == "orchestrator");
    let _ = safe::RAW.set(args.is_raw);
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
        Command::Suspend(args) => cmd::lifecycle::suspend(client, args).await?,
        Command::Resume(args) => cmd::lifecycle::resume(client, args).await?,
        Command::Stop(args) => cmd::lifecycle::stop(client, args).await?,
        Command::Start(args) => cmd::lifecycle::start(client, args).await?,
        Command::Recreate(args) => cmd::lifecycle::recreate(client, args).await?,
        Command::Secret(command) => cmd::secrets::run(client, command).await?,
        Command::Sessions(args) => cmd::sandbox::sessions(client, args).await?,
        Command::Display(args) => cmd::display::display(client, args).await?,
        Command::Screenshot(args) => cmd::display::screenshot(client, args).await?,
        Command::Settle(args) => cmd::display::settle(client, args).await?,
        Command::Input(args) => cmd::display::input(client, args).await?,
        Command::Record(command) => cmd::display::record(client, command).await?,
        Command::Token(command) => cmd::access::token(client, command).await?,
        Command::Delete(args) => cmd::lifecycle::delete(client, args).await?,
        Command::Config(command) => cmd::config::run(client, command).await?,
        Command::Expose(args) => cmd::ports::expose(client, args).await?,
        Command::Port(args) => cmd::ports::port(client, args).await?,
        Command::Unexpose(args) => cmd::ports::unexpose(client, args).await?,
        Command::Share(args) => cmd::ports::share(client, args).await?,
        Command::Unshare(args) => cmd::ports::unshare(client, args).await?,
        Command::Templates(command) => cmd::templates::run(client, command).await?,
        Command::Volume(command) => cmd::volumes::run(client, command).await?,
        Command::Ip(command) => cmd::ips::run_ip(&mut client, command).await?,
        Command::Snapshot(command) => cmd::snapshots::run(client, command).await?,
        Command::Events(args) => cmd::events::events(client, args).await?,
        Command::Usage(args) => cmd::usage::usage(client, args).await?,
        Command::Audit(args) => cmd::events::audit(client, args).await?,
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

#[cfg(test)]
mod tests {
    use super::*;

    use clap::CommandFactory;

    #[test]
    fn every_flag_is_named_once() {
        Args::command().debug_assert();
    }

    pub fn parse(args: &[&str]) -> Args {
        Args::try_parse_from(args).unwrap()
    }

    /// A rename nobody can find is a rename that breaks scripts silently.
    #[test]
    fn every_alias_is_listed_in_help() {
        let help = Args::command().render_long_help().to_string();
        for alias in ["list", "ls", "ports", "rm", "cp"] {
            assert!(help.contains(alias), "{alias} is missing from --help");
        }
    }
}
