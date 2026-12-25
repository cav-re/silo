use std::io::IsTerminal;

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::client::{Client, Passage, issuing_access, route, route_granted};
use crate::cmd::ports::publish_ports;
use crate::cmd::sandbox::{
    CreateFlags, create_request, print_remote_desktop, warn_memory_discarded,
};
use crate::exit::exit_status;
use crate::format::{sanitize, truncate};
use crate::parse::{parse_pairs, parse_size};
use crate::term;

#[derive(ClapArgs)]
pub struct TopArgs {
    id: String,
}

#[derive(ClapArgs)]
pub struct ExecArgs {
    id: String,
    #[command(flatten)]
    exec: ExecFlags,
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

#[derive(ClapArgs)]
pub struct ConnectArgs {
    id: String,
    /// Guest user to run the shell as. Defaults to root.
    #[arg(long = "user", short = 'u')]
    user: Option<String>,
    /// Shell to start. Defaults to /bin/sh.
    #[arg(last = true)]
    cmd: Vec<String>,
}

#[derive(ClapArgs)]
pub struct LogsArgs {
    id: String,
    /// Command to follow, from `burrow top`. Required unless --console:
    /// burrow's logs belong to a command, not to the sandbox as a whole.
    command_id: Option<String>,
    /// Print the end of the sandbox's serial console instead: the guest
    /// kernel's boot and anything printed there since its VM last
    /// started, as its node captured it.
    #[arg(long, conflicts_with = "command_id")]
    console: bool,
    /// With --console, how much of the end to print, in bytes; at most
    /// 2 MiB.
    #[arg(long, default_value_t = 65536, requires = "console")]
    tail_bytes: u32,
}

#[derive(ClapArgs)]
pub struct PruneArgs {
    id: String,
}

#[derive(ClapArgs)]
pub struct KillArgs {
    id: String,
    /// Command to signal, from `burrow top`. Required: `kill` ends one
    /// command, never the sandbox.
    command_id: Option<String>,
    /// Signal number. Defaults to 9 (SIGKILL).
    #[arg(long, default_value_t = 9)]
    signal: i32,
}

#[derive(ClapArgs)]
pub struct RunArgs {
    #[command(flatten)]
    pub create: CreateFlags,
    #[command(flatten)]
    exec: ExecFlags,
    /// Suspend the sandbox once the command exits.
    #[arg(long = "suspend", conflicts_with = "is_removed_after")]
    is_suspended_after: bool,
    /// Delete the sandbox once the command exits.
    #[arg(long = "rm")]
    is_removed_after: bool,
    /// Start the command and return, printing the sandbox id. The command
    /// keeps running; follow it with `burrow logs`.
    #[arg(long = "detach", short = 'd', conflicts_with_all = ["is_suspended_after", "is_removed_after"])]
    is_detached: bool,
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

pub async fn top(mut client: Client, TopArgs { id }: TopArgs) -> anyhow::Result<()> {
    list_commands(&mut client, &id).await?;
    Ok(())
}

pub async fn exec(client: Client, ExecArgs { id, exec, cmd }: ExecArgs) -> anyhow::Result<()> {
    let mut node = route(&client, &id).await?;
    let code = run_exec(&mut node.client, &node.sandbox_id, &exec, cmd).await?;
    if code != 0 {
        std::process::exit(exit_status(code));
    }
    Ok(())
}

pub async fn connect_sandbox(
    client: Client,
    ConnectArgs { id, user, cmd }: ConnectArgs,
) -> anyhow::Result<()> {
    let code = connect_shell(&client, &id, user, cmd, None).await?;
    if code != 0 {
        std::process::exit(exit_status(code));
    }
    Ok(())
}

pub async fn logs(mut client: Client, args: LogsArgs) -> anyhow::Result<()> {
    match args {
        LogsArgs {
            id,
            console: true,
            tail_bytes,
            ..
        } => {
            let log = client
                .get_console(api::GetConsoleRequest {
                    sandbox_id: id,
                    tail_bytes,
                })
                .await?
                .into_inner();
            if log.is_truncated {
                eprintln!("(earlier console output not shown; raise --tail-bytes for more)");
            }
            print!("{}", crate::safe::out(&log.text));
        }
        LogsArgs { id, command_id, .. } => {
            // Naming that a command is needed beats picking one and calling it
            // the sandbox's output.
            let Some(command_id) = command_id else {
                anyhow::bail!(
                    "burrow logs follows one command, so it needs a command id: \
                     `burrow logs {id} <COMMAND-ID>`, or `burrow logs --console {id}` for its \
                     serial console. `burrow top {id}` lists them"
                );
            };
            let code = attach_command(&client, &id, &command_id).await?;
            if code != 0 {
                std::process::exit(exit_status(code));
            }
        }
    }
    Ok(())
}

pub async fn prune(mut client: Client, PruneArgs { id }: PruneArgs) -> anyhow::Result<()> {
    let pruned = client
        .prune_commands(api::PruneCommandsRequest { sandbox_id: id })
        .await?
        .into_inner();
    println!(
        "removed {} finished command(s), freed {} bytes",
        pruned.removed, pruned.freed_bytes
    );
    Ok(())
}

pub async fn kill(
    mut client: Client,
    KillArgs {
        id,
        command_id,
        signal,
    }: KillArgs,
) -> anyhow::Result<()> {
    // Docker kills the container; burrow kills a command. Guessing
    // which one a bare id meant would either signal the wrong process
    // or delete a sandbox nobody asked to lose.
    let Some(command_id) = command_id else {
        anyhow::bail!(
            "burrow kill signals one command, so it needs a command id: \
             `burrow kill {id} <COMMAND-ID>`. `burrow top {id}` lists them. \
             To stop the sandbox use `burrow stop {id}`, to delete it \
             `burrow delete {id}`"
        );
    };
    client
        .signal_command(api::SignalCommandRequest {
            sandbox_id: id,
            command_id: command_id.clone(),
            signal,
        })
        .await?;
    println!("signalled {command_id}");
    Ok(())
}

pub async fn run(
    mut client: Client,
    RunArgs {
        create,
        exec,
        is_suspended_after,
        is_removed_after,
        is_detached,
        cmd,
    }: RunArgs,
) -> anyhow::Result<()> {
    let code = run_in_sandbox(
        &mut client,
        create,
        exec,
        is_suspended_after,
        is_removed_after,
        is_detached,
        cmd,
    )
    .await?;
    if code != 0 {
        std::process::exit(exit_status(code));
    }
    Ok(())
}

/// Everything an exec needs, shared by `exec`, `run` and `connect`.
#[derive(ClapArgs)]
struct ExecFlags {
    /// Allocate a pty, so the command sees a terminal.
    #[arg(long = "pty", short = 't', visible_alias = "tty")]
    is_pty_allocated: bool,
    /// Environment variable as key=value. Repeatable; wins over the image's
    /// own environment.
    #[arg(long = "env", short = 'e')]
    envs: Vec<String>,
    /// Directory to run in. Defaults to the image's WORKDIR, or the user's
    /// home when --user is given.
    #[arg(long = "workdir", short = 'w')]
    workdir: Option<String>,
    /// Guest user to run as. Defaults to root. Create one with
    /// `burrow user create`.
    #[arg(long = "user", short = 'u')]
    user: Option<String>,
    /// Rotate the command's output log once a file reaches this size, e.g.
    /// 20m, as Docker's `--log-opt max-size`. Unset keeps every byte.
    #[arg(long = "log-max-size", value_parser = parse_size)]
    log_max_size: Option<u64>,
    /// Log files kept once rotating, as Docker's `--log-opt max-file`.
    #[arg(long = "log-max-files", default_value_t = 1, requires = "log_max_size")]
    log_max_files: u32,
}

/// `run`: one command, in a sandbox that may or may not exist yet.
///
/// The sandbox outlives the command unless the caller says otherwise, so a
/// crashed command leaves something to look at. Cleanup runs whatever the
/// command exited with, and the command's own status is what the CLI returns.
async fn run_in_sandbox(
    client: &mut Client,
    create: CreateFlags,
    exec: ExecFlags,
    suspend: bool,
    rm: bool,
    detach: bool,
    cmd: Vec<String>,
) -> anyhow::Result<i32> {
    let publish = create.publish.clone();
    let mut grant = None;
    let id = match create.name.clone() {
        // A name makes this get-or-create: the same command is both the first
        // run and every run after it. Ids cannot serve here, because nothing
        // outside the server ever chooses one.
        Some(name) => {
            match client
                .get_sandbox(api::SandboxRef {
                    sandbox_id: name.clone(),
                })
                .await
            {
                Ok(existing) => {
                    let sandbox = existing.into_inner();
                    if create.is_stated() {
                        eprintln!(
                            "warning: sandbox {name} already exists, so the create flags are ignored"
                        );
                    }
                    // A suspended sandbox is still the sandbox the caller
                    // named; bring it back rather than failing the exec
                    // against a stopped VM.
                    if matches!(
                        common::SandboxState::try_from(sandbox.state),
                        Ok(common::SandboxState::Suspended)
                    ) {
                        client
                            .resume_sandbox(api::SandboxRef {
                                sandbox_id: sandbox.id.clone(),
                            })
                            .await?;
                    }
                    sandbox.id
                }
                Err(status) if status.code() == tonic::Code::NotFound => {
                    let mut sandbox = client
                        .create_sandbox(issuing_access(create_request(create)?))
                        .await?
                        .into_inner();
                    grant = sandbox.access.take();
                    // stderr, so piping the command's output stays clean.
                    eprintln!("sandbox {}", sandbox.id);
                    warn_memory_discarded(&sandbox);
                    print_remote_desktop(&sandbox, false);
                    sandbox.id
                }
                Err(status) => return Err(status.into()),
            }
        }
        None => {
            let mut sandbox = client
                .create_sandbox(issuing_access(create_request(create)?))
                .await?
                .into_inner();
            grant = sandbox.access.take();
            // stderr, so piping the command's output stays clean.
            eprintln!("sandbox {}", sandbox.id);
            warn_memory_discarded(&sandbox);
            print_remote_desktop(&sandbox, false);
            sandbox.id
        }
    };

    if !publish_ports(client, &id, &publish).await? {
        return Ok(1);
    }

    // Detached: the command is started and left running, so there is no exit
    // status to wait for and nothing to clean up afterwards.
    let mut node = route_granted(client, &id, grant).await?;
    if detach {
        let command_id = start_detached(&mut node.client, &node.sandbox_id, &exec, cmd).await?;
        eprintln!("command {command_id}");
        println!("{id}");
        return Ok(0);
    }

    // The sandbox `run` created is this function's to clean up, so --suspend and
    // --rm happen whatever the exec did. An exec that failed is exactly the
    // case where a sandbox left behind holds capacity the caller cannot get
    // back without digging its id out of the error.
    let result = run_exec(&mut node.client, &node.sandbox_id, &exec, cmd).await;

    if suspend {
        match client
            .suspend_sandbox(api::SandboxRef {
                sandbox_id: id.clone(),
            })
            .await
        {
            Ok(_) => eprintln!("suspended {id}"),
            // Reported, not returned: losing the exec's own outcome to a
            // cleanup error would hide a command that did run.
            Err(err) => eprintln!("could not suspend {id}: {}", err.message()),
        }
    } else if rm {
        match client
            .delete_sandbox(api::SandboxRef {
                sandbox_id: id.clone(),
            })
            .await
        {
            Ok(_) => eprintln!("deleted {id}"),
            Err(err) => eprintln!("could not delete {id}: {}", err.message()),
        }
    }
    result
}

/// `connect`: an interactive shell, which is `exec --pty` with a default
/// command.
pub async fn connect_shell(
    client: &Client,
    id: &str,
    user: Option<String>,
    cmd: Vec<String>,
    grant: Option<common::AccessGrant>,
) -> anyhow::Result<i32> {
    // An interactive shell reading a pipe waits for input its own line editor
    // will never see the end of. Say so instead of hanging.
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("connect needs a terminal on stdin; use `burrow exec` to pipe a command in");
    }
    let cmd = if cmd.is_empty() {
        vec!["/bin/sh".to_string()]
    } else {
        cmd
    };
    let flags = ExecFlags {
        is_pty_allocated: true,
        envs: Vec::new(),
        workdir: None,
        user,
        log_max_size: None,
        log_max_files: 1,
    };
    let mut node = route_granted(client, id, grant).await?;
    run_exec(&mut node.client, &node.sandbox_id, &flags, cmd).await
}

/// Streams one command's life: start, stdin, output, exit status.
///
/// With a pty and a terminal on stdin the local terminal goes raw, so keys
/// reach the guest program rather than the local line discipline, and the
/// window size is sent along and resent when it changes.
async fn run_exec(
    client: &mut Passage,
    sandbox_id: &str,
    flags: &ExecFlags,
    cmd: Vec<String>,
) -> anyhow::Result<i32> {
    let env = parse_pairs("--env", &flags.envs)?;
    let interactive = flags.is_pty_allocated && std::io::stdin().is_terminal();
    let (rows, cols) = if interactive {
        term::size().unwrap_or((24, 80))
    } else {
        (24, 80)
    };

    let start = api::ExecInput {
        input: Some(api::exec_input::Input::Start(api::ExecStart {
            sandbox_id: sandbox_id.to_string(),
            cmd,
            env,
            cwd: flags.workdir.clone().unwrap_or_default(),
            is_pty: flags.is_pty_allocated,
            rows,
            cols,
            user: flags.user.clone().unwrap_or_default(),
            log_max_bytes: flags.log_max_size.unwrap_or(0),
            log_max_files: flags.log_max_files,
        })),
    };

    // Capacity enough to keep a typing user ahead of the network without
    // buffering a whole piped file in memory.
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    tx.send(start).await.ok();

    // A terminal that is not driving a pty has nothing to send: closing stdin
    // straight away lets the command see EOF rather than hang on a user who is
    // not typing at it. Anything else (a pipe, a file, an interactive pty) is
    // forwarded.
    if interactive || !std::io::stdin().is_terminal() {
        forward_stdin(tx.clone(), flags.is_pty_allocated);
    } else {
        tx.send(api::ExecInput {
            input: Some(api::exec_input::Input::IsStdinEof(true)),
        })
        .await
        .ok();
    }
    if interactive {
        tokio::spawn(forward_resizes(tx.clone()));
    }
    drop(tx);

    // Raw mode for as long as the command runs, restored by the guard however
    // this function leaves.
    let _raw = if interactive {
        Some(term::RawMode::enable()?)
    } else {
        None
    };

    let mut stream = client.exec(ReceiverStream::new(rx)).await?.into_inner();
    let (mut stdout, mut stderr) = sinks(!interactive);
    // `None` until the guest says how the command ended: defaulting to 0 would
    // report a command whose stream was cut as a success.
    let mut code = None;
    while let Some(msg) = stream.next().await {
        match msg?.output {
            Some(api::exec_output::Output::Stdout(b)) => stdout.write(&b)?,
            Some(api::exec_output::Output::Stderr(b)) => stderr.write(&b)?,
            Some(api::exec_output::Output::ExitCode(c)) => code = Some(c),
            // Not printed: it would land in the middle of the command's own
            // output. `burrow ps` is where a command's id is read.
            Some(api::exec_output::Output::CommandId(_))
            | Some(api::exec_output::Output::ExitSignal(_))
            | Some(api::exec_output::Output::LostBytes(_))
            | None => {}
        }
    }
    stdout.finish()?;
    stderr.finish()?;
    code.ok_or_else(|| {
        anyhow::anyhow!(
            "the exec stream ended without an exit status; `burrow top` lists \
             what the sandbox is still running"
        )
    })
}

/// `run --detach`: start a command and leave it running.
///
/// The stream is held only until the guest reports the command id, which is
/// what `logs` and `kill` need afterwards. A command outlives the exec that
/// started it, so nothing here has to stay attached; it gets no stdin.
async fn start_detached(
    client: &mut Passage,
    sandbox_id: &str,
    flags: &ExecFlags,
    cmd: Vec<String>,
) -> anyhow::Result<String> {
    let start = api::ExecInput {
        input: Some(api::exec_input::Input::Start(api::ExecStart {
            sandbox_id: sandbox_id.to_string(),
            cmd,
            env: parse_pairs("--env", &flags.envs)?,
            cwd: flags.workdir.clone().unwrap_or_default(),
            is_pty: flags.is_pty_allocated,
            rows: 24,
            cols: 80,
            user: flags.user.clone().unwrap_or_default(),
            log_max_bytes: flags.log_max_size.unwrap_or(0),
            log_max_files: flags.log_max_files,
        })),
    };
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(start).await.ok();
    let mut stream = client.exec(ReceiverStream::new(rx)).await?.into_inner();
    while let Some(msg) = stream.next().await {
        if let Some(api::exec_output::Output::CommandId(id)) = msg?.output {
            return Ok(id);
        }
    }
    anyhow::bail!("the command was started but the sandbox never reported its id")
}

/// `top`: the commands a sandbox has run, newest last.
async fn list_commands(client: &mut Client, id: &str) -> anyhow::Result<()> {
    let resp = client
        .list_commands(api::ListCommandsRequest {
            sandbox_id: id.to_string(),
        })
        .await?
        .into_inner();
    if resp.commands.is_empty() {
        println!("no commands");
        return Ok(());
    }

    println!(
        "{:<10} {:<10} {:<8} {:<6} CMD",
        "COMMAND", "USER", "STATE", "CODE"
    );
    for command in resp.commands {
        let code = if command.state == api::CommandState::Exited as i32 {
            command.exit_code.to_string()
        } else {
            "-".to_string()
        };
        println!(
            "{:<10} {:<10} {:<8} {:<6} {}",
            sanitize(&command.command_id),
            sanitize(if command.user.is_empty() {
                "root"
            } else {
                &command.user
            }),
            api::CommandState::try_from(command.state)
                .unwrap_or_default()
                .label(),
            code,
            truncate(&sanitize(&command.cmd.join(" ")), 60)
        );
    }
    Ok(())
}

/// `logs`: what the guest still holds of a command, then the rest of it live.
async fn attach_command(client: &Client, id: &str, command_id: &str) -> anyhow::Result<i32> {
    let mut node = route(client, id).await?;
    let start = api::AttachInput {
        input: Some(api::attach_input::Input::Start(api::AttachStart {
            sandbox_id: node.sandbox_id.clone(),
            command_id: command_id.to_string(),
            from_offset: 0,
        })),
    };
    let mut stream = node
        .client
        .attach(tokio_stream::iter([start]))
        .await?
        .into_inner();

    let (mut stdout, mut stderr) = sinks(true);
    // As in `run_exec`: no status on the stream is not the same as an exit 0.
    let mut code = None;
    while let Some(msg) = stream.next().await {
        match msg?.output {
            Some(api::exec_output::Output::Stdout(b)) => stdout.write(&b)?,
            Some(api::exec_output::Output::Stderr(b)) => stderr.write(&b)?,
            Some(api::exec_output::Output::ExitCode(c)) => code = Some(c),
            // Said on stderr, where it does not land in the output itself.
            Some(api::exec_output::Output::LostBytes(lost)) => {
                eprintln!("burrow: {lost} bytes of earlier output are no longer held");
            }
            Some(api::exec_output::Output::CommandId(_))
            | Some(api::exec_output::Output::ExitSignal(_))
            | None => {}
        }
    }
    stdout.finish()?;
    stderr.finish()?;
    code.ok_or_else(|| {
        anyhow::anyhow!(
            "the log stream ended without an exit status; `burrow top` shows \
             the command's state"
        )
    })
}

/// Pumps local stdin into the command until it ends, then tells the command's
/// stdin it is over.
///
/// How that is said depends on the terminal: closing a pty's master would tear
/// the terminal down, so a pty session sends the EOF character and lets the
/// guest's line discipline turn it into an end of file. Only a piped command
/// gets a real close.
///
/// The reads run on a thread of their own: a read of a pipe nobody writes to
/// cannot be cancelled, and on tokio's blocking pool it would hold the runtime
/// open after the command has exited.
fn forward_stdin(tx: tokio::sync::mpsc::Sender<api::ExecInput>, pty: bool) {
    use std::io::Read;

    /// ^D, the default VEOF.
    const EOT: u8 = 0x04;

    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let msg = api::ExecInput {
                        input: Some(api::exec_input::Input::Stdin(buf[..n].to_vec())),
                    };
                    if tx.blocking_send(msg).is_err() {
                        return;
                    }
                }
            }
        }
        let end = if pty {
            api::exec_input::Input::Stdin(vec![EOT])
        } else {
            api::exec_input::Input::IsStdinEof(true)
        };
        tx.blocking_send(api::ExecInput { input: Some(end) }).ok();
    });
}

/// Keeps the guest's pty the same size as the local terminal.
async fn forward_resizes(tx: tokio::sync::mpsc::Sender<api::ExecInput>) {
    let Ok(mut winch) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
    else {
        return;
    };
    while winch.recv().await.is_some() {
        let Some((rows, cols)) = term::size() else {
            continue;
        };
        let msg = api::ExecInput {
            input: Some(api::exec_input::Input::Resize(api::ExecResize {
                rows,
                cols,
            })),
        };
        if tx.send(msg).await.is_err() {
            return;
        }
    }
}

/// Where a command's stdout and stderr go: filtered for a terminal
/// ([`crate::safe`]) unless `may_filter` is false, as for an interactive
/// session the user asked to drive.
fn sinks(
    may_filter: bool,
) -> (
    crate::safe::Sink<std::io::Stdout>,
    crate::safe::Sink<std::io::Stderr>,
) {
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    let out = may_filter && crate::safe::is_filtered(&stdout);
    let err = may_filter && crate::safe::is_filtered(&stderr);
    (
        crate::safe::Sink::new(stdout, out),
        crate::safe::Sink::new(stderr, err),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::parse;
    use crate::{Args, Command};
    use clap::Parser;

    /// The two places burrow takes a command id where docker takes a
    /// container: the id is optional to parse and refused in the handler, so
    /// the error can say what to run instead.
    #[test]
    fn logs_and_kill_accept_a_sandbox_alone_only_to_refuse_it() {
        assert!(matches!(
            parse(&["burrow", "logs", "sbx_1"]).command,
            Command::Logs(LogsArgs {
                command_id: None,
                ..
            })
        ));
        assert!(matches!(
            parse(&["burrow", "logs", "sbx_1", "cmd_2"]).command,
            Command::Logs(LogsArgs {
                command_id: Some(_),
                ..
            })
        ));
        assert!(matches!(
            parse(&["burrow", "kill", "sbx_1"]).command,
            Command::Kill(KillArgs {
                command_id: None,
                ..
            })
        ));
        assert!(matches!(
            parse(&["burrow", "kill", "sbx_1", "cmd_2", "--signal", "15"]).command,
            Command::Kill(KillArgs {
                command_id: Some(_),
                signal: 15,
                ..
            })
        ));
    }

    /// Detaching means there is no exit status to wait for, so the two
    /// cleanups that key off one cannot be asked for alongside it.
    #[test]
    fn detach_rules_out_the_cleanup_flags() {
        assert!(matches!(
            parse(&["burrow", "run", "-d", "--", "sh"]).command,
            Command::Run(RunArgs {
                is_detached: true,
                ..
            })
        ));
        assert!(Args::try_parse_from(["burrow", "run", "-d", "--rm", "--", "sh"]).is_err());
        assert!(Args::try_parse_from(["burrow", "run", "-d", "--suspend", "--", "sh"]).is_err());
        assert!(Args::try_parse_from(["burrow", "run", "--rm", "--suspend", "--", "sh"]).is_err());
    }
}

