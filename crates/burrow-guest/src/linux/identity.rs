//! A sandbox's own identity.
//!
//! Every sandbox restored from one warm snapshot wakes as a copy of the same
//! machine, and every sandbox booted from one template starts from the same
//! disk. A guest that answers as another sandbox than the one it last
//! answered as takes an identity of its own: a fresh machine ID, SSH host keys
//! from the node, systemd told of the machine ID, then the template's restore
//! hooks. A resume of the same sandbox keeps the identity it had.
//!
//! Without restore hooks the handshake does not wait for systemd: it
//! re-executes in the background, and what talks to it waits for that
//! through [`settled`].

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use burrow_proto::guest::v1::SshHostKey;

use super::systemd::Namespaces;
use crate::unix::reaper;

/// The sandbox the identity on this disk was made for. On the disk as well as
/// in memory, so a cold boot of a stopped sandbox keeps its identity.
const MARK: &str = "/var/lib/burrow/sandbox-id";
const MACHINE_ID: &str = "/etc/machine-id";
const DBUS_MACHINE_ID: &str = "/var/lib/dbus/machine-id";
/// Executables a template runs when a guest takes a new identity, in name
/// order.
const HOOKS: &str = "/etc/burrow/restore.d";
const HOOK_TIMEOUT: Duration = Duration::from_secs(30);
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(10);
const REEXEC_POLL: Duration = Duration::from_millis(10);
/// Programs that talk to systemd, or start and stop services through it, and
/// so fail while it re-executes: its clients, the init script and package
/// manager front ends whose maintainer scripts call them, and the power
/// commands that are links to `systemctl`.
const SYSTEMD_CLIENTS: [&str; 26] = [
    "systemctl",
    "systemd-run",
    "systemd-analyze",
    "loginctl",
    "hostnamectl",
    "timedatectl",
    "localectl",
    "machinectl",
    "busctl",
    "service",
    "invoke-rc.d",
    "update-rc.d",
    "deb-systemd-invoke",
    "deb-systemd-helper",
    "apt",
    "apt-get",
    "dpkg",
    "dnf",
    "yum",
    "rpm",
    "zypper",
    "pacman",
    "reboot",
    "poweroff",
    "halt",
    "shutdown",
];

static CURRENT: Mutex<String> = Mutex::new(String::new());

/// New identities whose systemd re-execution and SSH server restart are
/// under way or waiting their turn.
fn refreshing() -> &'static tokio::sync::watch::Sender<u32> {
    static REFRESHING: OnceLock<tokio::sync::watch::Sender<u32>> = OnceLock::new();
    REFRESHING.get_or_init(|| tokio::sync::watch::Sender::new(0))
}

/// One re-execution at a time: a fork taken during one wakes with it still
/// under way and asks for its own.
static REEXEC: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Makes this guest `sandbox_id`'s, unless it already is.
pub async fn assume(sandbox_id: &str, ssh_host_keys: &[SshHostKey]) {
    // A warm snapshot's build takes no identity, but an SSH server that would
    // not start without host keys is up in every restore.
    if sandbox_id.is_empty() {
        if let Some(ssh) = super::sshkeys::install_where_none(ssh_host_keys) {
            ssh.finish().await;
            let _ = tokio::task::spawn_blocking(super::sshkeys::sync).await;
        }
        return;
    }
    if *CURRENT.lock().unwrap() == sandbox_id {
        return;
    }
    if std::fs::read_to_string(MARK).is_ok_and(|mark| mark.trim() == sandbox_id) {
        *CURRENT.lock().unwrap() = sandbox_id.to_string();
        return;
    }
    let is_written = match write_machine_id() {
        Ok(()) => true,
        Err(err) => {
            tracing::error!(%err, "could not write a machine ID");
            false
        }
    };
    let ssh = super::sshkeys::install(ssh_host_keys);
    // Decided now: a cold boot starts systemd once this returns, and that
    // one reads the new ID itself.
    let systemd = match running_systemd() {
        Ok(systemd) => systemd.filter(|_| is_written),
        Err(err) => {
            tracing::warn!(%err, "cannot reach systemd to give it the new machine ID");
            None
        }
    };
    refreshing().send_modify(|count| *count += 1);
    tokio::spawn(async move {
        let one = REEXEC.lock().await;
        if let Some(namespaces) = systemd
            && let Err(err) = refresh_systemd(namespaces).await
        {
            tracing::warn!(%err, "systemd did not take the new machine ID");
        }
        drop(one);
        let is_ssh = ssh.is_some();
        if let Some(ssh) = ssh {
            ssh.finish().await;
        }
        refreshing().send_modify(|count| *count -= 1);
        if is_ssh {
            let _ = tokio::task::spawn_blocking(super::sshkeys::sync).await;
        }
    });
    // A restore hook may well use `systemctl`, which fails while systemd
    // re-executes, so a template with hooks waits for it.
    let hooks = hooks();
    if !hooks.is_empty() {
        settled().await;
        run_hooks(&hooks, sandbox_id).await;
    }
    if let Err(err) = std::fs::create_dir_all("/var/lib/burrow")
        .and_then(|()| std::fs::write(MARK, format!("{sandbox_id}\n")))
    {
        tracing::warn!(%err, "could not record the sandbox identity on disk");
    }
    *CURRENT.lock().unwrap() = sandbox_id.to_string();
    tracing::debug!(sandbox_id, "took a new identity");
}

/// Waits until systemd has read the current machine ID and the SSH server
/// has the current keys.
pub async fn settled() {
    let _ = refreshing().subscribe().wait_for(|count| *count == 0).await;
}

/// Waits for [`settled`] when `cmd` may talk to systemd, directly or through
/// a shell command line.
pub async fn settled_for(cmd: &[String]) {
    if *refreshing().borrow() != 0 && is_systemd_client(cmd) {
        settled().await;
    }
}

fn is_systemd_client(cmd: &[String]) -> bool {
    cmd.iter()
        .flat_map(|arg| arg.split(|c: char| c.is_whitespace() || ";|&()`$'\"<>".contains(c)))
        .any(|word| SYSTEMD_CLIENTS.contains(&word.rsplit('/').next().unwrap_or(word)))
}

/// Writes a random machine ID, and the D-Bus copy where it is a file of its
/// own rather than a link to it.
pub fn write_machine_id() -> std::io::Result<()> {
    let mut id = [0u8; 16];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut id)?;
    // A version 4 UUID, as systemd generates them.
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let line: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    let line = format!("{line}\n");
    // In place rather than renamed over: systemd bind-mounts a transient ID
    // over a read-only /etc.
    std::fs::write(MACHINE_ID, &line)?;
    if std::fs::symlink_metadata(DBUS_MACHINE_ID).is_ok_and(|meta| meta.is_file()) {
        std::fs::write(DBUS_MACHINE_ID, &line)?;
    }
    Ok(())
}

/// The systemd running now, as [`refresh_systemd`] reaches it: the one the
/// agent started, or the guest's init when the agent is its service. `None`
/// when there is none yet, as on a cold boot that starts it later.
fn running_systemd() -> std::io::Result<Option<Option<Namespaces>>> {
    let namespaces = Namespaces::current()?;
    if namespaces.is_none() && std::process::id() == 1 {
        return Ok(None);
    }
    Ok(Some(namespaces))
}

/// Has systemd and its journal read the new machine ID.
async fn refresh_systemd(namespaces: Option<Namespaces>) -> std::io::Result<()> {
    let namespaces = namespaces.as_ref();
    let mut command = Command::new("systemctl");
    command.arg("daemon-reexec");
    let code = run(&mut command, namespaces, SYSTEMCTL_TIMEOUT).await?;
    if code != Some(0) {
        return Err(std::io::Error::other(format!(
            "systemctl daemon-reexec exited with {code:?}"
        )));
    }
    // systemctl returns once the old systemd drops its connection, before the
    // new one listens, so the journal restart is also what waits for it.
    let deadline = std::time::Instant::now() + SYSTEMCTL_TIMEOUT;
    loop {
        let mut command = Command::new("systemctl");
        command.args(["--no-block", "try-restart", "systemd-journald.service"]);
        let code = run(&mut command, namespaces, SYSTEMCTL_TIMEOUT).await?;
        if code == Some(0) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::other(format!(
                "systemctl try-restart systemd-journald.service exited with {code:?}"
            )));
        }
        tokio::time::sleep(REEXEC_POLL).await;
    }
}

/// The template's restore hooks, in the order they run.
fn hooks() -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(HOOKS) else {
        return Vec::new();
    };
    let mut hooks: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| is_executable(path))
        .collect();
    hooks.sort();
    hooks
}

async fn run_hooks(hooks: &[PathBuf], sandbox_id: &str) {
    let namespaces = Namespaces::current().ok().flatten();
    for hook in hooks {
        let mut command = Command::new(hook);
        command.env("BURROW_SANDBOX_ID", sandbox_id);
        match run(&mut command, namespaces.as_ref(), HOOK_TIMEOUT).await {
            Ok(Some(0)) => tracing::debug!(hook = %hook.display(), "restore hook ran"),
            Ok(code) => tracing::warn!(hook = %hook.display(), ?code, "restore hook failed"),
            Err(err) => tracing::warn!(hook = %hook.display(), %err, "restore hook did not run"),
        }
    }
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Runs `command` to its end, in systemd's namespaces when there are any,
/// killing it past `timeout`. `None` is a command ended by a signal.
pub(super) async fn run(
    command: &mut Command,
    namespaces: Option<&Namespaces>,
    timeout: Duration,
) -> std::io::Result<Option<i32>> {
    command
        .env("PATH", PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(namespaces) = namespaces {
        namespaces.enter(command, Some("/"))?;
    }
    super::oom::unprotect(command);
    let gate = reaper::hold();
    let child = match namespaces {
        Some(namespaces) => namespaces.spawn(command)?,
        None => command.spawn()?,
    };
    let pid = child.id() as i32;
    let exit = reaper::watch(pid);
    drop(gate);
    drop(child);
    match tokio::time::timeout(timeout, exit).await {
        Ok(Ok(exit)) => Ok((exit.signal == 0).then_some(exit.code)),
        Ok(Err(_)) => Err(std::io::Error::other("lost track of the process")),
        Err(_) => {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
            Err(std::io::Error::other(format!(
                "still running after {timeout:?}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn commands_that_talk_to_systemd_are_told_apart() {
        assert!(is_systemd_client(&cmd(&["systemctl", "status"])));
        assert!(is_systemd_client(&cmd(&[
            "/usr/bin/systemctl",
            "restart",
            "nginx"
        ])));
        assert!(is_systemd_client(&cmd(&[
            "bash",
            "-lc",
            "apt-get install -y nginx"
        ])));
        assert!(is_systemd_client(&cmd(&[
            "sh",
            "-c",
            "cd /srv&&sudo service nginx reload"
        ])));
        assert!(!is_systemd_client(&cmd(&[
            "bash",
            "-lc",
            "echo hello > /tmp/x"
        ])));
        assert!(!is_systemd_client(&cmd(&[
            "cat",
            "/etc/systemd/system.conf"
        ])));
        assert!(!is_systemd_client(&cmd(&["python3", "my-service.py"])));
    }
}
