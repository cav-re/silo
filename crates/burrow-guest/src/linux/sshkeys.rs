//! SSH host keys of a sandbox's own, from the node.
//!
//! The node hands a guest taking a new identity a set of host keys it made
//! ahead of time, so no guest waits for its own. They replace the image's at
//! OpenSSH's default paths, and a running server rereads them.

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use burrow_proto::guest::v1::SshHostKey;

use super::identity::run;
use super::systemd::Namespaces;

const DIR: &str = "/etc/ssh";
const SERVERS: [&str; 3] = ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"];
/// Default host keys of kinds the node does not make. Removed rather than
/// kept as the template's, and made here only for a server configured to need
/// one.
const OTHER_KINDS: [&str; 2] = ["rsa", "dsa"];
/// The server's unit, under the names distributions give it.
const UNITS: [&str; 2] = ["ssh.service", "sshd.service"];
const KEYGEN_TIMEOUT: Duration = Duration::from_secs(30);
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(10);

/// Keys written, and what is left to do once systemd has settled.
pub struct Installed {
    /// Configured kinds the node does not make, made in the guest.
    missing: Vec<PathBuf>,
    is_reloaded: bool,
}

/// Installs `keys` in an image with an SSH server, and has a running server
/// reread them unless it needs a kind still to be made.
pub fn install(keys: &[SshHostKey]) -> Option<Installed> {
    if keys.is_empty() || !SERVERS.iter().any(|server| Path::new(server).exists()) {
        return None;
    }
    let comment = nix::unistd::gethostname()
        .ok()
        .and_then(|name| name.into_string().ok())
        .map(|name| format!(" root@{name}"))
        .unwrap_or_default();
    for key in keys {
        if key.kind.is_empty() || !key.kind.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            tracing::warn!("skipping an SSH host key of an unknown kind");
            continue;
        }
        let path = path(&key.kind);
        let public = format!("{}{comment}\n", key.public_key);
        let written = write(&path, key.private_key.as_bytes(), 0o600)
            .and_then(|()| write(&path.with_extension("pub"), public.as_bytes(), 0o644));
        if let Err(err) = written {
            tracing::warn!(kind = key.kind, %err, "could not write an SSH host key");
        }
    }
    let configured = configured_keys();
    let mut missing = Vec::new();
    for kind in OTHER_KINDS {
        let path = path(kind);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("pub"));
        if configured.contains(&path) {
            missing.push(path);
        }
    }
    let is_reloaded = missing.is_empty() && reload();
    Some(Installed {
        missing,
        is_reloaded,
    })
}

/// Installs `keys` as [`install`] does, in an image with no host keys of its
/// own at the default paths.
pub fn install_where_none(keys: &[SshHostKey]) -> Option<Installed> {
    let mut kinds = keys.iter().map(|key| key.kind.as_str()).chain(OTHER_KINDS);
    if kinds.any(|kind| path(kind).exists()) {
        return None;
    }
    install(keys)
}

impl Installed {
    /// Makes the missing keys, then has the server read the new ones: one
    /// running rereads them, and one that failed to start for want of keys,
    /// as in an image whose keys were removed for its first boot, starts.
    pub async fn finish(self) {
        let systemd = Namespaces::current().ok().flatten();
        for path in &self.missing {
            let mut command = Command::new("ssh-keygen");
            command
                .args(["-q", "-N", "", "-t", kind_of(path), "-f"])
                .arg(path);
            if !matches!(
                run(&mut command, systemd.as_ref(), KEYGEN_TIMEOUT).await,
                Ok(Some(0))
            ) {
                tracing::warn!(kind = kind_of(path), "could not make an SSH host key");
            }
        }
        if self.is_reloaded || (!self.missing.is_empty() && reload()) {
            return;
        }
        if systemd.is_none() && (std::process::id() == 1 || crate::initramfs::is_init_pending()) {
            return;
        }
        for unit in UNITS {
            let mut failed = Command::new("systemctl");
            failed.args(["is-failed", "--quiet", unit]);
            if !matches!(
                run(&mut failed, systemd.as_ref(), SYSTEMCTL_TIMEOUT).await,
                Ok(Some(0))
            ) {
                continue;
            }
            let mut restart = Command::new("systemctl");
            restart.args(["restart", unit]);
            if let Ok(code) = run(&mut restart, systemd.as_ref(), SYSTEMCTL_TIMEOUT).await
                && code != Some(0)
            {
                tracing::warn!(unit, ?code, "the SSH server did not start");
            }
        }
    }
}

fn path(kind: &str) -> PathBuf {
    Path::new(DIR).join(format!("ssh_host_{kind}_key"))
}

fn kind_of(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("ssh_host_"))
        .and_then(|name| name.strip_suffix("_key"))
        .unwrap_or_default()
}

/// Replaces `path` whole, keeping the mode and group of the file it replaces
/// where there is one, as some distributions give host keys a group of their
/// own.
fn write(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    let (mode, gid) = std::fs::metadata(path)
        .map(|meta| (meta.permissions().mode() & 0o7777, meta.gid()))
        .unwrap_or((mode, 0));
    let mut temp = path.as_os_str().to_owned();
    temp.push(".burrow-new");
    let temp = PathBuf::from(temp);
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    std::os::unix::fs::fchown(&file, Some(0), Some(gid))?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.write_all(contents)?;
    std::fs::rename(&temp, path)
}

/// Writes the keys out, after the server has them: a sync on a restored
/// guest's disk costs more than everything else installing them does.
pub fn sync() {
    use std::os::fd::AsRawFd as _;
    if let Ok(dir) = std::fs::File::open(DIR) {
        // SAFETY: a bare syscall on a descriptor held open across it.
        unsafe { nix::libc::syncfs(dir.as_raw_fd()) };
    }
}

/// The host keys the server's configuration names, if it names any.
fn configured_keys() -> Vec<PathBuf> {
    let mut files = vec![Path::new(DIR).join("sshd_config")];
    if let Ok(entries) = std::fs::read_dir(Path::new(DIR).join("sshd_config.d")) {
        files.extend(entries.flatten().map(|entry| entry.path()));
    }
    files
        .iter()
        .filter_map(|file| std::fs::read_to_string(file).ok())
        .flat_map(|text| {
            text.lines()
                .filter_map(|line| {
                    let mut words = line.split_whitespace();
                    let keyword = words.next()?;
                    keyword
                        .eq_ignore_ascii_case("HostKey")
                        .then(|| words.next().map(PathBuf::from))
                        .flatten()
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Has a running server reread its keys, returning whether one was: SIGHUP
/// makes the listening sshd re-execute itself. Connections already open keep
/// their own process.
fn reload() -> bool {
    let listeners = listeners();
    for &pid in &listeners {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGHUP,
        );
    }
    !listeners.is_empty()
}

/// The listening servers: an sshd whose parent is not one, and that serves no
/// single connection of its own as `sshd -i` does.
fn listeners() -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| {
            let Some((comm, ppid)) = stat(pid) else {
                return false;
            };
            let argv = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            comm == "sshd"
                && stat(ppid).is_none_or(|(parent, _)| parent != "sshd")
                && !argv.split(|&byte| byte == 0).any(|arg| arg == b"-i")
        })
        .collect()
}

/// A process's command name and parent.
fn stat(pid: i32) -> Option<(String, i32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (comm, rest) = stat.split_once(" (")?.1.rsplit_once(") ")?;
    let ppid = rest.split_whitespace().nth(1)?.parse().ok()?;
    Some((comm.to_string(), ppid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_path_names_its_kind() {
        assert_eq!(kind_of(&path("rsa")), "rsa");
        assert_eq!(path("ed25519"), Path::new("/etc/ssh/ssh_host_ed25519_key"));
        assert_eq!(
            path("ed25519").with_extension("pub"),
            Path::new("/etc/ssh/ssh_host_ed25519_key.pub")
        );
    }

    #[test]
    fn this_process_is_no_ssh_server() {
        let (comm, _) = stat(std::process::id() as i32).unwrap();
        assert_ne!(comm, "sshd");
        assert!(!listeners().contains(&(std::process::id() as i32)));
    }
}
