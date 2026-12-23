//! Spawning a `firecracker` process under its jailer.

use std::path::{Path, PathBuf};

use tokio::net::unix::pipe;

use crate::cgroup::Cgroup;
use crate::error::{Error, Result};
use crate::jail::JailLayout;
use crate::process::{Output, VmmProcess};

/// Removes the device nodes and host CPU files the jailer creates.
///
/// The jailer `mknod`s `/dev/kvm` and `/dev/net/tun` inside the chroot
/// unconditionally, and on aarch64 writes the host's CPU cache and MIDR files
/// under `/sys`, and fails with `EEXIST` if any is already there. A chroot is
/// reused every time a sandbox resumes, so without this the first resume
/// after a suspend fails outright.
async fn clear_jail_devices(workdir: &Path) -> Result<()> {
    for dir in ["dev", "sys"] {
        match tokio::fs::remove_dir_all(workdir.join(dir)).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// How firecracker is confined.
///
/// The jailer chroots the VMM into its own working directory, drops it to an
/// unprivileged uid and caps the files it writes and holds open. burrowd
/// starts the jailer as PID 1 of a new PID namespace, and the jailer joins
/// the sandbox's network namespace, so the VMM sees no other process and no
/// host interface or abstract socket. Firecracker compromised out of its
/// seccomp filter still holds no root and sees nothing but the one sandbox.
#[derive(Debug, Clone)]
pub struct Jail {
    pub jailer: PathBuf,
    pub layout: JailLayout,
    /// The uid and gid this VM drops to, its own on the node.
    pub uid: u32,
    pub gid: u32,
    /// The network namespace the VMM runs in, holding its tap.
    pub netns: Option<std::sync::Arc<std::os::fd::OwnedFd>>,
}

/// Spawns firecracker under the jailer with its working directory set to
/// `workdir`, so every path handed to the API can stay relative, and in
/// `cgroup` from before it execs. Returns the process once it listens on
/// `api_sock`, and its stdin, which is wired to the guest serial port.
///
/// Guest serial output arrives on the process's stdout, so both stdout and
/// stderr are captured to the bounded console log inside the workdir.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn(
    binary: &Path,
    vm_id: &str,
    workdir: &Path,
    api_sock: &str,
    jail: &Jail,
    file_size_limit: u64,
    enable_pci: bool,
    cgroup: Option<Cgroup>,
    phases: &mut crate::Phases,
) -> Result<(VmmProcess, pipe::Sender, crate::console::Capture)> {
    for program in [binary, jail.jailer.as_path()] {
        if !program.exists() {
            return Err(Error::BinaryNotFound(program.to_path_buf()));
        }
    }
    let Some(netns) = &jail.netns else {
        return Err(Error::Jail(format!(
            "{vm_id} has no network namespace to run in"
        )));
    };
    let netns = format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        std::os::fd::AsRawFd::as_raw_fd(netns.as_ref())
    );
    tokio::fs::create_dir_all(workdir).await?;

    // Firecracker refuses to start if the socket path already exists.
    let sock_path = workdir.join(api_sock);
    if tokio::fs::try_exists(&sock_path).await.unwrap_or(false) {
        tokio::fs::remove_file(&sock_path).await?;
    }
    clear_jail_devices(workdir).await?;
    // The jailer creates its pid file afresh and refuses one that exists.
    let _ = tokio::fs::remove_file(workdir.join("firecracker.pid")).await;

    phases.mark("prespawn");
    let id = crate::jail::sanitize_vm_id(vm_id);
    // Everything the VM needs is already inside the chroot, and every path
    // handed to the API is relative, so firecracker's view of them is
    // unchanged by the pivot. v2 with no --cgroup has the jailer touch no
    // cgroup: the VMM is cloned into its own already.
    let mut args: Vec<std::ffi::OsString> = vec![
        "--id".into(),
        id.into(),
        "--exec-file".into(),
        binary.into(),
        "--uid".into(),
        jail.uid.to_string().into(),
        "--gid".into(),
        jail.gid.to_string().into(),
        "--chroot-base-dir".into(),
        jail.layout.chroot_base.clone().into(),
        "--netns".into(),
        netns.into(),
        "--resource-limit".into(),
        format!("fsize={file_size_limit}").into(),
        "--resource-limit".into(),
        format!("no-file={}", crate::rlimit::OPEN_FILES).into(),
        "--cgroup-version".into(),
        "2".into(),
        "--".into(),
        "--api-sock".into(),
        api_sock.into(),
    ];
    if enable_pci {
        args.push("--enable-pci".into());
    }
    // The jailer execs firecracker in place, so what is cloned into the
    // cgroup and the new PID namespace here is firecracker itself, which
    // stays burrowd's child.
    let spawned = crate::child::spawn_isolated(
        &jail.jailer,
        &args,
        workdir,
        cgroup.as_ref().map(Cgroup::path),
    )
    .await?;

    let outputs: Vec<Box<dyn tokio::io::AsyncRead + Unpin + Send>> = vec![
        Box::new(pipe::Receiver::from_owned_fd(spawned.stdout)?),
        Box::new(pipe::Receiver::from_owned_fd(spawned.stderr)?),
    ];
    let mut process = VmmProcess::new(
        spawned.child,
        Output::Console(workdir.to_path_buf()),
        cgroup,
    );
    let console = crate::console::capture(workdir, outputs)?;
    phases.mark("spawn");
    let console_in = pipe::Sender::from_owned_fd(spawned.stdin)?;
    process.wait_for_socket(&sock_path).await?;
    phases.mark("api_ready");
    Ok((process, console_in, console))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a jailer left in a chroot it is about to reuse is cleared, and
    /// the VM's own files are not.
    #[tokio::test]
    async fn a_reused_chroot_loses_what_the_jailer_made() {
        let root = std::env::temp_dir().join(format!("burrow-jail-{}", std::process::id()));
        let cache = root.join("sys/devices/system/cpu/cpu0/cache/index0");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("level"), "1\n").unwrap();
        std::fs::create_dir_all(root.join("dev/net")).unwrap();
        std::fs::write(root.join("rootfs.ext4"), "disk").unwrap();
        clear_jail_devices(&root).await.unwrap();
        clear_jail_devices(&root).await.unwrap();
        assert!(!root.join("sys").exists() && !root.join("dev").exists());
        assert!(root.join("rootfs.ext4").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
