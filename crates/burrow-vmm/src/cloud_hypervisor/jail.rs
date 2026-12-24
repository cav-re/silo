//! Confinement for Cloud Hypervisor, which has no jailer of its own.
//!
//! burrowd runs itself again as a short helper ([`HELPER_ARG`]), which builds
//! the jail and execs the VMM inside it:
//!
//! - started inside the VM's cgroup, cloned into it with `clone3`,
//!   so the VMM it forks is counted and capped from its first instruction;
//! - new mount, IPC, PID and network namespaces. The VMM is PID 1 of its own
//!   and sees no other process; its NIC is a tap descriptor burrowd opened and
//!   handed over the API socket, so it needs no network of its own either;
//! - a root that is a fresh read-only tmpfs mounted over the VM's working
//!   directory, holding the working directory itself at [`VMM_WORKDIR`] (no
//!   setuid, devices, executables or symlinks followed), device nodes for
//!   `/dev/kvm` and, for an on-demand restore, `/dev/userfaultfd` (both owned
//!   by the jail uid) and `/dev/urandom`, and, read-only at their
//!   own paths, the host files the VM config names absolutely (the UEFI
//!   firmware). Nothing else of the host's filesystem exists inside;
//! - every capability dropped, bounding set included, then the jail's uid and
//!   gid with no supplementary groups, `no_new_privs`, and a parent-death
//!   signal, so the VMM does not outlive the helper;
//! - its file size and open file limits;
//! - a seccomp filter under Cloud Hypervisor's own that refuses a new
//!   namespace: `clone` with a `CLONE_NEW*` flag, `unshare` and `setns`, and
//!   `clone3`, whose flags a filter cannot read, as unimplemented, so the
//!   libc falls back to `clone`. io_uring stays open: Cloud Hypervisor's
//!   default build serves block I/O through it;
//! - an empty environment: burrowd's carries the object store's credentials.
//!
//! The helper stays as the namespace's parent, reaping the VMM and exiting
//! with its status, so burrowd supervises it as it would the VMM itself; a
//! SIGTERM to the helper kills the VMM and reaps it before exiting. Inside,
//! Cloud Hypervisor's own seccomp filter stays on and its Landlock is enabled
//! for the working directory alone.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The first argument that makes burrowd the helper instead of itself.
pub const HELPER_ARG: &str = "__cloud-hypervisor-jail";

/// Where the VM's working directory is inside the jail, and the VMM's cwd.
pub const VMM_WORKDIR: &str = "/work";

/// What a jailed VMM makes the userfaultfd of an on-demand restore with.
pub(crate) const USERFAULTFD: &str = "/dev/userfaultfd";

/// How Cloud Hypervisor is confined on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChJail {
    /// The binary that runs as the helper: burrowd itself, as [`pin`] keeps
    /// it.
    pub helper: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

impl ChJail {
    /// A jail whose helper is this very binary, pinned so it can still be
    /// started once the file it was run from has been replaced.
    pub fn new(uid: u32, gid: u32) -> std::io::Result<Self> {
        Ok(Self {
            helper: pin(Path::new("/proc/self/exe"))?,
            uid,
            gid,
        })
    }
}

/// Copies `binary` into a sealed memfd held for the life of the process and
/// returns the path that executes it.
///
/// `/proc/self/exe` is no answer on its own: exec reopens the file, which a
/// filesystem that cannot reopen an unlinked inode (virtiofs, NFS) refuses
/// with ENOENT once the binary is replaced, failing every VMM start until
/// burrowd restarts.
#[cfg(target_os = "linux")]
pub fn pin(binary: &Path) -> std::io::Result<PathBuf> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, OwnedFd};

    const MFD_EXEC: libc::c_uint = 0x10;
    let name = c"burrowd-helper";
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: `name` is NUL-terminated; the flags are memfd_create's own.
    let mut fd = unsafe { libc::memfd_create(name.as_ptr(), flags | MFD_EXEC) };
    if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        // A kernel before 6.3, which has no MFD_EXEC and makes every memfd
        // executable.
        // SAFETY: as above.
        fd = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    }
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned a descriptor this process owns.
    let memfd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut file = std::fs::File::from(memfd);
    std::io::copy(&mut std::fs::File::open(binary)?, &mut file)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: F_ADD_SEALS takes the seals as its one argument.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = file.into_raw_fd();
    Ok(PathBuf::from(format!("/proc/self/fd/{fd}")))
}

#[cfg(not(target_os = "linux"))]
pub fn pin(binary: &Path) -> std::io::Result<PathBuf> {
    Ok(binary.to_path_buf())
}

/// What the helper is told, as JSON in its one argument after [`HELPER_ARG`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Plan {
    pub workdir: PathBuf,
    pub uid: u32,
    pub gid: u32,
    /// Host files bound read-only into the jail at the same absolute path.
    pub read_only: Vec<PathBuf>,
    /// The largest file the VMM may write.
    pub file_size: u64,
    /// Whether `/dev/userfaultfd` is made in the jail, which only a restore
    /// that fills memory on demand needs.
    pub is_userfaultfd_needed: bool,
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl Plan {
    /// What the helper is run with.
    pub(crate) fn helper_args(&self) -> Vec<std::ffi::OsString> {
        vec![
            HELPER_ARG.into(),
            serde_json::to_string(self)
                .expect("a plan serialises")
                .into(),
        ]
    }
}

/// The host files a VM config names by absolute path, which have to be bound
/// into the jail where the VMM will look for them: the boot files, and a TPM
/// emulator's socket, which a read-only bind still lets the VMM connect to.
/// Everything else in it is relative to the working directory.
pub(crate) fn absolute_paths(vm_config: &serde_json::Value) -> Vec<PathBuf> {
    ["kernel", "firmware", "initramfs"]
        .iter()
        .filter_map(|field| vm_config["payload"][field].as_str())
        .chain(vm_config["tpm"]["socket"].as_str())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .collect()
}

/// Turns Cloud Hypervisor's Landlock on for a VM config, allowing the working
/// directory. The config-derived rules Cloud Hypervisor adds itself
/// cover the disks, kernel and firmware; the directory is allowed as a whole
/// because a snapshot is written into it and a hotplugged volume is opened
/// from it, neither of which exists when the ruleset is made.
pub(crate) fn set_landlock(vm_config: &mut serde_json::Value) {
    vm_config["landlock_enable"] = serde_json::json!(true);
    vm_config["landlock_rules"] = serde_json::json!([{ "path": VMM_WORKDIR, "access": "rw" }]);
}

/// Points a snapshot's NICs at the descriptors handed over with the restore,
/// one per queue pair, which Cloud Hypervisor applies only to a NIC the
/// config records as descriptor-backed with as many.
pub(crate) fn address_nics(vm_config: &mut serde_json::Value) {
    let nics = vm_config["net"].as_array_mut().into_iter().flatten();
    for nic in nics.filter_map(serde_json::Value::as_object_mut) {
        let pairs = nic
            .get("num_queues")
            .and_then(serde_json::Value::as_u64)
            .map_or(1, |queues| (queues / 2).max(1));
        nic.remove("tap");
        nic.insert("fds".into(), serde_json::json!(vec![-1; pairs as usize]));
    }
}

/// Runs as the helper and never returns, when this process was started as
/// one; returns at once otherwise. Called first thing in `main`, before any
/// thread exists: a process with threads cannot unshare its mount namespace.
pub fn run_if_helper() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|arg| arg != HELPER_ARG) {
        return;
    }
    let plan = args
        .next()
        .and_then(|plan| serde_json::from_str::<Plan>(&plan.to_string_lossy()).ok());
    let Some(plan) = plan else {
        eprintln!("cloud-hypervisor jail: no plan");
        std::process::exit(125);
    };
    #[cfg(target_os = "linux")]
    match linux::supervise(&plan) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("cloud-hypervisor jail: {err}");
            std::process::exit(125);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!(
            "cloud-hypervisor jail: {} cannot be jailed off Linux",
            plan.program.display()
        );
        std::process::exit(125);
    }
}

/// Opens a multi-queue tap the way Cloud Hypervisor would by name, a
/// descriptor per queue pair, for it to be handed the descriptors instead:
/// attaching to a tap needs `CAP_NET_ADMIN`, which the jailed VMM does not
/// have.
#[cfg(target_os = "linux")]
pub(crate) fn open_tap(name: &str, pairs: usize) -> std::io::Result<Vec<std::os::fd::OwnedFd>> {
    (0..pairs).map(|_| open_tap_queue(name)).collect()
}

#[cfg(target_os = "linux")]
fn open_tap_queue(name: &str) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt as _;

    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    if name.len() >= libc::IFNAMSIZ {
        return Err(std::io::Error::other(format!(
            "tap name {name} is too long"
        )));
    }
    let tun: OwnedFd = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?
        .into();
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR | libc::IFF_MULTI_QUEUE)
            as libc::c_short,
        _pad: [0; 22],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: TUNSETIFF reads and writes an ifreq, which `req` is laid out as.
    if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(tun)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use nix::mount::{MntFlags, MsFlags, mount, umount2};
    use nix::sched::{CloneFlags, unshare};
    use nix::sys::signal::{SigSet, Signal, kill};
    use nix::sys::stat::{Mode, SFlag, mknod};
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::{ForkResult, Gid, Uid, fexecve, fork};

    use super::{Plan, VMM_WORKDIR};

    /// The helper's own half: unshares, forks the VMM into the new
    /// namespaces and waits for it.
    pub(super) fn supervise(plan: &Plan) -> std::io::Result<i32> {
        // Opened before the pivot hides the host, and exec'd by descriptor.
        let program = std::fs::File::open(&plan.program)?;
        let args = plan
            .args
            .iter()
            .map(|arg| CString::new(arg.as_str()))
            .collect::<Result<Vec<_>, _>>()?;
        let argv: Vec<CString> = std::iter::once(CString::new("cloud-hypervisor")?)
            .chain(args)
            .collect();

        let signals = {
            let mut set = SigSet::empty();
            for signal in [
                Signal::SIGTERM,
                Signal::SIGINT,
                Signal::SIGHUP,
                Signal::SIGCHLD,
            ] {
                set.add(signal);
            }
            set
        };
        signals.thread_block()?;
        unshare(
            CloneFlags::CLONE_NEWNS
                | CloneFlags::CLONE_NEWIPC
                | CloneFlags::CLONE_NEWPID
                | CloneFlags::CLONE_NEWNET,
        )?;
        // SAFETY: this process has one thread; the child only makes system
        // calls on memory prepared above before it execs.
        let child = match unsafe { fork() }? {
            ForkResult::Child => {
                let err: std::io::Result<()> = confine(plan).and_then(|()| {
                    SigSet::empty().thread_set_mask()?;
                    crate::rlimit::confine_self(plan.file_size)?;
                    // Whatever the VMM creates, its sockets and snapshots among
                    // them, is its own alone.
                    nix::sys::stat::umask(Mode::from_bits_truncate(0o077));
                    match fexecve(&program, &argv, &[] as &[CString])? {}
                });
                eprintln!(
                    "cloud-hypervisor jail: {}",
                    err.err().map_or_else(String::new, |err| err.to_string())
                );
                // SAFETY: leaving the forked child without unwinding.
                unsafe { libc::_exit(126) }
            }
            ForkResult::Parent { child } => child,
        };
        loop {
            match signals.wait()? {
                Signal::SIGCHLD => match waitpid(child, Some(WaitPidFlag::WNOHANG))? {
                    WaitStatus::Exited(_, code) => return Ok(code),
                    WaitStatus::Signaled(_, signal, _) => return Ok(128 + signal as i32),
                    _ => {}
                },
                _ => {
                    let _ = kill(child, Signal::SIGKILL);
                }
            }
        }
    }

    /// Builds the jail around the process that is about to become the VMM:
    /// PID 1 of its namespace, still root, about to be nobody.
    fn confine(plan: &Plan) -> std::io::Result<()> {
        let root = &plan.workdir;
        let owned = Some((plan.uid, plan.gid));
        let devices = [
            ("kvm", 0o600, owned, true),
            ("userfaultfd", 0o600, owned, false),
            ("urandom", 0o666, None, true),
        ]
        .into_iter()
        .filter(|(name, ..)| *name != "userfaultfd" || plan.is_userfaultfd_needed)
        .filter_map(|(name, mode, owner, is_required)| {
            match std::fs::metadata(Path::new("/dev").join(name)) {
                Ok(meta) => Some(Ok((name, meta.rdev(), mode, owner))),
                Err(err) if !is_required && err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => Some(Err(err)),
            }
        })
        .collect::<Vec<_>>();
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )?;
        // The working directory is held open across the tmpfs that covers it,
        // and bound back in through the descriptor.
        let workdir = std::fs::File::open(root)?;
        // The tmpfs a sealed snapshot goes through is a mount of its own in
        // the working directory, held open the same way.
        let scratch = crate::scratch::open_mounted(root)?;
        mount(
            Some("tmpfs"),
            root,
            Some("tmpfs"),
            MsFlags::MS_NOSUID,
            Some("mode=0755,size=1m"),
        )?;
        let inside = |path: &str| root.join(path.trim_start_matches('/'));
        std::fs::create_dir(inside(VMM_WORKDIR))?;
        mount(
            Some(
                Path::new("/proc/self/fd")
                    .join(workdir.as_raw_fd().to_string())
                    .as_path(),
            ),
            &inside(VMM_WORKDIR),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )?;
        mount(
            None::<&str>,
            &inside(VMM_WORKDIR),
            None::<&str>,
            MsFlags::MS_BIND
                | MsFlags::MS_REMOUNT
                | MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOEXEC
                | MsFlags::from_bits_retain(libc::MS_NOSYMFOLLOW),
            None::<&str>,
        )?;
        drop(workdir);
        if let Some(scratch) = scratch {
            // Named beneath the working directory, which the VMM owns.
            let point =
                crate::beneath::Dir::open(&inside(VMM_WORKDIR))?.pin(crate::scratch::DIR)?;
            mount(
                Some(
                    Path::new("/proc/self/fd")
                        .join(scratch.as_raw_fd().to_string())
                        .as_path(),
                ),
                point.path(),
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )?;
        }

        std::fs::create_dir(inside("/dev"))?;
        for device in devices {
            let (name, rdev, mode, owner) = device?;
            let path = inside("/dev").join(name);
            mknod(&path, SFlag::S_IFCHR, Mode::from_bits_truncate(mode), rdev)?;
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::chown(&path, Some(uid), Some(gid))?;
            }
        }
        for file in &plan.read_only {
            let target = inside(&file.to_string_lossy());
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::File::create(&target)?;
            mount(
                Some(file.as_path()),
                &target,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )?;
            mount(
                None::<&str>,
                &target,
                None::<&str>,
                MsFlags::MS_BIND
                    | MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV,
                None::<&str>,
            )?;
        }

        nix::unistd::chdir(root)?;
        nix::unistd::pivot_root(".", ".")?;
        umount2(".", MntFlags::MNT_DETACH)?;
        nix::unistd::chdir("/")?;
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | MsFlags::MS_NOSUID,
            None::<&str>,
        )?;
        nix::unistd::chdir(VMM_WORKDIR)?;

        for cap in 0..=libc::c_ulong::from(u8::MAX) {
            // SAFETY: PR_CAPBSET_DROP takes a capability number and nothing
            // else. Past the last one the kernel knows it fails, and the
            // loop is done.
            if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } < 0 {
                break;
            }
        }
        nix::unistd::setgroups(&[])?;
        let (uid, gid) = (Uid::from_raw(plan.uid), Gid::from_raw(plan.gid));
        nix::unistd::setresgid(gid, gid, gid)?;
        nix::unistd::setresuid(uid, uid, uid)?;
        nix::sys::prctl::set_no_new_privs()?;
        // After the uid change, which clears it.
        nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)?;
        refuse_namespaces()
    }

    /// Installs the filter that refuses the VMM a namespace of its own
    /// making, beneath the one Cloud Hypervisor installs.
    pub(super) fn refuse_namespaces() -> std::io::Result<()> {
        use std::collections::BTreeMap;

        use seccompiler::{
            BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
            SeccompFilter, SeccompRule,
        };

        let arch = std::env::consts::ARCH
            .try_into()
            .map_err(std::io::Error::other)?;
        let namespaces = [
            libc::CLONE_NEWNS,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
        ]
        .into_iter()
        .map(|flag| {
            let flag = flag as u64;
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )
            .and_then(|condition| SeccompRule::new(vec![condition]))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(std::io::Error::other)?;
        let refused = SeccompFilter::new(
            BTreeMap::from([
                (libc::SYS_clone, namespaces),
                (libc::SYS_unshare, Vec::new()),
                (libc::SYS_setns, Vec::new()),
            ]),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .map_err(std::io::Error::other)?;
        let unimplemented = SeccompFilter::new(
            BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::ENOSYS as u32),
            arch,
        )
        .map_err(std::io::Error::other)?;
        for filter in [refused, unimplemented] {
            let program = BpfProgram::try_from(filter).map_err(std::io::Error::other)?;
            seccompiler::apply_filter(&program).map_err(std::io::Error::other)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A burrowd replaced on a virtiofs mount failed every Cloud Hypervisor
    /// start with ENOENT until it restarted, because the helper was exec'd
    /// from a file that no longer opened.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pinned_helper_runs_once_its_file_is_gone() {
        let dir = std::env::temp_dir().join(format!("burrow-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let binary = dir.join("helper");
        std::fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
        let pinned = pin(&binary).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let status = std::process::Command::new(&pinned)
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// The helper is burrowd with the plan in one argument, which it reads
    /// back unchanged.
    #[test]
    fn the_helper_is_handed_the_whole_plan() {
        let plan = Plan {
            workdir: "/var/lib/burrow/jail/cloud-hypervisor/sbx-1/root".into(),
            uid: 65534,
            gid: 65534,
            read_only: vec!["/usr/local/share/cloud-hypervisor/CLOUDHV_EFI.fd".into()],
            file_size: 3 << 30,
            is_userfaultfd_needed: false,
            program: "/usr/local/bin/cloud-hypervisor".into(),
            args: vec!["--api-socket".into(), "path=ch.sock".into()],
        };
        let args = plan.helper_args();
        assert_eq!(args.len(), 2);
        assert_eq!(args[0], HELPER_ARG);
        let read: Plan = serde_json::from_str(&args[1].to_string_lossy()).unwrap();
        assert_eq!(read, plan);
    }

    /// Paths in the config are relative to the working directory, except
    /// what the node keeps for every VM, which has to be bound in.
    #[test]
    fn only_absolute_payload_paths_are_bound_in() {
        let linux = json!({ "payload": { "kernel": "vmlinux", "cmdline": "console=hvc0" } });
        assert!(absolute_paths(&linux).is_empty());
        let windows = json!({ "payload": { "firmware": "/usr/local/share/cloud-hypervisor/CLOUDHV_EFI.fd" } });
        assert_eq!(absolute_paths(&windows).len(), 1);
        let tpm = json!({ "payload": { "firmware": "firmware.fd" }, "tpm": { "socket": "/var/lib/swtpm/burrow/sbx_a/swtpm.sock" } });
        assert_eq!(
            absolute_paths(&tpm),
            vec![PathBuf::from("/var/lib/swtpm/burrow/sbx_a/swtpm.sock")]
        );
    }

    #[test]
    fn landlock_allows_the_working_directory_alone() {
        let mut vm = json!({ "payload": { "kernel": "vmlinux" } });
        set_landlock(&mut vm);
        assert_eq!(vm["landlock_enable"], true);
        assert_eq!(
            vm["landlock_rules"],
            json!([{ "path": "/work", "access": "rw" }])
        );
    }

    #[test]
    fn a_restored_nic_takes_its_tap_as_descriptors() {
        let mut vm = json!({ "net": [{
            "id": "net0",
            "tap": "bt3",
            "mac": "06:00:0a:00:00:0e",
            "num_queues": 4,
        }] });
        address_nics(&mut vm);
        assert_eq!(
            vm["net"],
            json!([{ "id": "net0", "fds": [-1, -1], "mac": "06:00:0a:00:00:0e", "num_queues": 4 }])
        );
    }

    /// A process under the filter can thread and fork, but cannot make or
    /// join a namespace.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_jailed_vmm_makes_no_namespace() {
        // SAFETY: the child makes only raw syscalls before it exits.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || linux::refuse_namespaces().is_err()
                {
                    libc::_exit(2);
                }
                let refused = libc::unshare(libc::CLONE_NEWNET) < 0
                    && *libc::__errno_location() == libc::EPERM
                    && libc::syscall(libc::SYS_clone3, 0, 0) < 0
                    && *libc::__errno_location() == libc::ENOSYS;
                let forked = libc::fork();
                if forked == 0 {
                    libc::_exit(0);
                }
                let mut status = 0;
                libc::waitpid(forked, &mut status, 0);
                libc::_exit(if refused && forked > 0 && status == 0 {
                    0
                } else {
                    1
                });
            }
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        }
    }
}
