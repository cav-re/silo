//! The jail an e2fsprogs tool runs in on a guest's disk.
//!
//! The process started as [`crate::TOOL`] builds, in a mount namespace of
//! its own, an empty read-only tmpfs holding only the tool, the libraries it
//! loads, the disk at [`DISK`] and any input files at [`input`], and makes it
//! its root. Its child enters a user namespace in which it is the disk's
//! owner and nobody else, and new mount, PID, network, IPC, UTS and cgroup
//! namespaces. The child forks the tool as the PID namespace's first
//! process, with every capability gone for good, `no_new_privs`, memory, CPU,
//! descriptor and file-size limits, and a seccomp allowlist. Each exits as
//! the tool did.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
use serde::{Deserialize, Serialize};

use crate::e2fs::{DISK, input};
use crate::server::IMAGE_FD;

/// Where the jail is built before it becomes the root.
const STAGE: &str = "/tmp";

/// What the parent asks for.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Spec {
    pub tool: PathBuf,
    /// The tool, its libraries and the loader's cache, bound read-only at
    /// their own paths.
    pub files: Vec<PathBuf>,
    /// The disk's path, bound at [`DISK`] once it is seen to be the file
    /// on [`IMAGE_FD`].
    pub image: PathBuf,
    pub inputs: Vec<PathBuf>,
    pub args: Vec<String>,
    pub is_writable: bool,
    pub memory_mib: u64,
    pub cpu_secs: u64,
}

/// Why a jail could not be set up, as the parent tells it from the tool's
/// own exit codes, which e2fsprogs never makes.
pub(crate) const JAIL_FAILED: i32 = 125;

pub fn run(args: &[String]) -> ! {
    let code = match jail(args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("disk tool jail: {err}");
            JAIL_FAILED
        }
    };
    // SAFETY: exits without running anything else.
    unsafe { libc::_exit(code) }
}

fn check(rc: libc::c_int) -> io::Result<()> {
    match rc {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn cstr(path: impl AsRef<OsStr>) -> io::Result<CString> {
    CString::new(path.as_ref().as_bytes()).map_err(io::Error::other)
}

fn jail(args: &[String]) -> io::Result<i32> {
    let spec: Spec = serde_json::from_str(args.first().map_or("", String::as_str))
        .map_err(|err| io::Error::other(format!("reading the request: {err}")))?;
    // SAFETY: plain syscalls on values that outlive them.
    let image = unsafe {
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
        let mut stat: libc::stat = std::mem::zeroed();
        check(libc::fstat(IMAGE_FD, &mut stat))?;
        stat
    };
    // SAFETY: plain syscalls with null or static pointers.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNS))?;
        check(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ))?;
    }
    build_root(&spec, &image)?;
    // Kept across the move to the stage, which leaves no /proc, for the
    // child's user namespace maps.
    let proc = std::fs::File::open("/proc")?;
    // SAFETY: plain syscalls on static strings.
    unsafe {
        check(libc::chdir(cstr(STAGE)?.as_ptr()))?;
        check(libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) as libc::c_int)?;
        check(libc::umount2(c".".as_ptr(), libc::MNT_DETACH))?;
        check(libc::chdir(c"/".as_ptr()))?;
    }
    let (ready_read, ready_write) = pipe()?;
    let (go_read, go_write) = pipe()?;
    // SAFETY: this process has one thread; the child only makes syscalls
    // before it execs or exits.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop((proc, ready_read, go_write));
            let code = match enter(&spec, &image, ready_write, go_read) {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("disk tool jail: {err}");
                    JAIL_FAILED
                }
            };
            // SAFETY: exits without running anything else.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop((ready_write, go_read));
            map_owner(&proc, pid, &image, ready_read, go_write)?;
            drop(proc);
            wait(pid)
        }
    }
}

fn pipe() -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0; 2];
    // SAFETY: a plain syscall filling an array that outlives it.
    check(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })?;
    // SAFETY: both descriptors were just opened, and nothing else owns them.
    Ok(unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    })
}

/// Maps the child's user namespace onto the disk's owner, once it has one:
/// the child is that user there and nobody else on the host, so it reaches
/// the disk by its owner's permission and nothing by anyone else's.
fn map_owner(
    proc: &std::fs::File,
    pid: libc::pid_t,
    image: &libc::stat,
    mut ready: std::fs::File,
    mut go: std::fs::File,
) -> io::Result<()> {
    use std::io::{Read as _, Write as _};
    let mut byte = [0];
    ready.read_exact(&mut byte)?;
    for (map, id) in [("uid_map", image.st_uid), ("gid_map", image.st_gid)] {
        let path = cstr(format!("{pid}/{map}"))?;
        // SAFETY: a plain syscall on a string that outlives it.
        let fd = unsafe {
            libc::openat(
                std::os::fd::AsRawFd::as_raw_fd(proc),
                path.as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        };
        check(fd)?;
        // SAFETY: the descriptor was just opened, and nothing else owns it.
        let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        file.write_all(format!("0 {id} 1").as_bytes())?;
    }
    go.write_all(&byte)
}

/// The child: enters its namespaces as the disk's owner and starts the tool
/// as its PID namespace's first process.
fn enter(
    spec: &Spec,
    image: &libc::stat,
    mut ready: std::fs::File,
    mut go: std::fs::File,
) -> io::Result<i32> {
    use std::io::{Read as _, Write as _};
    // SAFETY: plain syscalls with null or static pointers.
    unsafe {
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
        check(libc::unshare(libc::CLONE_NEWUSER))?;
    }
    ready.write_all(&[1])?;
    let mut byte = [0];
    go.read_exact(&mut byte)?;
    drop((ready, go));
    // SAFETY: plain syscalls with null or static pointers.
    unsafe {
        check(libc::setgroups(0, std::ptr::null()))?;
        check(libc::setresgid(0, 0, 0))?;
        check(libc::setresuid(0, 0, 0))?;
        check(libc::unshare(
            libc::CLONE_NEWNS
                | libc::CLONE_NEWPID
                | libc::CLONE_NEWNET
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | libc::CLONE_NEWCGROUP,
        ))?;
    }
    // SAFETY: this process has one thread; the child only makes syscalls
    // before it execs.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            let err = start(spec, image.st_size as u64);
            eprintln!("disk tool jail: {err}");
            // SAFETY: exits without running anything else.
            unsafe { libc::_exit(JAIL_FAILED) }
        }
        pid => wait(pid),
    }
}

/// `ST_RELATIME`, which musl's `libc` does not name.
const ST_RELATIME: libc::c_ulong = 4096;

/// The mount flags a bind of `target` must keep: a mount copied into a
/// namespace a less privileged user owns keeps them locked.
fn locked_flags(target: &CString) -> io::Result<libc::c_ulong> {
    // SAFETY: a plain syscall filling a value that outlives it.
    let stat = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        check(libc::statvfs(target.as_ptr(), &mut stat))?;
        stat
    };
    let flags = stat.f_flag;
    Ok([
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (ST_RELATIME, libc::MS_RELATIME),
    ]
    .into_iter()
    .filter(|(st, _)| flags & st != 0)
    .fold(0, |all, (_, ms)| all | ms))
}

/// Binds the file open at `source` over an empty file at `target` in the
/// stage, read-only unless `is_writable`, and never executable unless
/// `is_exec`.
fn bind(source: &std::fs::File, target: &Path, is_writable: bool, is_exec: bool) -> io::Result<()> {
    let at = Path::new(STAGE).join(target.strip_prefix("/").unwrap_or(target));
    if let Some(parent) = at.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::File::create(&at)?;
    let from = cstr(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(source)
    ))?;
    let to = cstr(&at)?;
    // SAFETY: plain syscalls on strings that outlive them.
    unsafe {
        check(libc::mount(
            from.as_ptr(),
            to.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ))?;
        let mut flags = libc::MS_BIND
            | libc::MS_REMOUNT
            | libc::MS_NOSUID
            | libc::MS_NODEV
            | locked_flags(&to)?;
        if !is_writable {
            flags |= libc::MS_RDONLY;
        }
        if !is_exec {
            flags |= libc::MS_NOEXEC;
        }
        check(libc::mount(
            std::ptr::null(),
            to.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        ))
    }
}

/// Opens `path` without following a link at its end, for a bind.
fn open_path(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", path.display())))
}

fn build_root(spec: &Spec, image: &libc::stat) -> io::Result<()> {
    // Opened in this namespace, as the user burrowd runs as, before the
    // stage hides anything under it, so each bind is from a mount this
    // namespace holds.
    let files = spec
        .files
        .iter()
        .map(|path| {
            std::fs::File::open(path)
                .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", path.display())))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let disk = open_path(&spec.image)?;
    {
        use std::os::unix::fs::MetadataExt as _;
        let seen = disk.metadata()?;
        if (seen.dev(), seen.ino()) != (image.st_dev, image.st_ino) {
            return Err(io::Error::other(
                "the disk's path no longer names the disk handed over",
            ));
        }
    }
    let inputs = spec
        .inputs
        .iter()
        .map(|path| open_path(path))
        .collect::<io::Result<Vec<_>>>()?;
    let stage = cstr(STAGE)?;
    // SAFETY: plain syscalls on strings that outlive them.
    unsafe {
        check(libc::mount(
            c"tmpfs".as_ptr(),
            stage.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"size=256k,nr_inodes=1024,mode=0755".as_ptr().cast(),
        ))?;
    }
    for (file, path) in files.iter().zip(&spec.files) {
        bind(file, path, false, true)?;
    }
    bind(&disk, Path::new(DISK), spec.is_writable, false)?;
    for (n, file) in inputs.iter().enumerate() {
        bind(file, Path::new(&input(n)), false, false)?;
    }
    drop((files, disk, inputs));
    // SAFETY: a plain syscall on a string that outlives it.
    check(unsafe {
        libc::mount(
            std::ptr::null(),
            stage.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        )
    })
}

/// Waits for the tool, the PID namespace's first process, under a filter
/// that leaves this process nothing else to do, and gives its exit code,
/// or 128 and the signal that killed it.
fn wait(pid: libc::pid_t) -> io::Result<i32> {
    // SAFETY: descriptors this process no longer uses.
    unsafe {
        libc::close(0);
        libc::close(1);
    }
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for call in [
        libc::SYS_wait4,
        libc::SYS_write,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
    ] {
        rules.insert(call, Vec::new());
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        std::env::consts::ARCH
            .try_into()
            .map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)?;
    let program = BpfProgram::try_from(filter).map_err(io::Error::other)?;
    seccompiler::apply_filter(&program).map_err(io::Error::other)?;
    let mut status = 0;
    loop {
        // SAFETY: a plain syscall filling a value that outlives it.
        match unsafe { libc::waitpid(pid, &mut status, 0) } {
            -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
            -1 => return Err(io::Error::last_os_error()),
            _ => break,
        }
    }
    Ok(match libc::WIFSIGNALED(status) {
        true => 128 + libc::WTERMSIG(status),
        false => libc::WEXITSTATUS(status),
    })
}

/// Becomes the tool, and returns only why it could not.
fn start(spec: &Spec, image_bytes: u64) -> io::Error {
    match confine(spec, image_bytes) {
        Ok(never) => match never {},
        Err(err) => err,
    }
}

const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
const SECBIT_NO_SETUID_FIXUP: libc::c_ulong = 1 << 2;
const SECBIT_NO_SETUID_FIXUP_LOCKED: libc::c_ulong = 1 << 3;
const SECBIT_KEEP_CAPS_LOCKED: libc::c_ulong = 1 << 5;
const SECBIT_NO_CAP_AMBIENT_RAISE: libc::c_ulong = 1 << 6;
const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: libc::c_ulong = 1 << 7;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Gives up every capability, in the bounding and ambient sets too, and
/// keeps an exec as this user from granting any back.
fn drop_capabilities() -> io::Result<()> {
    // SAFETY: plain syscalls on values that outlive them.
    unsafe {
        check(libc::prctl(
            libc::PR_SET_SECUREBITS,
            SECBIT_NOROOT
                | SECBIT_NOROOT_LOCKED
                | SECBIT_NO_SETUID_FIXUP
                | SECBIT_NO_SETUID_FIXUP_LOCKED
                | SECBIT_KEEP_CAPS_LOCKED
                | SECBIT_NO_CAP_AMBIENT_RAISE
                | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED,
            0,
            0,
            0,
        ))?;
        for cap in 0..64 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) == -1 {
                match io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINVAL) => break,
                    _ => return Err(io::Error::last_os_error()),
                }
            }
        }
        check(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ))?;
        let header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [CapData::default(); 2];
        check(libc::syscall(libc::SYS_capset, &header, data.as_ptr()) as libc::c_int)?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    }
}

#[cfg(target_env = "gnu")]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type Resource = libc::c_int;

fn limit(resource: Resource, soft: u64, hard: u64) -> io::Result<()> {
    let value = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: a plain syscall on a value that outlives it.
    check(unsafe { libc::setrlimit(resource, &value) })
}

fn confine(spec: &Spec, image_bytes: u64) -> io::Result<std::convert::Infallible> {
    // SAFETY: plain syscalls.
    unsafe {
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
        if libc::syscall(libc::SYS_close_range, 3, u32::MAX, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // A signal ignored by whatever started burrowd stays ignored across
        // exec; a tool past its limits is to die of it.
        for signal in 1..32 {
            if signal != libc::SIGKILL && signal != libc::SIGSTOP {
                libc::signal(signal, libc::SIG_DFL);
            }
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
    let memory = spec.memory_mib << 20;
    limit(libc::RLIMIT_AS, memory, memory)?;
    limit(libc::RLIMIT_CPU, spec.cpu_secs, spec.cpu_secs + 1)?;
    limit(libc::RLIMIT_NOFILE, 32, 32)?;
    let size = if spec.is_writable { image_bytes } else { 0 };
    limit(libc::RLIMIT_FSIZE, size, size)?;
    limit(libc::RLIMIT_CORE, 0, 0)?;
    limit(libc::RLIMIT_MEMLOCK, 0, 0)?;
    drop_capabilities()?;
    let tool = cstr(&spec.tool)?;
    let argv = std::iter::once(Ok(tool.clone()))
        .chain(spec.args.iter().map(cstr))
        .collect::<io::Result<Vec<_>>>()?;
    let env = [
        c"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        c"LANG=C",
        // No /proc/mounts in here: the disk is never mounted.
        c"EXT2FS_NO_MTAB_OK=1",
    ];
    let argv_ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|arg| arg.as_ptr())
        .chain([std::ptr::null()])
        .collect();
    let env_ptrs: Vec<*const libc::c_char> = env
        .iter()
        .map(|var| var.as_ptr())
        .chain([std::ptr::null()])
        .collect();
    for program in filters()? {
        seccompiler::apply_filter(&program).map_err(io::Error::other)?;
    }
    // SAFETY: null-terminated arrays of strings that outlive the call.
    unsafe { libc::execve(tool.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
    Err(io::Error::last_os_error())
}

/// What the tools may call: their loader's start-up, files they open in the
/// jail, reads and writes, memory, time and signals. Anything else kills
/// the tool. `ioctl` is refused rather than fatal: a tool asks a regular
/// file for a block device's geometry and takes no for an answer.
fn filters() -> io::Result<[BpfProgram; 2]> {
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(io::Error::other)?;
    let mut refused: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    refused.insert(libc::SYS_ioctl, Vec::new());
    let refuse = SeccompFilter::new(
        refused,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOTTY as u32),
        arch,
    )
    .map_err(io::Error::other)?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for call in allowed() {
        rules.insert(call, Vec::new());
    }
    let allow = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        arch,
    )
    .map_err(io::Error::other)?;
    Ok([
        BpfProgram::try_from(refuse).map_err(io::Error::other)?,
        BpfProgram::try_from(allow).map_err(io::Error::other)?,
    ])
}

pub(crate) fn allowed() -> Vec<i64> {
    let calls = vec![
        libc::SYS_execve,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_preadv,
        libc::SYS_pwritev,
        libc::SYS_lseek,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_statx,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlinkat,
        libc::SYS_getcwd,
        libc::SYS_fcntl,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_ioctl,
        libc::SYS_fadvise64,
        libc::SYS_fallocate,
        libc::SYS_ftruncate,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_sync_file_range,
        libc::SYS_flock,
        libc::SYS_umask,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_rseq,
        libc::SYS_prlimit64,
        libc::SYS_getrandom,
        libc::SYS_prctl,
        libc::SYS_capget,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getppid,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getrusage,
        libc::SYS_times,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettimeofday,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_ppoll,
        libc::SYS_sched_getaffinity,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    #[cfg(target_arch = "x86_64")]
    let calls = [
        calls,
        vec![
            libc::SYS_arch_prctl,
            libc::SYS_open,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
            libc::SYS_readlink,
            libc::SYS_dup2,
            libc::SYS_time,
            libc::SYS_poll,
        ],
    ]
    .concat();
    calls
}
