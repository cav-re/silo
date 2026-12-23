//! The agent as the init of the initramfs the node boots a disk with.
//!
//! A Linux disk booted on the node's kernel is left as it was imported: the
//! node hands the kernel an initramfs holding only this binary as `/init`.
//! As PID 1 it mounts the disk's root partition, named by `root=PARTUUID=`
//! and `rootfstype=` as the kernel would take them and on Btrfs the
//! subvolume holding the system, and makes it the root. It then forks: the
//! child execs this binary again as the agent, named `@burrow-guest` so that
//! systemd leaves it to the last at shutdown as it does a root storage
//! daemon, and serves the node at once; PID 1 waits for the agent's first
//! handshake, which gives the machine its identity, and execs the disk's own
//! init. Nothing is written to the disk, whatever its filesystem. A disk that
//! runs an agent of its own, which `burrow.agent=image` says, is only
//! mounted and booted.
//!
//! The agent is no unit of the disk's init. It and the commands it runs stay
//! in the root cgroup, which the init leaves alone until it shuts down.

/// Where the root is mounted before it becomes `/`.
#[cfg(target_os = "linux")]
const NEW_ROOT: &str = "/root";
/// The agent's name in the process table: systemd spares a process whose
/// name starts with `@` in the kill before it unmounts the root.
#[cfg(target_os = "linux")]
const AGENT_NAME: &std::ffi::CStr = c"@burrow-guest";
/// Set for the agent while PID 1 waits to start the disk's init: the pipe
/// that tells it to.
#[cfg(target_os = "linux")]
const HANDOFF: &str = "BURROW_GUEST_HANDOFF";
/// How long PID 1 waits for the agent's first handshake before it starts
/// the disk's init without one.
#[cfg(target_os = "linux")]
const HANDOFF_TIMEOUT_MS: u16 = 30_000;

/// The inits a disk is handed to when the command line names none, in the
/// order the kernel itself tries them.
const INITS: &[&str] = &["/sbin/init", "/etc/init", "/bin/init", "/bin/sh"];

/// What the kernel command line says about the root.
#[derive(Debug, Default, PartialEq, Eq)]
struct Root {
    partuuid: String,
    fstype: String,
    flags: String,
    is_read_only: bool,
    init: Option<String>,
    /// The disk runs the agent itself.
    is_agent_in_image: bool,
}

fn parse(cmdline: &str) -> Root {
    let mut root = Root::default();
    for arg in cmdline.split_whitespace() {
        match arg.split_once('=') {
            Some(("root", value)) => {
                if let Some(partuuid) = value.strip_prefix("PARTUUID=") {
                    root.partuuid = partuuid.to_ascii_lowercase();
                }
            }
            Some(("rootfstype", value)) => root.fstype = value.into(),
            Some(("rootflags", value)) => root.flags = value.into(),
            Some(("init", value)) => root.init = Some(value.into()),
            Some(("burrow.agent", "image")) => root.is_agent_in_image = true,
            None if arg == "ro" => root.is_read_only = true,
            None if arg == "rw" => root.is_read_only = false,
            _ => {}
        }
    }
    root
}

/// Each partition in the GPT or MBR at the start of `disk`, by its number
/// and its PARTUUID as the kernel names it.
fn partuuids(disk: &[u8]) -> Vec<(u32, String)> {
    let gpt = || {
        let header = disk.get(512..512 + 92)?;
        if &header[..8] != b"EFI PART" {
            return None;
        }
        let entries = usize::try_from(u64::from_le_bytes(header[72..80].try_into().ok()?)).ok()?;
        let count = u32::from_le_bytes(header[80..84].try_into().ok()?);
        let size = u32::from_le_bytes(header[84..88].try_into().ok()?) as usize;
        Some(
            (0..count)
                .filter_map(|index| {
                    let at = entries.checked_mul(512)? + index as usize * size;
                    let entry = disk.get(at..at + 32)?;
                    (entry[..16] != [0; 16]).then(|| (index + 1, guid(&entry[16..32])))
                })
                .collect(),
        )
    };
    if let Some(partitions) = gpt() {
        return partitions;
    }
    if disk.get(510..512) != Some(&[0x55, 0xaa]) {
        return Vec::new();
    }
    let signature = u32::from_le_bytes(disk[440..444].try_into().unwrap());
    (0..4u32)
        .filter(|index| disk[446 + *index as usize * 16 + 4] != 0)
        .map(|index| (index + 1, format!("{signature:08x}-{:02x}", index + 1)))
        .collect()
}

/// A GPT GUID, its first three fields little-endian.
fn guid(bytes: &[u8]) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let reversed = |range: std::ops::Range<usize>| {
        let mut field = bytes[range].to_vec();
        field.reverse();
        hex(&field)
    };
    format!(
        "{}-{}-{}-{}-{}",
        reversed(0..4),
        reversed(4..6),
        reversed(6..8),
        hex(&bytes[8..10]),
        hex(&bytes[10..16])
    )
}

/// Whether this process is the initramfs's init.
#[cfg(target_os = "linux")]
pub fn is_stage() -> bool {
    std::process::id() == 1
        && std::env::args_os().next().as_deref() == Some(std::ffi::OsStr::new("/init"))
}

/// Mounts the root, starts the agent beside it and runs the disk's init.
/// Only returns by failing, which as PID 1 stops the machine with the reason
/// on its console.
#[cfg(target_os = "linux")]
pub fn switch_root() -> ! {
    let Err(err) = run();
    eprintln!("burrow-guest: cannot boot the disk: {err:#}");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn run() -> anyhow::Result<std::convert::Infallible> {
    use anyhow::Context as _;
    use nix::mount::{MsFlags, mount};

    for (fstype, target) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
        let _ = std::fs::create_dir(target);
        mount(
            Some(fstype),
            target,
            Some(fstype),
            MsFlags::empty(),
            None::<&str>,
        )
        .with_context(|| format!("mounting {target}"))?;
    }
    let root = parse(&std::fs::read_to_string("/proc/cmdline")?);
    if root.partuuid.is_empty() || root.fstype.is_empty() {
        anyhow::bail!("the command line names no root=PARTUUID= and rootfstype=");
    }
    let device = wait_for(&root.partuuid)?;
    let _ = std::fs::create_dir(NEW_ROOT);
    let flags = match root.is_read_only {
        true => MsFlags::MS_RDONLY,
        false => MsFlags::empty(),
    };
    mount(
        Some(device.as_path()),
        NEW_ROOT,
        Some(root.fstype.as_str()),
        flags,
        Some(root.flags.as_str()).filter(|flags| !flags.is_empty()),
    )
    .with_context(|| format!("mounting {} as {}", device.display(), root.fstype))?;
    if let Some(subvolume) = root_subvolume(&root, std::path::Path::new(NEW_ROOT)) {
        nix::mount::umount(NEW_ROOT).context("unmounting the Btrfs top level")?;
        let options = match root.flags.as_str() {
            "" => format!("subvol={subvolume}"),
            flags => format!("{flags},subvol={subvolume}"),
        };
        mount(
            Some(device.as_path()),
            NEW_ROOT,
            Some("btrfs"),
            flags,
            Some(options.as_str()),
        )
        .with_context(|| format!("mounting Btrfs subvolume {subvolume}"))?;
    }
    let at = |path: &str| format!("{NEW_ROOT}{path}");
    // What the agent keeps across an upgrade is in /run, which the init
    // mounts nothing over once it is a mount.
    if !root.is_agent_in_image {
        mount(
            Some("tmpfs"),
            at("/run").as_str(),
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=0755"),
        )
        .context("mounting /run")?;
    }
    for target in ["/dev", "/proc", "/sys"] {
        let moved = mount(
            Some(target),
            at(target).as_str(),
            None::<&str>,
            MsFlags::MS_MOVE,
            None::<&str>,
        );
        if moved.is_err() {
            let _ = nix::mount::umount2(target, nix::mount::MntFlags::MNT_DETACH);
        }
    }
    std::env::set_current_dir(NEW_ROOT)?;
    mount(Some("."), "/", None::<&str>, MsFlags::MS_MOVE, None::<&str>)
        .context("moving the root")?;
    nix::unistd::chroot(".").context("entering the root")?;
    std::env::set_current_dir("/")?;
    let init = match &root.init {
        Some(init) => init.clone(),
        None => INITS
            .iter()
            .find(|init| std::path::Path::new(init).exists())
            .context("the disk has no init")?
            .to_string(),
    };
    if !root.is_agent_in_image {
        start_agent()?;
    }
    let argv: Vec<std::ffi::CString> = std::iter::once(init.clone())
        .chain(std::env::args().skip(1))
        .map(std::ffi::CString::new)
        .collect::<Result<_, _>>()?;
    let path = std::ffi::CString::new(init.clone())?;
    nix::unistd::execv(&path, &argv).with_context(|| format!("starting {init}"))
}

/// Starts the agent as a child, and waits for it to say the disk's init may
/// start, or for the time it gets to.
#[cfg(target_os = "linux")]
fn start_agent() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::os::fd::AsRawFd as _;
    let (rx, tx) = nix::unistd::pipe().context("making the handoff pipe")?;
    // The kernel's environment, with the search path a service of the
    // disk's init would have.
    let env: Vec<std::ffi::CString> = std::env::vars()
        .filter(|(key, _)| key != "PATH")
        .map(|(key, value)| format!("{key}={value}"))
        .chain([
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            format!("{HANDOFF}={}", tx.as_raw_fd()),
        ])
        .map(std::ffi::CString::new)
        .collect::<Result<_, _>>()?;
    // SAFETY: nothing else runs in this process yet: the runtime starts in
    // the agent the child execs.
    match unsafe { nix::unistd::fork() }.context("starting the agent")? {
        nix::unistd::ForkResult::Child => {
            drop(rx);
            let Err(err) = nix::unistd::execve(c"/proc/self/exe", &[AGENT_NAME], &env);
            eprintln!("burrow-guest: cannot start the agent: {err}");
            std::process::exit(1);
        }
        nix::unistd::ForkResult::Parent { .. } => {
            drop(tx);
            let mut fds = [nix::poll::PollFd::new(
                std::os::fd::AsFd::as_fd(&rx),
                nix::poll::PollFlags::POLLIN,
            )];
            let _ = nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(HANDOFF_TIMEOUT_MS));
            Ok(())
        }
    }
}

/// The pipe PID 1 waits on, while it does.
#[cfg(target_os = "linux")]
fn handoff() -> Option<std::os::fd::RawFd> {
    std::env::var(HANDOFF).ok()?.parse().ok()
}

/// Keeps the pipe PID 1 waits on from the commands the agent runs, so that
/// [`release`] closing it is the last close.
#[cfg(target_os = "linux")]
pub fn hold_back() {
    if let Some(fd) = handoff() {
        // SAFETY: the descriptor is the pipe the parent handed down, which
        // nothing else in this process uses.
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
        let _ = nix::fcntl::fcntl(
            fd,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
        );
    }
}

/// The agent's first handshake gave the machine its identity, or it needs
/// none for a warm snapshot: the disk's init may start, and reads the
/// machine ID the handshake wrote. Whether it was waiting.
#[cfg(target_os = "linux")]
pub fn release() -> bool {
    let Some(fd) = handoff() else {
        return false;
    };
    // SAFETY: the variable is read and changed by this process alone, and
    // the descriptor is the pipe the parent handed down, owned by nothing
    // else in this process.
    unsafe {
        std::env::remove_var(HANDOFF);
        drop(<std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd));
    }
    true
}

/// Whether the disk's init has yet to start, waiting for [`release`].
#[cfg(target_os = "linux")]
pub fn is_init_pending() -> bool {
    std::env::var_os(HANDOFF).is_some()
        && std::fs::read("/proc/1/cmdline").is_ok_and(|cmdline| cmdline.starts_with(b"/init\0"))
}

/// The subvolume holding the system, for a Btrfs root whose top level does
/// not, as Fedora lays its disks out with `root` and Ubuntu with `@`. A
/// distribution that sets the default subvolume, as openSUSE does, mounts
/// the system without one.
fn root_subvolume(root: &Root, mounted: &std::path::Path) -> Option<String> {
    if root.fstype != "btrfs" || root.flags.contains("subvol") || mounted.join("etc").is_dir() {
        return None;
    }
    let mut found: Vec<String> = std::fs::read_dir(mounted)
        .ok()?
        .flatten()
        .filter(|entry| entry.path().join("etc").is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    found.into_iter().next()
}

/// The device of the partition `partuuid`, once the kernel has found it.
#[cfg(target_os = "linux")]
fn wait_for(partuuid: &str) -> anyhow::Result<std::path::PathBuf> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(device) = find(partuuid) {
            return Ok(device);
        }
        if std::time::Instant::now() > deadline {
            anyhow::bail!("no partition has PARTUUID {partuuid}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Reads each disk's partition table for `partuuid`, and names its
/// partition's device as sysfs does.
#[cfg(target_os = "linux")]
fn find(partuuid: &str) -> Option<std::path::PathBuf> {
    use std::io::Read as _;
    for disk in std::fs::read_dir("/sys/block").ok()?.flatten() {
        let name = disk.file_name().to_string_lossy().into_owned();
        let mut table = vec![0u8; 512 * 34];
        let read = std::fs::File::open(format!("/dev/{name}"))
            .and_then(|mut file| file.read_exact(&mut table));
        if read.is_err() {
            continue;
        }
        let Some((number, _)) = partuuids(&table)
            .into_iter()
            .find(|(_, uuid)| uuid == partuuid)
        else {
            continue;
        };
        for part in std::fs::read_dir(disk.path()).ok()?.flatten() {
            let is_it = std::fs::read_to_string(part.path().join("partition"))
                .is_ok_and(|n| n.trim() == number.to_string());
            if is_it {
                return Some(std::path::Path::new("/dev").join(part.file_name()));
            }
        }
    }
    None
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_is_read_from_the_command_line() {
        assert_eq!(
            parse(
                "console=hvc0 root=PARTUUID=F0A5AD09-8f2d-4c9b-9f5b-0d7a5e6b1c2d \
                 rootfstype=xfs rootflags=subvol=root ro rw quiet"
            ),
            Root {
                partuuid: "f0a5ad09-8f2d-4c9b-9f5b-0d7a5e6b1c2d".into(),
                fstype: "xfs".into(),
                flags: "subvol=root".into(),
                is_read_only: false,
                init: None,
                is_agent_in_image: false,
            }
        );
        let root = parse("root=/dev/vda ro init=/usr/lib/systemd/systemd burrow.agent=image");
        assert_eq!(root.partuuid, "");
        assert!(root.is_read_only);
        assert_eq!(root.init.as_deref(), Some("/usr/lib/systemd/systemd"));
        assert!(root.is_agent_in_image);
    }

    #[test]
    fn partitions_are_named_as_the_kernel_names_them() {
        let mut disk = vec![0u8; 512 * 34];
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        // The second entry, its first empty.
        let entry = 1024 + 128;
        disk[entry] = 0xaf;
        disk[entry + 16..entry + 32].copy_from_slice(&[
            0x09, 0xad, 0xa5, 0xf0, 0x2d, 0x8f, 0x9b, 0x4c, 0x9f, 0x5b, 0x0d, 0x7a, 0x5e, 0x6b,
            0x1c, 0x2d,
        ]);
        assert_eq!(
            partuuids(&disk),
            [(2, "f0a5ad09-8f2d-4c9b-9f5b-0d7a5e6b1c2d".to_string())]
        );

        let mut mbr = vec![0u8; 512 * 34];
        mbr[440..444].copy_from_slice(&0x1234_abcdu32.to_le_bytes());
        mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
        mbr[446 + 16 + 4] = 0x83;
        assert_eq!(partuuids(&mbr), [(2, "1234abcd-02".to_string())]);
        assert!(partuuids(&vec![0u8; 512 * 34]).is_empty());
    }

    /// A Btrfs top level without the system names the subvolume that has
    /// it; any other root, or one the command line names a subvolume of,
    /// is mounted as it is.
    #[test]
    fn a_btrfs_root_boots_the_subvolume_holding_the_system() {
        let dir = std::env::temp_dir().join(format!("burrow-subvol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root/etc")).unwrap();
        std::fs::create_dir_all(dir.join("home/zack")).unwrap();
        let btrfs = parse("root=PARTUUID=x rootfstype=btrfs");
        assert_eq!(root_subvolume(&btrfs, &dir).as_deref(), Some("root"));
        let named = parse("rootfstype=btrfs rootflags=subvol=@");
        assert_eq!(root_subvolume(&named, &dir), None);
        assert_eq!(root_subvolume(&parse("rootfstype=xfs"), &dir), None);
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        assert_eq!(root_subvolume(&btrfs, &dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
