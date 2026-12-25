//! A tmpfs in a VM's working directory, which a sealed snapshot is written to
//! and a sealed restore read from, so guest memory reaches persistent disk
//! only sealed ([`crate::sealed`]).
//!
//! It is mounted before the VMM starts, so a jail made from the working
//! directory takes it along, and unmounted once the VMM is gone. Pages
//! written to it count against the memory cgroup of whoever writes them: the
//! VMM's for a snapshot, which is raised for the snapshot's length, and
//! burrowd's for a restore it decrypts.

use std::io;
use std::path::{Path, PathBuf};

/// The tmpfs, in the working directory.
pub const DIR: &str = "mem";

pub fn path(workdir: &Path) -> PathBuf {
    workdir.join(DIR)
}

/// A tmpfs [`mount`] made, unmounted when dropped unless [`Mounted::keep`]
/// hands it to a VM that came up, whose teardown unmounts it.
#[must_use]
pub struct Mounted(Option<PathBuf>);

impl Mounted {
    pub fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        if let Some(workdir) = self.0.take() {
            unmount(&workdir);
        }
    }
}

/// Mounts a fresh tmpfs of at most `size_mib` at [`DIR`], owned by `owner` or
/// root, 0700. One left mounted by a VMM that died with burrowd is replaced.
#[cfg(target_os = "linux")]
pub fn mount(workdir: &Path, owner: Option<(u32, u32)>, size_mib: u64) -> io::Result<Mounted> {
    use nix::mount::{MsFlags, mount};
    unmount(workdir);
    let workdir = crate::beneath::Dir::open(workdir)?;
    match workdir.create_dir(DIR, 0o700) {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => return Err(err),
        _ => {}
    }
    // Mounted through a descriptor for the directory, which nothing the VMM
    // has put in its place can redirect.
    let point = workdir.pin(DIR)?;
    if !point.metadata()?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            workdir.path().join(DIR).display()
        )));
    }
    let (uid, gid) = owner.unwrap_or((0, 0));
    let options = format!("mode=0700,uid={uid},gid={gid},size={size_mib}m");
    mount(
        Some("tmpfs"),
        point.path(),
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(options.as_str()),
    )?;
    Ok(Mounted(Some(workdir.path().to_path_buf())))
}

#[cfg(not(target_os = "linux"))]
pub fn mount(workdir: &Path, _owner: Option<(u32, u32)>, _size_mib: u64) -> io::Result<Mounted> {
    std::fs::create_dir_all(path(workdir))?;
    Ok(Mounted(Some(workdir.to_path_buf())))
}

/// Unmounts the tmpfs, if one is there, and removes its mount point.
pub fn unmount(workdir: &Path) {
    let dir = path(workdir);
    #[cfg(target_os = "linux")]
    while is_mounted(&dir) {
        if nix::mount::umount2(
            &dir,
            nix::mount::MntFlags::MNT_DETACH | nix::mount::MntFlags::UMOUNT_NOFOLLOW,
        )
        .is_err()
        {
            break;
        }
    }
    let _ = std::fs::remove_dir(&dir);
}

/// The tmpfs in `workdir`, open, when one is mounted there: for a jail to
/// bind in beside the working directory.
#[cfg(target_os = "linux")]
pub(crate) fn open_mounted(workdir: &Path) -> io::Result<Option<std::fs::File>> {
    match is_mounted(&path(workdir)) {
        true => crate::beneath::Dir::open(workdir)?
            .open_with(
                DIR,
                nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
                0,
            )
            .map(Some),
        false => Ok(None),
    }
}

#[cfg(target_os = "linux")]
fn is_mounted(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (
        std::fs::symlink_metadata(dir),
        dir.parent().map(std::fs::metadata),
    ) {
        (Ok(own), Some(Ok(parent))) => own.is_dir() && own.dev() != parent.dev(),
        _ => false,
    }
}
