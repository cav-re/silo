//! Names inside a VM's working directory, resolved so that nothing a VMM
//! leaves there leads burrowd anywhere else.
//!
//! A jailed VMM owns its working directory, so it can replace any name in it
//! with a symlink, and burrowd runs as root. Every name burrowd uses there is
//! therefore resolved beneath a descriptor for the directory with no symlink
//! followed (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` on Linux,
//! `O_RESOLVE_BENEATH | O_NOFOLLOW_ANY` on macOS), owners and modes are set
//! through the descriptor opened, and a VMM socket is connected to only once
//! its peer is the directory's owner: the VMM's jail uid, or root for a VMM
//! run unjailed.
//!
//! The directory's own path is trusted: burrowd made it, in a directory the
//! VMM cannot write.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use nix::fcntl::OFlag;
use nix::sys::stat::Mode;

/// A directory held open, which names are resolved beneath.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
}

/// A name opened without being opened for I/O, to hand to an API that takes
/// a path. On Linux [`Pinned::path`] reaches the inode through the
/// descriptor, so nothing done to the name since changes what it reaches.
#[derive(Debug)]
pub struct Pinned {
    fd: OwnedFd,
    path: PathBuf,
}

impl Pinned {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        File::from(self.fd.try_clone()?).metadata()
    }

    /// Links what is pinned at `to`, a path that names nothing yet.
    pub fn link_to(&self, to: &Path) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        nix::unistd::linkat(
            nix::fcntl::AT_FDCWD,
            &self.path,
            nix::fcntl::AT_FDCWD,
            to,
            nix::fcntl::AtFlags::AT_SYMLINK_FOLLOW,
        )?;
        #[cfg(not(target_os = "linux"))]
        std::fs::hard_link(&self.path, to)?;
        Ok(())
    }
}

impl AsRef<Path> for Pinned {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsFd for Pinned {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// A name whose directory is held open, for the calls that never follow a
/// last component (unlink, rename, mkdir, mkfifo, bind, link): its
/// [`At::path`] resolves the directory through the descriptor and leaves only
/// the name itself to resolve.
#[derive(Debug)]
pub struct At {
    _parent: Dir,
    path: PathBuf,
}

impl At {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Dir {
    /// Opens `path`, a directory burrowd trusts: one it made where no VMM
    /// can write, or one already held open, as an [`At::path`] reaches it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let fd = nix::fcntl::open(
            path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            fd,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory's path through its descriptor on Linux, for paths
    /// beneath it that [`split`] then takes: valid while it is held.
    pub fn through(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        return proc_fd(&self.fd);
        #[cfg(not(target_os = "linux"))]
        return self.path.clone();
    }

    /// The names in the directory.
    pub fn names(&self) -> io::Result<Vec<std::ffi::OsString>> {
        #[cfg(target_os = "linux")]
        let listed = std::fs::read_dir(proc_fd(&self.fd))?;
        #[cfg(not(target_os = "linux"))]
        let listed = std::fs::read_dir(&self.path)?;
        listed.map(|entry| Ok(entry?.file_name())).collect()
    }

    /// The uid the directory belongs to, which is who its VMM runs as.
    pub fn owner(&self) -> io::Result<u32> {
        Ok(nix::sys::stat::fstat(&self.fd)?.st_uid)
    }

    /// The directory `rel` beneath this one.
    pub fn dir(&self, rel: impl AsRef<Path>) -> io::Result<Dir> {
        let rel = rel.as_ref();
        if rel.as_os_str().is_empty() {
            return Ok(Self {
                fd: self.fd.try_clone()?,
                path: self.path.clone(),
            });
        }
        let fd = self.resolve(rel, OFlag::O_RDONLY | OFlag::O_DIRECTORY, 0)?;
        Ok(Self {
            fd,
            path: self.path.join(rel),
        })
    }

    /// Opens `rel` with `flags`, creating it with `mode` where they say to.
    pub fn open_with(&self, rel: impl AsRef<Path>, flags: OFlag, mode: u32) -> io::Result<File> {
        Ok(File::from(self.resolve(rel.as_ref(), flags, mode)?))
    }

    /// Opens the regular file `rel` for reading.
    pub fn file(&self, rel: impl AsRef<Path>) -> io::Result<File> {
        regular(self.open_with(rel, OFlag::O_RDONLY | OFlag::O_NONBLOCK, 0)?)
    }

    /// Opens the regular file `rel` for writing, creating it with `mode` or
    /// emptying it.
    pub fn create(&self, rel: impl AsRef<Path>, mode: u32) -> io::Result<File> {
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC | OFlag::O_NONBLOCK;
        regular(self.open_with(rel, flags, mode)?)
    }

    /// Creates `rel` with `mode`, failing if anything is there.
    pub fn create_new(&self, rel: impl AsRef<Path>, mode: u32) -> io::Result<File> {
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL;
        self.open_with(rel, flags, mode)
    }

    pub fn read(&self, rel: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut self.file(rel)?, &mut bytes)?;
        Ok(bytes)
    }

    /// Writes `bytes` to `rel`, readable by its owner alone.
    pub fn write(&self, rel: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut self.create(rel, 0o600)?, bytes)
    }

    /// Opens `rel` for nothing but to name it, whatever it is.
    pub fn pin(&self, rel: impl AsRef<Path>) -> io::Result<Pinned> {
        let rel = rel.as_ref();
        let fd = self.resolve(rel, PIN, 0)?;
        #[cfg(target_os = "linux")]
        let path = proc_fd(&fd);
        #[cfg(not(target_os = "linux"))]
        let path = self.path.join(rel);
        Ok(Pinned { fd, path })
    }

    /// `rel` with its directory resolved beneath this one and held open; see
    /// [`At`].
    pub fn at(&self, rel: impl AsRef<Path>) -> io::Result<At> {
        let rel = rel.as_ref();
        let name = rel
            .file_name()
            .filter(|_| matches!(rel.components().next_back(), Some(Component::Normal(_))))
            .ok_or_else(|| invalid(rel))?;
        let parent = self.dir(rel.parent().unwrap_or(Path::new("")))?;
        #[cfg(target_os = "linux")]
        let path = proc_fd(&parent.fd).join(name);
        #[cfg(not(target_os = "linux"))]
        let path = parent.path.join(name);
        Ok(At {
            _parent: parent,
            path,
        })
    }

    /// Hands `rel` to `owner` with `mode`, through a descriptor for what is
    /// there, which a symlink never is.
    #[cfg(target_os = "linux")]
    pub fn own(
        &self,
        rel: impl AsRef<Path>,
        owner: Option<(u32, u32)>,
        mode: impl Into<Option<u32>>,
    ) -> io::Result<()> {
        own_fd(
            self.resolve(rel.as_ref(), PIN, 0)?.as_fd(),
            owner,
            mode.into(),
        )
    }

    /// Hands `rel` to `owner` with `mode`, refusing a symlink. macOS opens no
    /// socket to change it through, and runs no VMM under a uid of its own,
    /// so the name is changed without following it.
    #[cfg(not(target_os = "linux"))]
    pub fn own(
        &self,
        rel: impl AsRef<Path>,
        owner: Option<(u32, u32)>,
        mode: impl Into<Option<u32>>,
    ) -> io::Result<()> {
        let at = self.at(rel)?;
        if std::fs::symlink_metadata(at.path())?.is_symlink() {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let (uid, gid) = owner.unzip();
        std::os::unix::fs::lchown(at.path(), uid, gid)?;
        if let Some(mode) = mode.into() {
            nix::sys::stat::fchmodat(
                nix::fcntl::AT_FDCWD,
                at.path(),
                Mode::from_bits_truncate(mode as _),
                nix::sys::stat::FchmodatFlags::NoFollowSymlink,
            )?;
        }
        Ok(())
    }

    /// Hands the directory itself to `owner` with `mode`.
    pub fn own_self(
        &self,
        owner: Option<(u32, u32)>,
        mode: impl Into<Option<u32>>,
    ) -> io::Result<()> {
        own_fd(self.fd.as_fd(), owner, mode.into())
    }

    /// Makes the directory `rel` with `mode`, beneath this one.
    pub fn create_dir(&self, rel: impl AsRef<Path>, mode: u32) -> io::Result<()> {
        let at = self.at(rel)?;
        nix::unistd::mkdir(at.path(), Mode::from_bits_truncate(mode as _))?;
        Ok(())
    }

    /// Removes the file `rel`, if it is there.
    pub fn remove_file(&self, rel: impl AsRef<Path>) -> io::Result<()> {
        match self.at(rel).and_then(|at| std::fs::remove_file(at.path())) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    /// Removes the tree at `rel`, if it is there.
    pub fn remove_dir_all(&self, rel: impl AsRef<Path>) -> io::Result<()> {
        match self
            .at(rel)
            .and_then(|at| std::fs::remove_dir_all(at.path()))
        {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    /// Renames `from` to `to`, both beneath this directory.
    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        std::fs::rename(self.at(from)?.path(), self.at(to)?.path())
    }

    /// Connects to the socket `rel`, served by the directory's owner.
    pub fn connect(&self, rel: impl AsRef<Path>) -> io::Result<std::os::unix::net::UnixStream> {
        let socket = self.socket(rel.as_ref())?;
        let stream = std::os::unix::net::UnixStream::connect(&socket)?;
        expect_peer(stream.as_fd(), self.owner()?)?;
        Ok(stream)
    }

    /// [`Dir::connect`], without blocking.
    pub async fn connect_async(&self, rel: impl AsRef<Path>) -> io::Result<tokio::net::UnixStream> {
        let socket = self.socket(rel.as_ref())?;
        let stream = tokio::net::UnixStream::connect(&socket).await?;
        expect_peer(stream.as_fd(), self.owner()?)?;
        Ok(stream)
    }

    /// The socket `rel`, to connect to: through its descriptor on Linux.
    #[cfg(target_os = "linux")]
    fn socket(&self, rel: &Path) -> io::Result<Pinned> {
        let socket = self.pin(rel)?;
        match std::os::unix::fs::FileTypeExt::is_socket(&socket.metadata()?.file_type()) {
            true => Ok(socket),
            false => Err(not_a_socket(&self.path.join(rel))),
        }
    }

    /// The socket `rel`, to connect to by path: macOS opens no socket, and
    /// runs no VMM under a uid of its own.
    #[cfg(not(target_os = "linux"))]
    fn socket(&self, rel: &Path) -> io::Result<PathBuf> {
        let at = self.at(rel)?;
        let meta = std::fs::symlink_metadata(at.path())?;
        match std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()) {
            true => Ok(at.path().to_path_buf()),
            false => Err(not_a_socket(at.path())),
        }
    }

    fn resolve(&self, rel: &Path, flags: OFlag, mode: u32) -> io::Result<OwnedFd> {
        if rel.is_absolute()
            || rel
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(invalid(rel));
        }
        // openat2 refuses O_PATH beside any flag but a few, O_NOCTTY among them.
        let flags = match flags == PIN {
            true => flags | OFlag::O_CLOEXEC,
            false => flags | OFlag::O_CLOEXEC | OFlag::O_NOCTTY,
        };
        open_beneath(&self.fd, rel, flags, mode).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("{}: {err}", self.path.join(rel).display()),
            )
        })
    }
}

#[cfg(target_os = "linux")]
const PIN: OFlag = OFlag::O_PATH;
#[cfg(not(target_os = "linux"))]
const PIN: OFlag = OFlag::O_RDONLY.union(OFlag::O_NONBLOCK);

#[cfg(target_os = "linux")]
fn open_beneath(dir: &OwnedFd, rel: &Path, flags: OFlag, mode: u32) -> io::Result<OwnedFd> {
    use nix::fcntl::{OpenHow, ResolveFlag, openat2};
    let how = OpenHow::new()
        .flags(flags)
        .mode(Mode::from_bits_truncate(mode))
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    Ok(openat2(dir, rel, how)?)
}

#[cfg(target_os = "macos")]
fn open_beneath(dir: &OwnedFd, rel: &Path, flags: OFlag, mode: u32) -> io::Result<OwnedFd> {
    /// open(2): resolution may not leave the directory descriptor.
    const O_RESOLVE_BENEATH: libc::c_int = 0x1000;
    let beneath = OFlag::from_bits_retain(libc::O_NOFOLLOW_ANY | O_RESOLVE_BENEATH);
    Ok(nix::fcntl::openat(
        dir,
        rel,
        flags | beneath,
        Mode::from_bits_truncate(mode as _),
    )?)
}

#[cfg(target_os = "linux")]
fn proc_fd(fd: impl AsFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd()))
}

fn not_a_socket(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not a socket", path.display()),
    )
}

fn invalid(rel: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not a plain name beneath a directory", rel.display()),
    )
}

fn regular(file: File) -> io::Result<File> {
    match file.metadata()?.is_file() {
        true => Ok(file),
        false => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )),
    }
}

/// Sets the owner and mode of what `fd` is open on, which may be open with
/// `O_PATH`.
fn own_fd(fd: BorrowedFd<'_>, owner: Option<(u32, u32)>, mode: Option<u32>) -> io::Result<()> {
    let (uid, gid) = owner.unzip();
    // SAFETY: fd is a live descriptor and the empty path is NUL-terminated;
    // AT_EMPTY_PATH makes the call act on fd itself.
    #[cfg(target_os = "linux")]
    let owned = unsafe {
        libc::fchownat(
            fd.as_raw_fd(),
            c"".as_ptr(),
            uid.unwrap_or(u32::MAX),
            gid.unwrap_or(u32::MAX),
            libc::AT_EMPTY_PATH,
        )
    };
    // SAFETY: fd is a live descriptor.
    #[cfg(not(target_os = "linux"))]
    let owned = unsafe {
        libc::fchown(
            fd.as_raw_fd(),
            uid.unwrap_or(u32::MAX),
            gid.unwrap_or(u32::MAX),
        )
    };
    if owned != 0 {
        return Err(io::Error::last_os_error());
    }
    let Some(mode) = mode else {
        return Ok(());
    };
    // An O_PATH descriptor takes no fchmod, but its /proc link reaches
    // exactly its inode.
    #[cfg(target_os = "linux")]
    nix::sys::stat::fchmodat(
        nix::fcntl::AT_FDCWD,
        proc_fd(fd).as_path(),
        Mode::from_bits_truncate(mode),
        nix::sys::stat::FchmodatFlags::FollowSymlink,
    )?;
    #[cfg(not(target_os = "linux"))]
    nix::sys::stat::fchmod(fd, Mode::from_bits_truncate(mode as _))?;
    Ok(())
}

/// The uid of the process on the other end of a Unix socket, as it was when
/// it bound or connected.
pub fn peer_uid(socket: BorrowedFd<'_>) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let cred =
            nix::sys::socket::getsockopt(&socket, nix::sys::socket::sockopt::PeerCredentials)?;
        Ok(cred.uid())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: socket is a live descriptor and both out-pointers are valid.
        if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

/// Refuses a connection whose peer is not `uid`.
pub fn expect_peer(socket: BorrowedFd<'_>, uid: u32) -> io::Result<()> {
    match peer_uid(socket)? {
        peer if peer == uid => Ok(()),
        peer => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the socket's peer is uid {peer}, not {uid}"),
        )),
    }
}

/// The uid burrowd runs as, which an unjailed VMM runs as too.
pub fn own_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// `path` split into its directory, held open and trusted, and its last
/// component, resolved beneath it.
///
/// What follows takes such a path: a name in a working directory, or in a
/// directory beneath one that [`Dir::at`] holds open.
pub fn split(path: &Path) -> io::Result<(Dir, &Path)> {
    let name = path.file_name().ok_or_else(|| invalid(path))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    Ok((
        Dir::open(parent.unwrap_or(Path::new(".")))?,
        Path::new(name),
    ))
}

/// Opens the regular file at `path` for reading.
pub fn open(path: &Path) -> io::Result<File> {
    let (dir, name) = split(path)?;
    dir.file(name)
}

/// Opens what is at `path` with `flags`, creating it with `mode` where they
/// say to.
pub fn open_with(path: &Path, flags: OFlag, mode: u32) -> io::Result<File> {
    let (dir, name) = split(path)?;
    dir.open_with(name, flags, mode)
}

/// Opens the regular file at `path` for reading and writing.
pub fn open_rw(path: &Path) -> io::Result<File> {
    regular(open_with(path, OFlag::O_RDWR | OFlag::O_NONBLOCK, 0)?)
}

/// Creates the file at `path` with `mode`, failing if anything is there.
pub fn create_new(path: &Path, mode: u32) -> io::Result<File> {
    let (dir, name) = split(path)?;
    dir.create_new(name, mode)
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let (dir, name) = split(path)?;
    dir.read(name)
}

pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (dir, name) = split(path)?;
    dir.write(name, bytes)
}

/// Links the regular file at `from` at `to`, a path that names nothing yet.
/// A plain `link` would link a symlink at `from` itself, for whatever later
/// opens `to` to follow.
pub fn hard_link(from: &Path, to: &Path) -> io::Result<()> {
    let (dir, name) = split(from)?;
    let file = dir.pin(name)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", from.display()),
        ));
    }
    file.link_to(to)
}

/// Copies the regular file at `from` over the one at `to`, creating it
/// readable by its owner alone.
pub fn copy(from: &Path, to: &Path) -> io::Result<u64> {
    let mut source = open(from)?;
    let (dir, name) = split(to)?;
    io::copy(&mut source, &mut dir.create(name, 0o600)?)
}

/// Hands what is at `path` to `owner` with `mode`.
pub fn own(path: &Path, owner: Option<(u32, u32)>, mode: impl Into<Option<u32>>) -> io::Result<()> {
    let (dir, name) = split(path)?;
    dir.own(name, owner, mode)
}

/// Connects to the VMM socket at `path`.
pub fn connect(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    let (dir, name) = split(path)?;
    dir.connect(name)
}

/// [`connect`], without blocking.
pub async fn connect_async(path: &Path) -> io::Result<tokio::net::UnixStream> {
    let (dir, name) = split(path)?;
    dir.connect_async(name).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("burrow-beneath-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        dir
    }

    /// A workdir whose every name a VMM could have planted is a symlink out
    /// of it.
    fn planted(name: &str) -> (PathBuf, PathBuf) {
        let root = scratch(name);
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"host").unwrap();
        let workdir = root.join("work");
        std::fs::create_dir_all(&workdir).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), workdir.join("file")).unwrap();
        std::os::unix::fs::symlink(&outside, workdir.join("dir")).unwrap();
        (root, workdir)
    }

    fn is_refused(result: io::Result<impl std::fmt::Debug>) -> bool {
        result.is_err()
    }

    #[test]
    fn a_planted_symlink_is_refused_for_every_operation() {
        let (root, workdir) = planted("refused");
        let secret = root.join("outside/secret");
        let mode = std::fs::metadata(&secret).unwrap().mode();
        let dir = Dir::open(&workdir).unwrap();
        assert!(is_refused(dir.file("file")), "read");
        assert!(is_refused(dir.read("file")), "read");
        assert!(is_refused(dir.create("file", 0o600)), "write");
        assert!(is_refused(dir.write("file", b"guest")), "write");
        assert!(is_refused(dir.pin("file")), "pin");
        assert!(is_refused(dir.dir("dir")), "directory");
        assert!(is_refused(dir.file("dir/secret")), "through a directory");
        assert!(
            is_refused(dir.create("dir/new", 0o600)),
            "create through a directory"
        );
        assert!(
            is_refused(dir.at("dir/secret")),
            "a name through a directory"
        );
        assert!(is_refused(dir.own("file", None, 0o777)), "chmod");
        assert!(is_refused(dir.connect("file")), "connect");
        assert!(is_refused(dir.file("../outside/secret")), "dot-dot");
        assert!(is_refused(dir.file(&secret)), "absolute");
        assert_eq!(std::fs::read(&secret).unwrap(), b"host");
        assert_eq!(std::fs::metadata(&secret).unwrap().mode(), mode, "chmod");
        assert!(!root.join("outside/new").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_planted_symlink_is_unlinked_not_followed() {
        let (root, workdir) = planted("unlinked");
        let dir = Dir::open(&workdir).unwrap();
        assert!(is_refused(dir.remove_file("dir/secret")));
        assert!(is_refused(dir.remove_dir_all("dir/secret")));
        dir.remove_file("file").unwrap();
        dir.remove_dir_all("dir").unwrap();
        assert!(root.join("outside/secret").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A path through a directory held open names only what is beneath it,
    /// and a symlink there is refused like one in the working directory.
    #[test]
    fn a_path_through_a_held_directory_stays_beneath_it() {
        let (root, workdir) = planted("held");
        std::fs::create_dir(workdir.join("sub")).unwrap();
        std::os::unix::fs::symlink(root.join("outside/secret"), workdir.join("sub/link")).unwrap();
        let dir = Dir::open(&workdir).unwrap();
        let at = dir.at("sub/new").unwrap();
        write(at.path(), b"data").unwrap();
        assert_eq!(read(at.path()).unwrap(), b"data");
        assert_eq!(std::fs::read(workdir.join("sub/new")).unwrap(), b"data");
        let link = dir.at("sub/link").unwrap();
        assert!(is_refused(read(link.path())), "read");
        assert!(is_refused(write(link.path(), b"guest")), "write");
        assert!(is_refused(open_rw(link.path())), "read and write");
        assert!(is_refused(own(link.path(), None, 0o777)), "chmod");
        assert!(
            is_refused(read(&workdir.join("file"))),
            "a name in the directory"
        );
        assert_eq!(std::fs::read(root.join("outside/secret")).unwrap(), b"host");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plain_names_work_as_paths_would() {
        let root = scratch("plain");
        let dir = Dir::open(&root).unwrap();
        dir.write("sub/file", b"data").unwrap();
        assert_eq!(dir.read("sub/file").unwrap(), b"data");
        assert_eq!(
            std::fs::read(dir.pin("sub/file").unwrap().path()).unwrap(),
            b"data"
        );
        dir.rename("sub/file", "moved").unwrap();
        assert_eq!(std::fs::read(root.join("moved")).unwrap(), b"data");
        dir.own("moved", None, 0o640).unwrap();
        assert_eq!(
            std::fs::metadata(root.join("moved")).unwrap().mode() & 0o777,
            0o640
        );
        dir.create_dir("made", 0o700).unwrap();
        assert!(root.join("made").is_dir());
        dir.remove_dir_all("sub").unwrap();
        dir.remove_dir_all("sub").unwrap();
        assert!(!root.join("sub").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_socket_is_connected_to_beneath_its_directory() {
        let root = scratch("socket");
        let listener = std::os::unix::net::UnixListener::bind(root.join("api.sock")).unwrap();
        let stream = connect(&root.join("api.sock")).unwrap();
        assert_eq!(peer_uid(stream.as_fd()).unwrap(), own_uid());
        Dir::open(&root)
            .unwrap()
            .own("api.sock", None, 0o600)
            .unwrap();
        drop(listener);
        std::fs::write(root.join("file"), b"x").unwrap();
        assert!(connect(&root.join("file")).is_err(), "not a socket");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_peer_that_is_not_the_expected_uid_is_refused() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        expect_peer(a.as_fd(), own_uid()).unwrap();
        let err = expect_peer(a.as_fd(), own_uid() + 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
