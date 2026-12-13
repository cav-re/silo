//! Pseudo-terminal support for interactive exec.
//!
//! Without a pty, programs see a pipe and change behaviour: no colour, no
//! progress bars, and REPLs (python, node) refuse to run interactively. The
//! child gets the slave side as its controlling terminal; the agent reads and
//! writes the master.

use std::io;
use std::os::fd::{OwnedFd, RawFd};

use nix::pty::{OpenptyResult, Winsize, openpty};

use crate::unix::asyncfd::AsyncPipe;

pub fn winsize(rows: u32, cols: u32) -> Winsize {
    Winsize {
        // Zero would make the terminal unusable; fall back to a sane default.
        ws_row: if rows == 0 { 24 } else { rows as u16 },
        ws_col: if cols == 0 { 80 } else { cols as u16 },
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

pub struct Pty {
    /// Master end for reading child output.
    pub reader: AsyncPipe,
    /// A duplicate of the master for writing input and resizing. Duplicating
    /// avoids putting the single fd behind a lock shared by both directions.
    pub writer: AsyncPipe,
    /// Slave end; hand copies to the child, then drop it in the parent or
    /// reads on the master never see EOF.
    pub slave: OwnedFd,
}

/// Opens a pty pair sized to `rows`x`cols`.
pub fn open(rows: u32, cols: u32) -> io::Result<Pty> {
    let OpenptyResult { master, slave } = openpty(&winsize(rows, cols), None)
        .map_err(|err| io::Error::from_raw_os_error(err as i32))?;
    // `openpty` leaves both ends inheritable, so every command spawned while
    // this session runs would hold its terminal.
    close_on_exec(&master)?;
    close_on_exec(&slave)?;
    let duplicate = master.try_clone()?;
    Ok(Pty {
        reader: AsyncPipe::new(master)?,
        writer: AsyncPipe::new(duplicate)?,
        slave,
    })
}

fn close_on_exec(fd: &OwnedFd) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `fd` is open for the duration of the call.
    if unsafe { nix::libc::fcntl(fd.as_raw_fd(), nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Hands the slave side to `uid`, as a login would.
///
/// The mode is the one `login` and `su` leave a terminal in: readable and
/// writable by its user, writable by the `tty` group where the image has one.
pub fn own(slave: &OwnedFd, uid: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `slave` is an open fd for the duration of both calls.
    unsafe {
        if nix::libc::fchown(slave.as_raw_fd(), uid, u32::MAX) < 0 {
            return Err(io::Error::last_os_error());
        }
        if nix::libc::fchmod(slave.as_raw_fd(), 0o620) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

nix::ioctl_write_ptr_bad!(set_winsize, nix::libc::TIOCSWINSZ, Winsize);

pub fn resize(fd: RawFd, rows: u32, cols: u32) -> io::Result<()> {
    let size = winsize(rows, cols);
    // SAFETY: the fd is a pty master and `size` outlives the call.
    unsafe { set_winsize(fd, &size) }
        .map(|_| ())
        .map_err(|err| io::Error::from_raw_os_error(err as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn is_cloexec(fd: RawFd) -> bool {
        // SAFETY: F_GETFD only reads the flags of an fd the caller holds open.
        let flags = unsafe { nix::libc::fcntl(fd, nix::libc::F_GETFD) };
        flags >= 0 && flags & nix::libc::FD_CLOEXEC != 0
    }

    /// No command inherits another session's terminal: every end the agent
    /// holds closes on exec.
    #[tokio::test]
    async fn every_end_of_a_pty_closes_on_exec() {
        let pty = open(24, 80).unwrap();
        assert!(is_cloexec(pty.reader.raw_fd()));
        assert!(is_cloexec(pty.writer.raw_fd()));
        assert!(is_cloexec(pty.slave.as_raw_fd()));
    }
}
