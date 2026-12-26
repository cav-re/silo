//! Reading a guest's disk without trusting it.
//!
//! A guest controls every byte of its disk, so the host kernel never mounts
//! one and burrowd never parses one. The reader here does, in a process of
//! its own started from burrowd's binary. Before it reads a byte of the image
//! it confines itself: another user, its own network namespace, memory, CPU
//! and file limits, and a seccomp filter under which it can only read its
//! requests and the image, write its answers, and manage its own memory. It
//! is handed the image as a read-only descriptor and answers over pipes:
//! list a directory, stat a path, read part of a file, or stream a tree as a
//! tar archive.
//!
//! The filesystem is read with `ext4-view`, extended with inode numbers,
//! link counts and extended attributes (`vendor/ext4-view`). It replays a
//! journal in memory rather than ignoring it, so a disk whose guest was
//! stopped mid-transaction reads as the guest would see it on its next boot.
//!
//! Two things are written rather than read, both to a Windows disk before
//! its first boot: its computer name, set in its registry
//! ([`name_windows`]), and the agent, put on its volume as a service when
//! the disk is imported ([`install_windows_agent`]). Each writer is confined
//! the same way, and may write only to the image it is handed.
//!
//! An ext4 disk's journal replay, growth, shrink and the agent put in it run
//! e2fsprogs, each tool in a jail of its own namespaces that holds nothing
//! but the tool and the disk ([`e2fs`]).

mod client;
#[cfg(target_os = "linux")]
mod confine;
pub mod e2fs;
mod gpt;
mod hive;
mod image;
#[cfg(target_os = "linux")]
mod jail;
mod ntfsput;
pub mod protocol;
mod server;
mod winagent;
mod winname;

pub use client::{Limits, Reader, install_windows_agent, name_windows};
pub use image::Image;
pub use winagent::Installed;
pub use winname::{Named, Names};

/// Why a tar stopped when whoever took its chunks stopped taking them.
pub const RECEIVER_GONE: &str = "the archive's receiver went away";

/// The argument burrowd is started with to be a reader.
pub const SUBCOMMAND: &str = "disk-reader";

/// The argument burrowd is started with to name a Windows disk.
pub const NAMER: &str = "disk-namer";

/// The argument burrowd is started with to install the agent on a Windows
/// disk.
pub const AGENT_INSTALLER: &str = "disk-agent";

/// The argument burrowd is started with to run an e2fsprogs tool in a jail.
pub const TOOL: &str = "disk-tool";

/// Becomes a reader and never returns when this process was started as one.
/// Called first thing in `main`, before any thread exists: the seccomp
/// filter a reader installs holds only the thread that installs it.
pub fn run_if_reader() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some(SUBCOMMAND) => server::serve(&args[2..]),
        Some(NAMER) => server::name(&args[2..]),
        Some(AGENT_INSTALLER) => server::install(&args[2..]),
        #[cfg(target_os = "linux")]
        Some(TOOL) => jail::run(&args[2..]),
        _ => {}
    }
}
