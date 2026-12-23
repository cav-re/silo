//! The initramfs a Linux disk booted on the node's kernel boots through.
//!
//! It holds the node's agent as `/init` and nothing else it runs: the agent,
//! started as the initramfs's init, mounts the disk's root partition, ext4,
//! XFS or Btrfs, makes it the root, starts itself beside it as the agent
//! unless the disk runs one of its own, and hands PID 1 to the disk's own
//! init once the agent's first handshake has given the machine its identity
//! (see the agent's `initramfs` module).
//! The disk is never written to, whatever its root filesystem, and every boot
//! gets the agent this node runs. The node writes it once as it starts, from
//! its `--guest-binary`, and links it into each guest's working directory
//! before a boot.

use std::path::{Path, PathBuf};

/// Where the node keeps it, in its data directory.
const FILE: &str = "initramfs.cpio";

/// An uncompressed `newc` cpio archive of `agent` as `/init`, with the
/// directories it mounts on and the console it writes to.
pub fn cpio(agent: &[u8]) -> Vec<u8> {
    const DIR: u32 = 0o040_755;
    let mut archive = Vec::with_capacity(agent.len() + 1024);
    let entries: [Entry; 6] = [
        ("dev", DIR, (0, 0), b""),
        ("dev/console", 0o020_600, (5, 1), b""),
        ("proc", DIR, (0, 0), b""),
        ("sys", DIR, (0, 0), b""),
        ("root", DIR, (0, 0), b""),
        ("init", 0o100_755, (0, 0), agent),
    ];
    for (ino, (name, mode, rdev, data)) in (1..).zip(entries) {
        entry(&mut archive, ino, name, mode, rdev, data);
    }
    entry(&mut archive, 0, "TRAILER!!!", 0, (0, 0), b"");
    archive
}

/// An entry: its path, its mode, its device number and its contents.
type Entry<'a> = (&'a str, u32, (u32, u32), &'a [u8]);

fn entry(archive: &mut Vec<u8>, ino: u32, name: &str, mode: u32, rdev: (u32, u32), data: &[u8]) {
    let nlink = if mode & 0o170_000 == 0o040_000 { 2 } else { 1 };
    let fields = [
        ino,
        mode,
        0,
        0,
        nlink,
        0,
        u32::try_from(data.len()).expect("an agent under 4 GiB"),
        0,
        0,
        rdev.0,
        rdev.1,
        name.len() as u32 + 1,
        0,
    ];
    archive.extend_from_slice(b"070701");
    for field in fields {
        archive.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    archive.extend_from_slice(name.as_bytes());
    archive.push(0);
    pad(archive);
    archive.extend_from_slice(data);
    pad(archive);
}

fn pad(archive: &mut Vec<u8>) {
    archive.resize(archive.len().next_multiple_of(4), 0);
}

/// Writes the initramfs of the agent at `agent` into `data_dir`, replacing
/// the one an earlier start wrote. A guest booted from that one keeps its own
/// link to it.
pub async fn write(data_dir: &Path, agent: &Path) -> std::io::Result<PathBuf> {
    let archive = cpio(&tokio::fs::read(agent).await?);
    let path = data_dir.join(FILE);
    let next = data_dir.join(format!("{FILE}.next"));
    tokio::fs::write(&next, archive).await?;
    tokio::fs::rename(&next, &path).await?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry read back: its name, mode, device and data.
    type Entry = (String, u32, (u32, u32), Vec<u8>);

    /// Reads a `newc` archive back as the kernel unpacks it.
    fn entries(mut archive: &[u8]) -> Vec<Entry> {
        let mut entries = Vec::new();
        let mut at = 0usize;
        loop {
            assert_eq!(&archive[..6], b"070701", "an entry starts at {at}");
            let field = |index: usize| {
                let hex = std::str::from_utf8(&archive[6 + index * 8..14 + index * 8]).unwrap();
                u32::from_str_radix(hex, 16).unwrap()
            };
            let (mode, size, rdev, name_len) = (
                field(1),
                field(6) as usize,
                (field(9), field(10)),
                field(11) as usize,
            );
            let name = std::str::from_utf8(&archive[110..110 + name_len - 1])
                .unwrap()
                .to_string();
            assert_eq!(archive[110 + name_len - 1], 0);
            let data_at = (110 + name_len).next_multiple_of(4);
            let data = archive[data_at..data_at + size].to_vec();
            let next = (data_at + size).next_multiple_of(4);
            at += next;
            archive = &archive[next..];
            if name == "TRAILER!!!" {
                assert!(archive.is_empty());
                return entries;
            }
            entries.push((name, mode, rdev, data));
        }
    }

    /// The archive holds the agent as an executable `/init`, the console
    /// device it writes to and the directories it mounts on, all 4-byte
    /// aligned as `newc` has them, and nothing else.
    #[test]
    fn the_initramfs_is_the_agent_as_init() {
        let agent: Vec<u8> = (0..4099u32).map(|n| n as u8).collect();
        let dir = |name: &str| (name.to_string(), 0o040_755, (0, 0), Vec::new());
        assert_eq!(
            entries(&cpio(&agent)),
            [
                dir("dev"),
                ("dev/console".into(), 0o020_600, (5, 1), Vec::new()),
                dir("proc"),
                dir("sys"),
                dir("root"),
                ("init".into(), 0o100_755, (0, 0), agent),
            ]
        );
    }

    /// The node's archive is replaced whole on each start.
    #[tokio::test]
    async fn the_node_writes_its_agent_s_initramfs() {
        let dir = tempfile::tempdir().unwrap();
        let agent = dir.path().join("burrow-guest");
        std::fs::write(&agent, b"old").unwrap();
        let path = write(dir.path(), &agent).await.unwrap();
        std::fs::write(&agent, b"new agent").unwrap();
        assert_eq!(write(dir.path(), &agent).await.unwrap(), path);
        assert_eq!(entries(&std::fs::read(&path).unwrap())[5].3, b"new agent");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
