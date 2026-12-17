//! Puts the node's agent into a Linux disk image as a systemd service, for a
//! disk import that asks for it. The root filesystem, the largest ext4
//! partition on the GPT disk, is edited with debugfs at the partition's
//! offset, so nothing is mounted.

use std::path::Path;

use tonic::Status;

/// Where the agent goes, and the unit that starts it.
const AGENT: &str = "/usr/local/bin/burrow-guest";
const UNIT: &str = "\
[Unit]
Description=Cav Silo guest agent

[Service]
ExecStart=/usr/local/bin/burrow-guest
Restart=always
RestartSec=1
KillMode=process

[Install]
WantedBy=multi-user.target
";
/// A restore hook giving each sandbox SSH host keys of its own.
const SSH_HOOK: &str = "\
#!/bin/sh
command -v ssh-keygen >/dev/null || exit 0
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A
systemctl try-restart ssh.service sshd.service 2>/dev/null
exit 0
";

/// The protective MBR, the GPT header and the first 128 entries.
const GPT_BYTES: usize = 512 * 34;
const EXT4_MAGIC: u16 = 0xef53;

/// Installs the agent at `agent` into the disk image at `image`, using
/// `scratch` for the files debugfs copies in.
pub async fn install(image: &Path, agent: &Path, scratch: &Path) -> Result<(), Status> {
    let refuse = |why: String| Status::failed_precondition(format!("installing the agent: {why}"));
    let io = |err: std::io::Error| Status::internal(format!("installing the agent: {err}"));
    let disk = read_at(image, 0, GPT_BYTES).await.map_err(io)?;
    let partitions = partitions(&disk).ok_or_else(|| refuse("the disk has no GPT".into()))?;
    let mut root = None;
    for (offset, bytes) in partitions {
        let superblock = read_at(image, offset + 1024, 1024).await.map_err(io)?;
        if u16::from_le_bytes([superblock[0x38], superblock[0x39]]) == EXT4_MAGIC
            && root.is_none_or(|(_, largest)| bytes > largest)
        {
            root = Some((offset, bytes));
        }
    }
    let (offset, _) = root.ok_or_else(|| refuse("the disk has no ext4 partition".into()))?;
    tokio::fs::create_dir_all(scratch).await.map_err(io)?;
    let (unit, hook, empty) = (
        scratch.join("unit"),
        scratch.join("hook"),
        scratch.join("empty"),
    );
    for (path, text) in [(&unit, UNIT), (&hook, SSH_HOOK), (&empty, "")] {
        tokio::fs::write(path, text).await.map_err(io)?;
    }
    let device = format!("{}?offset={offset}", argument(image)?);
    let put = |dir: &str, name: &str, from: &Path, mode: &str| {
        Ok::<_, Status>(format!(
            "{}cd {dir}\nrm {name}\nwrite {} {name}\nsif {name} mode {mode}\n\
             sif {name} uid 0\nsif {name} gid 0\n",
            mkdirs(dir),
            argument(from)?
        ))
    };
    let wants = "/etc/systemd/system/multi-user.target.wants";
    let commands = [
        put("/usr/local/bin", "burrow-guest", agent, "0100755")?,
        put(
            "/etc/systemd/system",
            "burrow-guest.service",
            &unit,
            "0100644",
        )?,
        format!(
            "{}cd {wants}\nrm burrow-guest.service\n\
             symlink burrow-guest.service /etc/systemd/system/burrow-guest.service\n",
            mkdirs(wants)
        ),
        put("/etc/cloud", "cloud-init.disabled", &empty, "0100644")?,
        put("/etc/burrow/restore.d", "ssh-host-keys", &hook, "0100755")?,
    ]
    .concat();
    debugfs(&["-w", "-f", "-", &device], Some(commands))
        .await
        .map_err(io)?;
    for (at, expected) in [
        (AGENT.to_string(), agent.to_path_buf()),
        ("/etc/systemd/system/burrow-guest.service".into(), unit),
    ] {
        let back = scratch.join("back");
        let dumped = debugfs(
            &["-R", &format!("dump {at} {}", argument(&back)?), &device],
            None,
        )
        .await;
        let is_same = dumped.is_ok()
            && tokio::fs::read(&back).await.map_err(io)?
                == tokio::fs::read(&expected).await.map_err(io)?;
        if !is_same {
            return Err(refuse(format!("{at} does not read back as written")));
        }
    }
    Ok(())
}

/// debugfs commands making `dir` and each directory above it that is
/// missing; one that exists fails and debugfs goes on.
fn mkdirs(dir: &str) -> String {
    dir.match_indices('/')
        .skip(1)
        .map(|(at, _)| &dir[..at])
        .chain([dir])
        .map(|dir| format!("mkdir {dir}\n"))
        .collect()
}

/// Each partition's offset and length in bytes.
fn partitions(disk: &[u8]) -> Option<Vec<(u64, u64)>> {
    let header = disk.get(512..512 + 92)?;
    if &header[..8] != b"EFI PART" {
        return None;
    }
    let entries = u64::from_le_bytes(header[72..80].try_into().ok()?);
    let count = u32::from_le_bytes(header[80..84].try_into().ok()?) as usize;
    let size = u32::from_le_bytes(header[84..88].try_into().ok()?) as usize;
    let base = usize::try_from(entries).ok()?.checked_mul(512)?;
    Some(
        (0..count)
            .filter_map(|index| disk.get(base + index * size..base + index * size + 48))
            .filter(|entry| entry[..16] != [0; 16])
            .map(|entry| {
                let lba = |at: usize| u64::from_le_bytes(entry[at..at + 8].try_into().unwrap());
                (lba(32) * 512, (lba(40) + 1).saturating_sub(lba(32)) * 512)
            })
            .collect(),
    )
}

async fn read_at(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut buf = vec![0; len];
    file.read_exact(&mut buf).await?;
    Ok(buf)
}

/// debugfs splits its commands' arguments on whitespace.
fn argument(path: &Path) -> Result<String, Status> {
    path.to_str()
        .filter(|path| !path.contains(char::is_whitespace))
        .map(str::to_owned)
        .ok_or_else(|| Status::internal(format!("debugfs cannot name {}", path.display())))
}

async fn debugfs(args: &[&str], commands: Option<String>) -> std::io::Result<()> {
    let mut child = tokio::process::Command::new("debugfs")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped");
    if let Some(commands) = commands {
        tokio::io::AsyncWriteExt::write_all(&mut stdin, commands.as_bytes()).await?;
    }
    drop(stdin);
    match child.wait().await? {
        status if status.success() => Ok(()),
        status => Err(std::io::Error::other(format!("debugfs {status}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gpt(partitions: &[(u64, u64)]) -> Vec<u8> {
        let mut disk = vec![0u8; GPT_BYTES];
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        for (index, (first, last)) in partitions.iter().enumerate() {
            let entry = 1024 + index * 128;
            disk[entry] = 0xaf;
            disk[entry + 32..entry + 40].copy_from_slice(&first.to_le_bytes());
            disk[entry + 40..entry + 48].copy_from_slice(&last.to_le_bytes());
        }
        disk
    }

    #[test]
    fn every_missing_directory_is_made() {
        assert_eq!(mkdirs("/a/b/c"), "mkdir /a\nmkdir /a/b\nmkdir /a/b/c\n");
    }

    #[test]
    fn partitions_are_read_from_the_gpt() {
        assert_eq!(
            partitions(&gpt(&[(2048, 4095), (4096, 4096 + 2047)])),
            Some(vec![(2048 * 512, 2048 * 512), (4096 * 512, 2048 * 512)])
        );
        assert_eq!(partitions(&vec![0; GPT_BYTES]), None);
    }

    /// Against a real ext4 partition where the node's tools are installed.
    #[tokio::test]
    async fn the_agent_and_its_unit_go_into_the_largest_ext4_partition() {
        let dir = std::env::temp_dir().join(format!("burrow-diskagent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (small, root) = (dir.join("small.ext4"), dir.join("root.ext4"));
        for (path, mib) in [(&small, "4M"), (&root, "8M")] {
            let made = std::process::Command::new("mkfs.ext4")
                .args(["-q", "-F"])
                .arg(path)
                .arg(mib)
                .status();
            if !made.is_ok_and(|status| status.success()) {
                return;
            }
        }
        let mut image = gpt(&[(2048, 2048 + 8191), (2048 + 8192, 2048 + 8192 + 16383)]);
        image.resize(2048 * 512, 0);
        image.extend(std::fs::read(&small).unwrap());
        image.extend(std::fs::read(&root).unwrap());
        image.resize(image.len() + 34 * 512, 0);
        let disk = dir.join("disk.raw");
        std::fs::write(&disk, &image).unwrap();
        let agent = dir.join("agent");
        std::fs::write(&agent, b"#!/bin/sh\n").unwrap();
        install(&disk, &agent, &dir.join("scratch")).await.unwrap();
        let listing = std::process::Command::new("debugfs")
            .args(["-R", "ls -l /usr/local/bin"])
            .arg(format!("{}?offset={}", disk.display(), (2048 + 8192) * 512))
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&listing.stdout).contains("burrow-guest"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
