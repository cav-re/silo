//! Finds a Linux disk image's root filesystem, the largest ext4 partition on
//! the GPT or MBR disk, and puts the node's agent into it as a systemd service for a
//! disk import that asks for it. The filesystem is edited with debugfs at the
//! partition's offset, so nothing is mounted. A Windows disk gets the
//! node's Windows agent as a service from a confined installer
//! ([`install_windows`]).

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

/// The protective MBR, the GPT header and the first 128 entries.
const GPT_BYTES: usize = 512 * 34;
const EXT4_MAGIC: u16 = 0xef53;

/// A partition of a GPT or MBR disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// Its first byte, and its length in bytes.
    pub offset: u64,
    pub bytes: u64,
    /// Its unique partition GUID, as the kernel's `root=PARTUUID=` takes it.
    pub partuuid: String,
}

/// The root filesystem of the disk image at `image`: its largest ext4
/// partition.
pub async fn root_partition(image: &Path) -> Result<Partition, Status> {
    let refuse = |why: &str| {
        Status::failed_precondition(format!("finding the disk's root partition: {why}"))
    };
    let io = |err: std::io::Error| Status::internal(format!("reading the disk: {err}"));
    let disk = read_at(image, 0, GPT_BYTES).await.map_err(io)?;
    let mut root: Option<Partition> = None;
    for partition in
        partitions(&disk).ok_or_else(|| refuse("the disk has no GPT or MBR partition table"))?
    {
        let superblock = read_at(image, partition.offset + 1024, 1024)
            .await
            .map_err(io)?;
        if u16::from_le_bytes([superblock[0x38], superblock[0x39]]) == EXT4_MAGIC
            && root
                .as_ref()
                .is_none_or(|largest| partition.bytes > largest.bytes)
        {
            root = Some(partition);
        }
    }
    root.ok_or_else(|| refuse("the disk has no ext4 partition"))
}

/// Installs the agent at `agent` into the disk image at `image`, using
/// `scratch` for the files debugfs copies in.
pub async fn install(image: &Path, agent: &Path, scratch: &Path) -> Result<(), Status> {
    let refuse = |why: String| Status::failed_precondition(format!("installing the agent: {why}"));
    let io = |err: std::io::Error| Status::internal(format!("installing the agent: {err}"));
    let offset = root_partition(image).await?.offset;
    tokio::fs::create_dir_all(scratch).await.map_err(io)?;
    let (unit, empty) = (scratch.join("unit"), scratch.join("empty"));
    for (path, text) in [(&unit, UNIT), (&empty, "")] {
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

/// Installs the Windows agent at `agent` into the Windows disk image at
/// `image` as a Windows build installs it, in an installer confined as a
/// disk reader is.
pub async fn install_windows(
    image: &Path,
    agent: &Path,
) -> Result<burrow_diskread::Installed, Status> {
    let agent = tokio::fs::read(agent)
        .await
        .map_err(|err| Status::internal(format!("reading the Windows agent: {err}")))?;
    let limits = burrow_diskread::Limits {
        memory_mib: 1024,
        cpu_secs: 120,
    };
    burrow_diskread::install_windows_agent(Path::new("/proc/self/exe"), image, agent, limits)
        .await
        .map_err(|err| Status::failed_precondition(format!("installing the agent: {err}")))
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

/// Each partition in the GPT at the start of `disk`.
fn partitions(disk: &[u8]) -> Option<Vec<Partition>> {
    let header = disk.get(512..512 + 92)?;
    if &header[..8] != b"EFI PART" {
        return mbr_partitions(disk);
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
                Partition {
                    offset: lba(32) * 512,
                    bytes: (lba(40) + 1).saturating_sub(lba(32)) * 512,
                    partuuid: guid(entry[16..32].try_into().unwrap()),
                }
            })
            .collect(),
    )
}

/// The primary partitions of an MBR disk, as a VM installed to boot by
/// BIOS often has, named as the kernel names them: the disk signature and
/// the partition's number. Extended partitions and the partitions inside
/// them are not read.
fn mbr_partitions(disk: &[u8]) -> Option<Vec<Partition>> {
    if disk.get(510..512)? != [0x55, 0xaa] {
        return None;
    }
    let signature = u32::from_le_bytes(disk[440..444].try_into().ok()?);
    let le = |entry: &[u8], at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
    let partitions: Vec<Partition> = (0..4)
        .map(|index| (index, &disk[446 + index * 16..446 + (index + 1) * 16]))
        .filter(|(_, entry)| !matches!(entry[4], 0x00 | 0x05 | 0x0f | 0x85 | 0xee))
        .map(|(index, entry)| Partition {
            offset: u64::from(le(entry, 8)) * 512,
            bytes: u64::from(le(entry, 12)) * 512,
            partuuid: format!("{signature:08x}-{:02x}", index + 1),
        })
        .collect();
    (!partitions.is_empty()).then_some(partitions)
}

/// A GUID as GPT stores it, its first three fields little-endian, in the
/// lowercase form the kernel names partitions by.
fn guid(bytes: [u8; 16]) -> String {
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
            disk[entry + 16..entry + 32].copy_from_slice(&GUID);
            disk[entry + 16] = index as u8;
            disk[entry + 32..entry + 40].copy_from_slice(&first.to_le_bytes());
            disk[entry + 40..entry + 48].copy_from_slice(&last.to_le_bytes());
        }
        disk
    }

    #[test]
    fn every_missing_directory_is_made() {
        assert_eq!(mkdirs("/a/b/c"), "mkdir /a\nmkdir /a/b\nmkdir /a/b/c\n");
    }

    /// A partition GUID as GPT stores it, which [`gpt`] gives each partition
    /// with its index as the first byte.
    const GUID: [u8; 16] = [
        0x09, 0xad, 0xa5, 0xf0, 0x2d, 0x8f, 0x9b, 0x4c, 0x9f, 0x5b, 0x0d, 0x7a, 0x5e, 0x6b, 0x1c,
        0x2d,
    ];

    #[test]
    fn partitions_are_read_from_the_gpt() {
        let partition = |offset, bytes, last: &str| Partition {
            offset,
            bytes,
            partuuid: format!("f0a5ad{last}-8f2d-4c9b-9f5b-0d7a5e6b1c2d"),
        };
        assert_eq!(
            partitions(&gpt(&[(2048, 4095), (4096, 4096 + 2047)])),
            Some(vec![
                partition(2048 * 512, 2048 * 512, "00"),
                partition(4096 * 512, 2048 * 512, "01"),
            ])
        );
        assert_eq!(partitions(&vec![0; GPT_BYTES]), None);
    }

    #[test]
    fn primary_partitions_are_read_from_an_mbr() {
        let mut disk = vec![0u8; GPT_BYTES];
        disk[440..444].copy_from_slice(&0x1234_abcdu32.to_le_bytes());
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        for (index, kind, start, sectors) in [
            (0, 0x83u8, 2048u32, 4096u32),
            (1, 0x05, 8192, 100),
            (2, 0x83, 10240, 2048),
        ] {
            let entry = &mut disk[446 + index * 16..446 + (index + 1) * 16];
            entry[4] = kind;
            entry[8..12].copy_from_slice(&start.to_le_bytes());
            entry[12..16].copy_from_slice(&sectors.to_le_bytes());
        }
        let partition = |offset, bytes, number: &str| Partition {
            offset,
            bytes,
            partuuid: format!("1234abcd-{number}"),
        };
        assert_eq!(
            partitions(&disk),
            Some(vec![
                partition(2048 * 512, 4096 * 512, "01"),
                partition(10240 * 512, 2048 * 512, "03"),
            ])
        );
        disk[510] = 0;
        assert_eq!(partitions(&disk), None);
    }

    #[test]
    fn a_guid_is_named_with_its_first_fields_little_endian() {
        assert_eq!(guid(GUID), "f0a5ad09-8f2d-4c9b-9f5b-0d7a5e6b1c2d");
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
        let root = root_partition(&disk).await.unwrap();
        assert_eq!(root.offset, (2048 + 8192) * 512);
        assert_eq!(root.partuuid, "f0a5ad01-8f2d-4c9b-9f5b-0d7a5e6b1c2d");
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
