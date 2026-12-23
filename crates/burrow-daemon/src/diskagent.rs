//! Finds a Linux disk image's root filesystem on its GPT or MBR, by partition
//! type and filesystem signature, for the kernel to boot it: ext4, XFS or
//! Btrfs. A disk booted on the node's kernel is never written to; the node's
//! initramfs delivers the agent at each boot. A disk booted by its own
//! firmware gets the agent installed into an ext4 root as a systemd service,
//! edited with debugfs at the partition's offset, so nothing is mounted. A
//! Windows disk gets the node's Windows agent as a service from a confined
//! installer ([`install_windows`]).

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

/// A partition of a GPT or MBR disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// Its first byte, and its length in bytes.
    pub offset: u64,
    pub bytes: u64,
    /// Its unique partition GUID, as the kernel's `root=PARTUUID=` takes it.
    pub partuuid: String,
    pub kind: Kind,
}

/// What a partition table says a partition is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A GPT partition type GUID, as the disk stores it.
    Gpt([u8; 16]),
    /// An MBR partition type.
    Mbr(u8),
}

/// The GPT type GUIDs of a root partition, x86-64, AArch64, x86 and Arm,
/// as the Discoverable Partitions Specification names them.
const ROOT_TYPES: [&str; 4] = [
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
    "b921b045-1df0-41c3-af44-4c6f280d3fae",
    "44479540-f297-41b2-9af7-d131d5f0458a",
    "69dad710-2ce4-4e3c-b16c-21a1d49abed3",
];
/// Linux filesystem data, the GPT type of a partition no more specific.
const LINUX_DATA: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";
/// The EFI system partition, an extended boot loader partition, swap, BIOS
/// boot and LVM: never the root filesystem.
const NOT_ROOT: [&str; 5] = [
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
    "bc13c2ff-59e6-4262-a352-b275fd6f7172",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f",
    "21686148-6449-6e6f-744e-656564454649",
    "e6d6d379-f507-44c2-a23c-238f2a3df928",
];

impl Kind {
    /// How strongly the table says this is the root: named the root, a
    /// Linux filesystem, something else, or never.
    fn rank(self) -> Option<u8> {
        match self {
            Kind::Gpt(bytes) => {
                let kind = guid(bytes);
                match kind.as_str() {
                    kind if ROOT_TYPES.contains(&kind) => Some(2),
                    LINUX_DATA => Some(1),
                    kind if NOT_ROOT.contains(&kind) => None,
                    _ => Some(0),
                }
            }
            Kind::Mbr(0x83) => Some(1),
            // EFI system, FAT, swap, LVM and Linux RAID.
            Kind::Mbr(0xef | 0x01 | 0x04 | 0x06 | 0x0b | 0x0c | 0x0e | 0x82 | 0x8e | 0xfd) => None,
            Kind::Mbr(_) => Some(0),
        }
    }
}

/// A filesystem the node's kernel mounts a root from, by its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filesystem {
    Ext4,
    Xfs,
    Btrfs,
}

impl Filesystem {
    /// The kernel's name for it, as `rootfstype=` takes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Filesystem::Ext4 => "ext4",
            Filesystem::Xfs => "xfs",
            Filesystem::Btrfs => "btrfs",
        }
    }

    /// The filesystem whose superblock is in `head`, the partition's first
    /// [`HEAD_BYTES`]: ext2, ext3 and ext4 all mount as ext4.
    fn of(head: &[u8]) -> Option<Self> {
        if head.get(1024 + 0x38..1024 + 0x3a) == Some(&[0x53, 0xef]) {
            Some(Filesystem::Ext4)
        } else if head.get(..4) == Some(b"XFSB") {
            Some(Filesystem::Xfs)
        } else if head.get(0x10040..0x10048) == Some(b"_BHRfS_M") {
            Some(Filesystem::Btrfs)
        } else {
            None
        }
    }
}

/// Enough of a partition to hold every signature [`Filesystem::of`] reads:
/// Btrfs's superblock is at 64 KiB.
const HEAD_BYTES: usize = 0x10048;

/// The root filesystem of a disk image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub partition: Partition,
    pub filesystem: Filesystem,
}

/// The root filesystem of the disk image at `image`: of the partitions
/// holding a filesystem the kernel mounts, one typed as a root partition,
/// else a Linux filesystem, else any other that is not a boot, swap or
/// volume manager partition; the largest where several are alike.
pub async fn root_partition(image: &Path) -> Result<Root, Status> {
    let refuse = |why: &str| {
        Status::failed_precondition(format!("finding the disk's root partition: {why}"))
    };
    let io = |err: std::io::Error| Status::internal(format!("reading the disk: {err}"));
    let disk = read_at(image, 0, GPT_BYTES).await.map_err(io)?;
    let mut found = Vec::new();
    for partition in
        partitions(&disk).ok_or_else(|| refuse("the disk has no GPT or MBR partition table"))?
    {
        let Some(rank) = partition.kind.rank() else {
            continue;
        };
        let head = read_some_at(image, partition.offset, HEAD_BYTES)
            .await
            .map_err(io)?;
        if let Some(filesystem) = Filesystem::of(&head) {
            found.push((rank, partition, filesystem));
        }
    }
    found
        .into_iter()
        .max_by_key(|(rank, partition, _)| (*rank, partition.bytes))
        .map(|(_, partition, filesystem)| Root {
            partition,
            filesystem,
        })
        .ok_or_else(|| refuse("the disk has no ext4, XFS or Btrfs partition"))
}

/// Installs the agent at `agent` into the disk image at `image`, using
/// `scratch` for the files debugfs copies in. Only an ext4 root takes it.
pub async fn install(image: &Path, agent: &Path, scratch: &Path) -> Result<(), Status> {
    let refuse = |why: String| Status::failed_precondition(format!("installing the agent: {why}"));
    let io = |err: std::io::Error| Status::internal(format!("installing the agent: {err}"));
    let root = root_partition(image).await?;
    if root.filesystem != Filesystem::Ext4 {
        return Err(refuse(format!(
            "a disk booted by firmware has the agent installed into an ext4 root, and this \
             disk's root is {}; install the agent in the image and set is_agent_installed, \
             or boot it on the node's kernel",
            root.filesystem.as_str()
        )));
    }
    let offset = root.partition.offset;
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
/// missing; one that exists fails and debugfs goes on. From the root:
/// debugfs 1.47 makes an absolute path under its working directory.
fn mkdirs(dir: &str) -> String {
    let made: String = dir
        .match_indices('/')
        .skip(1)
        .map(|(at, _)| &dir[..at])
        .chain([dir])
        .map(|dir| format!("mkdir {dir}\n"))
        .collect();
    format!("cd /\n{made}")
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
                    kind: Kind::Gpt(entry[..16].try_into().unwrap()),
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
            kind: Kind::Mbr(entry[4]),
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

/// Up to `len` bytes at `offset`, fewer where the file ends first.
async fn read_some_at(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut buf = Vec::with_capacity(len);
    file.take(len as u64).read_to_end(&mut buf).await?;
    Ok(buf)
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

    /// A partition GUID as GPT stores it, which [`gpt`] gives each partition
    /// with its index as the first byte.
    const GUID: [u8; 16] = [
        0x09, 0xad, 0xa5, 0xf0, 0x2d, 0x8f, 0x9b, 0x4c, 0x9f, 0x5b, 0x0d, 0x7a, 0x5e, 0x6b, 0x1c,
        0x2d,
    ];

    /// A GPT type GUID as the disk stores it.
    fn type_guid(name: &str) -> [u8; 16] {
        let hex: Vec<u8> = name
            .replace('-', "")
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut bytes: [u8; 16] = hex.try_into().unwrap();
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        bytes
    }

    const ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    const XBOOTLDR: &str = "bc13c2ff-59e6-4262-a352-b275fd6f7172";
    const ROOT_AARCH64: &str = "b921b045-1df0-41c3-af44-4c6f280d3fae";

    /// A GPT of partitions of these types, first and last sectors.
    fn gpt(partitions: &[(&str, u64, u64)]) -> Vec<u8> {
        let mut disk = vec![0u8; GPT_BYTES];
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        for (index, (kind, first, last)) in partitions.iter().enumerate() {
            let entry = 1024 + index * 128;
            disk[entry..entry + 16].copy_from_slice(&type_guid(kind));
            disk[entry + 16..entry + 32].copy_from_slice(&GUID);
            disk[entry + 16] = index as u8;
            disk[entry + 32..entry + 40].copy_from_slice(&first.to_le_bytes());
            disk[entry + 40..entry + 48].copy_from_slice(&last.to_le_bytes());
        }
        disk
    }

    #[test]
    fn every_missing_directory_is_made() {
        assert_eq!(
            mkdirs("/a/b/c"),
            "cd /\nmkdir /a\nmkdir /a/b\nmkdir /a/b/c\n"
        );
    }

    #[test]
    fn partitions_are_read_from_the_gpt() {
        let partition = |offset, bytes, last: &str| Partition {
            offset,
            bytes,
            partuuid: format!("f0a5ad{last}-8f2d-4c9b-9f5b-0d7a5e6b1c2d"),
            kind: Kind::Gpt(type_guid(LINUX_DATA)),
        };
        assert_eq!(
            partitions(&gpt(&[
                (LINUX_DATA, 2048, 4095),
                (LINUX_DATA, 4096, 4096 + 2047)
            ])),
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
            kind: Kind::Mbr(0x83),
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
        assert_eq!(guid(type_guid(ROOT_AARCH64)), ROOT_AARCH64);
    }

    /// The head of a partition holding `filesystem`'s signature where it
    /// keeps it.
    fn head(filesystem: Option<Filesystem>) -> Vec<u8> {
        let mut head = vec![0u8; HEAD_BYTES];
        match filesystem {
            Some(Filesystem::Ext4) => head[1024 + 0x38..1024 + 0x3a].copy_from_slice(&[0x53, 0xef]),
            Some(Filesystem::Xfs) => head[..4].copy_from_slice(b"XFSB"),
            Some(Filesystem::Btrfs) => head[0x10040..0x10048].copy_from_slice(b"_BHRfS_M"),
            None => {}
        }
        head
    }

    #[test]
    fn a_filesystem_is_known_by_its_signature() {
        for filesystem in [
            Some(Filesystem::Ext4),
            Some(Filesystem::Xfs),
            Some(Filesystem::Btrfs),
            None,
        ] {
            assert_eq!(Filesystem::of(&head(filesystem)), filesystem);
        }
        assert_eq!(Filesystem::of(&[]), None);
    }

    /// Writes a disk of `partitions`, each of a type and with its first
    /// bytes as given, its first sector and its length in sectors.
    fn disk(path: &Path, partitions: &[(&str, &[u8], u64, u64)]) {
        let table: Vec<_> = partitions
            .iter()
            .map(|(kind, _, first, sectors)| (*kind, *first, first + sectors - 1))
            .collect();
        let mut image = gpt(&table);
        let end = partitions
            .iter()
            .map(|(_, _, first, sectors)| (first + sectors) * 512)
            .max()
            .unwrap_or(0);
        image.resize(end as usize + GPT_BYTES, 0);
        for (_, head, first, _) in partitions {
            let at = *first as usize * 512;
            image[at..at + head.len()].copy_from_slice(head);
        }
        std::fs::write(path, image).unwrap();
    }

    /// A root partition type wins over a larger Linux filesystem, which wins
    /// over any other type; an EFI system or boot loader partition is never
    /// the root, and a partition with no filesystem the kernel mounts is
    /// passed over.
    #[tokio::test]
    async fn the_root_is_chosen_by_type_then_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.raw");
        let (ext4, xfs, btrfs, none) = (
            head(Some(Filesystem::Ext4)),
            head(Some(Filesystem::Xfs)),
            head(Some(Filesystem::Btrfs)),
            head(None),
        );
        let other = "0657fd6d-a4ab-43c4-84e5-0933c84b4f00";

        disk(
            &path,
            &[
                (ESP, &ext4, 2048, 400),
                (XBOOTLDR, &ext4, 4096, 2000),
                (LINUX_DATA, &xfs, 8192, 4000),
                (ROOT_AARCH64, &btrfs, 16384, 300),
            ],
        );
        let chosen = root_partition(&path).await.unwrap();
        assert_eq!(chosen.filesystem, Filesystem::Btrfs);
        assert_eq!(chosen.partition.offset, 16384 * 512);
        assert_eq!(
            chosen.partition.partuuid,
            "f0a5ad03-8f2d-4c9b-9f5b-0d7a5e6b1c2d"
        );

        disk(
            &path,
            &[
                (other, &ext4, 2048, 4000),
                (LINUX_DATA, &xfs, 8192, 400),
                (LINUX_DATA, &none, 16384, 9000),
            ],
        );
        let chosen = root_partition(&path).await.unwrap();
        assert_eq!(
            (chosen.filesystem, chosen.partition.offset),
            (Filesystem::Xfs, 8192 * 512)
        );

        disk(
            &path,
            &[(other, &ext4, 2048, 400), (other, &xfs, 4096, 800)],
        );
        let chosen = root_partition(&path).await.unwrap();
        assert_eq!(chosen.filesystem, Filesystem::Xfs);

        disk(
            &path,
            &[(ESP, &ext4, 2048, 400), (LINUX_DATA, &none, 4096, 800)],
        );
        let err = root_partition(&path).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    /// Makes a filesystem with the node's own mkfs, or `None` where it has
    /// none.
    fn mkfs(dir: &Path, tool: &str, args: &[&str], mib: u64) -> Option<std::path::PathBuf> {
        let path = dir.join(tool);
        std::fs::File::create(&path)
            .unwrap()
            .set_len(mib << 20)
            .unwrap();
        let made = std::process::Command::new(tool)
            .args(args)
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        made.is_ok_and(|status| status.success()).then_some(path)
    }

    /// Against filesystems the node's own tools make, where it has them: the
    /// root is found whatever it is, beside an EFI system partition and an
    /// ext4 Linux partition, and only an ext4 root takes the agent.
    #[tokio::test]
    async fn the_root_is_found_on_filesystems_mkfs_makes() {
        let dir = tempfile::tempdir().unwrap();
        let Some(boot) = mkfs(dir.path(), "mkfs.ext4", &["-q", "-F"], 16) else {
            return;
        };
        let esp = mkfs(dir.path(), "mkfs.vfat", &[], 16);
        // Only the start of each filesystem is copied in: the root is known
        // by its type and its superblock.
        let start = |path: &Path| {
            let mut bytes = std::fs::read(path).unwrap();
            bytes.truncate(1 << 20);
            bytes
        };
        let esp = esp.as_deref().map(start).unwrap_or_default();
        let boot = start(&boot);
        for (tool, args, mib, filesystem) in [
            ("mkfs.xfs", &["-q", "-f"][..], 320, Filesystem::Xfs),
            ("mkfs.btrfs", &["-q", "-f"][..], 128, Filesystem::Btrfs),
        ] {
            let Some(root) = mkfs(dir.path(), tool, args, mib) else {
                eprintln!("no {tool} here");
                continue;
            };
            let root = start(&root);
            let path = dir.path().join("disk.raw");
            disk(
                &path,
                &[
                    (ESP, &esp, 2048, 16 << 11),
                    (LINUX_DATA, &boot, 2048 + (16 << 11), 16 << 11),
                    (ROOT_AARCH64, &root, 2048 + (32 << 11), mib << 11),
                ],
            );
            let found = root_partition(&path).await.unwrap();
            assert_eq!(found.filesystem, filesystem, "{tool}");
            assert_eq!(found.partition.offset, (2048 + (32 << 11)) * 512, "{tool}");
            let agent = dir.path().join("agent");
            std::fs::write(&agent, b"#!/bin/sh\n").unwrap();
            let err = install(&path, &agent, &dir.path().join("scratch"))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{tool}");
        }
    }

    /// Against a real ext4 partition where the node's tools are installed.
    #[tokio::test]
    async fn the_agent_and_its_unit_go_into_an_ext4_root() {
        let dir = tempfile::tempdir().unwrap();
        let Some(root) = mkfs(dir.path(), "mkfs.ext4", &["-q", "-F"], 8) else {
            return;
        };
        let path = dir.path().join("disk.raw");
        let mut image = gpt(&[
            (ESP, 2048, 2048 + 8191),
            (LINUX_DATA, 2048 + 8192, 2048 + 8192 + 16383),
        ]);
        image.resize((2048 + 8192) * 512, 0);
        image.extend(std::fs::read(&root).unwrap());
        image.resize(image.len() + 34 * 512, 0);
        std::fs::write(&path, &image).unwrap();
        let agent = dir.path().join("agent");
        std::fs::write(&agent, b"#!/bin/sh\n").unwrap();
        let found = root_partition(&path).await.unwrap();
        assert_eq!(found.filesystem, Filesystem::Ext4);
        assert_eq!(found.partition.offset, (2048 + 8192) * 512);
        install(&path, &agent, &dir.path().join("scratch"))
            .await
            .unwrap();
        let listing = std::process::Command::new("debugfs")
            .args(["-R", "ls -l /usr/local/bin"])
            .arg(format!("{}?offset={}", path.display(), (2048 + 8192) * 512))
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&listing.stdout).contains("burrow-guest"));
    }
}
