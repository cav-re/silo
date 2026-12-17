//! The install disk's container: an MBR disk with one FAT32 partition from
//! 1 MiB to its end, as a USB stick holds Windows Setup. Cloud Hypervisor
//! has no CD-ROM, so the firmware boots `\EFI\BOOT\BOOT*.EFI` from it.
//! `mkfs.fat` makes the filesystem inside the file and `mcopy` writes the
//! files into it; nothing is mounted.

use std::io::{self, Write as _};
use std::path::Path;

/// The partition's first sector, 1 MiB in.
const START: u64 = 2048;
const MIB: u64 = 1 << 20;
/// FAT32 caps a file one byte short of 4 GiB.
pub const MAX_FILE: u64 = (4 << 30) - 1;

/// The disk size that holds `tree`: its files rounded up to clusters, with
/// room for directories and the filesystem's own tables.
fn disk_bytes(tree: &Path) -> io::Result<u64> {
    fn walk(dir: &Path, bytes: &mut u64) -> io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            *bytes += 32 << 10;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                walk(&entry.path(), bytes)?;
            } else if kind.is_file() {
                let len = entry.metadata()?.len();
                if len > MAX_FILE {
                    return Err(io::Error::other(format!(
                        "{} is {len} bytes, more than FAT32 holds in one file",
                        entry.path().display()
                    )));
                }
                *bytes += len.div_ceil(32 << 10) * (32 << 10);
            }
        }
        Ok(())
    }
    let mut bytes = 256 * MIB;
    walk(tree, &mut bytes)?;
    Ok(bytes.div_ceil(MIB).max(512) * MIB)
}

fn run(command: &mut std::process::Command) -> io::Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command.output().map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "running {program}: {err}; a node building Windows templates needs mkfs.fat \
                 and mcopy"
            ),
        )
    })?;
    match output.status.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!(
            "{program} {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))),
    }
}

/// Writes `tree` into a new disk image at `image`, labelled `label`.
pub fn write(tree: &Path, image: &Path, label: &str) -> io::Result<()> {
    let total = disk_bytes(tree)?;
    let sectors = u32::try_from(total / 512 - START)
        .map_err(|_| io::Error::other("the install disk is over 2 TiB"))?;
    {
        let mut disk = std::fs::File::create(image)?;
        disk.set_len(total)?;
        let mut mbr = [0u8; 512];
        // One bootable FAT32 (LBA) partition, its CHS fields maxed out.
        mbr[446..454].copy_from_slice(&[0x80, 0xfe, 0xff, 0xff, 0x0c, 0xfe, 0xff, 0xff]);
        mbr[454..458].copy_from_slice(&(START as u32).to_le_bytes());
        mbr[458..462].copy_from_slice(&sectors.to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xaa;
        disk.write_all(&mbr)?;
        disk.sync_all()?;
    }
    run(std::process::Command::new("mkfs.fat")
        .args(["-F", "32", "-n", label, "--offset"])
        .arg(START.to_string())
        .arg(image)
        .arg((u64::from(sectors) / 2).to_string()))?;
    let mut entries: Vec<_> = std::fs::read_dir(tree)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    if !entries.is_empty() {
        run(std::process::Command::new("mcopy")
            .env("MTOOLS_SKIP_CHECK", "1")
            .arg("-i")
            .arg(format!("{}@@{}", image.display(), START * 512))
            .args(["-s", "-Q", "-m"])
            .args(&entries)
            .arg("::/"))?;
    }
    std::fs::File::open(image)?.sync_all()
}

/// Every file on the disk at `image`, as `/`-separated paths with their
/// contents, for a test to read back what [`write`] wrote.
#[cfg(test)]
pub fn read_back(image: &Path) -> io::Result<std::collections::BTreeMap<String, Vec<u8>>> {
    use std::io::Read as _;

    fn read_dir<T: fatfs::ReadWriteSeek>(
        dir: &fatfs::Dir<'_, T>,
        prefix: &str,
        out: &mut std::collections::BTreeMap<String, Vec<u8>>,
    ) -> io::Result<()> {
        for entry in dir.iter() {
            let entry = entry?;
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let path = format!("{prefix}{name}");
            if entry.is_dir() {
                read_dir(&entry.to_dir(), &format!("{path}/"), out)?;
            } else {
                let mut bytes = Vec::new();
                entry.to_file().read_to_end(&mut bytes)?;
                out.insert(path, bytes);
            }
        }
        Ok(())
    }
    let mut disk = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(image)?;
    let end = disk.metadata()?.len();
    let slice = fscommon::StreamSlice::new(&mut disk, START * 512, end)?;
    let fs = fatfs::FileSystem::new(slice, fatfs::FsOptions::new())?;
    let mut out = std::collections::BTreeMap::new();
    read_dir(&fs.root_dir(), "", &mut out)?;
    Ok(out)
}

/// Whether `mkfs.fat` and `mcopy` are here, for the tests that run them.
#[cfg(test)]
pub fn has_tools() -> bool {
    let found = |program: &str| {
        std::process::Command::new(program)
            .arg("--version")
            .output()
            .is_ok()
    };
    let here = found("mkfs.fat") && found("mcopy");
    if !here {
        eprintln!("mkfs.fat or mcopy is missing; the FAT32 disk is not written");
    }
    here
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_is_written_to_one_fat32_partition_and_reads_back() {
        if !has_tools() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let tree = root.path().join("tree");
        std::fs::create_dir_all(tree.join("efi/boot")).unwrap();
        std::fs::create_dir_all(tree.join("sources/$OEM$/$1/burrow")).unwrap();
        std::fs::write(tree.join("efi/boot/bootx64.efi"), b"efi").unwrap();
        let big: Vec<u8> = (0..3 * MIB as u32).map(|n| (n % 251) as u8).collect();
        std::fs::write(tree.join("sources/install.wim"), &big).unwrap();
        std::fs::write(
            tree.join("sources/$OEM$/$1/burrow/burrow-guest.exe"),
            b"agent",
        )
        .unwrap();
        let image = root.path().join("media.img");
        write(&tree, &image, "WINSETUP").unwrap();

        let raw = std::fs::read(&image).unwrap();
        assert_eq!(&raw[510..512], &[0x55, 0xaa]);
        assert_eq!(raw[446], 0x80);
        assert_eq!(raw[450], 0x0c);
        assert_eq!(&raw[454..458], &2048u32.to_le_bytes());
        assert_eq!(
            u64::from(u32::from_le_bytes(raw[458..462].try_into().unwrap())),
            raw.len() as u64 / 512 - START
        );
        let boot = (START * 512) as usize;
        assert_eq!(&raw[boot + 0x52..boot + 0x5a], b"FAT32   ");
        assert_eq!(&raw[boot + 0x47..boot + 0x52], b"WINSETUP   ");
        assert_eq!(raw.len() as u64 % MIB, 0);

        let files = read_back(&image).unwrap();
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            [
                "efi/boot/bootx64.efi",
                "sources/$OEM$/$1/burrow/burrow-guest.exe",
                "sources/install.wim"
            ]
        );
        assert_eq!(files["sources/install.wim"], big);
    }

    #[test]
    fn a_file_fat32_cannot_hold_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(root.path().join("install.wim")).unwrap();
        file.set_len(MAX_FILE + 1).unwrap();
        let err = write(root.path(), &root.path().join("media.img"), "WINSETUP").unwrap_err();
        assert!(err.to_string().contains("FAT32"), "{err}");
    }
}
