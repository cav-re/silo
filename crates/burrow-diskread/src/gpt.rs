//! The partitions a GPT disk image lists.

use std::os::unix::fs::FileExt as _;

const SECTOR: u64 = 512;
/// Microsoft's basic data partition, where Windows installs itself, as
/// the GPT stores it (the first three fields little-endian).
const BASIC_DATA: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];
const MAX_ENTRIES: u32 = 1024;

/// Where a partition lies in the image, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    pub start: u64,
    pub len: u64,
}

/// The basic data partitions of the GPT disk in `image`, in table order.
pub fn basic_data(image: &std::fs::File, image_len: u64) -> Result<Vec<Partition>, String> {
    let mut header = [0; 92];
    image
        .read_exact_at(&mut header, SECTOR)
        .map_err(|err| format!("reading the partition table: {err}"))?;
    if &header[..8] != b"EFI PART" {
        return Err("the disk has no GPT partition table".into());
    }
    let field = |at: usize, len: usize| {
        header[at..at + len]
            .iter()
            .rev()
            .fold(0u64, |sum, &byte| sum << 8 | u64::from(byte))
    };
    let (entries_lba, count, size) = (field(72, 8), field(80, 4) as u32, field(84, 4) as usize);
    if count > MAX_ENTRIES || !(128..=4096).contains(&size) || !size.is_multiple_of(8) {
        return Err("the disk's partition table is damaged".into());
    }
    let mut table = vec![0; count as usize * size];
    image
        .read_exact_at(&mut table, entries_lba.saturating_mul(SECTOR))
        .map_err(|err| format!("reading the partition table: {err}"))?;
    let mut found = Vec::new();
    for entry in table.chunks_exact(size) {
        if entry[..16] != BASIC_DATA {
            continue;
        }
        let first = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let last = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        let start = first.saturating_mul(SECTOR);
        let len = (last.saturating_add(1))
            .saturating_sub(first)
            .saturating_mul(SECTOR);
        if first == 0 || last < first || start.saturating_add(len) > image_len {
            return Err("a partition in the disk's table lies outside the disk".into());
        }
        found.push(Partition { start, len });
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const EFI_SYSTEM: [u8; 16] = [
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9,
        0x3b,
    ];

    /// A disk image `sectors` long whose table lists `parts` as (type,
    /// first, last) sectors.
    pub fn disk(sectors: u64, parts: &[([u8; 16], u64, u64)]) -> std::fs::File {
        let file = tempfile();
        file.set_len(sectors * SECTOR).unwrap();
        let mut header = vec![0; 92];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&128u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        file.write_all_at(&header, SECTOR).unwrap();
        for (index, (kind, first, last)) in parts.iter().enumerate() {
            let mut entry = vec![0; 128];
            entry[..16].copy_from_slice(kind);
            entry[16] = 1;
            entry[32..40].copy_from_slice(&first.to_le_bytes());
            entry[40..48].copy_from_slice(&last.to_le_bytes());
            file.write_all_at(&entry, 2 * SECTOR + index as u64 * 128)
                .unwrap();
        }
        file
    }

    fn tempfile() -> std::fs::File {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "burrow-gpt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }

    #[test]
    fn basic_data_partitions_are_found_among_the_others() {
        let image = disk(
            4096,
            &[
                (EFI_SYSTEM, 34, 233),
                (BASIC_DATA, 234, 1233),
                (BASIC_DATA, 1234, 4062),
            ],
        );
        assert_eq!(
            basic_data(&image, 4096 * SECTOR).unwrap(),
            [
                Partition {
                    start: 234 * SECTOR,
                    len: 1000 * SECTOR
                },
                Partition {
                    start: 1234 * SECTOR,
                    len: 2829 * SECTOR
                },
            ]
        );
    }

    #[test]
    fn a_disk_without_a_gpt_or_with_a_partition_past_its_end_is_refused() {
        let blank = disk(64, &[]);
        blank.write_all_at(&[0; 8], SECTOR).unwrap();
        assert!(
            basic_data(&blank, 64 * SECTOR)
                .unwrap_err()
                .contains("no GPT")
        );
        let past = disk(64, &[(BASIC_DATA, 34, 100)]);
        assert!(
            basic_data(&past, 64 * SECTOR)
                .unwrap_err()
                .contains("outside")
        );
    }
}
