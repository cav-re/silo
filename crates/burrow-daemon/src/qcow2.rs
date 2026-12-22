//! Reading a qcow2 disk image into a raw one, for a disk template whose
//! source is published as qcow2, as most cloud images are.
//!
//! Only a standalone image converts: no backing file, no encryption, no
//! external data file and no extended L2 entries. Clusters may be
//! compressed with deflate or zstd. Unallocated and zero clusters are left as
//! holes in the raw file, so it takes the space the guest wrote.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

/// The first four bytes of every qcow2 image.
const MAGIC: [u8; 4] = *b"QFI\xfb";

/// Incompatible feature bits this reader handles: the dirty bit (the
/// refcounts may be stale, which a reader never consults) and the
/// compression type.
const KNOWN_INCOMPATIBLE: u64 = (1 << 0) | (1 << 3);
const L1_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;

/// Whether the file at `path` is a qcow2 image.
pub fn is_qcow2(path: &Path) -> std::io::Result<bool> {
    let mut magic = [0u8; 4];
    let file = File::open(path)?;
    match file.read_exact_at(&mut magic, 0) {
        Ok(()) => Ok(magic == MAGIC),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Deflate,
    Zstd,
}

#[derive(Debug)]
struct Header {
    cluster_bits: u32,
    size: u64,
    l1_size: u32,
    l1_offset: u64,
    compression: Compression,
}

fn invalid(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn be_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn header(file: &File) -> std::io::Result<Header> {
    let mut bytes = [0u8; 112];
    let read = file.read_at(&mut bytes, 0)?;
    if read < 72 || bytes[..4] != MAGIC {
        return Err(invalid("not a qcow2 image".into()));
    }
    let version = be_u32(&bytes, 4);
    if !(2..=3).contains(&version) {
        return Err(invalid(format!("qcow2 version {version} is not 2 or 3")));
    }
    if be_u64(&bytes, 8) != 0 {
        return Err(invalid(
            "the image has a backing file; convert it to a standalone image first".into(),
        ));
    }
    let cluster_bits = be_u32(&bytes, 20);
    if !(9..=21).contains(&cluster_bits) {
        return Err(invalid(format!(
            "cluster_bits {cluster_bits} is out of range"
        )));
    }
    if be_u32(&bytes, 32) != 0 {
        return Err(invalid("the image is encrypted".into()));
    }
    let mut compression = Compression::Deflate;
    if version == 3 {
        if read < 104 {
            return Err(invalid("a qcow2 version 3 header is cut short".into()));
        }
        let incompatible = be_u64(&bytes, 72);
        if incompatible & !KNOWN_INCOMPATIBLE != 0 {
            return Err(invalid(format!(
                "the image uses qcow2 features this node does not read (incompatible \
                 features {incompatible:#x})"
            )));
        }
        let header_length = be_u32(&bytes, 100);
        if incompatible & (1 << 3) != 0 {
            if header_length <= 104 || read <= 104 {
                return Err(invalid("the compression type is missing".into()));
            }
            compression = match bytes[104] {
                0 => Compression::Deflate,
                1 => Compression::Zstd,
                other => return Err(invalid(format!("compression type {other} is unknown"))),
            };
        }
    }
    Ok(Header {
        cluster_bits,
        size: be_u64(&bytes, 24),
        l1_size: be_u32(&bytes, 36),
        l1_offset: be_u64(&bytes, 40),
        compression,
    })
}

fn decompress(compression: Compression, data: &[u8], cluster: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0;
    let mut read_into = |reader: &mut dyn std::io::Read| -> std::io::Result<()> {
        while filled < cluster.len() {
            match reader.read(&mut cluster[filled..])? {
                0 => break,
                n => filled += n,
            }
        }
        Ok(())
    };
    match compression {
        Compression::Deflate => read_into(&mut flate2::read::DeflateDecoder::new(data))?,
        Compression::Zstd => {
            read_into(&mut zstd::stream::read::Decoder::with_buffer(data)?.single_frame())?
        }
    }
    if filled != cluster.len() {
        return Err(invalid(format!(
            "a compressed cluster holds {filled} bytes, not {}",
            cluster.len()
        )));
    }
    Ok(())
}

/// Writes the guest-visible contents of the qcow2 image at `source` to a new
/// raw file at `dest`, its virtual size, with holes where the image holds
/// nothing. `progress` is told the share done, in percent, as it changes.
pub fn convert(source: &Path, dest: &Path, progress: &mut dyn FnMut(u64)) -> std::io::Result<()> {
    let input = File::open(source)?;
    let header = header(&input)?;
    let cluster_size = 1u64 << header.cluster_bits;
    let entries_per_l2 = cluster_size / 8;
    let needed_l1 = header.size.div_ceil(cluster_size * entries_per_l2);
    if u64::from(header.l1_size) < needed_l1 {
        return Err(invalid(format!(
            "the L1 table has {} entries and a {} byte disk needs {needed_l1}",
            header.l1_size, header.size
        )));
    }
    let output = File::create(dest)?;
    output.set_len(header.size)?;
    let mut l1 = vec![0u8; needed_l1 as usize * 8];
    input.read_exact_at(&mut l1, header.l1_offset)?;
    let mut l2 = vec![0u8; cluster_size as usize];
    let mut cluster = vec![0u8; cluster_size as usize];
    let mut compressed = Vec::new();
    // The bits of a compressed entry holding its offset, and above them the
    // count of further 512-byte sectors it spans.
    let offset_bits = 62 - (header.cluster_bits - 8);
    let mut reported = 0;
    for (l1_index, l1_entry) in l1.as_chunks::<8>().0.iter().enumerate() {
        let l2_offset = u64::from_be_bytes(*l1_entry) & L1_OFFSET_MASK;
        if l2_offset == 0 {
            continue;
        }
        input.read_exact_at(&mut l2, l2_offset)?;
        for (l2_index, l2_entry) in l2.as_chunks::<8>().0.iter().enumerate() {
            let guest = (l1_index as u64 * entries_per_l2 + l2_index as u64) * cluster_size;
            if guest >= header.size {
                break;
            }
            let entry = u64::from_be_bytes(*l2_entry);
            let length = cluster_size.min(header.size - guest) as usize;
            if entry & L2_COMPRESSED != 0 {
                let offset = entry & ((1u64 << offset_bits) - 1);
                let sectors = (entry >> offset_bits) & ((1u64 << (header.cluster_bits - 8)) - 1);
                let size = ((sectors + 1) * 512 - (offset & 511)) as usize;
                compressed.resize(size, 0);
                let read = input.read_at(&mut compressed, offset)?;
                decompress(header.compression, &compressed[..read], &mut cluster)?;
            } else {
                let offset = entry & L1_OFFSET_MASK;
                if offset == 0 || entry & L2_ZERO != 0 {
                    continue;
                }
                input.read_exact_at(&mut cluster[..length], offset)?;
            }
            if cluster[..length].iter().any(|&byte| byte != 0) {
                output.write_all_at(&cluster[..length], guest)?;
            }
        }
        let done = ((l1_index as u64 + 1) * 100) / needed_l1.max(1);
        if done != reported {
            reported = done;
            progress(done);
        }
    }
    output.sync_all()?;
    Ok(())
}

/// Reads the raw image of the qcow2 file at `path` whole, for tests.
#[cfg(test)]
pub(crate) fn read_all(path: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    File::open(path).unwrap().read_to_end(&mut bytes).unwrap();
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    const CLUSTER_BITS: u32 = 16;
    const CLUSTER: usize = 1 << CLUSTER_BITS;

    /// A version 3 image of `clusters` clusters, written as `kinds` says:
    /// raw data, deflated data, zstd data (with the compression type set), a
    /// zero flag, or nothing.
    #[derive(Clone, Copy)]
    enum Kind {
        Data(u8),
        Deflate(u8),
        Zstd(u8),
        Zero,
        Hole,
    }

    fn image(dir: &Path, kinds: &[Kind], zstd: bool) -> std::path::PathBuf {
        let size = (kinds.len() * CLUSTER) as u64 - 1000;
        // Header in cluster 0, L1 in 1, L2 in 2, data from 3.
        let mut file = vec![0u8; 3 * CLUSTER];
        file[..4].copy_from_slice(&MAGIC);
        file[4..8].copy_from_slice(&3u32.to_be_bytes());
        file[20..24].copy_from_slice(&CLUSTER_BITS.to_be_bytes());
        file[24..32].copy_from_slice(&size.to_be_bytes());
        file[36..40].copy_from_slice(&1u32.to_be_bytes());
        file[40..48].copy_from_slice(&(CLUSTER as u64).to_be_bytes());
        if zstd {
            file[72..80].copy_from_slice(&(1u64 << 3).to_be_bytes());
            file[100..104].copy_from_slice(&112u32.to_be_bytes());
            file[104] = 1;
        } else {
            file[100..104].copy_from_slice(&104u32.to_be_bytes());
        }
        file[CLUSTER..CLUSTER + 8].copy_from_slice(&((2 * CLUSTER) as u64).to_be_bytes());
        let offset_bits = 62 - (CLUSTER_BITS - 8);
        for (index, kind) in kinds.iter().enumerate() {
            let entry = match *kind {
                Kind::Data(byte) => {
                    file.resize(file.len().next_multiple_of(CLUSTER), 0);
                    let at = file.len() as u64;
                    file.extend(std::iter::repeat_n(byte, CLUSTER));
                    at | (1 << 63)
                }
                Kind::Deflate(byte) | Kind::Zstd(byte) => {
                    let plain = vec![byte; CLUSTER];
                    let packed = match *kind {
                        Kind::Deflate(_) => {
                            let mut encoder = flate2::write::DeflateEncoder::new(
                                Vec::new(),
                                flate2::Compression::default(),
                            );
                            encoder.write_all(&plain).unwrap();
                            encoder.finish().unwrap()
                        }
                        _ => zstd::bulk::compress(&plain, 3).unwrap(),
                    };
                    let at = file.len() as u64 + 100;
                    file.extend(std::iter::repeat_n(0xAA, 100));
                    file.extend(&packed);
                    let sectors = ((at & 511) + packed.len() as u64).div_ceil(512) - 1;
                    file.resize(file.len() + 512, 0xAA);
                    at | (sectors << offset_bits) | L2_COMPRESSED
                }
                Kind::Zero => L2_ZERO,
                Kind::Hole => 0,
            };
            let at = 2 * CLUSTER + index * 8;
            file[at..at + 8].copy_from_slice(&entry.to_be_bytes());
        }
        let path = dir.join("disk.qcow2");
        std::fs::write(&path, file).unwrap();
        path
    }

    fn expected(kinds: &[Kind]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for kind in kinds {
            let byte = match *kind {
                Kind::Data(byte) | Kind::Deflate(byte) | Kind::Zstd(byte) => byte,
                Kind::Zero | Kind::Hole => 0,
            };
            bytes.extend(std::iter::repeat_n(byte, CLUSTER));
        }
        bytes.truncate(bytes.len() - 1000);
        bytes
    }

    #[test]
    fn a_qcow2_image_converts_to_its_raw_contents() {
        let dir = tempfile::tempdir().unwrap();
        for (kinds, zstd) in [
            (
                vec![
                    Kind::Data(1),
                    Kind::Hole,
                    Kind::Deflate(7),
                    Kind::Zero,
                    Kind::Data(9),
                ],
                false,
            ),
            (vec![Kind::Zstd(3), Kind::Hole, Kind::Data(4)], true),
        ] {
            let source = image(dir.path(), &kinds, zstd);
            assert!(is_qcow2(&source).unwrap());
            let dest = dir.path().join("disk.raw");
            let mut seen = Vec::new();
            convert(&source, &dest, &mut |done| seen.push(done)).unwrap();
            assert_eq!(read_all(&dest), expected(&kinds));
            assert_eq!(seen.last(), Some(&100));
        }
    }

    #[test]
    fn what_this_node_cannot_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("disk.raw");
        std::fs::write(&raw, vec![0u8; 4096]).unwrap();
        assert!(!is_qcow2(&raw).unwrap());
        std::fs::write(&raw, b"QF").unwrap();
        assert!(!is_qcow2(&raw).unwrap());

        let source = image(dir.path(), &[Kind::Data(1)], false);
        let mut bytes = std::fs::read(&source).unwrap();
        let backing = {
            let mut with = bytes.clone();
            with[8..16].copy_from_slice(&4096u64.to_be_bytes());
            with
        };
        let encrypted = {
            let mut with = bytes.clone();
            with[32..36].copy_from_slice(&1u32.to_be_bytes());
            with
        };
        let extended_l2 = {
            let mut with = bytes.clone();
            with[72..80].copy_from_slice(&(1u64 << 4).to_be_bytes());
            with
        };
        bytes[4..8].copy_from_slice(&4u32.to_be_bytes());
        for broken in [backing, encrypted, extended_l2, bytes] {
            std::fs::write(&source, broken).unwrap();
            let err = convert(&source, &dir.path().join("out.raw"), &mut |_| {}).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        }
    }
}
