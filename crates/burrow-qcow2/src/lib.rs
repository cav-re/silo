//! Reading raw and qcow2 disk images as the guest sees them, through a
//! qcow2 image's chain of backing files, for importing an installed
//! operating system's disk.
//!
//! A qcow2 image may be compressed with deflate or zstd and may name a
//! backing file, raw or qcow2, which the caller resolves to a path. Encrypted
//! images, external data files and extended L2 entries are refused.

use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

/// The first four bytes of every qcow2 image.
const MAGIC: [u8; 4] = *b"QFI\xfb";

/// Incompatible feature bits this reader handles: the dirty bit (the
/// refcounts may be stale, which a reader never consults) and the
/// compression type.
const KNOWN_INCOMPATIBLE: u64 = (1 << 0) | (1 << 3);
const L1_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;
/// The header extension naming the backing file's format.
const EXT_BACKING_FORMAT: u32 = 0xe279_2aca;
/// The deepest chain of backing files opened, so a loop is refused.
const MAX_CHAIN: usize = 64;
/// The span [`for_each_data`] reads at once.
const CHUNK: usize = 1 << 20;
/// The granularity at which [`for_each_data`] skips zeros.
const BLOCK: usize = 64 << 10;

fn invalid(message: String) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

fn be_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Whether the file at `path` is a qcow2 image.
pub fn is_qcow2(path: &Path) -> std::io::Result<bool> {
    is_qcow2_file(&File::open(path)?)
}

fn is_qcow2_file(file: &File) -> std::io::Result<bool> {
    let mut magic = [0u8; 4];
    match file.read_exact_at(&mut magic, 0) {
        Ok(()) => Ok(magic == MAGIC),
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Deflate,
    Zstd,
}

/// What a qcow2 header says about its backing file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backing {
    /// The file name as the image records it: a path, absolute or relative
    /// to the image's directory.
    pub name: String,
    /// The format the image records for it, "raw" or "qcow2", if any.
    pub format: Option<String>,
}

#[derive(Debug)]
struct Header {
    cluster_bits: u32,
    size: u64,
    l1_size: u32,
    l1_offset: u64,
    compression: Compression,
    backing: Option<Backing>,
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
    let mut header_length = 72;
    if version == 3 {
        if read < 104 {
            return Err(invalid("a qcow2 version 3 header is cut short".into()));
        }
        let incompatible = be_u64(&bytes, 72);
        if incompatible & !KNOWN_INCOMPATIBLE != 0 {
            return Err(invalid(format!(
                "the image uses qcow2 features this reader does not handle (incompatible \
                 features {incompatible:#x})"
            )));
        }
        header_length = be_u32(&bytes, 100) as u64;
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
    let backing_offset = be_u64(&bytes, 8);
    let backing = match backing_offset {
        0 => None,
        offset => {
            let length = be_u32(&bytes, 16) as usize;
            if length == 0 || length > 1023 {
                return Err(invalid(format!(
                    "the backing file name is {length} bytes long"
                )));
            }
            let mut name = vec![0u8; length];
            file.read_exact_at(&mut name, offset)?;
            let name = String::from_utf8(name)
                .map_err(|_| invalid("the backing file name is not UTF-8".into()))?;
            Some(Backing {
                name,
                format: backing_format(file, header_length, backing_offset)?,
            })
        }
    };
    Ok(Header {
        cluster_bits,
        size: be_u64(&bytes, 24),
        l1_size: be_u32(&bytes, 36),
        l1_offset: be_u64(&bytes, 40),
        compression,
        backing,
    })
}

/// The backing format extension, read from the header extensions between
/// the header's end and the backing file name.
fn backing_format(file: &File, mut at: u64, end: u64) -> std::io::Result<Option<String>> {
    while at + 8 <= end {
        let mut head = [0u8; 8];
        file.read_exact_at(&mut head, at)?;
        let (kind, length) = (be_u32(&head, 0), be_u32(&head, 4) as u64);
        if kind == 0 {
            break;
        }
        if kind == EXT_BACKING_FORMAT && length <= 64 {
            let mut name = vec![0u8; length as usize];
            file.read_exact_at(&mut name, at + 8)?;
            return Ok(Some(String::from_utf8_lossy(&name).into_owned()));
        }
        at += 8 + length.next_multiple_of(8);
    }
    Ok(None)
}

/// The backing file the qcow2 image at `path` names, if any.
pub fn backing_of(path: &Path) -> std::io::Result<Option<Backing>> {
    let file = File::open(path)?;
    match is_qcow2_file(&file)? {
        true => Ok(header(&file)?.backing),
        false => Ok(None),
    }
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
        Compression::Zstd => read_into(
            &mut ruzstd::decoding::StreamingDecoder::new(data)
                .map_err(|err| invalid(format!("a zstd cluster: {err}")))?,
        )?,
    }
    if filled != cluster.len() {
        return Err(invalid(format!(
            "a compressed cluster holds {filled} bytes, not {}",
            cluster.len()
        )));
    }
    Ok(())
}

/// Where a guest cluster of a qcow2 image is.
enum Mapped {
    Data(u64),
    Compressed(u64),
    Zero,
    Unallocated,
}

struct Qcow2 {
    file: File,
    header: Header,
    l1: Vec<u64>,
    /// The L2 table read last, by its offset.
    l2: Option<(u64, Vec<u8>)>,
    /// The compressed cluster decompressed last, by its entry.
    cluster: Option<(u64, Vec<u8>)>,
    backing: Option<Box<Image>>,
}

impl Qcow2 {
    fn cluster_size(&self) -> u64 {
        1 << self.header.cluster_bits
    }

    fn lookup(&mut self, guest: u64) -> std::io::Result<Mapped> {
        let cluster_size = self.cluster_size();
        let entries = cluster_size / 8;
        let index = guest / cluster_size;
        let l2_offset = match self.l1.get((index / entries) as usize) {
            Some(entry) => entry & L1_OFFSET_MASK,
            None => 0,
        };
        if l2_offset == 0 {
            return Ok(Mapped::Unallocated);
        }
        if self.l2.as_ref().is_none_or(|(at, _)| *at != l2_offset) {
            let mut table = vec![0u8; cluster_size as usize];
            self.file.read_exact_at(&mut table, l2_offset)?;
            self.l2 = Some((l2_offset, table));
        }
        let table = &self.l2.as_ref().unwrap().1;
        let entry = be_u64(table, ((index % entries) * 8) as usize);
        Ok(if entry & L2_COMPRESSED != 0 {
            Mapped::Compressed(entry)
        } else if entry & L2_ZERO != 0 {
            Mapped::Zero
        } else if entry & L1_OFFSET_MASK == 0 {
            Mapped::Unallocated
        } else {
            Mapped::Data(entry & L1_OFFSET_MASK)
        })
    }

    fn compressed(&mut self, entry: u64) -> std::io::Result<&[u8]> {
        if self.cluster.as_ref().is_none_or(|(at, _)| *at != entry) {
            let bits = self.header.cluster_bits;
            // The bits of a compressed entry holding its offset, and above
            // them the count of further 512-byte sectors it spans.
            let offset_bits = 62 - (bits - 8);
            let offset = entry & ((1u64 << offset_bits) - 1);
            let sectors = (entry >> offset_bits) & ((1u64 << (bits - 8)) - 1);
            let size = ((sectors + 1) * 512 - (offset & 511)) as usize;
            let mut packed = vec![0u8; size];
            let read = self.file.read_at(&mut packed, offset)?;
            let mut cluster = vec![0u8; 1 << bits];
            decompress(self.header.compression, &packed[..read], &mut cluster)?;
            self.cluster = Some((entry, cluster));
        }
        Ok(&self.cluster.as_ref().unwrap().1)
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
        let cluster_size = self.cluster_size();
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let within = at % cluster_size;
            let n = (cluster_size - within).min((buf.len() - done) as u64) as usize;
            let out = &mut buf[done..done + n];
            match self.lookup(at)? {
                Mapped::Data(host) => self.file.read_exact_at(out, host + within)?,
                Mapped::Compressed(entry) => {
                    let cluster = self.compressed(entry)?;
                    out.copy_from_slice(&cluster[within as usize..within as usize + n]);
                }
                Mapped::Zero => out.fill(0),
                Mapped::Unallocated => match &mut self.backing {
                    Some(backing) => backing.read_at(out, at)?,
                    None => out.fill(0),
                },
            }
            done += n;
        }
        Ok(())
    }
}

enum Layer {
    Raw(File),
    Qcow2(Box<Qcow2>),
}

/// A disk image, raw or qcow2 with its backing chain, read as the guest
/// sees it.
pub struct Image {
    size: u64,
    layer: Layer,
}

impl Image {
    /// Opens the image at `path`, refusing one with a backing file.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        Self::open_chain(path, None, &mut |_, backing| {
            Err(invalid(format!(
                "the image has a backing file {:?}; give a standalone image",
                backing.name
            )))
        })
    }

    /// Opens the image at `path`, of `format` ("raw" or "qcow2") or the
    /// one its first bytes say, and every backing file in its chain, each
    /// found by `resolve` from the path of the image naming it and what it
    /// names.
    pub fn open_chain(
        path: &Path,
        format: Option<&str>,
        resolve: &mut dyn FnMut(&Path, &Backing) -> std::io::Result<PathBuf>,
    ) -> std::io::Result<Self> {
        Self::open_at(path, format, resolve, 0)
    }

    fn open_at(
        path: &Path,
        format: Option<&str>,
        resolve: &mut dyn FnMut(&Path, &Backing) -> std::io::Result<PathBuf>,
        depth: usize,
    ) -> std::io::Result<Self> {
        if depth >= MAX_CHAIN {
            return Err(invalid(format!(
                "the backing chain is deeper than {MAX_CHAIN} images"
            )));
        }
        let file = File::open(path)
            .map_err(|err| Error::new(err.kind(), format!("{}: {err}", path.display())))?;
        let is_qcow2 = match format {
            Some("raw") => false,
            Some("qcow2") => true,
            Some(other) => {
                return Err(invalid(format!(
                    "{} is a {other} image; only raw and qcow2 are read",
                    path.display()
                )));
            }
            None => is_qcow2_file(&file)?,
        };
        if !is_qcow2 {
            let size = file.metadata()?.len();
            return Ok(Self {
                size,
                layer: Layer::Raw(file),
            });
        }
        let header = header(&file)?;
        let cluster_size = 1u64 << header.cluster_bits;
        let needed_l1 = header.size.div_ceil(cluster_size * (cluster_size / 8));
        if u64::from(header.l1_size) < needed_l1 {
            return Err(invalid(format!(
                "the L1 table has {} entries and a {} byte disk needs {needed_l1}",
                header.l1_size, header.size
            )));
        }
        let mut l1 = vec![0u8; needed_l1 as usize * 8];
        file.read_exact_at(&mut l1, header.l1_offset)?;
        let l1 = l1
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| u64::from_be_bytes(*entry))
            .collect();
        let backing = match &header.backing {
            Some(backing) => {
                let next = resolve(path, backing)?;
                Some(Box::new(Self::open_at(
                    &next,
                    backing.format.as_deref(),
                    resolve,
                    depth + 1,
                )?))
            }
            None => None,
        };
        Ok(Self {
            size: header.size,
            layer: Layer::Qcow2(Box::new(Qcow2 {
                file,
                header,
                l1,
                l2: None,
                cluster: None,
                backing,
            })),
        })
    }

    /// The disk's size as the guest sees it, in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Fills `buf` with the guest's view of the disk from `offset`, zeros
    /// past its end.
    pub fn read_at(&mut self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
        let inside = self.size.saturating_sub(offset).min(buf.len() as u64) as usize;
        buf[inside..].fill(0);
        let buf = &mut buf[..inside];
        match &mut self.layer {
            Layer::Qcow2(qcow2) => qcow2.read_at(buf, offset),
            Layer::Raw(file) => {
                let mut done = 0;
                while done < buf.len() {
                    match file.read_at(&mut buf[done..], offset + done as u64)? {
                        0 => {
                            buf[done..].fill(0);
                            break;
                        }
                        n => done += n,
                    }
                }
                Ok(())
            }
        }
    }
}

/// Calls `each` with every run of the disk holding anything but zeros, by
/// its offset, in order, in runs of at most 1 MiB.
pub fn for_each_data(
    image: &mut Image,
    each: &mut dyn FnMut(u64, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut chunk = vec![0u8; CHUNK];
    let mut offset = 0;
    while offset < image.size() {
        let length = (image.size() - offset).min(CHUNK as u64) as usize;
        let chunk = &mut chunk[..length];
        image.read_at(chunk, offset)?;
        let mut run: Option<usize> = None;
        for (index, block) in chunk.chunks(BLOCK).enumerate() {
            let start = index * BLOCK;
            match (block.iter().any(|&byte| byte != 0), run) {
                (true, None) => run = Some(start),
                (false, Some(from)) => {
                    each(offset + from as u64, &chunk[from..start])?;
                    run = None;
                }
                _ => {}
            }
        }
        if let Some(from) = run {
            each(offset + from as u64, &chunk[from..])?;
        }
        offset += length as u64;
    }
    Ok(())
}

/// Writes the guest-visible contents of `image` to a new raw file at
/// `dest`, its size, with holes where it holds zeros. `progress` is told the
/// share done, in percent, as it changes.
pub fn convert(
    image: &mut Image,
    dest: &Path,
    progress: &mut dyn FnMut(u64),
) -> std::io::Result<()> {
    let output = File::create(dest)?;
    let size = image.size();
    output.set_len(size)?;
    let mut reported = 0;
    for_each_data(image, &mut |offset, data| {
        output.write_all_at(data, offset)?;
        let done = (offset + data.len() as u64) * 100 / size.max(1);
        if done != reported {
            reported = done;
            progress(done);
        }
        Ok(())
    })?;
    if reported != 100 {
        progress(100);
    }
    output.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    const CLUSTER_BITS: u32 = 16;
    const CLUSTER: usize = 1 << CLUSTER_BITS;

    /// What one cluster of a test image holds: raw data, deflated data, zstd
    /// data (with the compression type set), a zero flag, or nothing.
    #[derive(Clone, Copy)]
    enum Kind {
        Data(u8),
        Deflate(u8),
        Zstd(u8),
        Zero,
        Hole,
    }

    /// A version 3 image of `kinds.len()` clusters less 1000 bytes, backed
    /// by `backing` (with its format) when given.
    fn image_with(
        path: &Path,
        kinds: &[Kind],
        zstd: bool,
        backing: Option<(&str, Option<&str>)>,
    ) -> PathBuf {
        let size = (kinds.len() * CLUSTER) as u64 - 1000;
        // Header and extensions in cluster 0, L1 in 1, L2 in 2, data from 3.
        let mut file = vec![0u8; 3 * CLUSTER];
        file[..4].copy_from_slice(&MAGIC);
        file[4..8].copy_from_slice(&3u32.to_be_bytes());
        file[20..24].copy_from_slice(&CLUSTER_BITS.to_be_bytes());
        file[24..32].copy_from_slice(&size.to_be_bytes());
        file[36..40].copy_from_slice(&1u32.to_be_bytes());
        file[40..48].copy_from_slice(&(CLUSTER as u64).to_be_bytes());
        let header_length = if zstd {
            file[72..80].copy_from_slice(&(1u64 << 3).to_be_bytes());
            file[104] = 1;
            112u32
        } else {
            104u32
        };
        file[100..104].copy_from_slice(&header_length.to_be_bytes());
        if let Some((name, format)) = backing {
            let mut at = header_length as usize;
            if let Some(format) = format {
                file[at..at + 4].copy_from_slice(&EXT_BACKING_FORMAT.to_be_bytes());
                file[at + 4..at + 8].copy_from_slice(&(format.len() as u32).to_be_bytes());
                file[at + 8..at + 8 + format.len()].copy_from_slice(format.as_bytes());
                at += 8 + format.len().next_multiple_of(8);
            }
            // The end-of-extensions marker is the zeros already there.
            at += 8;
            file[at..at + name.len()].copy_from_slice(name.as_bytes());
            file[8..16].copy_from_slice(&(at as u64).to_be_bytes());
            file[16..20].copy_from_slice(&(name.len() as u32).to_be_bytes());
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
        std::fs::write(path, file).unwrap();
        path.to_path_buf()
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
            let source = image_with(&dir.path().join("disk.qcow2"), &kinds, zstd, None);
            assert!(is_qcow2(&source).unwrap());
            let dest = dir.path().join("disk.raw");
            let mut seen = Vec::new();
            convert(&mut Image::open(&source).unwrap(), &dest, &mut |done| {
                seen.push(done)
            })
            .unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), expected(&kinds));
            assert_eq!(seen.last(), Some(&100));
        }
    }

    #[test]
    fn a_backing_chain_reads_through_to_the_layer_holding_each_cluster() {
        let dir = tempfile::tempdir().unwrap();
        // A raw base, a qcow2 layer over it and a qcow2 top: the top's holes
        // fall through, its zero flag hides what is below.
        let mut base = Vec::new();
        for byte in [10u8, 11, 12, 13] {
            base.extend(std::iter::repeat_n(byte, CLUSTER));
        }
        std::fs::write(dir.path().join("base.raw"), &base).unwrap();
        image_with(
            &dir.path().join("middle.qcow2"),
            &[Kind::Hole, Kind::Deflate(21), Kind::Hole, Kind::Hole],
            false,
            Some(("base.raw", Some("raw"))),
        );
        let top = image_with(
            &dir.path().join("top.qcow2"),
            &[Kind::Data(31), Kind::Hole, Kind::Zero, Kind::Hole],
            false,
            Some(("/var/lib/libvirt/images/middle.qcow2", None)),
        );
        assert_eq!(
            backing_of(&top).unwrap(),
            Some(Backing {
                name: "/var/lib/libvirt/images/middle.qcow2".into(),
                format: None,
            })
        );
        let mut asked = Vec::new();
        let mut image = Image::open_chain(&top, None, &mut |from, backing| {
            asked.push((from.to_path_buf(), backing.name.clone()));
            let name = Path::new(&backing.name).file_name().unwrap();
            Ok(dir.path().join(name))
        })
        .unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(
            asked[1],
            (dir.path().join("middle.qcow2"), "base.raw".into())
        );
        let dest = dir.path().join("flat.raw");
        convert(&mut image, &dest, &mut |_| {}).unwrap();
        let mut want = Vec::new();
        for byte in [31u8, 21, 0, 13] {
            want.extend(std::iter::repeat_n(byte, CLUSTER));
        }
        want.truncate(want.len() - 1000);
        assert_eq!(std::fs::read(&dest).unwrap(), want);

        let err = Image::open(&top).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    }

    /// Against images qemu-img writes, where it is installed: a compressed
    /// base, a zstd layer over it and a layer written with qemu-io read as
    /// qemu-img itself flattens them.
    #[test]
    fn a_chain_qemu_img_writes_reads_as_qemu_img_flattens_it() {
        let dir = tempfile::tempdir().unwrap();
        let run = |program: &str, args: &[&str]| {
            std::process::Command::new(program)
                .args(args)
                .current_dir(dir.path())
                .output()
                .is_ok_and(|output| output.status.success())
        };
        let mut raw = vec![0u8; 8 << 20];
        for (index, byte) in raw.iter_mut().enumerate().step_by(4093) {
            *byte = (index % 251) as u8 + 1;
        }
        std::fs::write(dir.path().join("seed.raw"), &raw).unwrap();
        if !run(
            "qemu-img",
            &[
                "convert",
                "-q",
                "-c",
                "-f",
                "raw",
                "-O",
                "qcow2",
                "seed.raw",
                "base.qcow2",
            ],
        ) {
            eprintln!("qemu-img is not installed; skipping");
            return;
        }
        for (args, write) in [
            (
                &[
                    "create",
                    "-q",
                    "-f",
                    "qcow2",
                    "-o",
                    "compression_type=zstd",
                    "-F",
                    "qcow2",
                    "-b",
                    "base.qcow2",
                    "mid.qcow2",
                ][..],
                ("mid.qcow2", "write -c -P 0x5a 1M 64k"),
            ),
            (
                &[
                    "create",
                    "-q",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-b",
                    "mid.qcow2",
                    "top.qcow2",
                ],
                ("top.qcow2", "write -z 2M 128k"),
            ),
        ] {
            assert!(run("qemu-img", args));
            if !run("qemu-io", &["-c", write.1, write.0]) {
                eprintln!("qemu-io is not installed; skipping");
                return;
            }
        }
        assert!(run("qemu-io", &["-c", "write -P 0x11 5M 4k", "top.qcow2"]));
        assert!(run(
            "qemu-img",
            &["convert", "-q", "-O", "raw", "top.qcow2", "want.raw"]
        ));
        let mut image =
            Image::open_chain(&dir.path().join("top.qcow2"), None, &mut |from, backing| {
                Ok(from.parent().unwrap().join(&backing.name))
            })
            .unwrap();
        let dest = dir.path().join("got.raw");
        convert(&mut image, &dest, &mut |_| {}).unwrap();
        assert!(
            std::fs::read(&dest).unwrap() == std::fs::read(dir.path().join("want.raw")).unwrap()
        );
    }

    #[test]
    fn only_data_runs_are_visited() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![0u8; 3 * CHUNK];
        bytes[5] = 1;
        bytes[CHUNK + 3 * BLOCK + 7] = 2;
        bytes[CHUNK + 4 * BLOCK] = 3;
        let path = dir.path().join("disk.raw");
        std::fs::write(&path, &bytes).unwrap();
        let mut runs = Vec::new();
        for_each_data(&mut Image::open(&path).unwrap(), &mut |offset, data| {
            runs.push((offset, data.len()));
            Ok(())
        })
        .unwrap();
        assert_eq!(runs, [(0, BLOCK), ((CHUNK + 3 * BLOCK) as u64, 2 * BLOCK)]);
    }

    #[test]
    fn what_this_reader_cannot_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("disk.raw");
        std::fs::write(&raw, vec![0u8; 4096]).unwrap();
        assert!(!is_qcow2(&raw).unwrap());
        std::fs::write(&raw, b"QF").unwrap();
        assert!(!is_qcow2(&raw).unwrap());

        let source = image_with(
            &dir.path().join("disk.qcow2"),
            &[Kind::Data(1)],
            false,
            None,
        );
        let mut bytes = std::fs::read(&source).unwrap();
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
        for broken in [encrypted, extended_l2, bytes] {
            std::fs::write(&source, broken).unwrap();
            let err = Image::open(&source).err().unwrap();
            assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
        }
    }
}
