//! Putting a file on an NTFS volume.
//!
//! The `ntfs` crate reads a volume and writes nothing. ntfs-3g writes, but
//! only to a device it opens by path, so it could not be handed a partition
//! inside an image, and it makes a directory only through a FUSE mount. The
//! file is put here instead, with the volume's own structures: a file
//! record from the MFT's free records, clusters from `$Bitmap`, and an entry
//! in its directory's index, whose full leaf is split as Windows splits one.
//! Nothing existing moves. Whatever does not fit where the volume has room
//! (an MFT with no free record, a full index node above a leaf, a file
//! record too full for a longer run list) is refused, and nothing is written
//! until the whole change is made in memory.
//!
//! Structures follow the layout Windows writes (NTFS 3.1): file records and
//! index blocks protected by update sequence arrays, run lists of signed
//! deltas, and directory indexes of `$FILE_NAME` keys collated through the
//! volume's `$UpCase` table.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::winname::Volume;

pub type Error = String;

const SECTOR: usize = 512;
/// The first file record that is not one of the volume's own.
const FIRST_FREE_RECORD: u64 = 24;
const MFT: u64 = 0;
const ROOT: u64 = 5;
const BITMAP_FILE: u64 = 6;
const UPCASE: u64 = 10;
/// The most runs a file's data is split into.
const MAX_RUNS: usize = 64;

const STANDARD_INFORMATION: u32 = 0x10;
const ATTRIBUTE_LIST: u32 = 0x20;
const FILE_NAME: u32 = 0x30;
const DATA: u32 = 0x80;
const INDEX_ROOT: u32 = 0x90;
const INDEX_ALLOCATION: u32 = 0xa0;
const BITMAP: u32 = 0xb0;
const END: u32 = 0xffff_ffff;
const I30: [u16; 4] = [b'$' as u16, b'I' as u16, b'3' as u16, b'0' as u16];

const IN_USE: u16 = 1;
const IS_DIRECTORY: u16 = 2;
const HAS_SUBNODE: u16 = 1;
const IS_LAST: u16 = 2;
const ARCHIVE: u32 = 0x20;
/// What a directory's `$FILE_NAME` carries for its `$I30` index.
const HAS_INDEX: u32 = 0x1000_0000;
/// The namespace of a name with no DOS name beside it, which a Win32 name
/// would need.
const POSIX_NAMESPACE: u8 = 0;
/// The longest a path through an index is followed.
const MAX_DEPTH: usize = 16;

fn get16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn get32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn get64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn set16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn set32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn set64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn damaged(what: &str) -> Error {
    format!("the Windows volume's {what} is damaged")
}

/// A file reference: the record number, and the sequence number the record
/// had when the reference was made.
fn reference(number: u64, sequence: u16) -> u64 {
    number | u64::from(sequence) << 48
}

fn record_of(reference: u64) -> u64 {
    reference & 0xffff_ffff_ffff
}

/// Undoes the update sequence array of a record or index block, checking
/// that every sector was written with it.
fn unfix(bytes: &mut [u8], magic: &[u8; 4]) -> Result<(), Error> {
    let what = match magic {
        b"FILE" => "file record",
        _ => "index block",
    };
    if bytes.len() < SECTOR || &bytes[..4] != magic {
        return Err(damaged(what));
    }
    let (at, count) = (get16(bytes, 4) as usize, get16(bytes, 6) as usize);
    if count != bytes.len() / SECTOR + 1 || at + 2 * count > SECTOR - 2 {
        return Err(damaged(what));
    }
    let usn = [bytes[at], bytes[at + 1]];
    for sector in 1..count {
        let end = sector * SECTOR;
        if bytes[end - 2..end] != usn {
            return Err(format!(
                "a {what} of the Windows volume was left part written"
            ));
        }
        bytes.copy_within(at + 2 * sector..at + 2 * sector + 2, end - 2);
    }
    Ok(())
}

/// A record or index block as it is written: the next update sequence
/// number at the end of every sector, the bytes it covers in the array.
fn fixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let (at, count) = (get16(&out, 4) as usize, get16(&out, 6) as usize);
    let usn = match get16(&out, at).wrapping_add(1) {
        0 | 0xffff => 1,
        usn => usn,
    };
    set16(&mut out, at, usn);
    for sector in 1..count {
        let end = sector * SECTOR;
        out.copy_within(end - 2..end, at + 2 * sector);
        set16(&mut out, end - 2, usn);
    }
    out
}

/// Clusters of an attribute's data: from `vcn`, `len` clusters at `lcn`,
/// none for a sparse run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    vcn: u64,
    len: u64,
    lcn: Option<u64>,
}

/// The run list at the start of `bytes`, from `vcn`.
fn decode_runs(bytes: &[u8], mut vcn: u64) -> Result<Vec<Run>, Error> {
    let signed = |field: &[u8]| {
        let mut value = [0; 8];
        value[..field.len()].copy_from_slice(field);
        let shift = 64 - 8 * field.len() as u32;
        (i64::from_le_bytes(value) << shift) >> shift
    };
    let (mut runs, mut at, mut lcn) = (Vec::new(), 0, 0i64);
    loop {
        let header = *bytes.get(at).ok_or_else(|| damaged("run list"))?;
        if header == 0 {
            return Ok(runs);
        }
        let (len_size, offset_size) = ((header & 0xf) as usize, (header >> 4) as usize);
        let fields = bytes
            .get(at + 1..at + 1 + len_size + offset_size)
            .filter(|_| (1..=8).contains(&len_size) && offset_size <= 8)
            .ok_or_else(|| damaged("run list"))?;
        let len = signed(&fields[..len_size]);
        if len <= 0 {
            return Err(damaged("run list"));
        }
        let at_lcn = match offset_size {
            0 => None,
            _ => {
                lcn = lcn
                    .checked_add(signed(&fields[len_size..]))
                    .filter(|lcn| *lcn >= 0)
                    .ok_or_else(|| damaged("run list"))?;
                Some(lcn as u64)
            }
        };
        runs.push(Run {
            vcn,
            len: len as u64,
            lcn: at_lcn,
        });
        vcn += len as u64;
        at += 1 + len_size + offset_size;
    }
}

/// The fewest bytes that hold `value` signed.
fn signed_bytes(value: i64) -> Vec<u8> {
    let size = (1..8)
        .find(|&size| {
            let shift = 64 - 8 * size;
            (value << shift) >> shift == value
        })
        .unwrap_or(8);
    value.to_le_bytes()[..size as usize].to_vec()
}

/// `runs` as a run list, ended.
fn encode_runs(runs: &[Run]) -> Vec<u8> {
    let (mut out, mut previous) = (Vec::new(), 0i64);
    for run in runs {
        let len = signed_bytes(run.len as i64);
        let offset = match run.lcn {
            Some(lcn) => {
                let delta = signed_bytes(lcn as i64 - previous);
                previous = lcn as i64;
                delta
            }
            None => Vec::new(),
        };
        out.push((offset.len() << 4 | len.len()) as u8);
        out.extend_from_slice(&len);
        out.extend_from_slice(&offset);
    }
    out.push(0);
    out
}

/// An attribute in a file record.
#[derive(Debug, Clone, Copy)]
struct Attribute {
    at: usize,
    kind: u32,
    len: usize,
    is_resident: bool,
}

/// The attributes of the file record `bytes`, in order.
fn attributes(bytes: &[u8]) -> Result<Vec<Attribute>, Error> {
    let used = get32(bytes, 0x18) as usize;
    if used > bytes.len() {
        return Err(damaged("file record"));
    }
    let mut at = get16(bytes, 0x14) as usize;
    let mut found = Vec::new();
    while at + 4 <= used {
        let kind = get32(bytes, at);
        if kind == END {
            return Ok(found);
        }
        let len = match bytes.get(at + 4..at + 8) {
            Some(_) => get32(bytes, at + 4) as usize,
            None => 0,
        };
        if len < 0x18 || !len.is_multiple_of(8) || at + len > used {
            return Err(damaged("file record"));
        }
        let is_resident = bytes[at + 8] == 0;
        if (is_resident && len < 0x18) || (!is_resident && len < 0x40) {
            return Err(damaged("file record"));
        }
        found.push(Attribute {
            at,
            kind,
            len,
            is_resident,
        });
        at += len;
    }
    Err(damaged("file record"))
}

fn attribute_name(bytes: &[u8], attribute: &Attribute) -> Vec<u16> {
    let (len, at) = (
        bytes[attribute.at + 9] as usize,
        attribute.at + get16(bytes, attribute.at + 10) as usize,
    );
    bytes
        .get(at..at + 2 * len)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect()
}

/// The attribute of `kind` named `name` in the file record `bytes`.
fn find(bytes: &[u8], kind: u32, name: &[u16]) -> Result<Option<Attribute>, Error> {
    let found = attributes(bytes)?;
    if found
        .iter()
        .any(|attribute| attribute.kind == ATTRIBUTE_LIST)
    {
        return Err("a file of the Windows volume is spread over more than one record".into());
    }
    Ok(found
        .into_iter()
        .find(|attribute| attribute.kind == kind && attribute_name(bytes, attribute) == name))
}

/// Where a resident attribute's value is in its record.
fn value_range(bytes: &[u8], attribute: &Attribute) -> Result<std::ops::Range<usize>, Error> {
    let (len, at) = (
        get32(bytes, attribute.at + 0x10) as usize,
        attribute.at + get16(bytes, attribute.at + 0x14) as usize,
    );
    match attribute.is_resident && at + len <= attribute.at + attribute.len {
        true => Ok(at..at + len),
        false => Err(damaged("file record")),
    }
}

/// A non-resident attribute's runs, and its allocated, data and
/// initialized sizes.
struct Stored {
    runs: Vec<Run>,
    size: u64,
    initialized: u64,
}

fn stored(bytes: &[u8], attribute: &Attribute) -> Result<Stored, Error> {
    let at = attribute.at;
    if attribute.is_resident || get64(bytes, at + 0x10) != 0 || get16(bytes, at + 0x0c) != 0 {
        return Err(damaged("file's data"));
    }
    let runs = decode_runs(
        &bytes[at + get16(bytes, at + 0x20) as usize..at + attribute.len],
        0,
    )?;
    let (size, initialized) = (get64(bytes, at + 0x30), get64(bytes, at + 0x38));
    if initialized > size {
        return Err(damaged("file's data"));
    }
    Ok(Stored {
        runs,
        size,
        initialized,
    })
}

/// Grows or shrinks the attribute at `at` to `len` bytes, moving the
/// attributes after it.
fn resize(bytes: &mut [u8], at: usize, len: usize) -> Result<(), Error> {
    let (used, old) = (get32(bytes, 0x18) as usize, get32(bytes, at + 4) as usize);
    let now = used - old + len;
    if now > bytes.len() {
        return Err("a file record of the Windows volume has no room for the change".into());
    }
    bytes.copy_within(at + old..used, at + len);
    if now < used {
        bytes[now..used].fill(0);
    }
    set32(bytes, at + 4, len as u32);
    set32(bytes, 0x18, now as u32);
    Ok(())
}

/// A resident attribute holding `value`.
fn resident(kind: u32, name: &[u16], value: &[u8], is_indexed: bool) -> Vec<u8> {
    let value_at = (0x18 + 2 * name.len()).next_multiple_of(8);
    let mut out = vec![0; (value_at + value.len()).next_multiple_of(8)];
    set32(&mut out, 0, kind);
    let len = out.len() as u32;
    set32(&mut out, 4, len);
    out[9] = name.len() as u8;
    set16(&mut out, 0x0a, 0x18);
    set32(&mut out, 0x10, value.len() as u32);
    set16(&mut out, 0x14, value_at as u16);
    out[0x16] = is_indexed as u8;
    for (index, unit) in name.iter().enumerate() {
        set16(&mut out, 0x18 + 2 * index, *unit);
    }
    out[value_at..value_at + value.len()].copy_from_slice(value);
    out
}

/// A non-resident `$DATA` of `size` bytes in `runs` of `cluster` bytes.
fn non_resident(runs: &[Run], size: u64, cluster: u64) -> Vec<u8> {
    let list = encode_runs(runs);
    let clusters: u64 = runs.iter().map(|run| run.len).sum();
    let mut out = vec![0; (0x40 + list.len()).next_multiple_of(8)];
    set32(&mut out, 0, DATA);
    let len = out.len() as u32;
    set32(&mut out, 4, len);
    out[8] = 1;
    set16(&mut out, 0x0a, 0x40);
    set64(&mut out, 0x18, clusters.saturating_sub(1));
    set16(&mut out, 0x20, 0x40);
    set64(&mut out, 0x28, clusters * cluster);
    set64(&mut out, 0x30, size);
    set64(&mut out, 0x38, size);
    out[0x40..0x40 + list.len()].copy_from_slice(&list);
    out
}

/// An index entry for the file `file`, keyed by its `$FILE_NAME`.
fn entry(file: u64, key: &[u8]) -> Vec<u8> {
    let mut out = vec![0; (16 + key.len()).next_multiple_of(8)];
    set64(&mut out, 0, file);
    let len = out.len() as u16;
    set16(&mut out, 8, len);
    set16(&mut out, 10, key.len() as u16);
    out[16..16 + key.len()].copy_from_slice(key);
    out
}

/// The entry ending an index node, pointing at `subnode` if given.
fn last_entry(subnode: Option<u64>) -> Vec<u8> {
    let mut out = vec![0; 16];
    set16(&mut out, 12, IS_LAST);
    set16(&mut out, 8, 16);
    match subnode {
        Some(vcn) => with_subnode(&out, vcn),
        None => out,
    }
}

/// `entry` pointing at the index block `vcn`, whatever it pointed at.
fn with_subnode(entry: &[u8], vcn: u64) -> Vec<u8> {
    let flags = get16(entry, 12);
    let len = get16(entry, 8) as usize - if flags & HAS_SUBNODE != 0 { 8 } else { 0 };
    let mut out = entry[..len].to_vec();
    out.resize(len + 8, 0);
    set16(&mut out, 8, (len + 8) as u16);
    set16(&mut out, 12, flags | HAS_SUBNODE);
    set64(&mut out, len, vcn);
    out
}

/// The entries of the index node in `bytes` whose header is at `header`,
/// as (offset, length), the last entry included.
fn entries(bytes: &[u8], header: usize) -> Result<Vec<(usize, usize)>, Error> {
    let first = header + get32(bytes, header) as usize;
    let end = header + get32(bytes, header + 4) as usize;
    if first >= end || end > bytes.len() {
        return Err(damaged("directory index"));
    }
    let (mut found, mut at) = (Vec::new(), first);
    while at + 16 <= end {
        let (len, flags) = (get16(bytes, at + 8) as usize, get16(bytes, at + 12));
        let key = get16(bytes, at + 10) as usize;
        let subnode = if flags & HAS_SUBNODE != 0 { 8 } else { 0 };
        if len < 16 + subnode || at + len > end || 16 + key + subnode > len {
            return Err(damaged("directory index"));
        }
        found.push((at, len));
        if flags & IS_LAST != 0 {
            return Ok(found);
        }
        at += len;
    }
    Err(damaged("directory index"))
}

/// The name in the `$FILE_NAME` key of the entry at `at`.
fn entry_name(bytes: &[u8], at: usize) -> Result<Vec<u16>, Error> {
    let key = at + 16;
    let key_len = get16(bytes, at + 10) as usize;
    if key_len < 0x42 {
        return Err(damaged("directory index"));
    }
    let len = bytes[key + 0x40] as usize;
    if 0x42 + 2 * len > key_len {
        return Err(damaged("directory index"));
    }
    Ok(bytes[key + 0x42..key + 0x42 + 2 * len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect())
}

/// A node of a directory's index: its root, in the directory's record, or
/// an index block, by its VCN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    Root,
    Block(u64),
}

/// Where a name is in a directory's index.
enum Found {
    /// An entry has it: the node it is in, the entry's offset there, and
    /// the file it names.
    Entry { node: Node, at: usize, file: u64 },
    /// No entry has it: the nodes followed down to the leaf it belongs in,
    /// each with the offset of the entry followed, or before which it goes.
    Missing(Vec<(Node, usize)>),
}

/// A directory's index: its blocks' size, the unit their VCNs count in, and
/// the runs of its index allocation, if it has one.
struct Index {
    dir: u64,
    block_size: usize,
    clusters_per_block: u8,
    vcn_unit: u64,
    blocks: Option<Stored>,
}

/// A non-resident attribute's data, read whole, and which of its clusters
/// changed.
struct Stream {
    runs: Vec<Run>,
    bytes: Vec<u8>,
    dirty: BTreeSet<u64>,
}

impl Stream {
    fn is_set(&self, bit: u64) -> bool {
        self.bytes
            .get((bit / 8) as usize)
            .is_none_or(|byte| byte & 1 << (bit % 8) != 0)
    }

    fn set(&mut self, bit: u64, is_set: bool, cluster: u64) {
        let byte = &mut self.bytes[(bit / 8) as usize];
        match is_set {
            true => *byte |= 1 << (bit % 8),
            false => *byte &= !(1 << (bit % 8)),
        }
        self.dirty.insert(bit / 8 / cluster);
    }
}

/// Changes to a volume, made in memory and written by [`Writer::commit`].
pub struct Writer<'v, 'i> {
    volume: &'v Volume<'i>,
    cluster: u64,
    record_size: usize,
    clusters: u64,
    mft: Stored,
    mft_bitmap: Stream,
    bitmap: Stream,
    upcase: Vec<u16>,
    /// The security of the root directory, which what is made here takes.
    security: u32,
    now: u64,
    records: BTreeMap<u64, Vec<u8>>,
    blocks: BTreeMap<(u64, u64), Vec<u8>>,
    data: Vec<(Vec<Run>, Vec<u8>)>,
}

impl<'v, 'i> Writer<'v, 'i> {
    pub fn new(ntfs: &ntfs::Ntfs, volume: &'v Volume<'i>) -> Result<Self, Error> {
        let cluster = u64::from(ntfs.cluster_size());
        let record_size = ntfs.file_record_size() as usize;
        if !record_size.is_multiple_of(SECTOR) || record_size == 0 {
            return Err(damaged("boot sector"));
        }
        let mut record = vec![0; record_size];
        let mft = ntfs
            .mft_position()
            .value()
            .ok_or_else(|| damaged("boot sector"))?;
        volume.read_at(mft.get(), &mut record)?;
        unfix(&mut record, b"FILE")?;
        let mft = find(&record, DATA, &[])?.ok_or_else(|| damaged("MFT"))?;
        let mft = stored(&record, &mft)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as u64 / 100)
            + 116_444_736_000_000_000;
        let mut writer = Self {
            volume,
            cluster,
            record_size,
            clusters: ntfs.size() / cluster,
            mft,
            mft_bitmap: Stream {
                runs: Vec::new(),
                bytes: Vec::new(),
                dirty: BTreeSet::new(),
            },
            bitmap: Stream {
                runs: Vec::new(),
                bytes: Vec::new(),
                dirty: BTreeSet::new(),
            },
            upcase: Vec::new(),
            security: 0,
            now,
            records: BTreeMap::new(),
            blocks: BTreeMap::new(),
            data: Vec::new(),
        };
        writer.mft_bitmap = writer.stream(MFT, BITMAP)?;
        writer.bitmap = writer.stream(BITMAP_FILE, DATA)?;
        if (writer.bitmap.bytes.len() as u64) < writer.clusters.div_ceil(8) {
            return Err(damaged("cluster bitmap"));
        }
        writer.upcase = writer
            .stream(UPCASE, DATA)?
            .bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let root = writer.record(ROOT)?;
        let information =
            find(&root, STANDARD_INFORMATION, &[])?.ok_or_else(|| damaged("root directory"))?;
        let information = value_range(&root, &information)?;
        if information.len() < 0x48 {
            return Err(damaged("root directory"));
        }
        writer.security = get32(&root, information.start + 0x34);
        Ok(writer)
    }

    /// The volume positions holding `len` bytes from `offset` of data in
    /// `runs`, as (position, offset in the data, length).
    fn pieces(
        &self,
        runs: &[Run],
        offset: u64,
        len: usize,
    ) -> Result<Vec<(u64, usize, usize)>, Error> {
        let (mut out, mut done) = (Vec::new(), 0);
        while done < len {
            let at = offset + done as u64;
            let run = runs
                .iter()
                .find(|run| {
                    (run.vcn * self.cluster..(run.vcn + run.len) * self.cluster).contains(&at)
                })
                .ok_or_else(|| damaged("run list"))?;
            let lcn = run.lcn.ok_or_else(|| damaged("run list"))?;
            let within = at - run.vcn * self.cluster;
            let take = ((run.len * self.cluster - within) as usize).min(len - done);
            out.push((lcn * self.cluster + within, done, take));
            done += take;
        }
        Ok(out)
    }

    fn read_runs(&self, runs: &[Run], offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        for (position, at, len) in self.pieces(runs, offset, buf.len())? {
            self.volume.read_at(position, &mut buf[at..at + len])?;
        }
        Ok(())
    }

    fn write_runs(&self, runs: &[Run], offset: u64, data: &[u8]) -> Result<(), Error> {
        for (position, at, len) in self.pieces(runs, offset, data.len())? {
            self.volume.write_at(position, &data[at..at + len])?;
        }
        Ok(())
    }

    /// The non-resident attribute of `kind` of the file `number`, read.
    fn stream(&self, number: u64, kind: u32) -> Result<Stream, Error> {
        let record = self.record(number)?;
        let attribute = find(&record, kind, &[])?.ok_or_else(|| damaged("metadata file"))?;
        let stored = stored(&record, &attribute)?;
        if stored.size > 1 << 30 {
            return Err(damaged("metadata file"));
        }
        let mut bytes = vec![0; stored.size as usize];
        self.read_runs(&stored.runs, 0, &mut bytes[..stored.initialized as usize])?;
        Ok(Stream {
            runs: stored.runs,
            bytes,
            dirty: BTreeSet::new(),
        })
    }

    /// The file record `number`, as changed so far, its fixups undone.
    fn record(&self, number: u64) -> Result<Vec<u8>, Error> {
        if let Some(record) = self.records.get(&number) {
            return Ok(record.clone());
        }
        let mut bytes = self.raw_record(number)?;
        unfix(&mut bytes, b"FILE")?;
        Ok(bytes)
    }

    fn raw_record(&self, number: u64) -> Result<Vec<u8>, Error> {
        let offset = number * self.record_size as u64;
        if offset + self.record_size as u64 > self.mft.initialized {
            return Err(damaged("MFT"));
        }
        let mut bytes = vec![0; self.record_size];
        self.read_runs(&self.mft.runs, offset, &mut bytes)?;
        Ok(bytes)
    }

    /// The base record of the file `reference` names, refusing one reused
    /// since or not in use.
    fn file(&self, reference: u64) -> Result<Vec<u8>, Error> {
        let record = self.record(record_of(reference))?;
        let sequence = (reference >> 48) as u16;
        if get16(&record, 0x16) & IN_USE == 0
            || (sequence != 0 && get16(&record, 0x10) != sequence)
            || get64(&record, 0x20) != 0
        {
            return Err(damaged("directory index"));
        }
        Ok(record)
    }

    fn index(&self, dir: u64) -> Result<Index, Error> {
        let record = self.record(dir)?;
        let root = find(&record, INDEX_ROOT, &I30)?.ok_or_else(|| damaged("directory"))?;
        let value = value_range(&record, &root)?;
        if value.len() < 0x20 || get32(&record, value.start) != FILE_NAME {
            return Err(damaged("directory"));
        }
        let block_size = get32(&record, value.start + 8) as usize;
        if block_size < SECTOR || !block_size.is_multiple_of(SECTOR) || block_size > 1 << 16 {
            return Err(damaged("directory"));
        }
        let blocks = match find(&record, INDEX_ALLOCATION, &I30)? {
            Some(allocation) => Some(stored(&record, &allocation)?),
            None => None,
        };
        Ok(Index {
            dir,
            block_size,
            clusters_per_block: record[value.start + 12],
            vcn_unit: match (block_size as u64) < self.cluster {
                true => SECTOR as u64,
                false => self.cluster,
            },
            blocks,
        })
    }

    /// An index node's bytes, as changed so far, and where its header is.
    fn node(&self, index: &Index, node: Node) -> Result<(Vec<u8>, usize), Error> {
        match node {
            Node::Root => {
                let record = self.record(index.dir)?;
                let root = find(&record, INDEX_ROOT, &I30)?.ok_or_else(|| damaged("directory"))?;
                let header = value_range(&record, &root)?.start + 0x10;
                Ok((record, header))
            }
            Node::Block(vcn) => {
                if let Some(block) = self.blocks.get(&(index.dir, vcn)) {
                    return Ok((block.clone(), 0x18));
                }
                let blocks = index
                    .blocks
                    .as_ref()
                    .ok_or_else(|| damaged("directory index"))?;
                let offset = vcn * index.vcn_unit;
                if offset + index.block_size as u64 > blocks.initialized {
                    return Err(damaged("directory index"));
                }
                let mut bytes = vec![0; index.block_size];
                self.read_runs(&blocks.runs, offset, &mut bytes)?;
                unfix(&mut bytes, b"INDX")?;
                if get64(&bytes, 0x10) != vcn {
                    return Err(damaged("directory index"));
                }
                Ok((bytes, 0x18))
            }
        }
    }

    fn save_node(&mut self, index: &Index, node: Node, bytes: Vec<u8>) {
        match node {
            Node::Root => self.records.insert(index.dir, bytes),
            Node::Block(vcn) => self.blocks.insert((index.dir, vcn), bytes),
        };
    }

    fn upper(&self, name: &[u16]) -> Vec<u16> {
        name.iter()
            .map(|&unit| self.upcase.get(unit as usize).copied().unwrap_or(unit))
            .collect()
    }

    /// Where `name` is, or belongs, in `index`, as Windows compares names:
    /// through the volume's upcase table.
    fn find(&self, index: &Index, name: &[u16]) -> Result<Found, Error> {
        let wanted = self.upper(name);
        let (mut node, mut path) = (Node::Root, Vec::new());
        while path.len() < MAX_DEPTH {
            let (bytes, header) = self.node(index, node)?;
            let mut followed = None;
            for (at, len) in entries(&bytes, header)? {
                let flags = get16(&bytes, at + 12);
                if flags & IS_LAST == 0 {
                    match wanted.cmp(&self.upper(&entry_name(&bytes, at)?)) {
                        Ordering::Greater => continue,
                        Ordering::Equal => {
                            return Ok(Found::Entry {
                                node,
                                at,
                                file: get64(&bytes, at),
                            });
                        }
                        Ordering::Less => {}
                    }
                }
                followed = Some((at, len, flags));
                break;
            }
            let (at, len, flags) = followed.ok_or_else(|| damaged("directory index"))?;
            path.push((node, at));
            match flags & HAS_SUBNODE {
                0 => return Ok(Found::Missing(path)),
                _ => node = Node::Block(get64(&bytes, at + len - 8)),
            }
        }
        Err(damaged("directory index"))
    }

    /// Puts `entry` into the index of `dir` where `path` leads, splitting
    /// the leaf in two when it is full.
    fn insert(&mut self, dir: u64, path: &[(Node, usize)], entry: &[u8]) -> Result<(), Error> {
        let index = self.index(dir)?;
        let &(leaf, at) = path.last().ok_or_else(|| damaged("directory index"))?;
        if self.insert_in_node(&index, leaf, at, entry)? {
            return Ok(());
        }
        let Node::Block(vcn) = leaf else {
            return Err(
                "a directory of the Windows volume has no room in its index for another entry"
                    .into(),
            );
        };
        // Split: the lower half moves to a new block, which the middle entry,
        // put into the parent before the entry pointing at this block, points
        // at; this block keeps the upper half.
        let (bytes, header) = self.node(&index, leaf)?;
        let mut held: Vec<Vec<u8>> = Vec::new();
        for (entry_at, len) in entries(&bytes, header)? {
            if entry_at == at {
                held.push(entry.to_vec());
            }
            if get16(&bytes, entry_at + 12) & IS_LAST == 0 {
                held.push(bytes[entry_at..entry_at + len].to_vec());
            }
        }
        let middle = held.len() / 2;
        let lower = self.new_block(dir)?;
        let index = self.index(dir)?;
        let block = self.block(&index, lower, &held[..middle])?;
        self.blocks.insert((dir, lower), block);
        let block = self.block(&index, vcn, &held[middle + 1..])?;
        self.blocks.insert((dir, vcn), block);
        let &(parent, parent_at) = path
            .len()
            .checked_sub(2)
            .and_then(|parent| path.get(parent))
            .ok_or_else(|| damaged("directory index"))?;
        if self.insert_in_node(
            &index,
            parent,
            parent_at,
            &with_subnode(&held[middle], lower),
        )? {
            return Ok(());
        }
        Err("a directory of the Windows volume has no room in its index for another entry".into())
    }

    /// Puts `entry` before the entry at `at` of `node`, if the node has room.
    fn insert_in_node(
        &mut self,
        index: &Index,
        node: Node,
        at: usize,
        entry: &[u8],
    ) -> Result<bool, Error> {
        let (mut bytes, header) = self.node(index, node)?;
        let (used, allocated) = (
            get32(&bytes, header + 4) as usize,
            get32(&bytes, header + 8) as usize,
        );
        let end = header + used;
        match node {
            Node::Block(_) => {
                if used + entry.len() > allocated || header + allocated > bytes.len() {
                    return Ok(false);
                }
            }
            Node::Root => {
                let root = find(&bytes, INDEX_ROOT, &I30)?.ok_or_else(|| damaged("directory"))?;
                let value = value_range(&bytes, &root)?;
                if get32(&bytes, 0x18) as usize + entry.len() > bytes.len() {
                    return Ok(false);
                }
                resize(&mut bytes, root.at, root.len + entry.len())?;
                set32(
                    &mut bytes,
                    root.at + 0x10,
                    (value.len() + entry.len()) as u32,
                );
                set32(&mut bytes, header + 8, (allocated + entry.len()) as u32);
            }
        }
        bytes.copy_within(at..end, at + entry.len());
        bytes[at..at + entry.len()].copy_from_slice(entry);
        set32(&mut bytes, header + 4, (used + entry.len()) as u32);
        self.save_node(index, node, bytes);
        Ok(true)
    }

    /// A leaf index block `vcn` of `index` holding `held`.
    fn block(&self, index: &Index, vcn: u64, held: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0; index.block_size];
        bytes[..4].copy_from_slice(b"INDX");
        let count = index.block_size / SECTOR + 1;
        set16(&mut bytes, 4, 0x28);
        set16(&mut bytes, 6, count as u16);
        set64(&mut bytes, 0x10, vcn);
        let first = (0x28 + 2 * count).next_multiple_of(8);
        let mut at = first;
        for entry in held
            .iter()
            .map(Vec::as_slice)
            .chain([&last_entry(None)[..]])
        {
            if at + entry.len() > index.block_size {
                return Err(damaged("directory index"));
            }
            bytes[at..at + entry.len()].copy_from_slice(entry);
            at += entry.len();
        }
        set32(&mut bytes, 0x18, (first - 0x18) as u32);
        set32(&mut bytes, 0x1c, (at - 0x18) as u32);
        set32(&mut bytes, 0x20, (index.block_size - 0x18) as u32);
        Ok(bytes)
    }

    /// A free block of the index of `dir`, by VCN: one its bitmap marks
    /// free, or one added to its allocation.
    fn new_block(&mut self, dir: u64) -> Result<u64, Error> {
        let index = self.index(dir)?;
        let blocks = index
            .blocks
            .as_ref()
            .ok_or_else(|| damaged("directory index"))?;
        let mut record = self.record(dir)?;
        let bitmap = find(&record, BITMAP, &I30)?.ok_or_else(|| damaged("directory index"))?;
        let bits = value_range(&record, &bitmap)?;
        let count = blocks.size / index.block_size as u64;
        let is_free = |record: &[u8], block: u64| {
            record
                .get(bits.start + (block / 8) as usize)
                .is_some_and(|byte| byte & 1 << (block % 8) == 0)
                && block < (bits.len() as u64) * 8
        };
        let block = match (0..count).find(|&block| is_free(&record, block)) {
            Some(block) => block,
            None => {
                self.grow_index(dir, &index)?;
                record = self.record(dir)?;
                count
            }
        };
        let bitmap = find(&record, BITMAP, &I30)?.ok_or_else(|| damaged("directory index"))?;
        let bits = value_range(&record, &bitmap)?;
        record[bits.start + (block / 8) as usize] |= 1 << (block % 8);
        self.records.insert(dir, record);
        Ok(block * index.block_size as u64 / index.vcn_unit)
    }

    /// Adds a block to the index allocation of `dir`, and a bit for it.
    fn grow_index(&mut self, dir: u64, index: &Index) -> Result<(), Error> {
        let blocks = index
            .blocks
            .as_ref()
            .ok_or_else(|| damaged("directory index"))?;
        let block = index.block_size as u64;
        if !block.is_multiple_of(self.cluster) || blocks.size != blocks.initialized {
            return Err(
                "a directory of the Windows volume has no room in its index for another entry"
                    .into(),
            );
        }
        let size = blocks.size + block;
        let mut runs = blocks.runs.clone();
        let held = runs.iter().map(|run| run.vcn + run.len).max().unwrap_or(0);
        if held * self.cluster < size {
            let mut added = self.allocate((size - held * self.cluster) / self.cluster)?;
            for run in &mut added {
                run.vcn += held;
            }
            runs.extend(added);
        }
        let held = runs.iter().map(|run| run.len).sum::<u64>();
        let list = encode_runs(&runs);
        let mut record = self.record(dir)?;
        let allocation =
            find(&record, INDEX_ALLOCATION, &I30)?.ok_or_else(|| damaged("directory index"))?;
        let list_at = get16(&record, allocation.at + 0x20) as usize;
        resize(
            &mut record,
            allocation.at,
            (list_at + list.len()).next_multiple_of(8),
        )?;
        let at = allocation.at;
        let end = at + get32(&record, at + 4) as usize;
        record[at + list_at..end].fill(0);
        record[at + list_at..at + list_at + list.len()].copy_from_slice(&list);
        set64(&mut record, at + 0x18, held - 1);
        set64(&mut record, at + 0x28, held * self.cluster);
        set64(&mut record, at + 0x30, size);
        set64(&mut record, at + 0x38, size);
        let count = size / block;
        let bitmap = find(&record, BITMAP, &I30)?.ok_or_else(|| damaged("directory index"))?;
        let bits = value_range(&record, &bitmap)?;
        if (bits.len() as u64) * 8 < count {
            let len = bits.len() + 8;
            let value_at = bits.start - bitmap.at;
            resize(&mut record, bitmap.at, (value_at + len).next_multiple_of(8))?;
            record[bits.end..bitmap.at + value_at + len].fill(0);
            set32(&mut record, bitmap.at + 0x10, len as u32);
        }
        self.records.insert(dir, record);
        Ok(())
    }

    /// Takes `count` free clusters: one run if the volume has one that
    /// long, and otherwise the first free runs that add up to it.
    fn allocate(&mut self, count: u64) -> Result<Vec<Run>, Error> {
        let mut free = Vec::new();
        let mut lcn = 0;
        while lcn < self.clusters {
            if self.bitmap.bytes[(lcn / 8) as usize] == 0xff && lcn.is_multiple_of(8) {
                lcn += 8;
                continue;
            }
            if self.bitmap.is_set(lcn) {
                lcn += 1;
                continue;
            }
            let start = lcn;
            while lcn < self.clusters && !self.bitmap.is_set(lcn) && lcn - start < count {
                lcn += 1;
            }
            if lcn - start == count {
                free = vec![(start, count)];
                break;
            }
            free.push((start, lcn - start));
        }
        let mut taken = Vec::new();
        let mut left = count;
        for (start, len) in free {
            let take = len.min(left);
            taken.push((start, take));
            left -= take;
            if left == 0 {
                break;
            }
        }
        if left > 0 || taken.len() > MAX_RUNS {
            return Err("the Windows volume has no room for the file".into());
        }
        let mut runs = Vec::new();
        let mut vcn = 0;
        for (start, len) in taken {
            for lcn in start..start + len {
                self.bitmap.set(lcn, true, self.cluster);
            }
            runs.push(Run {
                vcn,
                len,
                lcn: Some(start),
            });
            vcn += len;
        }
        Ok(runs)
    }

    /// A free file record, taken, and the sequence number it takes.
    fn new_record(&mut self) -> Result<(u64, u16), Error> {
        let records = self.mft.initialized / self.record_size as u64;
        let number = (FIRST_FREE_RECORD..records)
            .find(|&number| !self.mft_bitmap.is_set(number))
            .ok_or("the Windows volume's MFT has no free file record")?;
        let raw = self.raw_record(number)?;
        let sequence = match &raw[..4] {
            b"FILE" if get16(&raw, 0x16) & IN_USE != 0 => return Err(damaged("MFT bitmap")),
            b"FILE" => get16(&raw, 0x10).max(1),
            _ => 1,
        };
        self.mft_bitmap.set(number, true, self.cluster);
        Ok((number, sequence))
    }

    /// A file record `number` holding `attributes`, in order.
    fn new_file_record(
        &self,
        number: u64,
        sequence: u16,
        flags: u16,
        attributes: &[Vec<u8>],
    ) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0; self.record_size];
        bytes[..4].copy_from_slice(b"FILE");
        let count = self.record_size / SECTOR + 1;
        set16(&mut bytes, 4, 0x30);
        set16(&mut bytes, 6, count as u16);
        set16(&mut bytes, 0x10, sequence);
        set16(&mut bytes, 0x12, 1);
        let mut at = (0x30 + 2 * count).next_multiple_of(8);
        set16(&mut bytes, 0x14, at as u16);
        set16(&mut bytes, 0x16, IN_USE | flags);
        set32(&mut bytes, 0x1c, self.record_size as u32);
        set16(&mut bytes, 0x28, attributes.len() as u16);
        set32(&mut bytes, 0x2c, number as u32);
        for (instance, attribute) in attributes.iter().enumerate() {
            if at + attribute.len() + 8 > self.record_size {
                return Err("a file's attributes do not fit a file record".into());
            }
            bytes[at..at + attribute.len()].copy_from_slice(attribute);
            set16(&mut bytes, at + 0x0e, instance as u16);
            at += attribute.len();
        }
        set32(&mut bytes, at, END);
        set32(&mut bytes, 0x18, (at + 8) as u32);
        Ok(bytes)
    }

    fn standard_information(&self, attributes: u32) -> Vec<u8> {
        let mut value = vec![0; 0x48];
        for at in [0, 8, 16, 24] {
            set64(&mut value, at, self.now);
        }
        set32(&mut value, 0x20, attributes);
        set32(&mut value, 0x34, self.security);
        value
    }

    fn file_name(
        &self,
        parent: u64,
        name: &[u16],
        allocated: u64,
        size: u64,
        flags: u32,
    ) -> Vec<u8> {
        let mut value = vec![0; 0x42 + 2 * name.len()];
        set64(&mut value, 0, parent);
        for at in [8, 16, 24, 32] {
            set64(&mut value, at, self.now);
        }
        set64(&mut value, 0x28, allocated);
        set64(&mut value, 0x30, size);
        set32(&mut value, 0x38, flags);
        value[0x40] = name.len() as u8;
        value[0x41] = POSIX_NAMESPACE;
        for (index, unit) in name.iter().enumerate() {
            set16(&mut value, 0x42 + 2 * index, *unit);
        }
        value
    }

    /// A new file `name` in the directory `parent` holding `data`, and the
    /// index entry naming it.
    fn create_file(&mut self, parent: u64, name: &[u16], data: &[u8]) -> Result<Vec<u8>, Error> {
        let (number, sequence) = self.new_record()?;
        let runs = self.allocate((data.len() as u64).div_ceil(self.cluster).max(1))?;
        let allocated = runs.iter().map(|run| run.len).sum::<u64>() * self.cluster;
        let key = self.file_name(parent, name, allocated, data.len() as u64, ARCHIVE);
        let record = self.new_file_record(
            number,
            sequence,
            0,
            &[
                resident(
                    STANDARD_INFORMATION,
                    &[],
                    &self.standard_information(ARCHIVE),
                    false,
                ),
                resident(FILE_NAME, &[], &key, true),
                non_resident(&runs, data.len() as u64, self.cluster),
            ],
        )?;
        self.records.insert(number, record);
        self.data.push((runs, data.to_vec()));
        Ok(entry(reference(number, sequence), &key))
    }

    /// A new directory `name` in the root in the record `number` taken for
    /// it, holding the entry `inside`, and the index entry naming it.
    fn create_directory(
        &mut self,
        number: u64,
        sequence: u16,
        name: &[u16],
        inside: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let root = self.index(ROOT)?;
        let parent = reference(ROOT, get16(&self.record(ROOT)?, 0x10));
        let key = self.file_name(parent, name, 0, 0, HAS_INDEX);
        let mut index = vec![0; 0x20];
        set32(&mut index, 0, FILE_NAME);
        set32(&mut index, 4, 1);
        set32(&mut index, 8, root.block_size as u32);
        index[12] = root.clusters_per_block;
        let entries = [inside, &last_entry(None)].concat();
        set32(&mut index, 0x10, 0x10);
        set32(&mut index, 0x14, (0x10 + entries.len()) as u32);
        set32(&mut index, 0x18, (0x10 + entries.len()) as u32);
        index.extend_from_slice(&entries);
        let record = self.new_file_record(
            number,
            sequence,
            IS_DIRECTORY,
            &[
                resident(
                    STANDARD_INFORMATION,
                    &[],
                    &self.standard_information(0),
                    false,
                ),
                resident(FILE_NAME, &[], &key, true),
                resident(INDEX_ROOT, &I30, &index, false),
            ],
        )?;
        self.records.insert(number, record);
        Ok(entry(reference(number, sequence), &key))
    }

    /// Gives the file `file` `data` in place of what it held, and its
    /// entry, at `at` of `node` in `index`, the new size.
    fn replace(
        &mut self,
        index: &Index,
        node: Node,
        at: usize,
        file: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        let mut record = self.file(file)?;
        if get16(&record, 0x16) & IS_DIRECTORY != 0 {
            return Err("the agent's path on the Windows volume is a directory".into());
        }
        let attribute = find(&record, DATA, &[])?.ok_or_else(|| damaged("file's data"))?;
        let old = match attribute.is_resident {
            true => None,
            false => Some(stored(&record, &attribute)?),
        };
        let runs = self.allocate((data.len() as u64).div_ceil(self.cluster).max(1))?;
        for run in old.iter().flat_map(|old| &old.runs) {
            if let Some(lcn) = run.lcn {
                for lcn in lcn..lcn + run.len {
                    self.bitmap.set(lcn, false, self.cluster);
                }
            }
        }
        let allocated = runs.iter().map(|run| run.len).sum::<u64>() * self.cluster;
        let mut new = non_resident(&runs, data.len() as u64, self.cluster);
        new[0x0e..0x10].copy_from_slice(&record[attribute.at + 0x0e..attribute.at + 0x10]);
        resize(&mut record, attribute.at, new.len())?;
        record[attribute.at..attribute.at + new.len()].copy_from_slice(&new);
        for attribute in attributes(&record)? {
            let value = match attribute.kind {
                STANDARD_INFORMATION | FILE_NAME => value_range(&record, &attribute)?,
                _ => continue,
            };
            match attribute.kind {
                FILE_NAME if value.len() >= 0x42 => {
                    set64(&mut record, value.start + 0x28, allocated);
                    set64(&mut record, value.start + 0x30, data.len() as u64);
                }
                STANDARD_INFORMATION if value.len() >= 0x20 => {
                    for field in [8, 16, 24] {
                        set64(&mut record, value.start + field, self.now);
                    }
                }
                _ => {}
            }
        }
        self.records.insert(record_of(file), record);
        let (mut bytes, _) = self.node(index, node)?;
        set64(&mut bytes, at + 16 + 0x28, allocated);
        set64(&mut bytes, at + 16 + 0x30, data.len() as u64);
        self.save_node(index, node, bytes);
        self.data.push((runs, data.to_vec()));
        Ok(())
    }

    /// Puts `data` in the file `name` of the directory `dir` in the root,
    /// making the directory if it is missing and replacing the file's data
    /// if it exists.
    pub fn put(&mut self, dir: &str, name: &str, data: &[u8]) -> Result<(), Error> {
        let (dir, name): (Vec<u16>, Vec<u16>) =
            (dir.encode_utf16().collect(), name.encode_utf16().collect());
        let root = self.index(ROOT)?;
        match self.find(&root, &dir)? {
            Found::Entry {
                file: directory, ..
            } => {
                if get16(&self.file(directory)?, 0x16) & IS_DIRECTORY == 0 {
                    return Err("the agent's directory on the Windows volume is a file".into());
                }
                let index = self.index(record_of(directory))?;
                match self.find(&index, &name)? {
                    Found::Entry { node, at, file } => self.replace(&index, node, at, file, data),
                    Found::Missing(path) => {
                        let entry = self.create_file(directory, &name, data)?;
                        self.insert(record_of(directory), &path, &entry)
                    }
                }
            }
            Found::Missing(path) => {
                // The directory's record is taken first, so the file can
                // name it as its parent.
                let (number, sequence) = self.new_record()?;
                let file = self.create_file(reference(number, sequence), &name, data)?;
                let entry = self.create_directory(number, sequence, &dir, &file)?;
                self.insert(ROOT, &path, &entry)
            }
        }
    }

    /// Has the file `number`'s data read as written up to `len` bytes, for
    /// a file grown into the part of its clusters never written.
    pub fn initialize(&mut self, number: u64, len: u64) -> Result<(), Error> {
        let mut record = self.record(number)?;
        let attribute = find(&record, DATA, &[])?.ok_or_else(|| damaged("file's data"))?;
        let stored = stored(&record, &attribute)?;
        if len > stored.size {
            return Err("a write lies past the end of its file".into());
        }
        if len > stored.initialized {
            set64(&mut record, attribute.at + 0x38, len);
            self.records.insert(number, record);
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn free_clusters(&self) -> u64 {
        (0..self.clusters)
            .filter(|&lcn| !self.bitmap.is_set(lcn))
            .count() as u64
    }

    /// Writes every change: file data first, then index blocks and file
    /// records, then the bitmaps that mark them used.
    pub fn commit(self) -> Result<(), Error> {
        for (runs, data) in &self.data {
            let mut padded = data.clone();
            padded.resize(
                data.len()
                    .next_multiple_of(self.cluster as usize)
                    .max(self.cluster as usize),
                0,
            );
            self.write_runs(runs, 0, &padded)?;
        }
        for (&(dir, vcn), block) in &self.blocks {
            let index = self.index(dir)?;
            let blocks = index
                .blocks
                .as_ref()
                .ok_or_else(|| damaged("directory index"))?;
            self.write_runs(&blocks.runs, vcn * index.vcn_unit, &fixed(block))?;
        }
        for (&number, record) in &self.records {
            self.write_runs(
                &self.mft.runs,
                number * self.record_size as u64,
                &fixed(record),
            )?;
        }
        for stream in [&self.mft_bitmap, &self.bitmap] {
            for &cluster in &stream.dirty {
                let start = (cluster * self.cluster) as usize;
                let end = (start + self.cluster as usize).min(stream.bytes.len());
                self.write_runs(&stream.runs, start as u64, &stream.bytes[start..end])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_lists_round_trip() {
        let runs = [
            Run {
                vcn: 0,
                len: 0x80,
                lcn: Some(0x1_0000),
            },
            Run {
                vcn: 0x80,
                len: 3,
                lcn: Some(0x20),
            },
            Run {
                vcn: 0x83,
                len: 0x1_0000,
                lcn: Some(0x7f_ffff),
            },
        ];
        let list = encode_runs(&runs);
        assert_eq!(&list[..6], &[0x32, 0x80, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(decode_runs(&list, 0).unwrap(), runs);
        assert!(decode_runs(&[0x11, 0x00, 0x05, 0], 0).is_err(), "no length");
        assert!(
            decode_runs(&[0x11, 0x01, 0x80, 0], 0).is_err(),
            "before the volume"
        );
    }

    #[test]
    fn a_torn_record_is_refused() {
        let mut record = vec![0; 1024];
        record[..4].copy_from_slice(b"FILE");
        set16(&mut record, 4, 0x30);
        set16(&mut record, 6, 3);
        record[600] = 0xab;
        let written = fixed(&record);
        let mut back = written.clone();
        unfix(&mut back, b"FILE").unwrap();
        assert_eq!(back[..0x30], record[..0x30]);
        assert_eq!(back[0x36..], record[0x36..]);
        let mut torn = written;
        torn[1022] ^= 1;
        assert!(
            unfix(&mut torn, b"FILE")
                .unwrap_err()
                .contains("part written")
        );
    }
}
