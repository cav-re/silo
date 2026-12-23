//! The packed index of a memory image in the object store.
//!
//! Guest memory is read back on another node page by page as the guest asks
//! for it, from a store where every request costs tens of milliseconds
//! before its first byte. One object per 1 MiB chunk made a restore
//! thousands of requests, most of them for chunks that were mostly zero
//! pages. A memory image is stored instead as frames packed into objects of
//! about [`PACK_TARGET`] bytes:
//!
//! - **A segment** is 1 MiB of the image, [`SEGMENT`]. A segment of zero
//!   pages is not stored at all.
//! - **A frame** is one segment's pages that are not zero, in order, as one
//!   zstd frame, sealed on its own when the image is: a page bitmap says
//!   which pages they are. A frame is read with a range request, so a fault
//!   reads one frame and a prefetch reads a run of them in one request.
//! - **A pack** is frames in address order, put as one object in the chunk
//!   store under a random id. An image suspended again keeps the frames of
//!   segments it did not change where they are and packs the rest anew.
//!
//! The index lists every segment that holds data: the id of its bytes, as a
//! chunk of the image would be named, which the bytes read back are checked
//! against, and where its frame is. Like a casync index it is stored in the
//! clear with a MAC after it when sealed ([`crate::caibx::split_mac`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The bytes of an image one segment covers.
pub const SEGMENT: u64 = 1 << 20;

/// A guest page, the granularity zero pages are left out at.
pub const PAGE: u64 = 4096;

/// Pages in a segment.
pub const SEGMENT_PAGES: usize = (SEGMENT / PAGE) as usize;

/// The size a pack is closed at, and the most one read takes in.
pub const PACK_TARGET: u64 = 16 << 20;

/// What a packed index's key ends in.
pub const INDEX_SUFFIX: &str = ".bpix";

const MAGIC: &[u8; 8] = b"BRWPIX01";

/// Which pages of a segment are not zero, one bit each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pages(pub [u64; SEGMENT_PAGES / 64]);

impl Pages {
    pub fn of(bytes: &[u8]) -> Self {
        let mut pages = Self::default();
        for (n, page) in bytes.chunks(PAGE as usize).enumerate() {
            if page.iter().any(|&b| b != 0) {
                pages.0[n / 64] |= 1 << (n % 64);
            }
        }
        pages
    }

    pub fn contains(&self, page: usize) -> bool {
        self.0[page / 64] & (1 << (page % 64)) != 0
    }

    pub fn count(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|&word| word == 0)
    }

    /// Runs of pages that are not zero, as page numbers `[start, end)`.
    pub fn runs(&self) -> Vec<(usize, usize)> {
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for page in (0..SEGMENT_PAGES).filter(|&page| self.contains(page)) {
            match runs.last_mut() {
                Some(last) if last.1 == page => last.1 = page + 1,
                _ => runs.push((page, page + 1)),
            }
        }
        runs
    }

    /// The pages of `bytes`, a whole segment or a short last one, that are
    /// not zero, back to back.
    pub fn gather(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.count() * PAGE as usize);
        for (start, end) in self.runs() {
            let to = (end * PAGE as usize).min(bytes.len());
            out.extend_from_slice(&bytes[start * PAGE as usize..to]);
        }
        out
    }

    /// Spreads `packed`, as [`Self::gather`] made it, over `len` bytes of
    /// zeroes. Refused unless it is exactly as long as its pages.
    pub fn scatter(&self, packed: &[u8], len: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; len];
        let mut at = 0;
        for (start, end) in self.runs() {
            let from = start * PAGE as usize;
            let to = (end * PAGE as usize).min(len);
            if from >= len {
                return Err("its pages run past its segment".into());
            }
            let piece = packed
                .get(at..at + (to - from))
                .ok_or("its frame is shorter than its pages")?;
            out[from..to].copy_from_slice(piece);
            at += to - from;
        }
        if at != packed.len() {
            return Err("its frame is longer than its pages".into());
        }
        Ok(out)
    }
}

/// Where a segment's bytes are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Place {
    /// A frame of a pack.
    Packed {
        pack: String,
        offset: u64,
        len: u64,
        pages: Pages,
    },
    /// A chunk of its own, named by the segment's id: memory stored by 0.4,
    /// read through `migrate_0_4`. Removed in 0.6.
    Chunk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    /// The id of the segment's bytes, zero pages and all.
    pub id: String,
    pub place: Place,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackIndex {
    pub size: u64,
    /// Segment number to segment, for every segment that holds data.
    pub segments: BTreeMap<u64, Segment>,
    /// How long each pack is, for judging how much of it is still read.
    pub packs: BTreeMap<String, u64>,
}

impl PackIndex {
    pub fn range(&self, n: u64) -> (u64, u64) {
        let start = n * SEGMENT;
        (start, (start + SEGMENT).min(self.size))
    }

    /// The ids of every object the index reads: its packs, and the chunks
    /// of segments stored on their own.
    pub fn objects(&self) -> impl Iterator<Item = String> + '_ {
        self.packs.keys().cloned().chain(
            self.segments
                .values()
                .filter(|segment| segment.place == Place::Chunk)
                .map(|segment| segment.id.clone()),
        )
    }

    /// The byte ranges of the image that are not zero, sorted and merged.
    pub fn extents(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut push = |start: u64, end: u64| match out.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            _ => out.push((start, end)),
        };
        for (&n, segment) in &self.segments {
            let (start, end) = self.range(n);
            match &segment.place {
                Place::Packed { pages, .. } => {
                    for (from, to) in pages.runs() {
                        push(
                            start + from as u64 * PAGE,
                            (start + to as u64 * PAGE).min(end),
                        );
                    }
                }
                Place::Chunk => push(start, end),
            }
        }
        out
    }

    /// The bytes of the image that are not zero.
    pub fn stored_bytes(&self) -> u64 {
        self.extents().iter().map(|(start, end)| end - start).sum()
    }
}

fn id_bytes(id: &str) -> Result<[u8; 32], String> {
    hex::decode(id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("{id:?} is not a 32-byte id"))
}

pub fn encode(index: &PackIndex) -> Result<Vec<u8>, String> {
    let packs: Vec<&String> = index.packs.keys().collect();
    let number: BTreeMap<&String, u32> = packs
        .iter()
        .enumerate()
        .map(|(n, id)| (*id, n as u32))
        .collect();
    let mut out = Vec::with_capacity(64 + packs.len() * 40 + index.segments.len() * 80);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&index.size.to_le_bytes());
    out.extend_from_slice(&SEGMENT.to_le_bytes());
    out.extend_from_slice(&(packs.len() as u32).to_le_bytes());
    for id in &packs {
        out.extend_from_slice(&id_bytes(id)?);
        out.extend_from_slice(&index.packs[*id].to_le_bytes());
    }
    out.extend_from_slice(&(index.segments.len() as u64).to_le_bytes());
    for (&n, segment) in &index.segments {
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&id_bytes(&segment.id)?);
        match &segment.place {
            Place::Packed {
                pack,
                offset,
                len,
                pages,
            } => {
                let pack = number
                    .get(pack)
                    .ok_or_else(|| format!("segment {n} is in a pack the index does not list"))?;
                out.push(0);
                out.extend_from_slice(&pack.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&len.to_le_bytes());
                for word in pages.0 {
                    out.extend_from_slice(&word.to_le_bytes());
                }
            }
            Place::Chunk => out.push(1),
        }
    }
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        if self.0.len() < n {
            return Err("it ends early".into());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
}

pub fn decode(bytes: &[u8]) -> Result<PackIndex, String> {
    let mut read = Reader(bytes);
    if read.take(8)? != MAGIC {
        return Err("it is not a packed memory index".into());
    }
    let size = read.u64()?;
    let segment = read.u64()?;
    if segment != SEGMENT {
        return Err(format!("its segment size is {segment}, not {SEGMENT}"));
    }
    let count = read.u32()? as usize;
    let mut packs = BTreeMap::new();
    let mut names = Vec::with_capacity(count.min(1 << 16));
    for _ in 0..count {
        let id = hex::encode(read.take(32)?);
        let len = read.u64()?;
        names.push(id.clone());
        packs.insert(id, len);
    }
    let count = read.u64()?;
    let mut segments = BTreeMap::new();
    for _ in 0..count {
        let n = read.u64()?;
        if n.checked_mul(SEGMENT).is_none_or(|start| start >= size) {
            return Err(format!("segment {n} is past its end"));
        }
        let id = hex::encode(read.take(32)?);
        let place = match read.take(1)?[0] {
            0 => {
                let pack = names
                    .get(read.u32()? as usize)
                    .ok_or_else(|| format!("segment {n} names no pack"))?
                    .clone();
                let offset = read.u64()?;
                let len = read.u64()?;
                if offset.checked_add(len).is_none_or(|end| end > packs[&pack]) {
                    return Err(format!("segment {n}'s frame runs past its pack"));
                }
                let mut pages = Pages::default();
                for word in &mut pages.0 {
                    *word = read.u64()?;
                }
                Place::Packed {
                    pack,
                    offset,
                    len,
                    pages,
                }
            }
            1 => Place::Chunk,
            kind => return Err(format!("segment {n} is of unknown kind {kind}")),
        };
        if segments.insert(n, Segment { id, place }).is_some() {
            return Err(format!("segment {n} is listed twice"));
        }
    }
    if !read.0.is_empty() {
        return Err("it runs on past its segments".into());
    }
    Ok(PackIndex {
        size,
        segments,
        packs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> String {
        hex::encode([b; 32])
    }

    fn index() -> PackIndex {
        let mut pages = Pages::default();
        pages.0[0] = 0b1011;
        PackIndex {
            size: 3 * SEGMENT + 5 * PAGE,
            segments: [
                (
                    0,
                    Segment {
                        id: id(1),
                        place: Place::Packed {
                            pack: id(9),
                            offset: 0,
                            len: 100,
                            pages,
                        },
                    },
                ),
                (
                    3,
                    Segment {
                        id: id(2),
                        place: Place::Chunk,
                    },
                ),
            ]
            .into(),
            packs: [(id(9), 100)].into(),
        }
    }

    #[test]
    fn an_index_round_trips() {
        let index = index();
        assert_eq!(decode(&encode(&index).unwrap()).unwrap(), index);
    }

    #[test]
    fn a_frame_past_its_pack_is_refused() {
        let mut index = index();
        index.packs.insert(id(9), 99);
        let refused = decode(&encode(&index).unwrap()).unwrap_err();
        assert!(refused.contains("past its pack"), "{refused}");
    }

    #[test]
    fn a_segment_past_the_image_is_refused() {
        let mut index = index();
        index.size = 3 * SEGMENT;
        assert!(decode(&encode(&index).unwrap()).is_err());
    }

    #[test]
    fn a_casync_index_is_not_a_packed_one() {
        let casync = crate::caibx::encode(&crate::caibx::ImageIndex {
            size: crate::caibx::CHUNK_SIZE,
            chunk_size: crate::caibx::CHUNK_SIZE,
            chunks: Default::default(),
        })
        .unwrap();
        assert!(decode(&casync).is_err());
    }

    #[test]
    fn objects_are_the_packs_and_the_chunks_of_their_own() {
        let objects: Vec<String> = index().objects().collect();
        assert_eq!(objects, vec![id(9), id(2)]);
    }

    #[test]
    fn extents_are_the_pages_that_are_not_zero() {
        assert_eq!(
            index().extents(),
            vec![
                (0, 2 * PAGE),
                (3 * PAGE, 4 * PAGE),
                (3 * SEGMENT, 3 * SEGMENT + 5 * PAGE)
            ]
        );
    }

    #[test]
    fn pages_gather_and_scatter_back() {
        let mut segment = vec![0u8; SEGMENT as usize];
        segment[5] = 1;
        segment[7 * PAGE as usize + 9] = 2;
        segment[SEGMENT as usize - 1] = 3;
        let pages = Pages::of(&segment);
        assert_eq!(pages.count(), 3);
        let packed = pages.gather(&segment);
        assert_eq!(packed.len(), 3 * PAGE as usize);
        assert_eq!(pages.scatter(&packed, segment.len()).unwrap(), segment);
        assert!(pages.scatter(&packed[1..], segment.len()).is_err());
        // A short last segment.
        let short = &segment[..(7 * PAGE + 100) as usize];
        let pages = Pages::of(short);
        let packed = pages.gather(short);
        assert_eq!(packed.len(), PAGE as usize + 100);
        assert_eq!(pages.scatter(&packed, short.len()).unwrap(), short);
    }
}
