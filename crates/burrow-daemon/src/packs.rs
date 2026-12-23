//! Memory images in the object store as packed frames
//! ([`burrow_common::pack`]), and the [`Hydrator`] that fills one in on a
//! node while a guest runs on it.
//!
//! A restore reads a memory image back in runs of adjacent frames, one range
//! request each, the pages the guest held when it stopped first. A fault
//! reads the one frame under it at once, beside those runs: a run takes the
//! frames it reads only once it is sent, so a fault never waits behind a
//! read that has not started.

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};

use futures::StreamExt as _;
use tonic::Status;

pub use burrow_common::pack::{
    INDEX_SUFFIX, PACK_TARGET, PackIndex, Pages, Place, SEGMENT, Segment,
};

use crate::chunks::{OpenLayer, chunk_key};
use crate::objstore::ObjectStore;

pub mod head;
pub mod migrate_0_4;

/// zstd's default, as for chunks.
const LEVEL: i32 = 3;

/// Segments read and compressed at once while uploading.
const PARALLELISM: usize = 8;

/// A pack less than this share of which the new index still reads is
/// packed again from the segments it holds, so a sandbox suspended many
/// times does not keep a store's worth of packs alive for a few frames
/// each.
const LIVE_SHARE: u64 = 2;

/// Runs a restore's background fill keeps in flight.
const FILL_READS: usize = 8;

/// Runs in flight while pages are wanted before the guest runs, or ahead of
/// it as its plan.
const PLAN_READS: usize = 16;

/// What a frame is sealed to: the segment it holds, which the index names
/// under its MAC, so a frame moved under another segment fails to open.
fn frame_aad(id: &str) -> Vec<u8> {
    format!("frame {id}").into_bytes()
}

/// Puts a packed index, with a MAC after it when sealed, as
/// [`crate::chunks::put_index`] puts a casync one.
pub async fn put_index(store: &ObjectStore, key: &str, index: &PackIndex) -> Result<(), Status> {
    let mut bytes = burrow_common::pack::encode(index)
        .map_err(|err| Status::internal(format!("encoding index {key}: {err}")))?;
    if let Some(seal) = store.seal_key() {
        let mac = seal.mac(key.as_bytes(), &bytes);
        bytes.extend_from_slice(&mac);
        bytes.extend_from_slice(burrow_common::caibx::INDEX_MAC);
    }
    store.put_bytes(key, bytes).await
}

/// Reads a packed index. A sealed handle refuses one without a MAC that
/// checks.
pub async fn read_index(store: &ObjectStore, key: &str) -> Result<Option<PackIndex>, Status> {
    let Some(bytes) = store.get_bytes(key).await? else {
        return Ok(None);
    };
    let (body, mac) = burrow_common::caibx::split_mac(&bytes);
    if let Some(seal) = store.seal_key()
        && !mac.is_some_and(|mac| seal.verify_mac(key.as_bytes(), body, mac))
    {
        return Err(Status::data_loss(format!(
            "index {key} does not carry a MAC that checks under its key"
        )));
    }
    let index = burrow_common::pack::decode(body)
        .map_err(|err| Status::data_loss(format!("index {key} is unreadable: {err}")))?;
    store.learn_packs(key, &index);
    Ok(Some(index))
}

/// What an earlier upload of the same chain already established.
pub struct Reuse<'a> {
    pub index: &'a PackIndex,
    /// How many of the current layers that upload covered.
    pub covered: usize,
}

/// One segment, encoded.
struct Frame {
    n: u64,
    id: String,
    pages: Pages,
    bytes: Vec<u8>,
}

/// A segment's frame: its pages that are not zero, compressed, sealed when
/// the store seals. `None` for a segment of zeroes.
fn encode_frame(store: &ObjectStore, n: u64, bytes: &[u8]) -> std::io::Result<Option<Frame>> {
    let pages = Pages::of(bytes);
    if pages.is_empty() {
        return Ok(None);
    }
    let id = store.chunk_ids().of(bytes);
    let packed = zstd::bulk::compress(&pages.gather(bytes), LEVEL)?;
    let bytes = match store.seal_key() {
        Some(key) => key
            .seal(&frame_aad(&id), packed)
            .map_err(std::io::Error::other)?,
        None => packed,
    };
    Ok(Some(Frame {
        n,
        id,
        pages,
        bytes,
    }))
}

/// Opens a frame read back, spreads its pages over a segment `len` long and
/// checks the segment is the one its id names.
fn decode_frame(
    store: &ObjectStore,
    segment: &Segment,
    pages: &Pages,
    frame: &[u8],
    len: usize,
) -> Result<Vec<u8>, Status> {
    let lost = |what: String| Status::data_loss(format!("frame of {}: {what}", segment.id));
    let opened;
    let packed = match store.seal_key() {
        Some(key) => {
            opened = key
                .open(&frame_aad(&segment.id), frame)
                .map_err(|err| lost(err.to_string()))?;
            &opened[..]
        }
        None => frame,
    };
    let pages_bytes = zstd::bulk::decompress(packed, SEGMENT as usize)
        .map_err(|err| lost(format!("does not decompress: {err}")))?;
    let bytes = pages.scatter(&pages_bytes, len).map_err(lost)?;
    if store.chunk_ids().of(&bytes) != segment.id {
        return Err(lost("does not match its id".into()));
    }
    Ok(bytes)
}

/// A random name for a pack: packs are never shared, and naming one by its
/// bytes would cost hashing every byte uploaded a second time.
fn pack_id() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// The segments `layers` define, past the first `covered`.
fn touched(layers: &[OpenLayer], covered: usize) -> BTreeSet<u64> {
    layers[covered.min(layers.len())..]
        .iter()
        .flat_map(|layer| layer.chunks(SEGMENT))
        .collect()
}

/// What an upload packs anew, and what it keeps of the index it replaces:
/// the segments the layers past the covered ones touch, and those whose
/// pack too little of would still be read. A segment 0.4 stored on its own
/// is packed anew.
fn plan_upload(
    size: u64,
    layers: &[OpenLayer],
    reuse: Option<&Reuse<'_>>,
) -> (BTreeSet<u64>, BTreeMap<u64, Segment>, BTreeMap<String, u64>) {
    let Some(reuse) = reuse.filter(|reuse| reuse.index.size == size) else {
        return (touched(layers, 0), BTreeMap::new(), BTreeMap::new());
    };
    let mut candidates = touched(layers, reuse.covered);
    let mut carried: BTreeMap<u64, Segment> = reuse
        .index
        .segments
        .iter()
        .filter(|(n, segment)| !candidates.contains(n) && segment.place != Place::Chunk)
        .map(|(n, segment)| (*n, segment.clone()))
        .collect();
    candidates.extend(
        reuse
            .index
            .segments
            .iter()
            .filter(|(_, segment)| segment.place == Place::Chunk)
            .map(|(n, _)| *n),
    );
    let mut live: HashMap<&str, u64> = HashMap::new();
    for segment in carried.values() {
        if let Place::Packed { pack, len, .. } = &segment.place {
            *live.entry(pack.as_str()).or_default() += len;
        }
    }
    let sparse: HashSet<String> = live
        .iter()
        .filter(|(pack, live)| {
            reuse
                .index
                .packs
                .get(**pack)
                .is_none_or(|&total| **live * LIVE_SHARE < total)
        })
        .map(|(pack, _)| pack.to_string())
        .collect();
    carried.retain(|n, segment| match &segment.place {
        Place::Packed { pack, .. } if sparse.contains(pack) => {
            candidates.insert(*n);
            false
        }
        _ => true,
    });
    let packs = carried
        .values()
        .filter_map(|segment| match &segment.place {
            Place::Packed { pack, .. } => Some((pack.clone(), reuse.index.packs[pack])),
            Place::Chunk => None,
        })
        .collect();
    (candidates, carried, packs)
}

/// Uploads a chain of memory layers, oldest first, as one flattened image
/// in packs. Segments an earlier upload of the same chain covered keep
/// their frames; the rest are read, packed in address order and put.
pub async fn put_memory(
    store: &ObjectStore,
    dir: &Path,
    layers: &[String],
    reuse: Option<Reuse<'_>>,
) -> Result<PackIndex, Status> {
    let io = |err: std::io::Error| Status::internal(format!("reading memory to upload: {err}"));
    let opened: Vec<OpenLayer> = {
        let paths: Vec<PathBuf> = layers.iter().map(|name| dir.join(name)).collect();
        let keys = crate::keys::installed().for_files(&paths).await?;
        tokio::task::spawn_blocking(move || {
            crate::chunks::open_layers(&paths, &burrow_vmm::memfile::Seek, &keys)
        })
        .await
        .map_err(|err| Status::internal(format!("opening layers: {err}")))?
        .map_err(io)?
    };
    let size = opened
        .iter()
        .map(|layer| layer.layer.len)
        .max()
        .unwrap_or(0);
    let (candidates, segments, packs) = plan_upload(size, &opened, reuse.as_ref());
    let mut index = PackIndex {
        size,
        segments,
        packs,
    };
    let read = candidates.len();
    let opened = Arc::new(opened);
    let mut frames = futures::stream::iter(candidates)
        .map(|n| {
            let (opened, store) = (Arc::clone(&opened), store.clone());
            async move {
                tokio::task::spawn_blocking(move || {
                    let start = n * SEGMENT;
                    let bytes =
                        crate::chunks::read_merged(&opened, start, (start + SEGMENT).min(size))?;
                    Ok::<_, std::io::Error>((n, encode_frame(&store, n, &bytes)?))
                })
                .await
                .map_err(|err| Status::internal(format!("packing a segment: {err}")))?
                .map_err(io)
            }
        })
        .buffered(PARALLELISM);
    let mut pack: Vec<u8> = Vec::new();
    // Each frame in the open pack, with where it is in it and how long.
    let mut placed: Vec<(Frame, u64, u64)> = Vec::new();
    let mut puts = futures::stream::FuturesUnordered::new();
    let mut sent = 0usize;
    let close = |pack: &mut Vec<u8>, placed: &mut Vec<(Frame, u64, u64)>, index: &mut PackIndex| {
        let id = pack_id();
        for (frame, offset, len) in placed.drain(..) {
            index.segments.insert(
                frame.n,
                Segment {
                    id: frame.id,
                    place: Place::Packed {
                        pack: id.clone(),
                        offset,
                        len,
                        pages: frame.pages,
                    },
                },
            );
        }
        index.packs.insert(id.clone(), pack.len() as u64);
        let (store, bytes) = (store.clone(), std::mem::take(pack));
        async move { store.put_pack(&chunk_key(&id), bytes).await }
    };
    while let Some(frame) = frames.next().await {
        let (n, frame) = frame?;
        let Some(mut frame) = frame else {
            index.segments.remove(&n);
            continue;
        };
        let offset = pack.len() as u64;
        pack.append(&mut frame.bytes);
        placed.push((frame, offset, pack.len() as u64 - offset));
        if pack.len() as u64 >= PACK_TARGET {
            puts.push(close(&mut pack, &mut placed, &mut index));
            sent += 1;
        }
        while puts.len() >= store.upload_parallelism() {
            puts.next().await.expect("a put is in flight")?;
        }
    }
    drop(frames);
    if !placed.is_empty() {
        puts.push(close(&mut pack, &mut placed, &mut index));
        sent += 1;
    }
    while let Some(put) = puts.next().await {
        put?;
    }
    tracing::debug!(
        segments = index.segments.len(),
        read,
        packs_sent = sent,
        "memory uploaded"
    );
    Ok(index)
}

/// Reads segments `run` of `index`: back to back in one pack, read with one
/// range request, or one stored on its own. Hands each segment's bytes,
/// checked against its id, to `each` as soon as they are, and returns the
/// bytes the store sent.
async fn fetch_run(
    store: &ObjectStore,
    index: &Arc<PackIndex>,
    run: Vec<u64>,
    mut each: impl FnMut(u64, Vec<u8>) -> Result<(), Status> + Send + 'static,
) -> Result<u64, Status> {
    let first = &index.segments[&run[0]];
    let (pack, start) = match &first.place {
        Place::Chunk => {
            let bytes = crate::chunks::fetch_chunk(store, &first.id).await?;
            let n = run[0];
            return tokio::task::spawn_blocking(move || each(n, bytes))
                .await
                .map_err(|err| Status::internal(format!("writing a segment: {err}")))?
                .map(|()| 0);
        }
        Place::Packed { pack, offset, .. } => (pack.clone(), *offset),
    };
    let end = match &index.segments[run.last().expect("a run is never empty")].place {
        Place::Packed { offset, len, .. } => offset + len,
        Place::Chunk => unreachable!("a run of a pack holds only its frames"),
    };
    let body = get_range(store, &chunk_key(&pack), start..end).await?;
    let sent = body.len() as u64;
    let (store, index) = (store.clone(), Arc::clone(index));
    tokio::task::spawn_blocking(move || {
        for n in run {
            let segment = &index.segments[&n];
            let Place::Packed {
                offset, len, pages, ..
            } = &segment.place
            else {
                unreachable!("a run of a pack holds only its frames")
            };
            let from = (offset - start) as usize;
            let (s, e) = index.range(n);
            let bytes = decode_frame(
                &store,
                segment,
                pages,
                &body[from..from + *len as usize],
                (e - s) as usize,
            )?;
            each(n, bytes)?;
        }
        Ok(sent)
    })
    .await
    .map_err(|err| Status::internal(format!("opening frames: {err}")))?
}

/// A range of a pack. The store retries each request itself; this retries a
/// body cut off part way.
async fn get_range(
    store: &ObjectStore,
    key: &str,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>, Status> {
    let mut delay = std::time::Duration::from_millis(100);
    let mut attempt = 0;
    loop {
        attempt += 1;
        match store.get_range(key, range.clone()).await {
            Ok(Some(bytes)) => return Ok(bytes),
            Ok(None) => {
                return Err(Status::data_loss(format!(
                    "pack {key} is missing from the object store"
                )));
            }
            Err(err) if attempt < 3 => {
                tracing::debug!(key, %err, attempt, "pack read failed; retrying");
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Beside a file being filled in, holding its index. Its presence is what
/// says the file is incomplete, so a restart that finds one fills the file
/// again rather than trusting it.
fn write_marker(path: &Path, index: &PackIndex) -> std::io::Result<()> {
    let marker = crate::chunks::marker_path(path);
    let temp = marker.with_extension("tmp");
    std::fs::write(
        &temp,
        serde_json::to_vec(index).map_err(std::io::Error::other)?,
    )?;
    std::fs::rename(&temp, &marker)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Missing,
    Fetching,
    Present,
}

struct State {
    slots: HashMap<u64, Slot>,
    remaining: usize,
    /// Every name the file is reachable by that carries a marker, removed
    /// together once it is complete.
    markers: Vec<PathBuf>,
}

/// Segments to read, in order, taken a run at a time.
struct Cursor {
    order: Vec<u64>,
    at: usize,
}

/// What a hydrator has read from the store so far.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reads {
    pub requests: u64,
    pub bytes: u64,
    /// Faults that found their page not yet arrived and waited for it.
    pub stalls: u64,
}

/// A memory file being filled in from the object store while a guest runs
/// on it.
///
/// A read takes the segments it reads only as it sends its request, under
/// the file's lock, so a segment is read once whoever wants it first, a
/// fault on a segment being read waits for that read, and a fault on one
/// only queued reads it at once.
pub struct Hydrator {
    me: Weak<Self>,
    path: PathBuf,
    file: std::fs::File,
    index: Arc<PackIndex>,
    store: ObjectStore,
    runtime: tokio::runtime::Handle,
    state: Mutex<State>,
    arrived: Condvar,
    done: tokio::sync::watch::Sender<bool>,
    cancelled: AtomicBool,
    /// The fill's order: the restore's plan first, then by address.
    fill: Mutex<Cursor>,
    /// Pages installed from the plan's head ([`head`]), one bit each,
    /// present whether or not their segment is yet.
    head: Vec<AtomicU64>,
    requests: AtomicU64,
    bytes: AtomicU64,
    stalls: AtomicU64,
}

impl Hydrator {
    /// Starts filling a new file at `path` from `index`, the segments
    /// `plan` names first, in its order.
    pub fn begin(
        store: ObjectStore,
        index: PackIndex,
        path: &Path,
        plan: &[u64],
    ) -> std::io::Result<Arc<Self>> {
        let file = crate::chunks::create_sized(path, index.size)?;
        write_marker(path, &index)?;
        Ok(Self::new(store, index, path, file, plan))
    }

    /// Picks up a fill a restart interrupted, if `path` has one, of the image
    /// whose index is at `key`. Nothing written before the restart is
    /// trusted: a segment may have been half way through its write.
    pub fn resume(
        store: ObjectStore,
        path: &Path,
        key: &str,
    ) -> Option<std::io::Result<Arc<Self>>> {
        let bytes = burrow_vmm::beneath::read(&crate::chunks::marker_path(path)).ok()?;
        Some((|| {
            let index: PackIndex = serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
            store.learn_packs(key, &index);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            file.set_len(index.size)?;
            Ok(Self::new(store, index, path, file, &[]))
        })())
    }

    fn new(
        store: ObjectStore,
        index: PackIndex,
        path: &Path,
        file: std::fs::File,
        plan: &[u64],
    ) -> Arc<Self> {
        let slots: HashMap<u64, Slot> =
            index.segments.keys().map(|&n| (n, Slot::Missing)).collect();
        let remaining = slots.len();
        let mut seen = HashSet::new();
        let order: Vec<u64> = plan
            .iter()
            .chain(index.segments.keys())
            .copied()
            .filter(|n| index.segments.contains_key(n) && seen.insert(*n))
            .collect();
        let hydrator = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            path: path.to_path_buf(),
            file,
            store,
            runtime: tokio::runtime::Handle::current(),
            state: Mutex::new(State {
                slots,
                remaining,
                markers: vec![crate::chunks::marker_path(path)],
            }),
            arrived: Condvar::new(),
            done: tokio::sync::watch::channel(false).0,
            cancelled: AtomicBool::new(false),
            fill: Mutex::new(Cursor { order, at: 0 }),
            head: (0..index.size.div_ceil(burrow_common::pack::PAGE * 64))
                .map(|_| AtomicU64::new(0))
                .collect(),
            index: Arc::new(index),
            requests: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            stalls: AtomicU64::new(0),
        });
        if remaining == 0 {
            hydrator.complete(&mut hydrator.state.lock().unwrap());
        }
        hydrator
    }

    /// Fills in every segment nothing has asked for yet, behind the guest.
    pub fn start(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.fill().await });
    }

    /// Forgets one name of the file, for one reader that is gone. A snapshot
    /// and the sandboxes restored from it share a fill, so it stops only once
    /// no name is left that anything will read.
    pub fn detach(&self, path: &Path) {
        let marker = crate::chunks::marker_path(path);
        let mut state = self.state.lock().unwrap();
        state.markers.retain(|held| *held != marker);
        let _ = std::fs::remove_file(&marker);
        if state.markers.is_empty() {
            self.cancelled.store(true, Ordering::Relaxed);
        }
    }

    pub fn is_complete(&self) -> bool {
        *self.done.borrow()
    }

    /// Waits for the whole file to be present.
    pub async fn wait(&self) {
        let mut done = self.done.subscribe();
        let _ = done.wait_for(|done| *done).await;
    }

    /// What has been read so far.
    pub fn reads(&self) -> Reads {
        Reads {
            requests: self.requests.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            stalls: self.stalls.load(Ordering::Relaxed),
        }
    }

    /// Gives the file a second name, marked as incomplete for as long as it
    /// is. Returns whether it still is.
    pub fn link_to(&self, dest: &Path) -> std::io::Result<bool> {
        let mut state = self.state.lock().unwrap();
        std::fs::hard_link(&self.path, dest)?;
        if state.remaining == 0 {
            return Ok(false);
        }
        write_marker(dest, &self.index)?;
        state.markers.push(crate::chunks::marker_path(dest));
        Ok(true)
    }

    /// Records a segment as present, or a read of it as given up. Either
    /// may come twice, from a fault's read and a run's of one segment: a
    /// present segment stays so, and only one being read becomes missing.
    fn settle(&self, n: u64, is_present: bool) {
        let mut state = self.state.lock().unwrap();
        match (state.slots.get(&n).copied(), is_present) {
            (Some(Slot::Present) | None, _) => return,
            (_, true) => {
                state.slots.insert(n, Slot::Present);
                state.remaining -= 1;
                if state.remaining == 0 {
                    self.complete(&mut state);
                }
            }
            (Some(Slot::Fetching), false) => {
                state.slots.insert(n, Slot::Missing);
            }
            (Some(Slot::Missing), false) => return,
        }
        drop(state);
        self.arrived.notify_all();
    }

    fn complete(&self, state: &mut State) {
        if let Err(err) = self.file.sync_data() {
            tracing::warn!(path = %self.path.display(), %err, "could not flush a filled image");
            return;
        }
        for marker in state.markers.drain(..) {
            let _ = std::fs::remove_file(marker);
        }
        self.done.send_replace(true);
        tracing::info!(
            path = %self.path.display(),
            bytes = self.index.stored_bytes(),
            requests = self.requests.load(Ordering::Relaxed),
            "image fully arrived from the object store"
        );
    }

    /// Takes the next run `cursor` names that nothing has taken: its next
    /// missing segment and those after it whose frames follow its own in
    /// the same pack, up to a pack's worth.
    fn take_run(&self, cursor: &mut Cursor) -> Option<Vec<u64>> {
        let mut state = self.state.lock().unwrap();
        while let Some(&n) = cursor.order.get(cursor.at) {
            cursor.at += 1;
            if state.slots.get(&n) != Some(&Slot::Missing) {
                continue;
            }
            state.slots.insert(n, Slot::Fetching);
            let mut run = vec![n];
            if let Place::Packed {
                pack, offset, len, ..
            } = &self.index.segments[&n].place
            {
                let start = *offset;
                let mut end = offset + len;
                for (&next, segment) in self.index.segments.range(n + 1..) {
                    match &segment.place {
                        Place::Packed {
                            pack: other,
                            offset,
                            len,
                            ..
                        } if other == pack
                            && *offset == end
                            && end + len - start <= PACK_TARGET
                            && state.slots.get(&next) == Some(&Slot::Missing) =>
                        {
                            state.slots.insert(next, Slot::Fetching);
                            run.push(next);
                            end += len;
                        }
                        _ => break,
                    }
                }
            }
            return Some(run);
        }
        None
    }

    /// Reads a run taken for reading and writes it in place.
    /// Reads a run and writes it in place, each segment present as soon as
    /// it is written rather than once the whole run is.
    async fn read_run(&self, run: Vec<u64>) -> Result<(), Status> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let this = self.me.upgrade().expect("a hydrator reads only while held");
        let fetched = fetch_run(&self.store, &self.index, run.clone(), move |n, bytes| {
            let (start, _) = this.index.range(n);
            let written = crate::chunks::write_chunk(&this.file, start, &bytes);
            this.settle(n, written.is_ok());
            written
                .map_err(|err| Status::internal(format!("writing {}: {err}", this.path.display())))
        })
        .await;
        // Whatever the run did not bring is for another read to take.
        for &n in &run {
            self.settle(n, false);
        }
        self.bytes
            .fetch_add(*fetched.as_ref().unwrap_or(&0), Ordering::Relaxed);
        fetched.map(drop)
    }

    /// Reads the segments a fault needs at once: those nothing reads yet,
    /// and those a run is reading, again, rather than waiting behind a run
    /// still on its way.
    fn read_now(&self, segments: &[u64]) -> std::io::Result<()> {
        let wanted: Vec<u64> = {
            let mut state = self.state.lock().unwrap();
            segments
                .iter()
                .copied()
                .filter(|n| match state.slots.get(n) {
                    Some(Slot::Missing) => {
                        state.slots.insert(*n, Slot::Fetching);
                        true
                    }
                    Some(Slot::Fetching) => true,
                    _ => false,
                })
                .collect()
        };
        let read = self.runtime.block_on(futures::future::join_all(
            wanted.into_iter().map(|n| self.read_run(vec![n])),
        ));
        match read.into_iter().find_map(Result::err) {
            Some(err) => Err(std::io::Error::other(err.message().to_string())),
            None => Ok(()),
        }
    }

    /// Reads every run `cursor` names, `reads` at a time.
    async fn drain(&self, cursor: &Mutex<Cursor>, reads: usize) -> Result<(), Status> {
        let worker = || async {
            let mut first = Ok(());
            while !self.cancelled.load(Ordering::Relaxed) {
                let Some(run) = self.take_run(&mut cursor.lock().unwrap()) else {
                    break;
                };
                if let Err(err) = self.read_run(run).await {
                    tracing::warn!(path = %self.path.display(), %err, "could not read guest memory");
                    if first.is_ok() {
                        first = Err(err);
                    }
                }
            }
            first
        };
        futures::future::join_all((0..reads.max(1)).map(|_| worker()))
            .await
            .into_iter()
            .collect()
    }

    async fn fill(self: Arc<Self>) {
        let started = std::time::Instant::now();
        let mut backoff = std::time::Duration::from_secs(1);
        while !self.is_complete() && !self.cancelled.load(Ordering::Relaxed) {
            let failed = self.drain(&self.fill, FILL_READS).await.is_err();
            if self.is_complete() || self.cancelled.load(Ordering::Relaxed) {
                break;
            }
            // What is left failed to arrive, or is a fault's read in flight.
            let missing: Vec<u64> = {
                let state = self.state.lock().unwrap();
                let mut missing: Vec<u64> = state
                    .slots
                    .iter()
                    .filter(|(_, slot)| **slot == Slot::Missing)
                    .map(|(n, _)| *n)
                    .collect();
                missing.sort_unstable();
                missing
            };
            *self.fill.lock().unwrap() = Cursor {
                order: missing,
                at: 0,
            };
            if failed {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        tracing::debug!(
            path = %self.path.display(),
            took_ms = started.elapsed().as_millis() as u64,
            "background fill finished"
        );
    }

    /// Waits out the reads in flight of `segments`, and returns those still
    /// missing.
    fn wait_settled(&self, segments: &[u64]) -> Vec<u64> {
        let mut state = self.state.lock().unwrap();
        while segments
            .iter()
            .any(|n| state.slots.get(n) == Some(&Slot::Fetching))
        {
            state = self.arrived.wait(state).unwrap();
        }
        segments
            .iter()
            .copied()
            .filter(|n| state.slots.get(n) == Some(&Slot::Missing))
            .collect()
    }

    /// Has `segments` present, reading those nothing is reading yet `reads`
    /// at a time, from a thread outside the runtime.
    fn ensure_segments(&self, segments: Vec<u64>, reads: usize) -> std::io::Result<()> {
        let mut wanted = segments;
        let mut last = None;
        for _ in 0..3 {
            let cursor = Mutex::new(Cursor {
                order: wanted.clone(),
                at: 0,
            });
            if let Err(err) = self
                .runtime
                .block_on(self.drain(&cursor, reads.min(wanted.len())))
            {
                last = Some(err);
            }
            wanted = self.wait_settled(&wanted);
            if wanted.is_empty() {
                return Ok(());
            }
        }
        Err(std::io::Error::other(last.map_or_else(
            || format!("{} segments of guest memory did not arrive", wanted.len()),
            |err| err.message().to_string(),
        )))
    }

    /// Reads the plan's head stored at `key` into place, and has its pages
    /// count as present before their segments arrive.
    pub async fn install_head(
        self: &Arc<Self>,
        key: &str,
        frames: &[head::Frame],
        pages: &[u64],
    ) -> Result<(), Status> {
        use std::os::unix::fs::FileExt as _;
        let this = Arc::clone(self);
        let page = burrow_common::pack::PAGE;
        let (sent, requests) = head::fetch(&self.store, key, frames, pages, move |group, plain| {
            let mut at = 0;
            while at < group.len() {
                let mut end = at + 1;
                while end < group.len() && group[end] == group[end - 1] + page {
                    end += 1;
                }
                if group[end - 1] + page <= this.index.size {
                    this.file
                        .write_all_at(&plain[at * page as usize..end * page as usize], group[at])?;
                    for &offset in &group[at..end] {
                        let n = offset / page;
                        this.head[(n / 64) as usize].fetch_or(1 << (n % 64), Ordering::Release);
                    }
                }
                at = end;
            }
            Ok(())
        })
        .await?;
        self.requests.fetch_add(requests, Ordering::Relaxed);
        self.bytes.fetch_add(sent, Ordering::Relaxed);
        Ok(())
    }

    /// Whether every page of `[offset, offset + len)` came with the head.
    fn is_in_head(&self, offset: u64, len: u64) -> bool {
        let page = burrow_common::pack::PAGE;
        (offset / page..(offset + len).div_ceil(page)).all(|n| {
            self.head
                .get((n / 64) as usize)
                .is_some_and(|word| word.load(Ordering::Acquire) & (1 << (n % 64)) != 0)
        })
    }

    /// The segments holding data in `[offset, offset + len)`, in order.
    fn segments_of(&self, offset: u64, len: u64) -> Vec<u64> {
        self.index
            .segments
            .range(offset / SEGMENT..(offset + len).div_ceil(SEGMENT))
            .map(|(n, _)| *n)
            .collect()
    }

    fn is_present(&self, segments: &[u64]) -> bool {
        let state = self.state.lock().unwrap();
        segments
            .iter()
            .all(|n| state.slots.get(n) == Some(&Slot::Present))
    }
}

impl burrow_vmm::PageSource for Hydrator {
    /// Only the pages that are not zero: the rest are the guest's zeroes,
    /// served without waiting for anything to arrive.
    fn extents(&self) -> Vec<(u64, u64)> {
        self.index.extents()
    }

    fn ensure(&self, offset: u64, len: u64) -> std::io::Result<()> {
        let segments = self.segments_of(offset, len);
        if self.is_in_head(offset, len) || self.is_present(&segments) {
            return Ok(());
        }
        self.stalls.fetch_add(1, Ordering::Relaxed);
        self.read_now(&segments)?;
        match self.is_present(&segments) {
            true => Ok(()),
            false => self.ensure_segments(segments, 1),
        }
    }

    fn ensure_ahead(&self, offset: u64, len: u64) -> std::io::Result<()> {
        let segments = self.segments_of(offset, len);
        if self.is_in_head(offset, len) || self.is_present(&segments) {
            return Ok(());
        }
        self.ensure_segments(segments, PLAN_READS)
    }

    fn ensure_all(&self, offsets: &[u64], page_size: u64) -> std::io::Result<()> {
        let mut seen = HashSet::new();
        let segments: Vec<u64> = offsets
            .iter()
            .flat_map(|&offset| self.segments_of(offset, page_size))
            .filter(|n| seen.insert(*n))
            .collect();
        self.ensure_segments(segments, PLAN_READS)
    }
}

/// The segments a plan's pages fall in, in the order the plan first names
/// them.
pub fn plan_segments(offsets: &[u64]) -> Vec<u64> {
    let mut seen = HashSet::new();
    offsets
        .iter()
        .map(|offset| offset / SEGMENT)
        .filter(|n| seen.insert(*n))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt as _;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("burrow-{name}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// An image of `segments` segments: random pages in some, a repeated
    /// pattern in others, zero pages between them, and segments of zeroes.
    fn image(path: &Path, segments: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; (segments * SEGMENT) as usize];
        let mut seed = 7u64;
        for n in 0..segments {
            if n % 3 == 2 {
                continue;
            }
            for page in (0..256u64).filter(|page| page % 5 != 0) {
                let at = (n * SEGMENT + page * burrow_common::pack::PAGE) as usize;
                for byte in &mut bytes[at..at + 4096] {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *byte = match n % 2 {
                        0 => (seed >> 56) as u8,
                        _ => (page % 7) as u8 + 1,
                    };
                }
            }
        }
        std::fs::write(path, &bytes).unwrap();
        bytes
    }

    async fn hydrate(
        store: &ObjectStore,
        index: PackIndex,
        path: &Path,
        plan: &[u64],
    ) -> Arc<Hydrator> {
        let hydrator = Hydrator::begin(store.clone(), index, path, plan).unwrap();
        let all: Vec<u64> = hydrator
            .index
            .segments
            .keys()
            .map(|n| n * SEGMENT)
            .collect();
        let held = Arc::clone(&hydrator);
        tokio::task::spawn_blocking(move || {
            use burrow_vmm::PageSource as _;
            held.ensure_all(&all, 4096)
        })
        .await
        .unwrap()
        .expect("every segment arrives");
        hydrator.start();
        tokio::time::timeout(std::time::Duration::from_secs(30), hydrator.wait())
            .await
            .expect("the image arrives");
        hydrator
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn memory_packs_and_arrives_whole_with_zero_pages_left_out() {
        let store = crate::objstore::fake::store(true).await;
        let dir = Dir::new("packs");
        let original = image(&dir.0.join("mem"), 64);
        let index = put_memory(&store, &dir.0, &["mem".into()], None)
            .await
            .unwrap();
        // Segments of zeroes are not stored; the rest are frames of packs no
        // larger than a pack's worth past their last frame.
        assert_eq!(index.segments.len(), 43);
        assert!(index.packs.len() >= 2, "{} packs", index.packs.len());
        let data_pages: usize = original
            .chunks(4096)
            .filter(|page| page.iter().any(|&b| b != 0))
            .count();
        assert_eq!(index.stored_bytes(), data_pages as u64 * 4096);

        put_index(&store, "sandboxes/s/1/mem.bpix", &index)
            .await
            .unwrap();
        let read = read_index(&store, "sandboxes/s/1/mem.bpix")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, index);

        let out = dir.0.join("out");
        let hydrator = hydrate(&store, read, &out, &[]).await;
        assert_eq!(std::fs::read(&out).unwrap(), original);
        // A run of adjacent frames is one request: far fewer than segments.
        let reads = hydrator.reads();
        assert!(reads.requests <= index.packs.len() as u64 + 1, "{reads:?}");
        assert!(!crate::chunks::marker_path(&out).exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sealed_frame_opens_only_under_its_key() {
        use burrow_common::datakey::{ClusterKey, Kind};
        let plain = crate::objstore::fake::store(true).await;
        let cluster = ClusterKey::from_bytes(&[3; 32]).unwrap();
        let a = plain.sealed(cluster.derive(Kind::Sandbox, "sbx_a"));
        let b = plain.sealed(cluster.derive(Kind::Sandbox, "sbx_b"));
        let dir = Dir::new("sealed-packs");
        let file = std::fs::File::create(dir.0.join("mem")).unwrap();
        file.set_len(2 * SEGMENT).unwrap();
        file.write_all_at(b"guest secret", 4096).unwrap();
        let index = put_memory(&a, &dir.0, &["mem".into()], None).await.unwrap();
        let pack = index.packs.keys().next().unwrap();
        let stored = plain.get_bytes(&chunk_key(pack)).await.unwrap().unwrap();
        assert!(!stored.windows(12).any(|w| w == b"guest secret"));

        put_index(&a, "sandboxes/sbx_a/1/mem.bpix", &index)
            .await
            .unwrap();
        assert!(read_index(&b, "sandboxes/sbx_a/1/mem.bpix").await.is_err());
        let out = dir.0.join("out");
        hydrate(&a, index.clone(), &out, &[]).await;
        let mut back = [0u8; 12];
        std::fs::File::open(&out)
            .unwrap()
            .read_exact_at(&mut back, 4096)
            .unwrap();
        assert_eq!(&back, b"guest secret");

        let other = Hydrator::begin(b, index, &dir.0.join("other"), &[]).unwrap();
        let refused = tokio::task::spawn_blocking(move || {
            use burrow_vmm::PageSource as _;
            other.ensure(4096, 4096)
        })
        .await
        .unwrap();
        assert!(refused.is_err());
    }

    /// A second upload keeps the frames of segments no newer layer touched
    /// and packs the rest anew; a pack too little of which is still read
    /// is packed anew too.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_upload_keeps_what_did_not_change_and_repacks_sparse_packs() {
        let store = crate::objstore::fake::store(true).await;
        let dir = Dir::new("reuse");
        image(&dir.0.join("mem"), 40);
        let first = put_memory(&store, &dir.0, &["mem".into()], None)
            .await
            .unwrap();

        // A diff touching segment 0 only.
        use burrow_vmm::memfile::{PAGE, PageMap, append_map};
        let pages = 40 * SEGMENT / PAGE;
        let diff = dir.0.join("mem.diff1");
        let file = std::fs::File::create(&diff).unwrap();
        file.set_len(pages * PAGE).unwrap();
        file.write_all_at(&[9u8; PAGE as usize], 0).unwrap();
        let mut map = PageMap::new(pages);
        map.insert(0);
        append_map(&diff, &map).unwrap();

        let reuse = Reuse {
            index: &first,
            covered: 1,
        };
        let second = put_memory(
            &store,
            &dir.0,
            &["mem".into(), "mem.diff1".into()],
            Some(reuse),
        )
        .await
        .unwrap();
        assert_ne!(second.segments[&0], first.segments[&0]);
        let kept = second
            .segments
            .iter()
            .filter(|(n, segment)| first.segments.get(n) == Some(segment))
            .count();
        assert!(kept > 0, "segments untouched keep their frames");
        for (pack, len) in &second.packs {
            let live: u64 = second
                .segments
                .values()
                .filter_map(|segment| match &segment.place {
                    Place::Packed { pack: p, len, .. } if p == pack => Some(*len),
                    _ => None,
                })
                .sum();
            assert!(live * LIVE_SHARE >= *len, "pack {pack} is mostly dead");
        }
        let out = dir.0.join("out");
        hydrate(&store, second, &out, &[]).await;
        let mut expected = std::fs::read(dir.0.join("mem")).unwrap();
        expected[..PAGE as usize].fill(9);
        assert_eq!(std::fs::read(&out).unwrap(), expected);
    }

    /// The fill reads the plan's segments first, and a run never reaches
    /// past a pack's worth or across packs.
    #[tokio::test]
    async fn the_plan_is_read_first_in_runs_of_adjacent_frames() {
        let store = crate::objstore::fake::store(true).await;
        let frame = |pack: &str, offset: u64| Segment {
            id: "ab".repeat(32),
            place: Place::Packed {
                pack: pack.repeat(32),
                offset,
                len: PACK_TARGET / 4,
                pages: Pages::default(),
            },
        };
        let index = PackIndex {
            size: 10 * SEGMENT,
            segments: (0..6)
                .map(|n| (n, frame("aa", n * PACK_TARGET / 4)))
                .chain([(8, frame("bb", 0)), (9, frame("bb", PACK_TARGET / 4))])
                .collect(),
            packs: [
                ("aa".repeat(32), 6 * PACK_TARGET / 4),
                ("bb".repeat(32), PACK_TARGET / 2),
            ]
            .into(),
        };
        let dir = Dir::new("runs");
        let hydrator = Hydrator::begin(store, index, &dir.0.join("mem"), &[8, 4]).unwrap();
        let mut cursor = hydrator.fill.lock().unwrap();
        let mut runs = Vec::new();
        while let Some(run) = hydrator.take_run(&mut cursor) {
            runs.push(run);
        }
        assert_eq!(runs, vec![vec![8, 9], vec![4, 5], vec![0, 1, 2, 3]]);
    }

    /// The plan's head, packed on its own, is read in a few requests and
    /// its pages count as present before their segments arrive.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_packed_head_is_in_place_before_its_segments() {
        use burrow_common::datakey::{ClusterKey, Kind};
        use burrow_vmm::PageSource as _;
        let store = crate::objstore::fake::store(true).await.sealed(
            ClusterKey::from_bytes(&[3; 32])
                .unwrap()
                .derive(Kind::Sandbox, "s"),
        );
        let dir = Dir::new("head");
        let original = image(&dir.0.join("mem"), 8);
        let index = put_memory(&store, &dir.0, &["mem".into()], None)
            .await
            .unwrap();
        let pages: Vec<u64> = [3u64, 1, 300, 301, 302, 1000]
            .iter()
            .map(|page| page * 4096)
            .collect();
        let frames = head::put(
            &store,
            &dir.0,
            &["mem".into()],
            &pages,
            "sandboxes/s/1/head.bin",
        )
        .await
        .unwrap();
        let hydrator = Hydrator::begin(store, index, &dir.0.join("out"), &[]).unwrap();
        hydrator
            .install_head("sandboxes/s/1/head.bin", &frames, &pages)
            .await
            .unwrap();
        assert_eq!(hydrator.reads().requests, 1);
        let out = std::fs::File::open(dir.0.join("out")).unwrap();
        for &offset in &pages {
            assert!(hydrator.is_in_head(offset, 4096));
            let mut page = vec![0u8; 4096];
            out.read_exact_at(&mut page, offset).unwrap();
            assert_eq!(page, original[offset as usize..offset as usize + 4096]);
        }
        assert!(!hydrator.is_in_head(2 * 4096, 4096));
        let held = Arc::clone(&hydrator);
        tokio::task::spawn_blocking(move || held.ensure(300 * 4096, 3 * 4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hydrator.reads().stalls, 0);
    }

    /// A fault does not wait behind a run on its way: it reads its segment
    /// again, and the run arriving after counts it once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fault_reads_past_a_run_in_flight_and_is_counted_once() {
        use burrow_vmm::PageSource as _;
        let store = crate::objstore::fake::store(true).await;
        let dir = Dir::new("fault-past-run");
        let original = image(&dir.0.join("mem"), 2);
        let index = put_memory(&store, &dir.0, &["mem".into()], None)
            .await
            .unwrap();
        let hydrator = Hydrator::begin(store, index, &dir.0.join("out"), &[]).unwrap();
        let run = hydrator
            .take_run(&mut hydrator.fill.lock().unwrap())
            .unwrap();
        assert_eq!(run, vec![0, 1]);
        let held = Arc::clone(&hydrator);
        tokio::task::spawn_blocking(move || held.ensure(4096, 4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hydrator.reads().stalls, 1);
        assert!(!hydrator.is_complete());
        hydrator.read_run(run).await.unwrap();
        assert!(hydrator.is_complete());
        assert_eq!(std::fs::read(dir.0.join("out")).unwrap(), original);
    }

    #[tokio::test]
    async fn only_pages_that_are_not_zero_are_extents() {
        use burrow_vmm::PageSource as _;
        let store = crate::objstore::fake::store(true).await;
        let mut pages = Pages::default();
        pages.0[0] = 0b110;
        let index = PackIndex {
            size: 2 * SEGMENT,
            segments: [(
                1,
                Segment {
                    id: "ab".repeat(32),
                    place: Place::Packed {
                        pack: "cd".repeat(32),
                        offset: 0,
                        len: 1,
                        pages,
                    },
                },
            )]
            .into(),
            packs: [("cd".repeat(32), 1)].into(),
        };
        let dir = Dir::new("extents");
        let hydrator = Hydrator::begin(store, index, &dir.0.join("mem"), &[]).unwrap();
        assert_eq!(
            hydrator.extents(),
            vec![(SEGMENT + 4096, SEGMENT + 3 * 4096)]
        );
    }
}
