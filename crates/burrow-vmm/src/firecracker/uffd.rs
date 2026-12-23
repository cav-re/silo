//! Lazy guest memory on restore, via userfaultfd.
//!
//! Restoring a snapshot with the `File` memory backend makes the kernel
//! responsible for the guest's memory: every page the guest touches faults, and
//! Firecracker's mapping is private, so each sandbox ends up with its own
//! anonymous copy of everything it reads. A 512 MiB guest that uses 60 MiB
//! still costs a page-in per touched page, and nothing is shared between
//! sandboxes restored from the same snapshot.
//!
//! The `Uffd` backend moves that decision into this process. Firecracker
//! creates the userfaultfd, registers the guest's memory regions with it, and
//! hands us the descriptor plus the region layout over a Unix socket. From then
//! on we serve faults ourselves out of a read-only private mapping of the
//! snapshot's memory file.
//!
//! Two things follow, and they are the whole point:
//!
//! - **Only touched pages are ever populated.** Memory a guest never reads
//!   costs nothing, so a node's memory commitment tracks what sandboxes
//!   actually use rather than what they were promised.
//! - **The backing file is shared.** Warm snapshots are hard-linked into each
//!   sandbox's working directory, so every sandbox restored from one template
//!   maps the *same inode*. Reads come from one page cache copy no matter how
//!   many sandboxes are running.
//!
//! Faults are served on dedicated OS threads, not the tokio runtime: a fault
//! is a stalled vCPU, so it must never queue behind unrelated async work.
//! There is one per vCPU, up to [`MAX_FAULT_THREADS`]. One at a time waits
//! for the next message and hands the wait on as soon as it has one, so a
//! fault whose page has to be read from disk or fetched from the object
//! store stalls only the vCPU that took it. Served on one thread, every vCPU
//! of a busy guest queued behind the slowest fault, and a 16 GiB working set
//! took minutes to come back.
//!
//! A page is filled under the lock of its 2 MiB block of the memory file,
//! held for the copy alone: reading the page from disk, opening a sealed one
//! and fetching one from the object store all happen before it is taken.
//! Whoever holds a block's lock is the only one filling its pages, so a page
//! recorded as served and then found not to fill is taken back without
//! taking back one another thread filled. Two vCPUs faulting on one page are
//! two messages: the first copy fills it and wakes both, and the second
//! finds it present and wakes them again.
//!
//! With huge pages on, the whole 2 MiB block around a fault is filled and
//! then collapsed into a huge page in Firecracker's address space. The
//! kernel never allocates a huge page for a range registered with a
//! userfaultfd, so served a page at a time a restored guest ran on 4 KiB
//! mappings for good: every first touch was a fault, a round trip through
//! this process and, nested, an exit to the outer hypervisor, and touching
//! 1 GiB took 16 s against 0.3 s on Cloud Hypervisor. A block costs 2 MiB of
//! memory where one page was asked for, which is what a huge page costs
//! anyway, and a node that would rather have the density turns it off.
//!
//! A fault is answered with its page alone, at once, and its block is filled
//! and collapsed by a thread of its own behind it: filled in line, a block
//! held the vCPU that faulted for a millisecond. The pages a restore's plan
//! names are filled by another, the head of them before the guest runs and
//! the rest while it does, so it finds most of them in place.
//!
//! When the VM stops, the pages it held are written beside it, those it
//! faulted on first in the order it did and the rest by address. A resume
//! of its memory takes them as its plan: a guest suspended with a large
//! working set has it streamed back ahead of its faults rather than faulted
//! back a page at a time.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::memfile;
use crate::probe::FaultStats;

mod fill;
pub use fill::Filled;

/// Socket Firecracker connects to, relative to the VM working directory.
pub const UFFD_SOCK: &str = "uffd.sock";

/// The most threads serving one VM's faults.
pub const MAX_FAULT_THREADS: usize = 8;

/// How long to wait for Firecracker to connect after `load_snapshot` is issued.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a fault's pages take to be found present at least, once they
/// have to be fetched: a page already held is found in microseconds.
const FETCH_WAIT: Duration = Duration::from_micros(100);

/// How long reading a fault's page, or waiting for its block's lock, takes
/// at least to be counted: a page in the page cache is read in a few
/// microseconds, one on disk in tens at best.
const SLOW_STEP: Duration = Duration::from_micros(50);

/// What a fault is answered with when huge pages are on: one huge page.
const BLOCK: u64 = 2 << 20;

/// The most a filler or the plan copies under one block's lock, so a fault
/// on that block waits on no more than this.
const FILL_CHUNK: u64 = 64 << 10;

/// Locks a fill takes: one per block of the memory file, striped over this
/// many.
const STRIPES: u64 = 64;

/// The most pages of a plan installed before the guest runs: 512 MiB. Once
/// the guest runs every page it reaches for that is not in place is a fault,
/// a round trip through this process and an exit to the hypervisor of
/// hundreds of microseconds, where a page installed ahead in a long copy
/// costs a fraction of one. The rest is filled once it runs.
const PRIME_PAGES: usize = 128 << 10;

/// How long a restore waits for the head of its plan before resuming the
/// guest regardless.
pub const PRIME_WAIT: Duration = Duration::from_millis(250);

/// The longest the plan holds back for faults being served, each step: a
/// vCPU stalled on a fault goes first, but a guest faulting without pause
/// must not stop the plan that would end its faults.
const YIELD_MAX: Duration = Duration::from_millis(2);

/// How long collapsing is left alone once the kernel has no huge page to
/// give. Each refusal is a compaction stall with a vCPU waiting on it, and on
/// a fragmented host the next block's would fail the same way.
const COLLAPSE_PAUSE: Duration = Duration::from_secs(1);

/// The most faults recorded in the order they came: 4 GiB of 4 KiB pages.
/// The pages held past them are written in address order.
const RECORD_MAX: usize = 1 << 20;

/// One guest memory region, as Firecracker describes it.
///
/// Field names are Firecracker's wire format, not ours; they must match its
/// `GuestRegionUffdMapping` exactly or the handler will populate the wrong
/// addresses.
#[derive(Debug, Clone, Deserialize)]
struct RegionMapping {
    /// Where this region lives in Firecracker's address space.
    base_host_virt_addr: u64,
    size: usize,
    /// Where the region's contents start in the memory file.
    offset: u64,
    page_size: usize,
}

impl RegionMapping {
    fn is_in_region(&self, addr: u64) -> bool {
        addr >= self.base_host_virt_addr && addr < self.end()
    }

    fn end(&self) -> u64 {
        self.base_host_virt_addr + self.size as u64
    }

    /// Where `addr` lies in the memory file.
    fn offset_of(&self, addr: u64) -> u64 {
        self.offset + (addr - self.base_host_virt_addr)
    }

    /// The block around `addr`, cut to this region.
    fn block_of(&self, addr: u64) -> (u64, u64) {
        let start = addr & !(BLOCK - 1);
        (
            start.max(self.base_host_virt_addr),
            (start + BLOCK).min(self.end()),
        )
    }

    /// Where the piece of `[at, end)` a fill takes in one go ends: at most
    /// [`FILL_CHUNK`] on, and inside one block of the memory file, whose
    /// lock it is filled under.
    fn piece_end(&self, at: u64, end: u64) -> u64 {
        if self.page_size as u64 >= BLOCK {
            return (at + self.page_size as u64).min(end);
        }
        let to_block = BLOCK - self.offset_of(at) % BLOCK;
        let chunk = FILL_CHUNK - (at - (at & !(BLOCK - 1))) % FILL_CHUNK;
        (at + to_block.min(chunk)).min(end)
    }
}
//
// Bound by hand rather than through a crate. Firecracker creates the fd,
// performs the API handshake, and registers the regions, so the handler only
// ever needs to resolve a fault: `COPY` for a page that has contents in the
// memory file, `ZEROPAGE` for one the balloon removed, `WAKE` for a fault on
// a page another thread put in place first. Three ioctls and three structs
// is less surface than a bindgen dependency in a cross-compiled build.

const UFFDIO: u32 = 0xAA;
const IOC_READ_WRITE: u32 = 3;

const fn iowr(nr: u32, size: u32) -> u32 {
    (IOC_READ_WRITE << 30) | (size << 16) | (UFFDIO << 8) | nr
}

const UFFDIO_WAKE: u32 =
    (2 << 30) | ((std::mem::size_of::<UffdioRange>() as u32) << 16) | (UFFDIO << 8) | 0x02;
const UFFDIO_COPY: u32 = iowr(0x03, std::mem::size_of::<UffdioCopy>() as u32);
const UFFDIO_ZEROPAGE: u32 = iowr(0x04, std::mem::size_of::<UffdioZeropage>() as u32);
const MADV_COLLAPSE: libc::c_int = 25;
const MADV_POPULATE_READ: libc::c_int = 22;
const SO_PEERPIDFD: libc::c_int = 77;

#[repr(C)]
#[derive(Default)]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    /// Bytes copied, or `-errno` when the ioctl reports failure this way.
    copy: i64,
}

#[repr(C)]
#[derive(Default)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
#[derive(Default)]
struct UffdioZeropage {
    range: UffdioRange,
    mode: u64,
    zeropage: i64,
}

/// `struct uffd_msg` is 32 bytes: an 8-byte header and a 24-byte union.
const UFFD_MSG_SIZE: usize = 32;
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_EVENT_REMOVE: u8 = 0x15;

/// A message read off the userfaultfd.
enum Event {
    /// A vCPU touched an unpopulated page and is stalled until we fill it.
    PageFault {
        address: u64,
    },
    /// The balloon returned memory to the host. The range stays registered, so
    /// a later fault there must be answered with zeroes rather than file
    /// contents: the guest already considers it discarded.
    Remove {
        start: u64,
        end: u64,
    },
    Other,
}

fn parse_event(buf: &[u8; UFFD_MSG_SIZE]) -> Event {
    let arg = &buf[8..];
    let u64_at = |offset: usize| {
        u64::from_ne_bytes(
            arg[offset..offset + 8]
                .try_into()
                .expect("fixed-size slice"),
        )
    };
    match buf[0] {
        // struct { __u64 flags; __u64 address; __u32 ptid; }
        UFFD_EVENT_PAGEFAULT => Event::PageFault { address: u64_at(8) },
        // struct { __u64 start; __u64 end; }
        UFFD_EVENT_REMOVE => Event::Remove {
            start: u64_at(0),
            end: u64_at(8),
        },
        _ => Event::Other,
    }
}

/// A read-only private mapping of one memory file.
///
/// `MAP_POPULATE` is deliberately not used: faulting the backing pages in on
/// demand is what keeps reads coming from the shared page cache instead of
/// pulling the whole file into this process up front.
struct Backing {
    addr: *const u8,
    len: usize,
}

// SAFETY: the mapping is read-only and never unmapped while the handler's
// threads hold it, so sharing the pointer across the thread boundary is sound.
unsafe impl Send for Backing {}

// SAFETY: the mapping is only ever read, by every thread serving the VM, and
// outlives them all.
unsafe impl Sync for Backing {}

impl Backing {
    /// A read-only anonymous block, which reads as zeroes without using any
    /// memory: the source of every page no layer defines, when it is to
    /// become part of a huge page. A page mapped from the zero page would
    /// keep its block from collapsing, and cost a write a second fault.
    fn zeroes() -> io::Result<Self> {
        let len = BLOCK as usize;
        // SAFETY: an anonymous mapping takes no descriptor.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            addr: addr.cast(),
            len,
        })
    }

    fn map(file: &std::fs::File) -> io::Result<Self> {
        let len = file.metadata()?.len() as usize;
        if len == 0 {
            return Err(io::Error::other("snapshot memory file is empty"));
        }
        // SAFETY: `file` is open and `len` is its real size.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            addr: addr.cast(),
            len,
        })
    }
}

impl Drop for Backing {
    fn drop(&mut self) {
        // SAFETY: this mapping was created by `map` and is dropped once.
        unsafe { libc::munmap(self.addr as *mut libc::c_void, self.len) };
    }
}

/// Whether the kernel populates a mapping on request (Linux 5.14); cleared
/// the first time it refuses.
static CAN_POPULATE: AtomicBool = AtomicBool::new(true);

/// Has `[addr, addr + len)` of a memory file's mapping read in from disk,
/// so the copy that fills a guest page from it, under its block's lock,
/// never waits on the disk.
fn populate(addr: u64, len: u64) -> io::Result<()> {
    if CAN_POPULATE.load(Ordering::Relaxed) {
        // SAFETY: the range lies in a read-only mapping this process holds.
        if unsafe { libc::madvise(addr as *mut libc::c_void, len as usize, MADV_POPULATE_READ) }
            == 0
        {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
        CAN_POPULATE.store(false, Ordering::Relaxed);
    }
    let mut at = addr;
    while at < addr + len {
        // SAFETY: as above; one byte per page is enough to read it in.
        unsafe { std::ptr::read_volatile(at as *const u8) };
        at += memfile::PAGE;
    }
    Ok(())
}

/// Asks the kernel to start reading `[addr, addr + len)` of a memory file's
/// mapping from disk, without waiting for it.
fn read_ahead(addr: u64, len: u64) {
    // SAFETY: the range lies in a read-only mapping this process holds; the
    // advice changes nothing it reads.
    unsafe { libc::madvise(addr as *mut libc::c_void, len as usize, libc::MADV_WILLNEED) };
}

/// One memory file in a snapshot chain, with the pages it defines.
///
/// A hole and a page of genuine zeroes are identical through a mapping, so a
/// diff's pages come from the map written beside it ([`crate::memfile`]).
/// Without that a diff would appear to define every page and the layers
/// beneath it would never be consulted.
struct Layer {
    /// A plain file's mapping; `None` for a sealed one, read through `sealed`.
    backing: Option<Backing>,
    sealed: Option<crate::sealed::SealedFile>,
    pages: memfile::Layer,
    /// Set when the file is still arriving: every page is asked for before it
    /// is read.
    source: Option<Arc<dyn super::PageSource>>,
}

impl Layer {
    fn open(
        path: &Path,
        index: usize,
        source: Option<Arc<dyn super::PageSource>>,
        keys: &burrow_common::datakey::Keys,
    ) -> io::Result<Self> {
        if crate::sealed::is_sealed(path)? {
            let sealed = crate::sealed::SealedFile::open(path, keys)?;
            return Ok(Self {
                backing: None,
                pages: sealed.layer.clone(),
                sealed: Some(sealed),
                source: None,
            });
        }
        let file = crate::beneath::open(path)?;
        let pages = match &source {
            Some(source) => memfile::Layer::full(file.metadata()?.len(), source.extents()),
            None => memfile::open_layer(path, &file, index)?,
        };
        // Pages are read through the file's mapping, which ends at its length.
        if pages.len > file.metadata()?.len() {
            return Err(io::Error::other(format!(
                "{} is shorter than the {} bytes its map defines",
                path.display(),
                pages.len
            )));
        }
        Ok(Self {
            backing: Some(Backing::map(&file)?),
            sealed: None,
            pages,
            source,
        })
    }
}

impl AsRef<memfile::Layer> for Layer {
    fn as_ref(&self) -> &memfile::Layer {
        &self.pages
    }
}

/// Every page the handler has filled, by file offset, and the locks it fills
/// them under.
///
/// Firecracker writes a diff of a VM restored through this handler from
/// `mincore`, which reports exactly the pages that are present, and a page of
/// an anonymous mapping registered with a userfaultfd is only ever made
/// present here. So this is a superset of what a diff holds, and the pages it
/// adds are ones the balloon took back, which read as zeroes from the diff and
/// are zeroes to the guest.
///
/// Bits are set and cleared atomically, so a thread may ask whether a page is
/// served without a lock. They change only under the lock of the page's
/// block, which is what makes the answer exact for whoever holds it.
struct Served {
    pages: u64,
    words: Box<[AtomicU64]>,
    /// Served pages the guest has given back since, which it no longer holds.
    released: Box<[AtomicU64]>,
    stripes: Box<[Mutex<()>]>,
}

/// The block locks a fill holds, released when dropped.
struct Locked<'a>(#[allow(dead_code)] Vec<std::sync::MutexGuard<'a, ()>>);

impl Served {
    fn new(pages: u64) -> Self {
        let words = || (0..pages.div_ceil(64)).map(|_| AtomicU64::new(0)).collect();
        Self {
            pages,
            words: words(),
            released: words(),
            stripes: (0..STRIPES).map(|_| Mutex::new(())).collect(),
        }
    }

    /// Calls `f` with each word the pages `[start, end)` touches, in bytes,
    /// and the bits of those pages in it.
    fn each_word(&self, start: u64, end: u64, mut f: impl FnMut(usize, u64)) {
        let last = end.div_ceil(memfile::PAGE).min(self.pages);
        let mut page = start / memfile::PAGE;
        while page < last {
            let upto = ((page / 64 + 1) * 64).min(last);
            let bits = upto - page;
            let mask = match bits {
                64 => u64::MAX,
                _ => ((1 << bits) - 1) << (page % 64),
            };
            f((page / 64) as usize, mask);
            page = upto;
        }
    }

    fn contains(&self, page: u64) -> bool {
        page < self.pages
            && self.words[(page / 64) as usize].load(Ordering::Acquire) & (1 << (page % 64)) != 0
    }

    /// Records `[start, end)` filled, and held by the guest.
    fn insert_bytes(&self, start: u64, end: u64) {
        self.each_word(start, end, |word, mask| {
            self.words[word].fetch_or(mask, Ordering::AcqRel);
            self.released[word].fetch_and(!mask, Ordering::AcqRel);
        });
    }

    fn remove_bytes(&self, start: u64, end: u64) {
        self.each_word(start, end, |word, mask| {
            self.words[word].fetch_and(!mask, Ordering::AcqRel);
        });
    }

    /// Records `[start, end)` given back by the guest: served, as the zeroes
    /// it now reads as, and no longer held.
    fn release_bytes(&self, start: u64, end: u64) {
        self.each_word(start, end, |word, mask| {
            self.words[word].fetch_or(mask, Ordering::AcqRel);
            self.released[word].fetch_or(mask, Ordering::AcqRel);
        });
    }

    /// Every page served so far.
    fn map(&self) -> memfile::PageMap {
        let words = self.words.iter().map(|word| word.load(Ordering::Acquire));
        memfile::PageMap::from_words(self.pages, words.collect())
    }

    /// Every page the guest holds.
    fn resident(&self) -> memfile::PageMap {
        let words = self
            .words
            .iter()
            .zip(&self.released)
            .map(|(word, released)| {
                word.load(Ordering::Acquire) & !released.load(Ordering::Acquire)
            });
        memfile::PageMap::from_words(self.pages, words.collect())
    }

    /// Takes the lock of every block of the memory file `[start, end)`
    /// touches, in one order, so no one else fills their pages meanwhile.
    fn lock(&self, start: u64, end: u64) -> Locked<'_> {
        let first = start / BLOCK;
        let blocks = end.div_ceil(BLOCK).max(first + 1) - first;
        let mut stripes: Vec<u64> = (first..first + blocks.min(STRIPES))
            .map(|block| block % STRIPES)
            .collect();
        stripes.sort_unstable();
        Locked(
            stripes
                .into_iter()
                .map(|stripe| self.stripes[stripe as usize].lock().unwrap())
                .collect(),
        )
    }

    /// Waits for every fill under way to finish.
    fn quiesce(&self) {
        for stripe in &self.stripes {
            drop(stripe.lock().unwrap());
        }
    }
}

/// Tells the handler's threads to stop, or that the VM is restored, waking
/// the one waiting for a message out of its poll at once.
struct Stop {
    flag: AtomicBool,
    is_restored: AtomicBool,
    /// Set while a diff snapshot is taken: what is served then must be
    /// exactly what the diff holds, so nothing is filled ahead of a fault.
    is_held: AtomicBool,
    wake: OwnedFd,
}

impl Stop {
    fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes no pointers.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            flag: AtomicBool::new(false),
            is_restored: AtomicBool::new(false),
            is_held: AtomicBool::new(false),
            // SAFETY: the descriptor was just created and is named nowhere else.
            wake: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    fn signal(&self) {
        self.flag.store(true, Ordering::Relaxed);
        self.wake();
    }

    fn restored(&self) {
        self.is_restored.store(true, Ordering::Relaxed);
        self.wake();
    }

    fn wake(&self) {
        let one = 1u64;
        // SAFETY: `one` is eight readable bytes, what an eventfd write takes.
        unsafe { libc::write(self.wake.as_raw_fd(), (&raw const one).cast(), 8) };
    }

    fn is_set(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }

    fn is_restored(&self) -> bool {
        self.is_restored.load(Ordering::Relaxed)
    }

    fn is_held(&self) -> bool {
        self.is_held.load(Ordering::Acquire)
    }

    /// Waits until `fd` is readable or the stop is signalled, returning
    /// whether `fd` is readable. `timeout_ms` of -1 waits indefinitely.
    fn wait(&self, fd: RawFd, timeout_ms: libc::c_int) -> io::Result<bool> {
        let mut fds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is two valid entries for the duration of the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) } < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(err)
            };
        }
        // Drained once the restore has woken it, or every poll after would
        // return at once. A stop is left readable: nothing polls after it.
        if fds[1].revents != 0 && !self.is_set() {
            let mut count = 0u64;
            // SAFETY: `count` is eight writable bytes, what an eventfd read takes.
            unsafe { libc::read(self.wake.as_raw_fd(), (&raw mut count).cast(), 8) };
        }
        Ok(fds[0].revents != 0)
    }
}

/// Collapses filled blocks into huge pages in Firecracker's address space.
///
/// `MADV_COLLAPSE` only succeeds on a block whose every page is present, which
/// is why a fault fills the whole block first. A kernel or a VMM that refuses
/// it leaves the blocks on small pages: slower, never wrong.
struct Collapse {
    pidfd: Option<OwnedFd>,
    /// Once a block has collapsed, `EINVAL` is that block's trouble rather
    /// than a kernel without `MADV_COLLAPSE`.
    has_collapsed: bool,
    paused_until: Option<Instant>,
}

impl Collapse {
    /// The peer's pidfd, from the socket where the kernel can give one
    /// (Linux 6.5), else opened from its pid.
    fn of(stream: &UnixStream) -> Self {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
        let mut fd: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` and `len` describe the int the option is read into.
        let peer = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_PEERPIDFD,
                (&raw mut fd).cast(),
                &mut len,
            )
        };
        let fd = if peer == 0 {
            Some(fd)
        } else {
            getsockopt(stream, PeerCredentials).ok().and_then(|cred| {
                // SAFETY: pidfd_open takes a pid and flags.
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, cred.pid(), 0) };
                (fd >= 0).then_some(fd as RawFd)
            })
        };
        Self {
            // SAFETY: the descriptor was just created and is named nowhere else.
            pidfd: fd.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
            has_collapsed: false,
            paused_until: None,
        }
    }

    /// Collapses `[start, end)`, returning whether it now is a huge page.
    fn run(&mut self, start: u64, end: u64) -> bool {
        let Some(pidfd) = &self.pidfd else {
            return false;
        };
        if self
            .paused_until
            .is_some_and(|until| Instant::now() < until)
        {
            return false;
        }
        let iov = libc::iovec {
            iov_base: start as *mut libc::c_void,
            iov_len: (end - start) as usize,
        };
        // SAFETY: `iov` is one valid entry; the range it names is in the
        // target's address space and only read by the kernel.
        let done = unsafe {
            libc::syscall(
                libc::SYS_process_madvise,
                pidfd.as_raw_fd(),
                &raw const iov,
                1,
                MADV_COLLAPSE,
                0,
            )
        };
        if done >= 0 {
            self.has_collapsed = true;
            return true;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            // Out of huge pages for now is worth trying again in a while; a
            // kernel that cannot do it at all is not.
            Some(libc::ENOMEM) => self.paused_until = Some(Instant::now() + COLLAPSE_PAUSE),
            Some(libc::ENOSYS | libc::EPERM) => self.give_up(&err),
            Some(libc::EINVAL) if !self.has_collapsed => self.give_up(&err),
            _ => {}
        }
        false
    }

    fn give_up(&mut self, err: &io::Error) {
        tracing::debug!(%err, "cannot collapse guest memory into huge pages");
        self.pidfd = None;
    }
}

/// What the blocks faults land in are filled from, by a thread of its own,
/// and collapsed into huge pages with.
///
/// A fault is answered with its page alone, and its block is handed to the
/// filler once the VM is restored. The restore's few faults are Firecracker
/// and KVM putting the VM back together, one after another, and a block
/// filled then would hold the next of them up. Filled on the thread a fault
/// is answered on, a block held the vCPU that faulted for a millisecond.
struct Blocks {
    zeroes: Backing,
    collapse: Mutex<Collapse>,
}

impl Blocks {
    fn new(zeroes: Backing, collapse: Collapse) -> Self {
        Self {
            zeroes,
            collapse: Mutex::new(collapse),
        }
    }
}

/// The blocks faults and a plan have landed in, held for the filler until
/// the VM is restored.
#[derive(Default)]
struct Waiting {
    /// Blocks handed to the filler or waiting to be, which are not again.
    seen: std::collections::HashSet<u64>,
    blocks: Vec<u64>,
    /// The filler's queue, until the VM stops.
    behind: Option<mpsc::Sender<u64>>,
}

/// How guest memory should be served for one restored VM.
#[derive(Default, Clone)]
pub struct MemoryPlan {
    /// Memory files oldest first: a full base, then diffs layered over it.
    pub chain: Vec<PathBuf>,
    /// Hands the socket to a jailed firecracker's uid/gid.
    pub owner: Option<(u32, u32)>,
    /// Pages to populate, the head of them before the guest runs, recorded
    /// from an earlier restore of the same memory.
    pub prefetch: Option<PathBuf>,
    /// Plans of the pages to populate first, which are then the head the
    /// restore waits for, rather than the head of `prefetch`.
    pub head: Vec<PathBuf>,
    /// Where to write the offsets this VM faults on, to become a future
    /// prefetch plan.
    pub record_to: Option<PathBuf>,
    /// Where to write the offsets this VM faults on in its first
    /// [`crate::EARLY_WINDOW`], in the order it first did, once the window
    /// closes.
    pub record_early_to: Option<PathBuf>,
    /// Where to write, once the VM stops, the pages it held: those it
    /// faulted on in the order it first did, then the rest by address.
    pub record_resident_to: Option<PathBuf>,
    /// Where the oldest layer is still being filled in from.
    pub base_source: Option<Arc<dyn super::PageSource>>,
    /// The data keys of the owners of the sealed files in `chain`.
    pub keys: burrow_common::datakey::Keys,
    /// Answer a fault with its whole block and collapse it into a huge page,
    /// rather than with the one page asked for.
    pub is_huge_page_fill_enabled: bool,
    /// Threads serving faults, at least one: one per vCPU, up to
    /// [`MAX_FAULT_THREADS`].
    pub fault_threads: usize,
    /// Fill every page the chain defines before the guest runs, then hand
    /// the memory to the kernel ([`fill`]). Only for a chain that is all on
    /// local disk and defines [`fill::FILL_FROM`] or more; the prefetch plan
    /// is then not read.
    pub is_filled: bool,
}

impl std::fmt::Debug for MemoryPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryPlan")
            .field("chain", &self.chain)
            .field("prefetch", &self.prefetch)
            .field("is_base_arriving", &self.base_source.is_some())
            .field("is_huge_page_fill_enabled", &self.is_huge_page_fill_enabled)
            .field("fault_threads", &self.fault_threads)
            .field("is_filled", &self.is_filled)
            .finish()
    }
}

/// Reads a prefetch plan: little-endian `u64` file offsets, nothing else.
///
/// A plan that cannot be read is not an error. It is an optimisation, and a
/// guest that faults its own pages in is merely slower.
fn read_plan(path: &Path) -> Vec<u64> {
    let Ok(bytes) = crate::beneath::read(path) else {
        return Vec::new();
    };
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect()
}

fn write_plan(path: &Path, offsets: &[u64]) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(offsets.len() * 8);
    for offset in offsets {
        bytes.extend_from_slice(&offset.to_le_bytes());
    }
    // Written via a temporary: a truncated plan would populate the wrong
    // pages, which is worse than having none.
    let temp = path.with_extension("recording");
    crate::beneath::write(&temp, &bytes)?;
    std::fs::rename(&temp, path)
}

/// The pages a stopped VM held, as a plan for the next restore of its
/// memory: those `order` names first, in its order, then the rest by
/// address.
fn resident_plan(order: &[u64], resident: &memfile::PageMap) -> Vec<u64> {
    let mut named = memfile::PageMap::new(resident.pages());
    let mut plan = Vec::with_capacity(resident.count() as usize);
    for &offset in order {
        let page = offset / memfile::PAGE;
        if resident.contains(page) && !named.contains(page) {
            named.insert(page);
            plan.push(offset);
        }
    }
    for (start, end) in resident.ranges() {
        plan.extend(
            (start / memfile::PAGE..end / memfile::PAGE)
                .filter(|&page| !named.contains(page))
                .map(|page| page * memfile::PAGE),
        );
    }
    plan
}

/// Pages of a plan filled in one step, each step's runs filled a piece at a
/// time under their block's lock.
const PREFETCH_BATCH: usize = 512;

/// How many steps ahead of the one being filled the disk is asked to read.
const READ_AHEAD_BATCHES: usize = 8;

/// A plan's pages, filled on a thread of their own while the guest runs, so
/// it finds them in place before it reaches for them.
///
/// This is the whole point of recording: a restored guest otherwise takes
/// each of them as a fault, a stalled vCPU and a round trip into this
/// process. Its head, the pages the guest reached for first, is filled in
/// address order, in few long copies, and the restore waits for it before
/// the guest runs; the rest follows in the order it was recorded, the disk
/// reading the steps ahead while one is copied.
struct Prefetch {
    offsets: Vec<u64>,
    next: usize,
    /// Where the head ends in `offsets`.
    head: usize,
    /// Where the disk has been asked to read up to.
    advised: usize,
    filled: usize,
    started: Instant,
    /// Told once the head is in place, or there is none.
    primed: Option<tokio::sync::watch::Sender<bool>>,
}

impl Prefetch {
    fn new(offsets: Vec<u64>) -> Self {
        let head = offsets.len().min(PRIME_PAGES);
        Self::with_head(offsets, head)
    }

    /// A plan whose first `head` pages are its head.
    fn with_head(mut offsets: Vec<u64>, head: usize) -> Self {
        let head = head.min(offsets.len());
        offsets[..head].sort_unstable();
        Self {
            offsets,
            next: 0,
            head,
            advised: 0,
            filled: 0,
            started: Instant::now(),
            primed: None,
        }
    }

    fn is_pending(&self) -> bool {
        self.next < self.offsets.len()
    }

    fn pending(&self) -> u64 {
        (self.offsets.len() - self.next) as u64
    }

    /// The pages the plan names.
    fn planned(&self, pages: u64) -> memfile::PageMap {
        let mut planned = memfile::PageMap::new(pages);
        for offset in &self.offsets {
            if offset / memfile::PAGE < pages {
                planned.insert(offset / memfile::PAGE);
            }
        }
        planned
    }

    /// Tells the restore the head is in place, once it is.
    fn prime(&mut self) {
        if self.next < self.head {
            return;
        }
        if let Some(primed) = self.primed.take() {
            tracing::debug!(
                pages = self.filled,
                of = self.head,
                took_us = self.started.elapsed().as_micros() as u64,
                "primed guest memory"
            );
            primed.send_replace(true);
        }
    }

    /// Fills the next batch of the plan, in runs.
    fn step(&mut self, serving: &Serving) {
        let end = (self.next + PREFETCH_BATCH).min(self.offsets.len());
        let ahead = (end + PREFETCH_BATCH * READ_AHEAD_BATCHES).min(self.offsets.len());
        if self.advised < ahead {
            let mut window = self.offsets[self.advised.max(end)..ahead].to_vec();
            window.sort_unstable();
            serving.read_ahead(&window);
            self.advised = ahead;
        }
        let mut batch = self.offsets[self.next..end].to_vec();
        // The head goes in page by page: filling each of its pages' blocks
        // whole would have the guest wait on the copy of all of them. The
        // blocks are filled once it runs.
        let is_head = self.next < self.head;
        self.next = end;
        batch.sort_unstable();
        batch.dedup();
        batch.retain(|offset| !serving.served.contains(offset / memfile::PAGE));
        let filled = serving.prefetch(&batch, !is_head);
        self.filled += filled;
        serving.stats.prefetched(filled as u64);
        self.prime();
        if !self.is_pending() {
            tracing::debug!(
                pages = self.filled,
                of = self.offsets.len(),
                took_ms = self.started.elapsed().as_millis() as u64,
                "prefetched guest memory"
            );
        }
    }
}

/// Serves page faults for one restored VM.
///
/// Owned by the [`MicroVm`](crate::MicroVm) it belongs to. Dropping it stops
/// the handler, which is only safe once the VMM is gone: a live guest whose
/// faults stop being answered hangs rather than fails.
pub struct UffdBackend {
    socket_path: PathBuf,
    stop: Arc<Stop>,
    served: Arc<Served>,
    stats: Arc<FaultStats>,
    /// Where the recordings that follow the VM are written, which move
    /// with it.
    paths: Arc<Mutex<Recordings>>,
    /// Whether the head of the prefetch plan is in place.
    primed: tokio::sync::watch::Receiver<bool>,
    /// How filling the whole of memory went, once it has.
    filled: tokio::sync::watch::Receiver<Option<Filled>>,
    /// The guest's regions, once Firecracker has sent them.
    layout: Arc<std::sync::OnceLock<Vec<super::guestmem::GuestRegion>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Where a VM's recordings are written, in its working directory.
#[derive(Default, Clone)]
struct Recordings {
    early: Option<PathBuf>,
    resident: Option<PathBuf>,
}

/// Keeps the handler from filling anything ahead of a fault, from when it
/// is taken until it is dropped.
pub struct Hold {
    stop: Arc<Stop>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.stop.is_held.store(false, Ordering::Release);
        self.stop.wake();
    }
}

impl UffdBackend {
    /// Binds the socket and starts the handler.
    ///
    /// Must be called *before* `load_snapshot`, because Firecracker connects as
    /// part of handling that request and fails outright if nothing is
    /// listening.
    /// `chain` lists the memory files oldest first: a full base, then any diff
    /// snapshots layered over it. The newest layer that defines a page wins.
    pub fn start(workdir: &Path, plan: &MemoryPlan) -> io::Result<Self> {
        let chain = &plan.chain;
        let owner = plan.owner;
        if chain.is_empty() {
            return Err(io::Error::other("no memory files to serve"));
        }
        let socket_path = workdir.join(UFFD_SOCK);
        // A previous VM in the same working directory leaves its socket behind.
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        listener.set_nonblocking(true)?;

        // A jailed firecracker runs unprivileged and has to be able to connect
        // to this socket, which burrowd created as root. Ownership is handed
        // over rather than the mode widened, so nothing else on the host gains
        // a path into a sandbox's guest memory.
        if owner.is_some() {
            crate::beneath::own(&socket_path, owner, 0o600)?;
        }

        let layers: Vec<Layer> = chain
            .iter()
            .enumerate()
            .map(|(index, path)| {
                Layer::open(
                    path,
                    index,
                    (index == 0).then(|| plan.base_source.clone()).flatten(),
                    &plan.keys,
                )
            })
            .collect::<io::Result<_>>()?;
        let stop = Arc::new(Stop::new()?);
        let served = Arc::new(Served::new(layers[0].pages.len / memfile::PAGE));

        let paths = Arc::new(Mutex::new(Recordings {
            early: plan.record_early_to.clone(),
            resident: plan.record_resident_to.clone(),
        }));
        let (primed_tx, primed) = tokio::sync::watch::channel(false);
        let (filled_tx, filled) = tokio::sync::watch::channel(None);
        let stats = Arc::new(FaultStats::default());
        let threads = plan.fault_threads.clamp(1, MAX_FAULT_THREADS);
        stats.set_mode(threads as u64, plan.is_huge_page_fill_enabled);
        let layout = Arc::new(std::sync::OnceLock::new());
        let thread = {
            let layout = Arc::clone(&layout);
            let stop = Arc::clone(&stop);
            let served = Arc::clone(&served);
            let stats = Arc::clone(&stats);
            let paths = Arc::clone(&paths);
            let memory_file = chain.last().cloned().unwrap_or_default();
            let plan = plan.clone();
            std::thread::Builder::new()
                .name("burrow-uffd".into())
                .spawn(move || {
                    let served = serve(
                        &listener, layers, &served, &stop, &plan, threads, paths, primed_tx,
                        filled_tx, &stats, &layout,
                    );
                    if let Err(err) = served {
                        // A guest whose faults go unanswered stalls silently,
                        // so this is the only warning anyone will get.
                        tracing::error!(
                            memory_file = %memory_file.display(), %err,
                            "page-fault handler stopped; guest memory is no longer being served"
                        );
                    }
                })?
        };

        Ok(Self {
            socket_path,
            stop,
            served,
            stats,
            paths,
            primed,
            filled,
            layout,
            thread: Some(thread),
        })
    }

    /// The guest's memory regions, once Firecracker has sent them.
    pub fn regions(&self) -> Option<Vec<super::guestmem::GuestRegion>> {
        self.layout.get().cloned()
    }

    /// Waits for a restore filling the whole of memory to finish, and says
    /// how it went: [`Filled::Handed`] once the kernel holds every page and
    /// the handler has stopped, [`Filled::Lazy`] when the handler serves the
    /// rest, or stopped without filling.
    pub async fn filled(&self) -> Filled {
        let mut filled = self.filled.clone();
        match filled.wait_for(Option::is_some).await {
            Ok(filled) => filled.unwrap_or(Filled::Lazy),
            Err(_) => Filled::Lazy,
        }
    }

    /// Waits, at most `cap`, for the head of the prefetch plan to be in
    /// place: the pages the guest reaches for as it wakes, installed before
    /// it runs rather than taken as faults once it does.
    pub async fn primed(&self, cap: Duration) {
        let mut primed = self.primed.clone();
        let _ = tokio::time::timeout(cap, primed.wait_for(|is_primed| *is_primed)).await;
    }

    /// Stops the handler filling anything a fault has not asked for, once
    /// what it is filling now is in place, until the hold is dropped. Taken
    /// around a diff snapshot, whose pages are those served when it is
    /// written: a page filled meanwhile would be claimed by the diff and
    /// read back as zeroes.
    pub fn hold(&self) -> Hold {
        self.stop.is_held.store(true, Ordering::Release);
        self.served.quiesce();
        Hold {
            stop: Arc::clone(&self.stop),
        }
    }

    /// Removes the socket from `workdir` when the handler stops, and writes
    /// the recordings that follow the VM there, its directory having moved
    /// there.
    pub fn move_to(&mut self, workdir: &Path) {
        self.socket_path = workdir.join(UFFD_SOCK);
        let mut paths = self.paths.lock().unwrap();
        let Recordings { early, resident } = &mut *paths;
        for path in [early, resident] {
            if let Some(name) = path.as_deref().and_then(Path::file_name) {
                *path = Some(workdir.join(name));
            }
        }
    }

    /// Tells the handler the VM is restored, so it may fill blocks.
    pub fn restored(&self) {
        self.stop.restored();
    }

    /// What serving this VM's faults has cost so far.
    pub fn stats(&self) -> Arc<FaultStats> {
        Arc::clone(&self.stats)
    }

    /// The pages a diff of this VM holds, at most: every page served so far.
    pub fn served_pages(&self) -> memfile::PageMap {
        self.served.map()
    }

    /// Path Firecracker should be pointed at, relative to the working
    /// directory.
    pub fn backend_path() -> &'static str {
        UFFD_SOCK
    }
}

impl Drop for UffdBackend {
    fn drop(&mut self) {
        self.stop.signal();
        // Joining keeps the mapping alive until the threads are genuinely
        // finished with it.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Accepts Firecracker's connection, then serves faults until it exits.
#[allow(clippy::too_many_arguments)]
fn serve(
    listener: &UnixListener,
    layers: Vec<Layer>,
    served: &Served,
    stop: &Stop,
    plan: &MemoryPlan,
    threads: usize,
    paths: Arc<Mutex<Recordings>>,
    primed: tokio::sync::watch::Sender<bool>,
    filled: tokio::sync::watch::Sender<Option<Filled>>,
    stats: &FaultStats,
    layout: &std::sync::OnceLock<Vec<super::guestmem::GuestRegion>>,
) -> io::Result<()> {
    let stream = accept(listener, stop)?;
    let Some(stream) = stream else { return Ok(()) };
    // Only this VM's VMM may hand over guest memory to be served.
    let vmm_uid = plan
        .owner
        .map_or_else(crate::beneath::own_uid, |(uid, _)| uid);
    crate::beneath::expect_peer(std::os::fd::AsFd::as_fd(&stream), vmm_uid)?;
    // As soon as Firecracker connects, while the peer is the process that
    // did: its pid could be reused while the layout is waited for.
    let blocks = if plan.is_huge_page_fill_enabled {
        Some(Blocks::new(Backing::zeroes()?, Collapse::of(&stream)))
    } else {
        None
    };
    // Decided by what the chain defines, not the guest's size: copying it all
    // in first pays off only once faulting it back in costs more
    // ([`fill::FILL_FROM`]).
    let is_filled = plan.is_filled
        && layers.iter().all(|layer| layer.source.is_none())
        && fill::defined_bytes(&layers) >= fill::FILL_FROM;
    let pidfd = match is_filled {
        true => Collapse::of(&stream).pidfd,
        false => None,
    };

    let (regions, uffd) = receive_layout(&stream)?;
    if regions.is_empty() {
        return Err(io::Error::other("firecracker sent no memory regions"));
    }
    // The base is sized for the whole guest; diffs are the same size with
    // holes, so any layer being short means a mismatched snapshot.
    let memory = layers
        .iter()
        .map(|layer| layer.pages.len)
        .min()
        .unwrap_or(0);
    let total = check_regions(&regions, memory)?;
    let _ = layout.set(
        regions
            .iter()
            .map(|region| super::guestmem::GuestRegion {
                host: region.base_host_virt_addr,
                size: region.size as u64,
                offset: region.offset,
            })
            .collect(),
    );

    // Fetched from the store all at once on a thread of its own, so its
    // pages come in parallel while faults are answered, rather than one
    // blocking fetch per run of the plan.
    let (head, offsets) = match is_filled {
        true => (Vec::new(), Vec::new()),
        false => (
            plan.head
                .iter()
                .flat_map(|path| read_plan(path))
                .collect::<Vec<u64>>(),
            plan.prefetch.as_deref().map(read_plan).unwrap_or_default(),
        ),
    };
    let head_len = head.len();
    let offsets: Vec<u64> = head.into_iter().chain(offsets).collect();
    tracing::debug!(
        regions = regions.len(),
        bytes = total,
        layers = layers.len(),
        threads,
        is_huge_page_fill_enabled = plan.is_huge_page_fill_enabled,
        planned = offsets.len(),
        "serving guest memory lazily"
    );
    if let (Some(source), Some(region)) = (
        layers.first().and_then(|layer| layer.source.clone()),
        regions.first(),
    ) && !offsets.is_empty()
    {
        let (offsets, page_size) = (offsets.clone(), region.page_size as u64);
        std::thread::spawn(move || {
            if let Err(err) = source.ensure_all(&offsets, page_size) {
                tracing::warn!(%err, "could not fetch the prefetch plan's pages ahead of the guest");
            }
        });
    }
    let mut prefetch = match head_len {
        0 => Prefetch::new(offsets),
        head => Prefetch::with_head(offsets, head),
    };
    prefetch.primed = Some(primed);
    prefetch.prime();
    let mut serving = Serving::new(
        uffd.as_raw_fd(),
        &regions,
        &layers,
        served,
        stop,
        blocks.as_ref(),
        stats,
        prefetch.planned(served.pages),
    );
    serving.recorder.get_mut().unwrap().early_to = Some(Arc::clone(&paths));
    let fill = is_filled.then(|| {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        fill::Fill::new(&regions, &layers, pidfd, threads.min(MAX_FAULT_THREADS))
    });
    let handled = std::thread::scope(|scope| {
        match &fill {
            Some(fill) => {
                let (serving, filled) = (&serving, &filled);
                let spawned = std::thread::Builder::new()
                    .name("burrow-fill".into())
                    .spawn_scoped(scope, move || {
                        filled.send_replace(Some(fill.run(serving)));
                    });
                if spawned.is_err() {
                    filled.send_replace(Some(Filled::Lazy));
                }
            }
            None => {
                filled.send_replace(Some(Filled::Lazy));
            }
        }
        handle_faults(&serving, prefetch, threads)
    });
    let mut recorder = serving.recorder.into_inner().unwrap();
    if !recorder.is_early_closed {
        recorder.close_early(stats).write();
    }
    handled?;

    // A filled restore's guest faults on nothing: what it holds is its
    // working set.
    let is_handed = *filled.borrow() == Some(Filled::Handed);
    if is_handed && plan.record_to.is_some() {
        recorder.order = resident_plan(&recorder.order, &served.resident());
    }
    if let Some(path) = &plan.record_to {
        if let Err(err) = write_plan(path, &recorder.order) {
            tracing::warn!(path = %path.display(), %err, "could not write the prefetch plan");
        } else {
            tracing::info!(pages = recorder.order.len(), path = %path.display(), "recorded a prefetch plan");
        }
    }
    let resident_to = paths.lock().unwrap().resident.clone();
    if let Some(path) = resident_to.filter(|_| !is_handed) {
        let order: Vec<u64> = recorder
            .stalled
            .iter()
            .chain(&recorder.order)
            .copied()
            .collect();
        let plan = resident_plan(&order, &served.resident());
        let stalled = path.with_file_name(crate::STALLED_PLAN);
        if let Err(err) =
            write_plan(&path, &plan).and_then(|()| write_plan(&stalled, &recorder.stalled))
        {
            tracing::warn!(path = %path.display(), %err, "could not write the pages the guest held");
        }
    }
    let reading = stats.read();
    tracing::info!(
        faults = reading.served.count,
        serving_ms = reading.served.total_us / 1000,
        worst_us = reading.served.max_us(),
        disk_reads = reading.reads.count,
        lock_waits = reading.lock_waits.count,
        in_flight_max = reading.in_flight_max,
        prefetched = reading.prefetched,
        late = reading.late,
        threads,
        is_huge_page_fill_enabled = plan.is_huge_page_fill_enabled,
        "stopped serving guest memory"
    );
    Ok(())
}

/// Checks the layout a VMM sent against the snapshot's `memory` bytes, and
/// returns the guest's size. Every address and offset the handler computes
/// from a region stays inside it, so each must be page-aligned, fit the
/// memory file and overflow nothing; the regions together may not exceed
/// the memory either.
fn check_regions(regions: &[RegionMapping], memory: u64) -> io::Result<u64> {
    let refuse = |region: &RegionMapping, why: &str| {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("memory region {region:?} from the VMM {why}"),
        ))
    };
    let mut total = 0u64;
    for region in regions {
        let (size, page) = (region.size as u64, region.page_size as u64);
        if !(page == memfile::PAGE || page == BLOCK) {
            return refuse(region, "has an unknown page size");
        }
        if size == 0
            || size % page != 0
            || region.base_host_virt_addr % page != 0
            || region.offset % memfile::PAGE != 0
        {
            return refuse(region, "is not whole pages");
        }
        if region.base_host_virt_addr.checked_add(size).is_none() {
            return refuse(region, "ends past the address space");
        }
        if region
            .offset
            .checked_add(size)
            .is_none_or(|end| end > memory)
        {
            return refuse(region, &format!("reaches past the {memory}-byte memory"));
        }
        total = match total.checked_add(size) {
            Some(total) if total <= memory => total,
            _ => return refuse(region, &format!("takes the guest past {memory} bytes")),
        };
    }
    Ok(total)
}

/// Waits for Firecracker to connect, giving up rather than hanging forever.
fn accept(listener: &UnixListener, stop: &Stop) -> io::Result<Option<UnixStream>> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        if stop.is_set() {
            return Ok(None);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(Some(stream));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "firecracker never connected to the page-fault socket",
            ));
        }
        stop.wait(listener.as_raw_fd(), left.as_millis().max(1) as libc::c_int)?;
    }
}

/// Reads the region layout and the userfaultfd Firecracker passes with it.
///
/// The descriptor rides as `SCM_RIGHTS` ancillary data alongside the JSON body.
/// Firecracker occasionally completes the write without the ancillary payload
/// landing in the same read, so a body without a descriptor is retried rather
/// than treated as fatal.
fn receive_layout(stream: &UnixStream) -> io::Result<(Vec<RegionMapping>, OwnedFd)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

    let mut last_body = String::new();
    for _ in 0..5 {
        let mut buf = vec![0u8; 8192];
        let mut cmsg = nix::cmsg_space!([RawFd; 1]);
        let mut iov = [io::IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg[..]),
            // Never inherited by what burrowd runs next.
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .map_err(io::Error::from)?;

        let mut received = None;
        for cmsg in msg.cmsgs().map_err(io::Error::from)? {
            if let ControlMessageOwned::ScmRights(fds) = cmsg
                && let Some(&fd) = fds.first()
            {
                // SAFETY: the kernel just installed this descriptor in our
                // table and it is named nowhere else.
                received = Some(unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) });
            }
        }
        let bytes = msg.bytes;

        last_body = String::from_utf8_lossy(&buf[..bytes]).into_owned();
        let Some(uffd) = received else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let regions: Vec<RegionMapping> = serde_json::from_str(&last_body).map_err(|err| {
            io::Error::other(format!(
                "memory layout from firecracker: {err}: {last_body}"
            ))
        })?;
        return Ok((regions, uffd));
    }
    Err(io::Error::other(format!(
        "firecracker never sent a userfaultfd (last body: {last_body})"
    )))
}

/// The pages a VM faulted on, in the order it first did, and what answering
/// its faults cost.
struct Recorder {
    early_to: Option<Arc<Mutex<Recordings>>>,
    order: Vec<u64>,
    /// The pages of `order` whose contents had not arrived when the guest
    /// faulted on them, in the same order.
    stalled: Vec<u64>,
    seen: memfile::PageMap,
    faults: u64,
    serving: Duration,
    restored_at: Option<Instant>,
    is_early_closed: bool,
}

/// The early working set, to be written once no lock is held.
struct Early {
    path: Option<PathBuf>,
    order: Vec<u64>,
}

impl Early {
    fn write(self) {
        if let Some(path) = &self.path
            && let Err(err) = write_plan(path, &self.order)
        {
            tracing::warn!(path = %path.display(), %err, "could not write the early working set");
        }
    }
}

impl Recorder {
    fn new(pages: u64) -> Self {
        Self {
            early_to: None,
            order: Vec::new(),
            stalled: Vec::new(),
            seen: memfile::PageMap::new(pages),
            faults: 0,
            serving: Duration::ZERO,
            restored_at: None,
            is_early_closed: false,
        }
    }

    fn fault(&mut self, offset: u64, took: Duration, is_stalled: bool) {
        self.faults += 1;
        self.serving += took;
        let page = offset / memfile::PAGE;
        if page < self.seen.pages() && !self.seen.contains(page) {
            self.seen.insert(page);
            if self.order.len() < RECORD_MAX {
                self.order.push(offset);
                if is_stalled {
                    self.stalled.push(offset);
                }
            }
        }
    }

    fn restored(&mut self) {
        self.restored_at.get_or_insert_with(Instant::now);
    }

    /// When the early window closes, while it is open.
    fn early_deadline(&self) -> Option<Instant> {
        self.restored_at
            .filter(|_| !self.is_early_closed)
            .map(|at| at + crate::EARLY_WINDOW)
    }

    /// Ends the early window, returning what the guest faulted on in it.
    fn close_early(&mut self, stats: &FaultStats) -> Early {
        self.is_early_closed = true;
        tracing::debug!(
            faults = self.faults,
            pages = self.order.len(),
            serving_us = self.serving.as_micros() as u64,
            prefetched = stats.read().prefetched,
            "early working set"
        );
        let path = self
            .early_to
            .as_ref()
            .and_then(|paths| paths.lock().unwrap().early.clone());
        Early {
            order: if path.is_some() {
                self.order.clone()
            } else {
                Vec::new()
            },
            path,
        }
    }
}

/// Lowers the nice value of the calling thread, so on a busy host a fault
/// is served as soon as it arrives rather than once the scheduler gets to
/// it: a vCPU is stalled for as long. Left as it is where burrowd may not.
fn favour_this_thread() {
    // SAFETY: gettid takes nothing; setpriority takes plain integers.
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS as _, tid, -10);
    }
}

/// Everything the threads serving one VM share.
struct Serving<'a> {
    fd: RawFd,
    regions: &'a [RegionMapping],
    layers: &'a [Layer],
    served: &'a Served,
    stop: &'a Stop,
    blocks: Option<&'a Blocks>,
    stats: &'a FaultStats,
    /// The pages the plan names, so a fault on one is counted as late.
    planned: memfile::PageMap,
    waiting: Mutex<Waiting>,
    recorder: Mutex<Recorder>,
    /// Held by the thread waiting for the next message.
    reader: Mutex<()>,
    /// Set once a thread finds Firecracker gone or fails, so the rest stop.
    is_done: AtomicBool,
    /// Set by the first thread to see the VM restored.
    is_released: AtomicBool,
    /// Set while a fill hands the memory to the kernel: a fault taken then
    /// is retried there, and one that fails to fill is no error.
    is_handing: AtomicBool,
}

impl<'a> Serving<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        fd: RawFd,
        regions: &'a [RegionMapping],
        layers: &'a [Layer],
        served: &'a Served,
        stop: &'a Stop,
        blocks: Option<&'a Blocks>,
        stats: &'a FaultStats,
        planned: memfile::PageMap,
    ) -> Self {
        Self {
            fd,
            regions,
            layers,
            served,
            stop,
            blocks,
            stats,
            planned,
            waiting: Mutex::default(),
            recorder: Mutex::new(Recorder::new(served.pages)),
            reader: Mutex::new(()),
            is_done: AtomicBool::new(false),
            is_released: AtomicBool::new(false),
            is_handing: AtomicBool::new(false),
        }
    }

    fn is_over(&self) -> bool {
        self.stop.is_set() || self.is_done.load(Ordering::Acquire)
    }

    fn zeroes(&self) -> Option<&Backing> {
        self.blocks.map(|blocks| &blocks.zeroes)
    }

    fn region_of(&self, address: u64) -> Option<&'a RegionMapping> {
        self.regions
            .iter()
            .find(|region| region.is_in_region(address))
    }

    /// Ends serving for every thread: one has found Firecracker gone, or
    /// failed.
    fn finish(&self) {
        self.is_done.store(true, Ordering::Release);
        self.stop.wake();
    }

    /// Serves faults until the VM stops, one of several threads doing so.
    fn serve_faults(&self) -> io::Result<()> {
        favour_this_thread();
        let served = self.take_faults();
        self.finish();
        served
    }

    fn take_faults(&self) -> io::Result<()> {
        let mut buf = [0u8; UFFD_MSG_SIZE];
        loop {
            if self.is_over() {
                return Ok(());
            }
            if self.stop.is_restored() && !self.is_released.swap(true, Ordering::AcqRel) {
                self.recorder.lock().unwrap().restored();
                self.release_waiting();
            }
            let early = {
                let mut recorder = self.recorder.lock().unwrap();
                match recorder.early_deadline() {
                    Some(at) if Instant::now() >= at => Some(recorder.close_early(self.stats)),
                    _ => None,
                }
            };
            if let Some(early) = early {
                early.write();
            }
            let event = {
                let _reader = self.reader.lock().unwrap();
                if self.is_over() {
                    return Ok(());
                }
                // Firecracker makes the descriptor non-blocking, so a bare
                // read spun a host core for as long as the guest ran.
                let timeout = match self.recorder.lock().unwrap().early_deadline() {
                    Some(at) => {
                        let left = at.saturating_duration_since(Instant::now()).as_millis();
                        left.clamp(1, libc::c_int::MAX as u128) as libc::c_int
                    }
                    None => -1,
                };
                if !self.stop.wait(self.fd, timeout)? {
                    continue;
                }
                // SAFETY: `fd` is the userfaultfd and `buf` is exactly one message.
                let read = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), UFFD_MSG_SIZE) };
                if read == 0 {
                    // Firecracker exited; nothing left to serve.
                    return Ok(());
                }
                if read < 0 {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => continue,
                        // The VMM died and took the descriptor with it.
                        _ if err.raw_os_error() == Some(libc::EBADF) => return Ok(()),
                        _ => return Err(err),
                    }
                }
                parse_event(&buf)
            };
            let served = match event {
                Event::PageFault { address } => {
                    self.stats.began();
                    let served = self.fault(address);
                    self.stats.ended();
                    served
                }
                Event::Remove { start, end } => self.remove(start, end),
                Event::Other => Ok(()),
            };
            if !self.is_handing.load(Ordering::Acquire) {
                served?;
            }
        }
    }

    /// Answers a fault with its page, from the newest layer that defines it,
    /// else zeroes, and leaves its block to the filler.
    fn fault(&self, address: u64) -> io::Result<()> {
        let Some(region) = self.region_of(address) else {
            // Serving the wrong address would corrupt the guest, so leave it
            // stalled and say why.
            return Err(io::Error::other(format!(
                "fault at {address:#x} is outside every known region"
            )));
        };
        let size = region.page_size as u64;
        let page = address & !(size - 1);
        let began = Instant::now();
        let offset = region.offset_of(page);
        let layer = memfile::resolve(self.layers, offset);
        let mut is_stalled = false;
        if layer.is_some_and(|index| self.layers[index].source.is_some()) {
            ensure(region, page, size, layer, self.layers, false)?;
            let took = began.elapsed();
            if took >= FETCH_WAIT {
                self.stats.fetches.record(took);
                is_stalled = true;
            }
        }
        let reading = Instant::now();
        let prepared = prepare(region, page, size, layer, self.layers, self.zeroes())?;
        let read = reading.elapsed();
        if read >= SLOW_STEP {
            self.stats.reads.record(read);
        }
        let locking = Instant::now();
        let locked = self.served.lock(offset, offset + size);
        let waited = locking.elapsed();
        if waited >= SLOW_STEP {
            self.stats.lock_waits.record(waited);
        }
        self.served.insert_bytes(offset, offset + size);
        let copied = prepared.copy(self.fd, size, page, size);
        if let Err((done, err)) = copied {
            // Nothing past `done` was filled, so a diff will not hold it.
            self.served.remove_bytes(offset + done, offset + size);
            return Err(err);
        }
        drop(locked);
        if self.blocks.is_some() && size == memfile::PAGE {
            self.defer(region, page);
        }
        if self.planned.contains(offset / memfile::PAGE) {
            self.stats.late();
        }
        // Recorded by file offset, because the address a region lands at is
        // a property of this restore, not of the snapshot.
        let took = began.elapsed();
        self.recorder
            .lock()
            .unwrap()
            .fault(offset, took, is_stalled);
        self.stats.fault(size, took);
        Ok(())
    }

    /// Records a range the guest gave back as served and released, and maps
    /// it to zeroes, a block at a time under that block's lock.
    fn remove(&self, start: u64, end: u64) -> io::Result<()> {
        let mut at = start;
        while at < end {
            let Some(region) = self.region_of(at) else {
                return zero_range(self.fd, at, end);
            };
            let piece = (at + BLOCK - region.offset_of(at) % BLOCK)
                .min(end)
                .min(region.end());
            let (offset, offset_end) = (region.offset_of(at), region.offset_of(piece));
            let _locked = self.served.lock(offset, offset_end);
            self.served.release_bytes(offset, offset_end);
            zero_range(self.fd, at, piece)?;
            at = piece;
        }
        Ok(())
    }

    /// Leaves the block around `page` for the filler, unless it has been
    /// already: at once once the VM is restored, else when it is.
    fn defer(&self, region: &RegionMapping, page: u64) {
        let (start, _) = region.block_of(page);
        let mut waiting = self.waiting.lock().unwrap();
        if !waiting.seen.insert(start) {
            return;
        }
        if !self.stop.is_restored() {
            waiting.blocks.push(start);
        } else if waiting
            .behind
            .as_ref()
            .is_some_and(|behind| behind.send(start).is_ok())
        {
            self.stats.queued();
        }
    }

    /// Hands the filler the blocks held back while the VM was restored.
    fn release_waiting(&self) {
        let mut waiting = self.waiting.lock().unwrap();
        let blocks = std::mem::take(&mut waiting.blocks);
        if let Some(behind) = &waiting.behind {
            for start in blocks {
                if behind.send(start).is_ok() {
                    self.stats.queued();
                }
            }
        }
    }

    /// Fills the pages of `[start, end)` not served yet, a piece of one
    /// block of the memory file: the pages are read before the block's lock
    /// is taken, and those still missing once it is held are copied in.
    /// `None` when a snapshot's hold keeps it from filling anything.
    ///
    /// A page that cannot be filled, its memory failing to be charged, ends
    /// the filling with an error, with what was filled before it kept.
    fn fill_missing(
        &self,
        region: &RegionMapping,
        start: u64,
        end: u64,
    ) -> io::Result<Option<u64>> {
        let size = region.page_size as u64;
        let is_missing = |at: u64| !self.served.contains(region.offset_of(at) / memfile::PAGE);
        let mut prepared = Vec::new();
        let mut at = start;
        while at < end {
            if !is_missing(at) {
                at += size;
                continue;
            }
            let layer = memfile::resolve(self.layers, region.offset_of(at));
            let mut run_end = at + size;
            while run_end < end
                && is_missing(run_end)
                && memfile::resolve(self.layers, region.offset_of(run_end)) == layer
            {
                run_end += size;
            }
            prepared.push(prepare(
                region,
                at,
                run_end - at,
                layer,
                self.layers,
                self.zeroes(),
            )?);
            at = run_end;
        }
        if prepared.is_empty() {
            return Ok(Some(0));
        }
        let _locked = self
            .served
            .lock(region.offset_of(start), region.offset_of(end));
        if self.stop.is_held() {
            return Ok(None);
        }
        let mut filled = 0;
        for run in &prepared {
            // A page served since the run was read is left as it is.
            let mut at = run.start;
            while at < run.start + run.len {
                if !is_missing(at) {
                    at += size;
                    continue;
                }
                let mut run_end = at + size;
                while run_end < run.start + run.len && is_missing(run_end) {
                    run_end += size;
                }
                let (offset, offset_end) = (region.offset_of(at), region.offset_of(run_end));
                self.served.insert_bytes(offset, offset_end);
                if let Err((done, err)) = run.copy(self.fd, size, at, run_end - at) {
                    self.served.remove_bytes(offset + done, offset_end);
                    return Err(err);
                }
                filled += (run_end - at) / size;
                at = run_end;
            }
        }
        Ok(Some(filled))
    }

    /// Fills the blocks queued behind faults until the VM stops.
    fn fill_behind(&self, blocks: &Blocks, queued: &mpsc::Receiver<u64>) {
        while let Ok(start) = queued.recv() {
            self.stats.dequeued();
            if self.is_over() {
                return;
            }
            if let Some(region) = self.region_of(start) {
                self.fill_block(blocks, region, start);
            }
        }
    }

    /// Fills every page of the block at `at` not served yet, a piece at a
    /// time, and collapses it.
    ///
    /// A page that cannot be filled, its contents failing to arrive or its
    /// memory to be charged, ends the filling and leaves the block on small
    /// pages, with the rest to fault in on their own. Returns how many
    /// pages it filled.
    fn fill_block(&self, blocks: &Blocks, region: &RegionMapping, at: u64) -> u64 {
        let (start, end) = region.block_of(at);
        let (filled, is_whole) = self.fill_pieces(region, start, end);
        if is_whole && end - start == BLOCK {
            blocks.collapse.lock().unwrap().run(start, end);
        }
        filled
    }

    /// Fills every page of `[start, end)`, inside one block, not served
    /// yet, a piece at a time. Returns how many pages it filled, and whether
    /// all of it is filled.
    fn fill_pieces(&self, region: &RegionMapping, start: u64, end: u64) -> (u64, bool) {
        let offset = region.offset_of(start);
        if let Some(source) = self.layers.first().and_then(|layer| layer.source.as_ref())
            && source.ensure_ahead(offset, end - start).is_err()
        {
            return (0, false);
        }
        let mut filled = 0;
        let mut piece = start;
        while piece < end {
            if self.is_over() {
                return (filled, false);
            }
            let piece_end = region.piece_end(piece, end);
            match self.fill_missing(region, piece, piece_end) {
                Ok(Some(pieces)) => {
                    filled += pieces;
                    piece = piece_end;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                Err(_) => return (filled, false),
            }
        }
        (filled, true)
    }

    /// Fills the plan's pages until it is done or the VM stops, waiting out
    /// a snapshot's hold, and records how long after the guest resumed its
    /// memory settled: the plan in place, and the guest's faults its own.
    fn prefetch_behind(&self, mut prefetch: Prefetch) {
        while prefetch.is_pending() && !self.is_over() {
            if self.stop.is_held() {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            prefetch.step(self);
            self.stats.set_prefetch_pending(prefetch.pending());
        }
        if self.is_over() {
            return;
        }
        let restored_at = self.recorder.lock().unwrap().restored_at;
        let settled = restored_at.map_or(Duration::ZERO, |at| at.elapsed());
        self.stats.settled(settled);
        let reading = self.stats.read();
        tracing::info!(
            settled_ms = settled.as_millis() as u64,
            pages = prefetch.filled,
            faults = reading.served.count,
            late = reading.late,
            "guest memory settled"
        );
    }

    /// Holds the plan back while faults are being served, at most
    /// [`YIELD_MAX`]: a stalled vCPU goes first.
    fn yield_to_faults(&self) {
        let until = Instant::now() + YIELD_MAX;
        while self.stats.is_faulting() && Instant::now() < until && !self.is_over() {
            std::thread::sleep(Duration::from_micros(20));
        }
    }

    /// Populates the blocks the pages `offsets` names fall in, whole, in the
    /// order it first names them, and collapses each into a huge page. A
    /// plan's pages filled one by one would break up the blocks faults fill
    /// whole, and leave the guest on small pages.
    fn prefetch_blocks(&self, blocks: &Blocks, offsets: &[u64]) -> usize {
        let mut filled = 0;
        let mut last = None;
        for &offset in offsets {
            let Some(region) = self
                .regions
                .iter()
                .find(|r| offset >= r.offset && offset < r.offset + r.size as u64)
            else {
                continue;
            };
            let address = region.base_host_virt_addr + (offset - region.offset);
            let (start, end) = region.block_of(address);
            if last == Some(start) {
                continue;
            }
            last = Some(start);
            if self.stop.is_held() || self.is_over() {
                return filled;
            }
            self.yield_to_faults();
            // Collapsed only once the VM is restored: until then its few
            // faults are Firecracker and KVM putting it back together, one
            // after another, and the filler collapses it after.
            filled += match self.stop.is_restored() {
                true => self.fill_block(blocks, region, start),
                false => {
                    let (pages, is_whole) = self.fill_pieces(region, start, end);
                    if is_whole {
                        self.defer(region, start);
                    }
                    pages
                }
            } as usize;
        }
        filled
    }

    /// Has the disk read the pages `offsets` names, sorted, without waiting
    /// for it.
    fn read_ahead(&self, offsets: &[u64]) {
        let mut at = 0;
        while at < offsets.len() {
            let layer = memfile::resolve(self.layers, offsets[at]);
            let mut end = at + 1;
            while end < offsets.len()
                && offsets[end] == offsets[end - 1] + memfile::PAGE
                && memfile::resolve(self.layers, offsets[end]) == layer
            {
                end += 1;
            }
            if let Some(Layer {
                backing: Some(backing),
                pages,
                ..
            }) = layer.map(|index| &self.layers[index])
                && offsets[end - 1] < pages.len
            {
                read_ahead(
                    backing.addr as u64 + offsets[at],
                    (end - at) as u64 * memfile::PAGE,
                );
            }
            at = end;
        }
    }

    /// Populates the pages `offsets` names, sorted, skipping any not there
    /// to fill, and leaves their blocks for the filler when huge pages are
    /// on. Stops at a snapshot's hold, returning how many it filled.
    fn prefetch(&self, offsets: &[u64], is_by_block: bool) -> usize {
        if let Some(blocks) = self.blocks.filter(|_| is_by_block)
            && self
                .regions
                .iter()
                .all(|r| r.page_size as u64 == memfile::PAGE)
        {
            return self.prefetch_blocks(blocks, offsets);
        }
        let mut filled = 0;
        let mut at = 0;
        while at < offsets.len() {
            let offset = offsets[at];
            // The plan stores file offsets; the address to populate depends
            // on which region covers that offset in *this* restore.
            let Some(region) = self
                .regions
                .iter()
                .find(|r| offset >= r.offset && offset < r.offset + r.size as u64)
            else {
                at += 1;
                continue;
            };
            // Adjacent pages from the same layer go in one run. The plan is
            // sorted, and a guest's pages come in runs, so this is a fraction
            // of the copies one per page would be.
            let page_size = region.page_size as u64;
            let layer = memfile::resolve(self.layers, offset);
            let mut end = at + 1;
            while end < offsets.len()
                && offsets[end] == offsets[end - 1] + page_size
                && offsets[end] < region.offset + region.size as u64
                && memfile::resolve(self.layers, offsets[end]) == layer
            {
                end += 1;
            }
            let start = region.base_host_virt_addr + (offset - region.offset);
            let len = (end - at) as u64 * page_size;
            at = end;
            self.yield_to_faults();
            // A missing page is simply skipped, and with it the rest of its run.
            if ensure(region, start, len, layer, self.layers, true).is_err() {
                continue;
            }
            let mut piece = start;
            while piece < start + len {
                let piece_end = region.piece_end(piece, start + len);
                match self.fill_missing(region, piece, piece_end) {
                    Ok(Some(pieces)) => filled += pieces as usize,
                    Ok(None) => return filled,
                    Err(_) => break,
                }
                piece = piece_end;
            }
            if self.blocks.is_some() && page_size == memfile::PAGE {
                let mut page = start & !(BLOCK - 1);
                while page < start + len {
                    self.defer(region, page.max(start));
                    page += BLOCK;
                }
            }
        }
        filled
    }
}

/// Serves faults on `threads` threads, the plan's pages on another and the
/// blocks faults land in on another when huge pages are on. Returns when
/// Firecracker closes the descriptor or the handler is stopped.
fn handle_faults(serving: &Serving, prefetch: Prefetch, threads: usize) -> io::Result<()> {
    std::thread::scope(|scope| {
        if let Some(blocks) = serving.blocks {
            let (behind, queued) = mpsc::channel();
            serving.waiting.lock().unwrap().behind = Some(behind);
            std::thread::Builder::new()
                .name("burrow-uffd-fill".into())
                .spawn_scoped(scope, move || serving.fill_behind(blocks, &queued))?;
        }
        if prefetch.is_pending() {
            std::thread::Builder::new()
                .name("burrow-uffd-plan".into())
                .spawn_scoped(scope, move || serving.prefetch_behind(prefetch))?;
        }
        let workers = (1..threads)
            .map(|index| {
                std::thread::Builder::new()
                    .name(format!("burrow-uffd-{index}"))
                    .spawn_scoped(scope, || serving.serve_faults())
            })
            .collect::<Vec<_>>();
        let mut served = serving.serve_faults();
        for worker in workers {
            let worker = match worker {
                Ok(worker) => worker.join().expect("a fault thread panicked"),
                Err(err) => Err(err),
            };
            served = served.and(worker);
        }
        // Closes the filler's queue, so it stops.
        serving.waiting.lock().unwrap().behind = None;
        served
    })
}

/// The buffer a sealed layer's pages are opened into, one per handler
/// thread and kept between faults: a fresh one would fault in a block's worth
/// of pages of this process on every fill.
struct Opened(Vec<u8>);

thread_local! {
    static OPENED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Opened {
    fn take() -> Self {
        Self(OPENED.with(|cell| std::mem::take(&mut *cell.borrow_mut())))
    }

    fn get(&mut self, len: usize) -> &mut [u8] {
        if self.0.len() < len {
            self.0.resize(len, 0);
        }
        &mut self.0[..len]
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.0);
        OPENED.with(|cell| *cell.borrow_mut() = buf);
    }
}

/// Has the pages a fill is to populate arrive, when their layer is still
/// arriving: for a stalled vCPU, or `is_ahead` of the guest. Before they are
/// recorded: one that never arrives is never filled, and a diff could not
/// hold it.
fn ensure(
    region: &RegionMapping,
    start: u64,
    len: u64,
    layer: Option<usize>,
    layers: &[Layer],
    is_ahead: bool,
) -> io::Result<()> {
    match layer.and_then(|index| layers[index].source.as_ref()) {
        Some(source) if is_ahead => source.ensure_ahead(region.offset_of(start), len),
        Some(source) => source.ensure(region.offset_of(start), len),
        None => Ok(()),
    }
}

/// Where a run's contents are copied from.
enum Contents {
    /// The run's first byte, in this process: a layer's mapping, read in
    /// from disk, or a buffer its pages were opened into.
    At(u64),
    /// A block of zeroes, copied over and over: pages no layer defines, to
    /// become part of a huge page.
    Zeroes(u64),
    /// Pages no layer defines, mapped from the zero page.
    ZeroPage,
}

/// A run of pages made ready to copy into the guest, before the lock it is
/// copied under is taken.
struct Prepared {
    /// Where the run starts in Firecracker's address space.
    start: u64,
    len: u64,
    contents: Contents,
    /// A sealed layer's opened pages, while they are copied from.
    _opened: Option<Opened>,
}

/// Makes `len` bytes of `region` from `start` ready to copy from the layer
/// at index `layer`, or from zeroes when no layer defines them: from
/// `zeroes` when given, else the zero page.
fn prepare(
    region: &RegionMapping,
    start: u64,
    len: u64,
    layer: Option<usize>,
    layers: &[Layer],
    zeroes: Option<&Backing>,
) -> io::Result<Prepared> {
    let offset = region.offset_of(start);
    let prepared = |contents, opened| Prepared {
        start,
        len,
        contents,
        _opened: opened,
    };
    match layer.map(|index| &layers[index]) {
        Some(Layer {
            sealed: Some(sealed),
            ..
        }) => {
            let mut opened = Opened::take();
            let buf = opened.get(len as usize);
            sealed.read_at(buf, offset)?;
            let at = buf.as_ptr() as u64;
            Ok(prepared(Contents::At(at), Some(opened)))
        }
        Some(Layer {
            backing: Some(backing),
            ..
        }) => {
            let at = backing.addr as u64 + offset;
            populate(at, len)?;
            Ok(prepared(Contents::At(at), None))
        }
        Some(_) => Err(io::Error::other("a memory layer with nothing to read")),
        None => Ok(match zeroes {
            Some(zeroes) => prepared(Contents::Zeroes(zeroes.addr as u64), None),
            None => prepared(Contents::ZeroPage, None),
        }),
    }
}

impl Prepared {
    /// Copies `[at, at + len)` of the run into the guest, waking any vCPU
    /// stalled on it, and on a page already there too. Fails with how many
    /// bytes it filled first, all of them from `at`.
    fn copy(&self, fd: RawFd, page_size: u64, at: u64, len: u64) -> Result<(), (u64, io::Error)> {
        let (src, stride) = match self.contents {
            Contents::ZeroPage => return zero_range(fd, at, at + len).map_err(|err| (0, err)),
            Contents::At(src) => (src + (at - self.start), u64::MAX),
            Contents::Zeroes(src) => (src, BLOCK),
        };
        let mut done = 0;
        while done < len {
            let mut arg = UffdioCopy {
                dst: at + done,
                src: if stride == u64::MAX { src + done } else { src },
                len: (len - done).min(stride),
                mode: 0,
                copy: 0,
            };
            // SAFETY: `fd` is the userfaultfd and `arg` matches `struct uffdio_copy`.
            if unsafe { libc::ioctl(fd, UFFDIO_COPY as _, &mut arg) } == 0 {
                done += arg.len;
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                // Filled first by another thread, which a vCPU stalled on it
                // may have faulted on too late to be woken by.
                Some(libc::EEXIST) => {
                    let page = at + done;
                    done += page_size;
                    wake(fd, page, page + page_size).map_err(|err| (done, err))?;
                }
                // A copy cut short, by a page filled since or by the address
                // space changing under it, which filled what `copy` says and
                // nothing after. A vCPU stalled on the rest stays stalled
                // until it is filled, so the copy goes on from there.
                Some(libc::EAGAIN) => done += arg.copy.max(0) as u64,
                _ => return Err((done, err)),
            }
        }
        Ok(())
    }
}

/// Lets every vCPU stalled in `[start, end)` carry on.
fn wake(fd: RawFd, start: u64, end: u64) -> io::Result<()> {
    let mut arg = UffdioRange {
        start,
        len: end - start,
    };
    // SAFETY: `fd` is the userfaultfd and `arg` matches `struct uffdio_range`.
    if unsafe { libc::ioctl(fd, UFFDIO_WAKE as _, &mut arg) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Answers a ballooned-away range with zeroes.
fn zero_range(fd: RawFd, start: u64, end: u64) -> io::Result<()> {
    let mut arg = UffdioZeropage {
        range: UffdioRange {
            start,
            len: end - start,
        },
        mode: 0,
        zeropage: 0,
    };
    loop {
        // SAFETY: `fd` is the userfaultfd and `arg` matches `struct uffdio_zeropage`.
        if unsafe { libc::ioctl(fd, UFFDIO_ZEROPAGE as _, &mut arg) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => return Ok(()),
            // As for a copy: nothing was filled, so it is tried again.
            Some(libc::EAGAIN) => {
                arg.zeropage = 0;
                continue;
            }
            _ => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_wakes_an_idle_fault_handler_at_once() {
        let (read, _write) = nix::unistd::pipe().unwrap();
        let stop = Arc::new(Stop::new().unwrap());
        let handler = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let served = Served::new(0);
                let stats = FaultStats::default();
                let serving = Serving::new(
                    read.as_raw_fd(),
                    &[],
                    &[],
                    &served,
                    &stop,
                    None,
                    &stats,
                    memfile::PageMap::new(0),
                );
                handle_faults(&serving, Prefetch::new(Vec::new()), 4)
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        stop.signal();
        handler.join().unwrap().unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn dropping_a_backend_firecracker_never_reached_returns_promptly() {
        let dir = std::env::temp_dir().join(format!("burrow-uffd-stop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mem = dir.join("snapshot.mem");
        std::fs::write(&mem, vec![0u8; 2 * memfile::PAGE as usize]).unwrap();
        let backend = UffdBackend::start(
            &dir,
            &MemoryPlan {
                chain: vec![mem],
                ..Default::default()
            },
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        drop(backend);
        assert!(
            started.elapsed() < Duration::from_millis(20),
            "took {:?}",
            started.elapsed()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ioctl_numbers_match_the_kernel_abi() {
        // Values from linux/userfaultfd.h on both x86_64 and aarch64; a
        // mismatch here means every fault fails with ENOTTY.
        assert_eq!(UFFDIO_WAKE, 0x8010aa02);
        assert_eq!(UFFDIO_COPY, 0xc028aa03);
        assert_eq!(UFFDIO_ZEROPAGE, 0xc020aa04);
    }

    #[test]
    fn struct_layouts_match_the_kernel_abi() {
        assert_eq!(std::mem::size_of::<UffdioCopy>(), 40);
        assert_eq!(std::mem::size_of::<UffdioZeropage>(), 32);
        assert_eq!(std::mem::size_of::<UffdioRange>(), 16);
    }

    #[test]
    fn a_pagefault_message_yields_its_address() {
        let mut buf = [0u8; UFFD_MSG_SIZE];
        buf[0] = UFFD_EVENT_PAGEFAULT;
        // arg.pagefault = { flags, address, ptid }
        buf[16..24].copy_from_slice(&0xdead_0000u64.to_ne_bytes());
        match parse_event(&buf) {
            Event::PageFault { address } => assert_eq!(address, 0xdead_0000),
            _ => panic!("expected a page fault"),
        }
    }

    #[test]
    fn a_remove_message_yields_its_range() {
        let mut buf = [0u8; UFFD_MSG_SIZE];
        buf[0] = UFFD_EVENT_REMOVE;
        buf[8..16].copy_from_slice(&0x1000u64.to_ne_bytes());
        buf[16..24].copy_from_slice(&0x3000u64.to_ne_bytes());
        match parse_event(&buf) {
            Event::Remove { start, end } => {
                assert_eq!((start, end), (0x1000, 0x3000));
            }
            _ => panic!("expected a remove"),
        }
    }

    /// A VMM's layout is what the handler reads the memory file and writes
    /// the guest at, so one reaching past the snapshot is refused.
    #[test]
    fn a_region_past_the_snapshot_memory_is_refused() {
        let region = |base: u64, size: usize, offset: u64, page_size: usize| RegionMapping {
            base_host_virt_addr: base,
            size,
            offset,
            page_size,
        };
        let memory = 1 << 20;
        let half = 1 << 19;
        assert_eq!(
            check_regions(
                &[
                    region(0x10000, half, 0, 4096),
                    region(0x200000, half, half as u64, 4096)
                ],
                memory
            )
            .unwrap(),
            memory
        );
        for bad in [
            vec![region(0x10000, half, 3 * half as u64, 4096)],
            vec![region(0x10000, 2 * memory as usize, 0, 4096)],
            vec![region(0x10000, 4096, u64::MAX - 4095, 4096)],
            vec![region(u64::MAX - 4095, 8192, 0, 4096)],
            vec![
                region(0x10000, half, 0, 4096),
                region(0x200000, half, 0, 4096),
                region(0x400000, 4096, 0, 4096),
            ],
            vec![region(0x10000, 0, 0, 4096)],
            vec![region(0x10000, 100, 0, 4096)],
            vec![region(0x10000, 4096, 0, 3)],
        ] {
            let err = check_regions(&bad, memory).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{bad:?}");
        }
    }

    #[test]
    fn a_fault_is_matched_to_the_region_holding_it() {
        let regions = [
            RegionMapping {
                base_host_virt_addr: 0x1000,
                size: 0x1000,
                offset: 0,
                page_size: 0x1000,
            },
            RegionMapping {
                base_host_virt_addr: 0x100000,
                size: 0x2000,
                offset: 0x1000,
                page_size: 0x1000,
            },
        ];
        assert!(regions[0].is_in_region(0x1fff));
        assert!(!regions[0].is_in_region(0x2000));
        assert!(regions[1].is_in_region(0x101000));
        // The gap between regions belongs to neither.
        assert!(!regions.iter().any(|r| r.is_in_region(0x50000)));
    }

    #[test]
    fn a_fault_is_served_its_block_cut_to_the_region() {
        let region = RegionMapping {
            base_host_virt_addr: 0x7f00_0010_0000,
            size: 0x40_0000,
            offset: 0x1000_0000,
            page_size: 0x1000,
        };
        assert_eq!(
            region.block_of(0x7f00_0010_3000),
            (0x7f00_0010_0000, 0x7f00_0020_0000)
        );
        assert_eq!(
            region.block_of(0x7f00_0020_5000),
            (0x7f00_0020_0000, 0x7f00_0040_0000)
        );
        assert_eq!(
            region.block_of(0x7f00_004f_f000),
            (0x7f00_0040_0000, 0x7f00_0050_0000)
        );
        assert_eq!(region.offset_of(0x7f00_0020_0000), 0x1010_0000);
    }

    pub(super) const PAGES: u64 = 4 * BLOCK / memfile::PAGE;

    /// Four blocks of anonymous memory registered with a userfaultfd, as
    /// Firecracker hands a guest's over, and a memory file whose every page
    /// holds its index plus one.
    pub(super) struct Guest {
        uffd: OwnedFd,
        pub(super) regions: [RegionMapping; 1],
        mapped: u64,
        dir: PathBuf,
    }

    impl Guest {
        pub(super) fn new(name: &str) -> Self {
            const UFFDIO_API: u32 = iowr(0x3f, 24);
            const UFFDIO_REGISTER: u32 = iowr(0x00, 32);
            let len = (PAGES * memfile::PAGE) as usize;
            let dir =
                std::env::temp_dir().join(format!("burrow-uffd-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let mut contents = vec![0u8; len];
            for (index, page) in contents.chunks_mut(memfile::PAGE as usize).enumerate() {
                page[..8].copy_from_slice(&(index as u64 + 1).to_ne_bytes());
            }
            std::fs::write(dir.join("snapshot.mem"), contents).unwrap();

            // SAFETY: an anonymous mapping takes no descriptor.
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len + BLOCK as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(mapped, libc::MAP_FAILED);
            let base = (mapped as u64 + BLOCK - 1) & !(BLOCK - 1);
            // SAFETY: userfaultfd takes flags; user mode only needs no privilege.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_userfaultfd,
                    libc::O_CLOEXEC | libc::O_NONBLOCK | 1,
                )
            };
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            // SAFETY: the descriptor was just created and is named nowhere else.
            let uffd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
            let mut api = [0xaa_u64, 0, 0];
            let mut register = [base, len as u64, 1, 0];
            // SAFETY: both arguments match their kernel structs.
            unsafe {
                assert_eq!(libc::ioctl(fd as RawFd, UFFDIO_API as _, &mut api), 0);
                assert_eq!(
                    libc::ioctl(fd as RawFd, UFFDIO_REGISTER as _, &mut register),
                    0
                );
            }
            Self {
                uffd,
                regions: [RegionMapping {
                    base_host_virt_addr: base,
                    size: len,
                    offset: 0,
                    page_size: memfile::PAGE as usize,
                }],
                mapped: mapped as u64,
                dir,
            }
        }

        /// The memory file as a base layer defining `defined`.
        pub(super) fn layer(
            &self,
            defined: Vec<(u64, u64)>,
            source: Option<Arc<dyn super::super::PageSource>>,
        ) -> Layer {
            let mem = self.dir.join("snapshot.mem");
            Layer {
                backing: Some(Backing::map(&std::fs::File::open(&mem).unwrap()).unwrap()),
                sealed: None,
                pages: memfile::Layer::full(PAGES * memfile::PAGE, defined),
                source,
            }
        }

        fn prefetch(
            &self,
            layers: &[Layer],
            blocks: Option<&Blocks>,
            served: &Served,
            stop: &Stop,
            pages: impl Iterator<Item = u64>,
        ) -> usize {
            let plan: Vec<u64> = pages.map(|page| page * memfile::PAGE).collect();
            let stats = FaultStats::default();
            self.serving(layers, blocks, served, stop, &stats)
                .prefetch(&plan, true)
        }

        pub(super) fn serving<'a>(
            &'a self,
            layers: &'a [Layer],
            blocks: Option<&'a Blocks>,
            served: &'a Served,
            stop: &'a Stop,
            stats: &'a FaultStats,
        ) -> Serving<'a> {
            Serving::new(
                self.uffd.as_raw_fd(),
                &self.regions,
                layers,
                served,
                stop,
                blocks,
                stats,
                memfile::PageMap::new(PAGES),
            )
        }

        /// Serves faults from `layers` to a restored VM while `guest` runs,
        /// then stops.
        fn serve(
            &self,
            layers: Vec<Layer>,
            blocks: Option<&Blocks>,
            served: &Served,
            guest: impl FnOnce(),
        ) -> memfile::PageMap {
            self.serve_restoring(layers, blocks, served, |stop| {
                stop.restored();
                guest();
            })
        }

        /// As [`Self::serve`], with `guest` saying when the VM is restored.
        fn serve_restoring(
            &self,
            layers: Vec<Layer>,
            blocks: Option<&Blocks>,
            served: &Served,
            guest: impl FnOnce(&Stop),
        ) -> memfile::PageMap {
            let stop = Stop::new().unwrap();
            std::thread::scope(|scope| {
                let handler = scope.spawn({
                    let stop = &stop;
                    move || {
                        let stats = FaultStats::default();
                        let serving = self.serving(&layers, blocks, served, stop, &stats);
                        handle_faults(&serving, Prefetch::new(Vec::new()), 4)
                            .map(|()| serving.recorder.into_inner().unwrap().seen)
                    }
                });
                guest(&stop);
                stop.signal();
                handler.join().unwrap().unwrap()
            })
        }

        pub(super) fn read(&self, page: u64) -> u64 {
            let at = self.regions[0].base_host_virt_addr + page * memfile::PAGE;
            // SAFETY: the page is inside the registered mapping.
            unsafe { std::ptr::read_volatile(at as *const u64) }
        }

        pub(super) fn write(&self, page: u64, value: u64) {
            let at = self.regions[0].base_host_virt_addr + page * memfile::PAGE;
            // SAFETY: as for a read.
            unsafe { std::ptr::write_volatile(at as *mut u64, value) }
        }
    }

    impl Drop for Guest {
        fn drop(&mut self) {
            let len = self.regions[0].size + BLOCK as usize;
            // SAFETY: the mapping was made in `new` and nothing refers to it now.
            unsafe { libc::munmap(self.mapped as *mut libc::c_void, len) };
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    pub(super) fn blocks() -> Blocks {
        Blocks::new(
            Backing::zeroes().unwrap(),
            Collapse {
                // SAFETY: pidfd_open takes a pid and flags.
                pidfd: match unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) } {
                    // SAFETY: the descriptor was just created and is named
                    // nowhere else.
                    fd if fd >= 0 => Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }),
                    _ => None,
                },
                has_collapsed: false,
                paused_until: None,
            },
        )
    }

    /// A base that has not arrived where `missing` says, failing whoever asks
    /// for it there.
    struct Arriving {
        missing: Mutex<Option<(u64, u64)>>,
    }

    impl super::super::PageSource for Arriving {
        fn extents(&self) -> Vec<(u64, u64)> {
            vec![(0, PAGES * memfile::PAGE)]
        }

        fn ensure(&self, offset: u64, len: u64) -> io::Result<()> {
            match *self.missing.lock().unwrap() {
                Some((start, end)) if offset < end && start < offset + len => {
                    Err(io::Error::other("not arrived"))
                }
                _ => Ok(()),
            }
        }
    }

    /// Pages 500..530 are defined by no layer. A prefetch fills 505..520 and
    /// 1000..1010 first, across a block boundary, as the plan of an earlier
    /// restore would. Returns the pages the prefetch filled, and those filled
    /// once the guest has faulted once.
    fn serve_a_guest(name: &str, blocks: Option<&Blocks>) -> (memfile::PageMap, memfile::PageMap) {
        let guest = Guest::new(name);
        let layers = vec![guest.layer(
            vec![
                (0, 500 * memfile::PAGE),
                (530 * memfile::PAGE, PAGES * memfile::PAGE),
            ],
            None,
        )];
        let served = Served::new(PAGES);
        let filled = guest.prefetch(
            &layers,
            blocks,
            &served,
            &Stop::new().unwrap(),
            (505..520).chain(1000..1010),
        );
        let prefetched = served.map();
        assert_eq!(filled as u64, prefetched.count());
        let mut after_one = None;
        let faulted = guest.serve(layers, blocks, &served, || {
            assert_eq!(guest.read(1500), 1501);
            after_one = Some(served.map());
            for page in 0..PAGES {
                let expected = if (500..530).contains(&page) {
                    0
                } else {
                    page + 1
                };
                assert_eq!(guest.read(page), expected, "page {page}");
            }
            guest.write(7, 42);
            assert_eq!(guest.read(7), 42);
        });
        assert!(faulted.contains(1500));
        assert_eq!(served.map().count(), PAGES);
        (prefetched, after_one.unwrap())
    }

    /// The prefetch fills the two blocks its pages fall in whole, the pages
    /// no layer defines with them.
    #[test]
    fn a_fault_and_prefetched_pages_are_filled_with_their_blocks() {
        let per_block = BLOCK / memfile::PAGE;
        let (prefetched, after_one) = serve_a_guest("blocks", Some(&blocks()));
        assert_eq!(prefetched.count(), 2 * per_block);
        assert!((0..2 * per_block).all(|page| prefetched.contains(page)));
        assert!(after_one.contains(1500));
    }

    /// The first fault in a block is answered with its page, and the block
    /// is filled behind it once the VM is restored.
    #[test]
    fn a_block_is_filled_behind_its_first_fault_once_restored() {
        let guest = Guest::new("behind");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let per_block = BLOCK / memfile::PAGE;
        let block = 1500 / per_block * per_block;
        let blocks = blocks();
        guest.serve_restoring(layers, Some(&blocks), &served, |restored| {
            assert_eq!(guest.read(1500), 1501);
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(served.map().count(), 1);
            restored.restored();
            let deadline = Instant::now() + Duration::from_secs(5);
            while served.map().count() < per_block {
                assert!(Instant::now() < deadline, "the block was never filled");
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let served = served.map();
        assert!((block..block + per_block).all(|page| served.contains(page)));
        assert_eq!(served.count(), per_block);
    }

    /// A guest reading through blocks while the filler fills them behind its
    /// faults reads every page right, and each page is recorded once.
    #[test]
    fn a_guest_racing_the_filler_reads_every_page_right() {
        let guest = Guest::new("racing");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let blocks = blocks();
        guest.serve(layers, Some(&blocks), &served, || {
            for page in (0..PAGES).step_by(3).chain(0..PAGES) {
                assert_eq!(guest.read(page), page + 1, "page {page}");
            }
        });
        assert_eq!(served.map().count(), PAGES);
    }

    /// Nothing is filled ahead of a fault while a snapshot holds the
    /// handler, and a fault is answered all the same.
    #[test]
    fn a_hold_stops_filling_ahead_of_faults() {
        let guest = Guest::new("hold");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let stop = Stop::new().unwrap();
        stop.is_held.store(true, Ordering::Release);
        assert_eq!(guest.prefetch(&layers, None, &served, &stop, 100..200), 0);
        let blocks = blocks();
        let per_block = BLOCK / memfile::PAGE;
        guest.serve_restoring(layers, Some(&blocks), &served, |restored| {
            restored.is_held.store(true, Ordering::Release);
            restored.restored();
            assert_eq!(guest.read(1500), 1501);
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(served.map().count(), 1);
            restored.is_held.store(false, Ordering::Release);
            let deadline = Instant::now() + Duration::from_secs(5);
            while served.map().count() < per_block {
                assert!(Instant::now() < deadline, "the block was never filled");
                std::thread::sleep(Duration::from_millis(1));
            }
        });
    }

    /// The head of a plan is sorted for few long copies, and the restore is
    /// told once it is in place.
    #[test]
    fn a_plans_head_is_filled_and_told() {
        let guest = Guest::new("head");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let plan: Vec<u64> = (100..400).rev().map(|page| page * memfile::PAGE).collect();
        let mut prefetch = Prefetch::new(plan);
        assert!(prefetch.offsets.is_sorted());
        let (primed, mut is_primed) = tokio::sync::watch::channel(false);
        prefetch.primed = Some(primed);
        let stop = Stop::new().unwrap();
        let stats = FaultStats::default();
        let serving = guest.serving(&layers, None, &served, &stop, &stats);
        while prefetch.is_pending() {
            assert!(!*is_primed.borrow_and_update());
            prefetch.step(&serving);
        }
        assert!(*is_primed.borrow_and_update());
        assert_eq!(served.map().count(), 300);
        assert_eq!(guest.read(250), 251);
    }

    /// A plan is filled while no fault is waiting, and a fault meanwhile is
    /// answered all the same.
    #[test]
    fn a_plan_is_filled_around_the_guests_faults() {
        let guest = Guest::new("plan");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let plan = (100..400).rev().map(|page| page * memfile::PAGE).collect();
        let stop = Stop::new().unwrap();
        std::thread::scope(|scope| {
            let (guest_ref, served_ref, stop_ref) = (&guest, &served, &stop);
            let handler = scope.spawn(move || {
                let stats = FaultStats::default();
                let serving = guest_ref.serving(&layers, None, served_ref, stop_ref, &stats);
                handle_faults(&serving, Prefetch::new(plan), 4)
            });
            assert_eq!(guest.read(1000), 1001);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !(100..400).all(|page| served.contains(page)) {
                assert!(Instant::now() < deadline, "the plan was never filled");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(guest.read(250), 251);
            stop.signal();
            handler.join().unwrap().unwrap();
        });
        assert_eq!(served.map().count(), 301);
    }

    #[test]
    fn a_fault_fills_one_page_with_huge_pages_off() {
        let (prefetched, after_one) = serve_a_guest("pages", None);
        assert_eq!(prefetched.count(), 25);
        assert!(
            (505..520)
                .chain(1000..1010)
                .all(|page| prefetched.contains(page))
        );
        assert!(after_one.contains(1500));
        assert_eq!(after_one.count(), 1 + 25);
    }

    /// A planned page whose fetch fails is left unrecorded, so no diff claims
    /// it, and is filled when the guest faults on it once it has arrived.
    #[test]
    fn a_planned_page_that_never_arrives_is_left_to_its_fault() {
        for blocks in [None, Some(blocks())] {
            let guest = Guest::new(&format!("arriving-{}", blocks.is_some()));
            let source = Arc::new(Arriving {
                missing: Mutex::new(Some((10 * memfile::PAGE, 20 * memfile::PAGE))),
            });
            let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], Some(source.clone()))];
            let served = Served::new(PAGES);
            assert_eq!(
                guest.prefetch(
                    &layers,
                    blocks.as_ref(),
                    &served,
                    &Stop::new().unwrap(),
                    10..20
                ),
                0
            );
            assert_eq!(served.map().count(), 0);
            *source.missing.lock().unwrap() = None;
            guest.serve(layers, blocks.as_ref(), &served, || {
                assert_eq!(guest.read(15), 16);
            });
            assert!(served.contains(15));
        }
    }

    #[test]
    fn the_peers_pidfd_names_the_process_that_connected() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let pidfd = Collapse::of(&ours).pidfd.unwrap();
        let info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).unwrap();
        assert!(
            info.lines()
                .any(|line| line == format!("Pid:\t{}", std::process::id())),
            "{info}"
        );
    }

    /// A neighbour that fails to arrive costs the block its huge page, not
    /// the guest its fault.
    #[test]
    fn a_neighbour_that_never_arrives_leaves_the_fault_answered() {
        let guest = Guest::new("neighbour");
        let source = Arc::new(Arriving {
            missing: Mutex::new(Some((1100 * memfile::PAGE, 1110 * memfile::PAGE))),
        });
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], Some(source.clone()))];
        let served = Served::new(PAGES);
        let blocks = blocks();
        guest.serve(layers, Some(&blocks), &served, || {
            assert_eq!(guest.read(1500), 1501);
            assert!(served.contains(1500));
            assert!(!(1100..1110).any(|page| served.contains(page)));
            *source.missing.lock().unwrap() = None;
            assert_eq!(guest.read(1105), 1106);
        });
    }

    /// Many vCPUs faulting on the same pages at once, served by several
    /// threads, each read every page right: a page two of them fault on is
    /// filled once and both are woken.
    #[test]
    fn vcpus_racing_on_the_same_pages_are_all_woken() {
        for blocks in [None, Some(blocks())] {
            let guest = Guest::new(&format!("same-{}", blocks.is_some()));
            let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
            let served = Served::new(PAGES);
            guest.serve(layers, blocks.as_ref(), &served, || {
                std::thread::scope(|scope| {
                    for vcpu in 0..8u64 {
                        let guest = &guest;
                        scope.spawn(move || {
                            for step in 0..PAGES {
                                // Every vCPU starts on the same pages, half of
                                // them going the other way.
                                let page = match vcpu % 2 {
                                    0 => step,
                                    _ => PAGES - 1 - step,
                                };
                                assert_eq!(guest.read(page), page + 1, "page {page}");
                            }
                        });
                    }
                });
            });
            assert_eq!(served.map().count(), PAGES);
        }
    }

    /// A base that holds back one range until told, as a chunk still on its
    /// way from the object store does.
    struct Slow {
        held: (u64, u64),
        is_released: Mutex<bool>,
        released: std::sync::Condvar,
    }

    impl super::super::PageSource for Slow {
        fn extents(&self) -> Vec<(u64, u64)> {
            vec![(0, PAGES * memfile::PAGE)]
        }

        fn ensure(&self, offset: u64, len: u64) -> io::Result<()> {
            let (start, end) = self.held;
            if offset < end && start < offset + len {
                let is_released = self.is_released.lock().unwrap();
                drop(
                    self.released
                        .wait_while(is_released, |is_released| !*is_released),
                );
            }
            Ok(())
        }
    }

    /// A fault waiting on a slow page holds up no fault on another.
    #[test]
    fn a_slow_fault_holds_up_no_other() {
        let guest = Guest::new("slow");
        let slow = Arc::new(Slow {
            held: (5 * memfile::PAGE, 6 * memfile::PAGE),
            is_released: Mutex::new(false),
            released: std::sync::Condvar::new(),
        });
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], Some(slow.clone()))];
        let served = Served::new(PAGES);
        guest.serve(layers, None, &served, || {
            std::thread::scope(|scope| {
                let stalled = scope.spawn(|| guest.read(5));
                std::thread::sleep(Duration::from_millis(20));
                let began = Instant::now();
                for page in 1000..1100 {
                    assert_eq!(guest.read(page), page + 1);
                }
                assert!(began.elapsed() < Duration::from_secs(1));
                assert!(!stalled.is_finished());
                *slow.is_released.lock().unwrap() = true;
                slow.released.notify_all();
                assert_eq!(stalled.join().unwrap(), 6);
            });
        });
    }

    /// A fault on a page the plan names but has not filled yet is counted
    /// as late; one the plan does not name is not.
    #[test]
    fn a_fault_on_a_planned_page_is_late() {
        let guest = Guest::new("late");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let stop = Stop::new().unwrap();
        let stats = FaultStats::default();
        let mut serving = guest.serving(&layers, None, &served, &stop, &stats);
        serving.planned = Prefetch::new(vec![10 * memfile::PAGE]).planned(PAGES);
        std::thread::scope(|scope| {
            let handler = scope.spawn(|| handle_faults(&serving, Prefetch::new(Vec::new()), 2));
            assert_eq!(guest.read(10), 11);
            assert_eq!(guest.read(20), 21);
            stop.signal();
            handler.join().unwrap().unwrap();
        });
        let reading = stats.read();
        assert_eq!(reading.served.count, 2);
        assert_eq!(reading.late, 1);
    }

    #[test]
    fn served_pages_are_set_and_cleared_a_word_at_a_time() {
        let served = Served::new(200);
        served.insert_bytes(60 * memfile::PAGE, 130 * memfile::PAGE);
        assert_eq!(served.map().count(), 70);
        assert!(!served.contains(59) && served.contains(60) && served.contains(129));
        assert!(!served.contains(130));
        served.remove_bytes(64 * memfile::PAGE, 128 * memfile::PAGE);
        assert_eq!(served.map().count(), 6);
        // Bytes reaching past the last page stop at it.
        served.insert_bytes(190 * memfile::PAGE, 400 * memfile::PAGE);
        assert_eq!(served.map().count(), 16);
        served.release_bytes(195 * memfile::PAGE, 200 * memfile::PAGE);
        assert_eq!(served.map().count(), 16);
        assert_eq!(served.resident().count(), 11);
        served.insert_bytes(195 * memfile::PAGE, 196 * memfile::PAGE);
        assert_eq!(served.resident().count(), 12);
    }

    /// Locks are taken in one order whatever range asks, so two fills over
    /// the same blocks never wait on each other for good.
    #[test]
    fn block_locks_are_taken_in_one_order() {
        let served = Served::new(PAGES * 64);
        let locked = served.lock(BLOCK - memfile::PAGE, BLOCK + memfile::PAGE);
        assert_eq!(locked.0.len(), 2);
        drop(locked);
        // A range of more blocks than stripes takes every stripe once.
        let locked = served.lock(0, (STRIPES + 3) * BLOCK);
        assert_eq!(locked.0.len(), STRIPES as usize);
        drop(locked);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for round in 0..1000 {
                        let start = (round % 7) * BLOCK + memfile::PAGE;
                        drop(served.lock(start, start + 3 * BLOCK));
                    }
                });
            }
        });
    }

    #[test]
    fn a_piece_ends_at_its_chunk_and_its_block_of_the_file() {
        let region = RegionMapping {
            base_host_virt_addr: 0x4000_0000,
            size: 0x40_0000,
            offset: 0x1000,
            page_size: 0x1000,
        };
        // 64 KiB on from a chunk's start.
        assert_eq!(region.piece_end(0x4000_0000, 0x4040_0000), 0x4001_0000);
        // From inside a chunk, to its end.
        assert_eq!(region.piece_end(0x4000_3000, 0x4040_0000), 0x4001_0000);
        // Where the file's block ends first: one page short of the address
        // block, the region starting a page into the file.
        assert_eq!(region.piece_end(0x401f_0000, 0x4040_0000), 0x401f_f000);
        assert_eq!(region.piece_end(0x401f_f000, 0x4040_0000), 0x4020_0000);
        assert_eq!(region.piece_end(0x4000_0000, 0x4000_2000), 0x4000_2000);
    }

    /// The pages a VM held are planned with those it faulted on first, in
    /// its order, and the rest by address; pages it gave back are left out.
    #[test]
    fn the_pages_held_are_planned_faulted_first() {
        let mut resident = memfile::PageMap::new(100);
        for page in [3, 4, 5, 40, 41, 90] {
            resident.insert(page);
        }
        let order = [41, 90, 7, 41, 3].map(|page| page * memfile::PAGE);
        assert_eq!(
            resident_plan(&order, &resident),
            [41, 90, 3, 4, 5, 40].map(|page| page * memfile::PAGE)
        );
    }

    /// The pages a VM faulted on are what it holds, less those it gave
    /// back.
    #[test]
    fn the_pages_a_vm_gave_back_are_not_planned() {
        let guest = Guest::new("resident");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let faulted = guest.serve(layers, None, &served, || {
            for page in [700, 3, 4] {
                assert_eq!(guest.read(page), page + 1);
            }
        });
        assert_eq!(faulted.count(), 3);
        served.release_bytes(4 * memfile::PAGE, 5 * memfile::PAGE);
        let order = [700, 3, 4].map(|page| page * memfile::PAGE);
        assert_eq!(
            resident_plan(&order, &served.resident()),
            [700, 3].map(|page| page * memfile::PAGE)
        );
    }

    #[test]
    fn firecrackers_layout_wire_format_parses() {
        // Field names are Firecracker's; a rename on its side must fail here
        // rather than silently produce zero regions.
        let body = r#"[{"base_host_virt_addr":140244897726464,"size":268435456,
                        "offset":0,"page_size":4096}]"#;
        let regions: Vec<RegionMapping> = serde_json::from_str(body).unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].size, 268435456);
        assert_eq!(regions[0].page_size, 4096);
    }
}
