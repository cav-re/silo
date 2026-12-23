//! A restore's whole memory, filled before the guest runs.
//!
//! Served a fault at a time, a restored guest pays a round trip through this
//! process for every page it touches again: a userfaultfd wake, a vCPU exit
//! and re-entry, and nested, an exit to the outer hypervisor too. At a few
//! hundred microseconds each, with one fault in flight per vCPU, a guest that
//! touches 5.5 GiB again took 14 s with huge pages and minutes without.
//!
//! A restore from memory files that are all on local disk, and that define
//! [`FILL_FROM`] or more, instead has every page the chain defines copied in
//! before the guest runs, by several
//! threads, each taking a 2 MiB block at a time: one large read, sealed pages
//! opened in place, one copy, and the block collapsed into a huge page. It
//! runs while Firecracker restores the devices. Then the regions are
//! unregistered from the userfaultfd, which leaves them plain anonymous
//! memory: a page no layer defines is zero-filled by the kernel on first
//! touch, and the handler stops. The guest runs on huge pages without taking
//! a fault through this process again.
//!
//! The copies go through the userfaultfd rather than into Firecracker's
//! address space once unregistered, so a page Firecracker writes while it
//! restores, or a packet arriving for the guest, is served as any fault and
//! never overwritten by a fill that comes after it.
//!
//! A fill that fails leaves the regions registered and the handler serving
//! faults as for a lazy restore, with every page it filled kept.

use std::sync::atomic::AtomicUsize;

use super::*;

/// Blocks a thread asks the disk to read ahead of the one it fills, per
/// filling thread.
const READ_AHEAD_BLOCKS: usize = 2;

/// How many times a fill asks for a huge page the kernel does not have
/// before it pauses collapsing as a fault-served restore does.
const OUT_OF_HUGE_PAGES: usize = 64;

/// How often, and how many times, the blocks a fill left on small pages are
/// tried again once the guest runs: for ten seconds.
const RECOLLAPSE_EVERY: Duration = Duration::from_millis(250);
const RECOLLAPSE_ROUNDS: usize = 40;

/// `_IOR(UFFDIO, 0x01, struct uffdio_range)`.
const UFFDIO_UNREGISTER: u32 =
    (2 << 30) | ((std::mem::size_of::<UffdioRange>() as u32) << 16) | (UFFDIO << 8) | 0x01;

/// The memory a chain defines from which its restore is filled before the
/// guest runs ([`defined_bytes`]). Below it the guest runs once the head of
/// its plan is in place, and the rest is filled behind it.
///
/// Measured on a 4 vCPU node, 4 GiB guests with their memory in a tmpfs:
/// with 200 MiB defined, a lazy resume took 45 to 57 ms and a filled one 194
/// to 210 ms; with 900 MiB, 70 to 92 ms against 392 to 440 ms, the working
/// set read back 170 to 490 ms after the call against 470 to 520 ms. At 3 GiB
/// both had a sequential working set back in 0.4 to 1.6 s, but a lazy guest
/// touching 5.5 GiB in scattered order took 36 s to have it back, against 3
/// s filled.
pub(super) const FILL_FROM: u64 = 2 << 30;

/// The bytes of guest memory some layer of the chain defines.
pub(super) fn defined_bytes(layers: &[Layer]) -> u64 {
    let pages = layers
        .iter()
        .map(|layer| layer.pages.len / memfile::PAGE)
        .max()
        .unwrap_or(0);
    let mut defined = memfile::PageMap::new(pages);
    for layer in layers {
        for &(start, end) in &layer.pages.defined {
            defined.insert_bytes(start, end.min(pages * memfile::PAGE));
        }
    }
    defined.count() * memfile::PAGE
}

/// The blocks of a restore to fill, and the threads filling them.
pub(super) struct Fill {
    /// Each block of guest memory holding a page some layer defines, as its
    /// region and the block's first address, in address order.
    blocks: Vec<(usize, u64)>,
    /// The pages some layer defines, by file offset.
    defined: memfile::PageMap,
    next: AtomicUsize,
    /// Firecracker's pidfd, which blocks are collapsed through.
    pidfd: Option<OwnedFd>,
    threads: usize,
    collapsed: AtomicU64,
    /// Times the kernel had no huge page to collapse a block into.
    out_of_huge_pages: AtomicUsize,
    /// Blocks the kernel had no huge page for when they were filled, tried
    /// again once every block is in place.
    refused: Mutex<Vec<(u64, u64)>>,
}

/// How a fill went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filled {
    /// Every page is in place and the memory is the kernel's.
    Handed,
    /// The handler serves the rest of the guest's faults.
    Lazy,
}

impl Fill {
    pub(super) fn new(
        regions: &[RegionMapping],
        layers: &[Layer],
        pidfd: Option<OwnedFd>,
        threads: usize,
    ) -> Self {
        let pages = layers
            .iter()
            .map(|layer| layer.pages.len / memfile::PAGE)
            .max()
            .unwrap_or(0);
        let mut defined = memfile::PageMap::new(pages);
        for layer in layers {
            for &(start, end) in &layer.pages.defined {
                defined.insert_bytes(start, end.min(pages * memfile::PAGE));
            }
        }
        let mut blocks = Vec::new();
        for (index, region) in regions.iter().enumerate() {
            let mut at = region.base_host_virt_addr;
            while at < region.end() {
                let (start, end) = region.block_of(at);
                let (first, last) = (
                    region.offset_of(start) / memfile::PAGE,
                    region.offset_of(end) / memfile::PAGE,
                );
                if (first..last).any(|page| defined.contains(page)) {
                    blocks.push((index, start));
                }
                at = end;
            }
        }
        Self {
            blocks,
            defined,
            next: AtomicUsize::new(0),
            pidfd,
            threads: threads.max(1),
            collapsed: AtomicU64::new(0),
            out_of_huge_pages: AtomicUsize::new(0),
            refused: Mutex::default(),
        }
    }

    /// Fills every block on the fill's threads, then hands the memory to
    /// the kernel and ends serving, unless a block failed or the VM stopped.
    pub(super) fn run(&self, serving: &Serving) -> Filled {
        let started = Instant::now();
        let failed = AtomicBool::new(false);
        let filled = AtomicU64::new(0);
        self.on_threads(|| self.work(serving, &failed, &filled));
        // Compaction has had the length of the fill to make huge pages.
        if !failed.load(Ordering::Relaxed) {
            let (retried, refused) = (AtomicUsize::new(0), self.refused.lock().unwrap().len());
            self.on_threads(|| self.collapse_refused(&retried, refused));
        }
        let pages = filled.load(Ordering::Relaxed);
        serving.stats.prefetched(pages);
        let took = started.elapsed();
        if failed.load(Ordering::Relaxed) || serving.is_over() {
            tracing::warn!(
                pages,
                took_ms = took.as_millis() as u64,
                "could not fill guest memory before it runs; serving it lazily"
            );
            return Filled::Lazy;
        }
        serving.is_handing.store(true, Ordering::Release);
        if let Err(err) = unregister(serving.fd, serving.regions) {
            serving.is_handing.store(false, Ordering::Release);
            tracing::warn!(%err, "could not hand filled guest memory to the kernel; serving it lazily");
            return Filled::Lazy;
        }
        tracing::info!(
            pages,
            blocks = self.blocks.len(),
            collapsed = self.collapsed.load(Ordering::Relaxed),
            refused = self.refused.lock().unwrap().len(),
            threads = self.threads,
            took_ms = took.as_millis() as u64,
            "filled guest memory"
        );
        serving.finish();
        let refused = std::mem::take(&mut *self.refused.lock().unwrap());
        if !refused.is_empty() {
            let collapse = self.collapse();
            let _ = std::thread::Builder::new()
                .name("burrow-collapse".into())
                .spawn(move || collapse_later(collapse, refused));
        }
        Filled::Handed
    }

    /// Runs `work` on the fill's threads, or on this one if none start.
    fn on_threads(&self, work: impl Fn() + Sync) {
        std::thread::scope(|scope| {
            let spawned = (0..self.threads)
                .filter_map(|index| {
                    std::thread::Builder::new()
                        .name(format!("burrow-fill-{index}"))
                        .spawn_scoped(scope, &work)
                        .ok()
                })
                .count();
            if spawned == 0 {
                work();
            }
        });
    }

    fn collapse(&self) -> Collapse {
        Collapse {
            pidfd: self.pidfd.as_ref().and_then(|fd| fd.try_clone().ok()),
            has_collapsed: false,
            paused_until: None,
        }
    }

    /// Collapses a filled block, keeping it to try again if the kernel has
    /// no huge page for it now.
    fn collapse_block(&self, collapse: &mut Collapse, start: u64, end: u64) {
        if self.try_collapse(collapse, start, end) {
            self.collapsed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.refused.lock().unwrap().push((start, end));
        }
    }

    /// Tries each refused block once more, now that no copy is in flight,
    /// leaving on small pages those refused again.
    fn collapse_refused(&self, retried: &AtomicUsize, refused: usize) {
        let mut collapse = self.collapse();
        loop {
            if retried.fetch_add(1, Ordering::Relaxed) >= refused {
                return;
            }
            let Some((start, end)) = self.refused.lock().unwrap().pop() else {
                return;
            };
            if self.try_collapse(&mut collapse, start, end) {
                self.collapsed.fetch_add(1, Ordering::Relaxed);
            } else {
                self.refused.lock().unwrap().insert(0, (start, end));
            }
        }
    }

    /// Collapses `[start, end)`. A fill wants every block on a huge page, so
    /// the pause after the kernel runs out of them is waived until it has
    /// done so [`OUT_OF_HUGE_PAGES`] times: each costs a compaction stall.
    fn try_collapse(&self, collapse: &mut Collapse, start: u64, end: u64) -> bool {
        if self.out_of_huge_pages.load(Ordering::Relaxed) < OUT_OF_HUGE_PAGES {
            collapse.paused_until = None;
        }
        let is_collapsed = collapse.run(start, end);
        if !is_collapsed && collapse.paused_until.is_some() {
            self.out_of_huge_pages.fetch_add(1, Ordering::Relaxed);
        }
        is_collapsed
    }

    /// Takes blocks until there are none left or one fails.
    fn work(&self, serving: &Serving, failed: &AtomicBool, filled: &AtomicU64) {
        let mut collapse = self.collapse();
        loop {
            if failed.load(Ordering::Relaxed) || serving.is_over() {
                return;
            }
            let index = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(&(region, start)) = self.blocks.get(index) else {
                return;
            };
            if let Some(&(ahead, at)) = self.blocks.get(index + READ_AHEAD_BLOCKS * self.threads) {
                advise(serving, &serving.regions[ahead], at);
            }
            match self.block(serving, &mut collapse, &serving.regions[region], start) {
                Ok(pages) => {
                    filled.fetch_add(pages, Ordering::Relaxed);
                }
                Err(err) => {
                    tracing::debug!(%err, block = start, "could not fill a block of guest memory");
                    failed.store(true, Ordering::Relaxed);
                }
            }
        }
    }

    /// Fills the block at `start`: whole when huge pages are on, the blocks
    /// the layers define throughout being whole either way, and else only
    /// the pages they define. Returns how many pages it filled.
    fn block(
        &self,
        serving: &Serving,
        collapse: &mut Collapse,
        region: &RegionMapping,
        start: u64,
    ) -> io::Result<u64> {
        let (start, end) = region.block_of(start);
        let (first, last) = (
            region.offset_of(start) / memfile::PAGE,
            region.offset_of(end) / memfile::PAGE,
        );
        let is_whole = end - start == BLOCK;
        let is_defined = (first..last).all(|page| self.defined.contains(page));
        let mut filled = 0;
        let mut fill = |from: u64, to: u64| match serving.fill_missing(region, from, to)? {
            Some(pages) => {
                filled += pages;
                Ok(())
            }
            None => Err(io::Error::other("a snapshot held the fill")),
        };
        if serving.blocks.is_some() || is_defined {
            fill(start, end)?;
            if is_whole {
                self.collapse_block(collapse, start, end);
            }
            return Ok(filled);
        }
        let mut page = first;
        while page < last {
            if !self.defined.contains(page) {
                page += 1;
                continue;
            }
            let run = page;
            while page < last && self.defined.contains(page) {
                page += 1;
            }
            let at = |page: u64| start + (page - first) * memfile::PAGE;
            fill(at(run), at(page))?;
        }
        Ok(filled)
    }
}

/// Collapses the blocks a fill left on small pages while the guest runs, as
/// compaction frees huge pages for them, a round every [`RECOLLAPSE_EVERY`]
/// for [`RECOLLAPSE_ROUNDS`] rounds. A round the kernel has no huge page in
/// ends early. Each block collapsed is one the guest maps 2 MiB at a time
/// again rather than 4 KiB.
fn collapse_later(mut collapse: Collapse, mut refused: Vec<(u64, u64)>) {
    let started = Instant::now();
    let left = refused.len();
    for _ in 0..RECOLLAPSE_ROUNDS {
        std::thread::sleep(RECOLLAPSE_EVERY);
        collapse.paused_until = None;
        refused.retain(|&(start, end)| collapse.pidfd.is_some() && !collapse.run(start, end));
        if refused.is_empty() || collapse.pidfd.is_none() {
            break;
        }
    }
    tracing::info!(
        collapsed = left - refused.len(),
        refused = refused.len(),
        took_ms = started.elapsed().as_millis() as u64,
        "collapsed guest memory after the fill"
    );
}

/// Asks the disk to start reading the block at `start` from the layers that
/// define it, so the thread that fills it finds it in the page cache.
fn advise(serving: &Serving, region: &RegionMapping, start: u64) {
    let (start, end) = region.block_of(start);
    let (offset, len) = (region.offset_of(start), end - start);
    for layer in serving.layers {
        if layer
            .pages
            .overlapping(offset, offset + len)
            .next()
            .is_none()
        {
            continue;
        }
        match (&layer.backing, &layer.sealed) {
            (Some(backing), _) if offset + len <= backing.len as u64 => {
                read_ahead(backing.addr as u64 + offset, len);
            }
            (_, Some(sealed)) => sealed.advise(offset, len),
            _ => {}
        }
    }
}

/// Takes every region away from the userfaultfd, which leaves it plain
/// anonymous memory in Firecracker's address space.
fn unregister(fd: RawFd, regions: &[RegionMapping]) -> io::Result<()> {
    for region in regions {
        let mut range = UffdioRange {
            start: region.base_host_virt_addr,
            len: region.size as u64,
        };
        // SAFETY: `fd` is the userfaultfd and `range` matches `struct uffdio_range`.
        if unsafe { libc::ioctl(fd, UFFDIO_UNREGISTER as _, &mut range) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Guest, PAGES};
    use super::*;

    fn fill(
        guest: &Guest,
        layers: &[Layer],
        blocks: Option<&Blocks>,
    ) -> (Filled, memfile::PageMap) {
        let served = Served::new(PAGES);
        let stop = Stop::new().unwrap();
        let stats = FaultStats::default();
        let serving = guest.serving(layers, blocks, &served, &stop, &stats);
        let filled = Fill::new(&guest.regions, layers, None, 3).run(&serving);
        (filled, served.map())
    }

    #[test]
    fn the_unregister_ioctl_number_matches_the_kernel_abi() {
        assert_eq!(UFFDIO_UNREGISTER, 0x8010_aa01);
    }

    /// Every page a layer defines is in place before the guest runs, and
    /// the rest reads as zeroes from the kernel once the memory is handed
    /// over, with no handler serving it.
    #[test]
    fn a_filled_restore_hands_its_memory_to_the_kernel() {
        let guest = Guest::new("fill-small");
        let per_block = BLOCK / memfile::PAGE;
        let layers = vec![guest.layer(
            vec![(0, 500 * memfile::PAGE), (530 * memfile::PAGE, 3 * BLOCK)],
            None,
        )];
        let (filled, served) = fill(&guest, &layers, None);
        assert_eq!(filled, Filled::Handed);
        assert_eq!(served.count(), 3 * per_block - 30);
        for page in 0..PAGES {
            let expected = match page {
                500..530 => 0,
                page if page >= 3 * per_block => 0,
                page => page + 1,
            };
            assert_eq!(guest.read(page), expected, "page {page}");
        }
        guest.write(4 * per_block - 1, 7);
        assert_eq!(guest.read(4 * per_block - 1), 7);
    }

    /// With huge pages on, a block with pages no layer defines is filled
    /// whole, those pages as zeroes, so it collapses.
    #[test]
    fn huge_pages_fill_a_block_whole() {
        let guest = Guest::new("fill-huge");
        let per_block = BLOCK / memfile::PAGE;
        let layers = vec![guest.layer(vec![(0, 10 * memfile::PAGE)], None)];
        let blocks = super::super::tests::blocks();
        let (filled, served) = fill(&guest, &layers, Some(&blocks));
        assert_eq!(filled, Filled::Handed);
        assert_eq!(served.count(), per_block);
        assert_eq!(guest.read(3), 4);
        assert_eq!(guest.read(11), 0);
        assert_eq!(guest.read(3 * per_block), 0);
    }

    /// A page already served, as one Firecracker wrote while restoring, is
    /// kept as it is.
    #[test]
    fn a_page_served_first_is_not_filled_again() {
        let guest = Guest::new("fill-served");
        let layers = vec![guest.layer(vec![(0, PAGES * memfile::PAGE)], None)];
        let served = Served::new(PAGES);
        let stop = Stop::new().unwrap();
        let stats = FaultStats::default();
        let serving = guest.serving(&layers, None, &served, &stop, &stats);
        serving
            .fill_missing(
                &guest.regions[0],
                guest.regions[0].base_host_virt_addr + 5 * memfile::PAGE,
                guest.regions[0].base_host_virt_addr + 6 * memfile::PAGE,
            )
            .unwrap();
        guest.write(5, 99);
        assert_eq!(
            Fill::new(&guest.regions, &layers, None, 2).run(&serving),
            Filled::Handed
        );
        assert_eq!(guest.read(5), 99);
        assert_eq!(guest.read(6), 7);
    }

    /// A block that cannot be filled leaves the memory registered, for the
    /// handler to serve.
    #[test]
    fn a_fill_that_fails_is_left_lazy() {
        let guest = Guest::new("fill-fails");
        let mut layer = guest.layer(vec![(0, PAGES * memfile::PAGE)], None);
        layer.backing = None;
        let (filled, _) = fill(&guest, &[layer], None);
        assert_eq!(filled, Filled::Lazy);
    }
}
