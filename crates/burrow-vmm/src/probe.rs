//! What the host can see of a running VM without asking its guest: the
//! cgroup's CPU and pressure counters, the VMM's vCPU threads and what
//! serving its memory on demand has cost.
//!
//! Everything here is a counter or a state read in a few file reads, cheap
//! enough to take at the start and end of every lifecycle operation and once
//! a second while one is slow. Nothing is read per fault: the fault handler
//! adds to [`FaultStats`] and the reader takes the difference.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// Log2 buckets of microseconds: bucket `i` holds what took under `2^i` µs,
/// the last everything longer.
const BUCKETS: usize = 32;

/// A latency histogram an operation can be read off as a difference.
#[derive(Default)]
pub struct Histogram {
    count: AtomicU64,
    total_us: AtomicU64,
    buckets: [AtomicU64; BUCKETS],
}

impl Histogram {
    pub fn record(&self, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(us, Ordering::Relaxed);
        self.buckets[bucket_of(us)].fetch_add(1, Ordering::Relaxed);
    }

    fn read(&self) -> HistogramReading {
        HistogramReading {
            count: self.count.load(Ordering::Relaxed),
            total_us: self.total_us.load(Ordering::Relaxed),
            buckets: std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
        }
    }
}

fn bucket_of(us: u64) -> usize {
    (u64::BITS - us.leading_zeros()).min(BUCKETS as u32 - 1) as usize
}

/// The most a bucket's entries took: its upper bound.
fn bucket_bound_us(bucket: usize) -> u64 {
    1u64.checked_shl(bucket as u32).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistogramReading {
    pub count: u64,
    pub total_us: u64,
    buckets: [u64; BUCKETS],
}

impl Default for HistogramReading {
    fn default() -> Self {
        Self {
            count: 0,
            total_us: 0,
            buckets: [0; BUCKETS],
        }
    }
}

impl HistogramReading {
    pub fn since(&self, before: &Self) -> Self {
        Self {
            count: self.count.saturating_sub(before.count),
            total_us: self.total_us.saturating_sub(before.total_us),
            buckets: std::array::from_fn(|i| self.buckets[i].saturating_sub(before.buckets[i])),
        }
    }

    /// The upper bound of the bucket the `q` quantile falls in, so a power
    /// of two at or above the true figure; 0 with nothing recorded.
    pub fn quantile_us(&self, q: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = ((self.count as f64 * q).ceil() as u64).clamp(1, self.count);
        let mut seen = 0;
        for (bucket, count) in self.buckets.iter().enumerate() {
            seen += count;
            if seen >= rank {
                return bucket_bound_us(bucket);
            }
        }
        bucket_bound_us(BUCKETS - 1)
    }

    pub fn max_us(&self) -> u64 {
        self.quantile_us(1.0)
    }
}

/// What a restored VM's page-fault handler has done, counted as it goes.
/// Only Firecracker's handler on Linux counts.
#[derive(Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct FaultStats {
    pub(crate) served: Histogram,
    bytes: AtomicU64,
    /// Faults that waited for their pages to arrive from the object store.
    pub(crate) fetches: Histogram,
    /// Faults whose pages had to be read from disk first.
    pub(crate) reads: Histogram,
    /// Faults that waited for another thread filling the same block.
    pub(crate) lock_waits: Histogram,
    /// Huge-page blocks handed to the filler and not yet filled.
    queued: AtomicU64,
    queue_max: AtomicU64,
    prefetch_pending: AtomicU64,
    /// Faults being served right now, and the most at once.
    in_flight: AtomicU64,
    in_flight_max: AtomicU64,
    /// Pages of the plan filled ahead of the guest.
    prefetched: AtomicU64,
    /// Faults on pages of the plan not yet filled.
    late: AtomicU64,
    threads: AtomicU64,
    is_huge_page_fill: AtomicBool,
    /// From the guest's resume until its plan was in place, plus one so
    /// that zero means not yet.
    settled_us: AtomicU64,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl FaultStats {
    pub(crate) fn set_mode(&self, threads: u64, is_huge_page_fill: bool) {
        self.threads.store(threads, Ordering::Relaxed);
        self.is_huge_page_fill
            .store(is_huge_page_fill, Ordering::Relaxed);
    }

    pub(crate) fn fault(&self, bytes: u64, took: Duration) {
        self.served.record(took);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn began(&self) {
        let now = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        self.in_flight_max.fetch_max(now, Ordering::Relaxed);
    }

    pub(crate) fn ended(&self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn queued(&self) {
        let now = self.queued.fetch_add(1, Ordering::Relaxed) + 1;
        self.queue_max.fetch_max(now, Ordering::Relaxed);
    }

    pub(crate) fn dequeued(&self) {
        let _ = self
            .queued
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }

    pub(crate) fn set_prefetch_pending(&self, pages: u64) {
        self.prefetch_pending.store(pages, Ordering::Relaxed);
    }

    pub(crate) fn prefetched(&self, pages: u64) {
        self.prefetched.fetch_add(pages, Ordering::Relaxed);
    }

    /// Whether a fault is being served right now.
    pub(crate) fn is_faulting(&self) -> bool {
        self.in_flight.load(Ordering::Relaxed) > 0
    }

    pub(crate) fn settled(&self, after: Duration) {
        self.settled_us
            .store(after.as_micros() as u64 + 1, Ordering::Relaxed);
    }

    pub(crate) fn late(&self) {
        self.late.fetch_add(1, Ordering::Relaxed);
    }

    pub fn read(&self) -> FaultReading {
        FaultReading {
            served: self.served.read(),
            bytes: self.bytes.load(Ordering::Relaxed),
            fetches: self.fetches.read(),
            reads: self.reads.read(),
            lock_waits: self.lock_waits.read(),
            queue_max: self.queue_max.load(Ordering::Relaxed),
            prefetch_pending: self.prefetch_pending.load(Ordering::Relaxed),
            in_flight_max: self.in_flight_max.load(Ordering::Relaxed),
            prefetched: self.prefetched.load(Ordering::Relaxed),
            late: self.late.load(Ordering::Relaxed),
            threads: self.threads.load(Ordering::Relaxed),
            is_huge_page_fill: self.is_huge_page_fill.load(Ordering::Relaxed),
            settled_us: self.settled_us.load(Ordering::Relaxed).checked_sub(1),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FaultReading {
    pub served: HistogramReading,
    pub bytes: u64,
    pub fetches: HistogramReading,
    pub reads: HistogramReading,
    pub lock_waits: HistogramReading,
    /// The deepest the filler's queue has been since the VM was restored.
    pub queue_max: u64,
    pub prefetch_pending: u64,
    /// The most faults served at once since the VM was restored.
    pub in_flight_max: u64,
    pub prefetched: u64,
    pub late: u64,
    pub threads: u64,
    pub is_huge_page_fill: bool,
    /// How long after the guest resumed its plan was in place: its memory
    /// settled. `None` while the plan is still being filled, or when there
    /// was none.
    pub settled_us: Option<u64>,
}

impl FaultReading {
    pub fn since(&self, before: &Self) -> Self {
        Self {
            served: self.served.since(&before.served),
            bytes: self.bytes.saturating_sub(before.bytes),
            fetches: self.fetches.since(&before.fetches),
            reads: self.reads.since(&before.reads),
            lock_waits: self.lock_waits.since(&before.lock_waits),
            prefetched: self.prefetched.saturating_sub(before.prefetched),
            late: self.late.saturating_sub(before.late),
            ..*self
        }
    }
}

/// Where to read one VM from, held apart from the VM so a sampler need not
/// hold the lock its lifecycle calls take.
#[derive(Clone, Default)]
pub struct Probe {
    pub cgroup: Option<PathBuf>,
    pub pid: Option<u32>,
    pub faults: Option<Arc<FaultStats>>,
}

/// One reading of a [`Probe`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sample {
    pub cgroup: Option<CgroupReading>,
    pub vcpus: Vec<VcpuReading>,
    pub faults: Option<FaultReading>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupReading {
    pub usage_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
    pub cpu: PressureTotals,
    pub memory: PressureTotals,
    pub io: PressureTotals,
    /// `cpu.max` as thousandths of a CPU; 0 is unlimited.
    pub cap_millis: u64,
}

/// A pressure file's `total=` figures, in microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PressureTotals {
    pub some_usec: u64,
    pub full_usec: u64,
}

impl PressureTotals {
    pub fn since(&self, before: &Self) -> Self {
        Self {
            some_usec: self.some_usec.saturating_sub(before.some_usec),
            full_usec: self.full_usec.saturating_sub(before.full_usec),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VcpuReading {
    pub index: u32,
    pub run_ns: u64,
    pub wait_ns: u64,
    pub timeslices: u64,
    pub state: char,
}

impl Probe {
    /// Reads everything this probe can reach. Blocking: a few small files.
    pub fn sample(&self) -> Sample {
        Sample {
            cgroup: self.cgroup.as_deref().and_then(read_cgroup),
            vcpus: self.pid.map(read_vcpus).unwrap_or_default(),
            faults: self.faults.as_ref().map(|faults| faults.read()),
        }
    }
}

fn read_cgroup(dir: &Path) -> Option<CgroupReading> {
    let stat = std::fs::read_to_string(dir.join("cpu.stat")).ok()?;
    let field = |key: &str| stat_field(&stat, key).unwrap_or(0);
    let pressure = |name: &str| {
        std::fs::read_to_string(dir.join(name))
            .map(|text| pressure_totals(&text))
            .unwrap_or_default()
    };
    let cap_millis = std::fs::read_to_string(dir.join("cpu.max"))
        .ok()
        .and_then(|text| cpu_max_millis(&text))
        .unwrap_or(0);
    Some(CgroupReading {
        usage_usec: field("usage_usec"),
        nr_periods: field("nr_periods"),
        nr_throttled: field("nr_throttled"),
        throttled_usec: field("throttled_usec"),
        cpu: pressure("cpu.pressure"),
        memory: pressure("memory.pressure"),
        io: pressure("io.pressure"),
        cap_millis,
    })
}

fn stat_field(stat: &str, key: &str) -> Option<u64> {
    stat.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim().parse().ok()).flatten()
    })
}

/// The `total=` of a pressure file's `some` and `full` lines.
pub fn pressure_totals(text: &str) -> PressureTotals {
    let total = |kind: &str| {
        text.lines()
            .find(|line| line.starts_with(kind))
            .and_then(|line| {
                line.split_whitespace()
                    .find_map(|field| field.strip_prefix("total="))
            })
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    PressureTotals {
        some_usec: total("some "),
        full_usec: total("full "),
    }
}

/// `cpu.max`'s "quota period" as thousandths of a CPU; `None` for "max".
fn cpu_max_millis(text: &str) -> Option<u64> {
    let mut fields = text.split_whitespace();
    let quota: u64 = fields.next()?.parse().ok()?;
    let period: u64 = fields.next()?.parse().ok()?;
    (period > 0).then(|| quota * 1000 / period)
}

/// The VMM's vCPU threads: Firecracker names them `fc_vcpu N`, Cloud
/// Hypervisor `vcpuN`.
fn read_vcpus(pid: u32) -> Vec<VcpuReading> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let mut vcpus: Vec<VcpuReading> = tasks
        .flatten()
        .filter_map(|task| {
            let dir = task.path();
            let comm = std::fs::read_to_string(dir.join("comm")).ok()?;
            let index = vcpu_index(comm.trim())?;
            let (run_ns, wait_ns, timeslices) =
                schedstat(&std::fs::read_to_string(dir.join("schedstat")).ok()?)?;
            let state = std::fs::read_to_string(dir.join("stat"))
                .ok()
                .and_then(|stat| task_state(&stat))
                .unwrap_or('?');
            Some(VcpuReading {
                index,
                run_ns,
                wait_ns,
                timeslices,
                state,
            })
        })
        .collect();
    vcpus.sort_by_key(|vcpu| vcpu.index);
    vcpus
}

fn vcpu_index(comm: &str) -> Option<u32> {
    comm.strip_prefix("fc_vcpu ")
        .or_else(|| comm.strip_prefix("vcpu"))?
        .trim()
        .parse()
        .ok()
}

fn schedstat(text: &str) -> Option<(u64, u64, u64)> {
    let mut fields = text.split_whitespace().map(|f| f.parse::<u64>().ok());
    Some((fields.next()??, fields.next()??, fields.next()??))
}

/// The state letter of a `/proc/<pid>/stat` line, after the command name,
/// which can itself hold spaces and parentheses.
fn task_state(stat: &str) -> Option<char> {
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

/// The whole host: `/proc/stat`'s first line, the load average and the CPU
/// pressure total.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HostReading {
    pub busy_ticks: u64,
    pub steal_ticks: u64,
    pub total_ticks: u64,
    pub load1: f64,
    pub cpus: u32,
    pub cpu_pressure_some_usec: u64,
}

impl HostReading {
    pub fn read() -> Self {
        let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        let mut reading = host_stat(&stat);
        reading.load1 = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|text| text.split_whitespace().next()?.parse().ok())
            .unwrap_or(0.0);
        reading.cpu_pressure_some_usec = std::fs::read_to_string("/proc/pressure/cpu")
            .map(|text| pressure_totals(&text).some_usec)
            .unwrap_or(0);
        reading
    }
}

/// The ticks on `/proc/stat`'s aggregate line, and how many CPUs follow it.
pub fn host_stat(stat: &str) -> HostReading {
    let mut reading = HostReading::default();
    for line in stat.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("cpu") => {
                let ticks: Vec<u64> = fields.filter_map(|f| f.parse().ok()).collect();
                // user nice system idle iowait irq softirq steal guest guest_nice;
                // guest time is already inside user and nice.
                let at = |i: usize| ticks.get(i).copied().unwrap_or(0);
                let total: u64 = (0..8).map(at).sum();
                reading.total_ticks = total;
                reading.steal_ticks = at(7);
                reading.busy_ticks = total - at(3) - at(4) - at(7);
            }
            Some(name) if name.starts_with("cpu") => reading.cpus += 1,
            _ => {}
        }
    }
    reading
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quantile_is_the_bound_of_its_bucket() {
        let histogram = Histogram::default();
        for _ in 0..98 {
            histogram.record(Duration::from_micros(3));
        }
        histogram.record(Duration::from_micros(900));
        histogram.record(Duration::from_millis(40));
        let reading = histogram.read();
        assert_eq!(reading.count, 100);
        assert_eq!(reading.quantile_us(0.5), 4);
        assert_eq!(reading.quantile_us(0.99), 1024);
        assert_eq!(reading.max_us(), 65_536);
        assert_eq!(HistogramReading::default().quantile_us(0.99), 0);
    }

    #[test]
    fn a_window_is_the_difference_of_two_readings() {
        let stats = FaultStats::default();
        stats.fault(4096, Duration::from_micros(10));
        let before = stats.read();
        stats.fault(4096, Duration::from_millis(3));
        stats.fault(8192, Duration::from_micros(10));
        stats.queued();
        stats.queued();
        stats.dequeued();
        let window = stats.read().since(&before);
        assert_eq!(window.served.count, 2);
        assert_eq!(window.bytes, 12_288);
        assert_eq!(window.served.max_us(), 4096);
        assert_eq!(window.queue_max, 2);
        assert_eq!(stats.queued.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn pressure_totals_are_read_from_both_lines() {
        let text = "some avg10=1.50 avg60=0.20 avg300=0.00 total=123456\n\
                    full avg10=0.00 avg60=0.00 avg300=0.00 total=789\n";
        assert_eq!(
            pressure_totals(text),
            PressureTotals {
                some_usec: 123_456,
                full_usec: 789
            }
        );
        assert_eq!(pressure_totals(""), PressureTotals::default());
    }

    #[test]
    fn cpu_max_reads_as_millis() {
        assert_eq!(cpu_max_millis("400000 100000\n"), Some(4000));
        assert_eq!(cpu_max_millis("max 100000\n"), None);
    }

    #[test]
    fn vcpu_threads_are_found_by_name() {
        assert_eq!(vcpu_index("fc_vcpu 3"), Some(3));
        assert_eq!(vcpu_index("vcpu12"), Some(12));
        assert_eq!(vcpu_index("fc_api"), None);
        assert_eq!(vcpu_index("vmm"), None);
        assert_eq!(schedstat("1000 250 7\n"), Some((1000, 250, 7)));
        assert_eq!(task_state("42 (fc_vcpu 0) R 1 2 3"), Some('R'));
        assert_eq!(task_state("42 (a) b) S 1"), Some('S'));
    }

    #[test]
    fn the_host_line_counts_busy_steal_and_cpus() {
        let stat = "cpu  100 0 50 800 20 0 5 25 0 0\ncpu0 50 0 25 400 10 0 2 13 0 0\n\
                    cpu1 50 0 25 400 10 0 3 12 0 0\nintr 1\n";
        let reading = host_stat(stat);
        assert_eq!(reading.total_ticks, 1000);
        assert_eq!(reading.steal_ticks, 25);
        assert_eq!(reading.busy_ticks, 155);
        assert_eq!(reading.cpus, 2);
    }

    #[test]
    fn cgroup_files_are_read_together() {
        let dir = std::env::temp_dir().join(format!("burrow-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("cpu.stat"),
            "usage_usec 5000\nuser_usec 4000\nsystem_usec 1000\nnr_periods 10\n\
             nr_throttled 4\nthrottled_usec 2500\n",
        )
        .unwrap();
        std::fs::write(dir.join("cpu.max"), "400000 100000\n").unwrap();
        std::fs::write(
            dir.join("cpu.pressure"),
            "some avg10=0 avg60=0 avg300=0 total=70\nfull avg10=0 avg60=0 avg300=0 total=30\n",
        )
        .unwrap();
        let reading = read_cgroup(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(reading.usage_usec, 5000);
        assert_eq!(reading.nr_periods, 10);
        assert_eq!(reading.nr_throttled, 4);
        assert_eq!(reading.throttled_usec, 2500);
        assert_eq!(reading.cap_millis, 4000);
        assert_eq!(reading.cpu.some_usec, 70);
        assert_eq!(reading.memory, PressureTotals::default());
    }
}
