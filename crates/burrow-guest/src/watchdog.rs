//! How late the agent's own timer wakes.
//!
//! A thread sleeps a fixed period and measures how much later than asked it
//! woke. A guest whose vCPUs get no host CPU, or are stuck inside the guest
//! kernel, wakes late by as long as they were held, which nothing else in the
//! guest records once they run again. The figures cover the window since the
//! last handshake began.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use burrow_proto::guest::v1 as guestpb;

const PERIOD: Duration = Duration::from_millis(250);
/// A wakeup at least this late is kept among the recent ones.
const NOTABLE_LATE_MS: u64 = 1_000;
const RECENT: usize = 16;
/// Bucket `i` holds lateness under `2^i` ms and at least `2^(i-1)`; the last
/// takes everything above.
const BUCKETS: usize = 24;

/// Bumped by every handshake. A tick that slept across one is not counted: a
/// restored guest resumes mid-sleep, and the snapshot's pause is not lateness.
static EPOCH: AtomicU64 = AtomicU64::new(0);

static STATS: Mutex<Window> = Mutex::new(Window::new());

#[derive(Clone, Copy, Default)]
struct Late {
    monotonic_ns: u64,
    at_unix_ms: i64,
    late_ms: u64,
}

struct Window {
    wakeups: u64,
    late_wakeups: u64,
    max_late_ms: u64,
    buckets: [u64; BUCKETS],
    recent: [Late; RECENT],
    /// Wakeups ever put in `recent`; the next goes at this modulo its length.
    noted: usize,
}

impl Window {
    const fn new() -> Self {
        Self {
            wakeups: 0,
            late_wakeups: 0,
            max_late_ms: 0,
            buckets: [0; BUCKETS],
            recent: [Late {
                monotonic_ns: 0,
                at_unix_ms: 0,
                late_ms: 0,
            }; RECENT],
            noted: 0,
        }
    }

    fn record(&mut self, late: Duration, monotonic_ns: u64, at_unix_ms: i64) {
        let late_ms = late.as_millis() as u64;
        self.wakeups += 1;
        if late > PERIOD {
            self.late_wakeups += 1;
        }
        self.max_late_ms = self.max_late_ms.max(late_ms);
        self.buckets[bucket(late_ms)] += 1;
        if late_ms >= NOTABLE_LATE_MS {
            self.recent[self.noted % RECENT] = Late {
                monotonic_ns,
                at_unix_ms,
                late_ms,
            };
            self.noted += 1;
        }
    }

    fn scheduling(&self) -> guestpb::Scheduling {
        let kept = self.noted.min(RECENT);
        let recent = (self.noted - kept..self.noted)
            .map(|index| self.recent[index % RECENT])
            .map(|late| guestpb::LateWakeup {
                monotonic_ns: late.monotonic_ns,
                at_unix_ms: late.at_unix_ms,
                late_ms: late.late_ms,
            })
            .collect();
        guestpb::Scheduling {
            period_ms: PERIOD.as_millis() as u32,
            wakeups: self.wakeups,
            late_wakeups: self.late_wakeups,
            max_late_ms: self.max_late_ms,
            p99_late_ms: percentile(&self.buckets, 99).min(self.max_late_ms),
            recent,
        }
    }
}

fn bucket(late_ms: u64) -> usize {
    match late_ms {
        0 => 0,
        ms => (64 - ms.leading_zeros() as usize).min(BUCKETS - 1),
    }
}

/// The upper bound of the bucket holding the `pct`th percentile: an
/// estimate no lower than the real figure.
fn percentile(buckets: &[u64; BUCKETS], pct: u64) -> u64 {
    let total: u64 = buckets.iter().sum();
    if total == 0 {
        return 0;
    }
    let rank = (total * pct).div_ceil(100);
    let mut seen = 0;
    for (index, count) in buckets.iter().enumerate() {
        seen += count;
        if seen >= rank {
            return (1u64 << index).saturating_sub(1);
        }
    }
    u64::MAX
}

/// Starts the timer thread, once.
pub fn start() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let spawned = std::thread::Builder::new()
            .name("burrow-watchdog".into())
            .spawn(run);
        if let Err(err) = spawned {
            tracing::warn!(%err, "could not start the scheduling watchdog");
        }
    });
}

fn run() {
    loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        let asleep = Instant::now();
        std::thread::sleep(PERIOD);
        let late = asleep.elapsed().saturating_sub(PERIOD);
        if EPOCH.load(Ordering::Acquire) != epoch {
            continue;
        }
        let at_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as i64);
        STATS
            .lock()
            .unwrap()
            .record(late, crate::progress::monotonic_ns(), at_unix_ms);
    }
}

/// Starts a new window, as a handshake begins.
pub fn new_window() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    *STATS.lock().unwrap() = Window::new();
}

/// The window so far.
pub fn scheduling() -> guestpb::Scheduling {
    STATS.lock().unwrap().scheduling()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lateness_falls_in_power_of_two_buckets() {
        assert_eq!(bucket(0), 0);
        assert_eq!(bucket(1), 1);
        assert_eq!(bucket(3), 2);
        assert_eq!(bucket(4), 3);
        assert_eq!(bucket(1_000), 10);
        assert_eq!(bucket(u64::MAX), BUCKETS - 1);
    }

    #[test]
    fn the_99th_percentile_is_the_bound_of_its_bucket() {
        let mut window = Window::new();
        for _ in 0..99 {
            window.record(Duration::ZERO, 0, 0);
        }
        assert_eq!(window.scheduling().p99_late_ms, 0);
        window.record(Duration::from_millis(300), 0, 0);
        window.record(Duration::from_millis(300), 0, 0);
        let scheduling = window.scheduling();
        assert_eq!(scheduling.p99_late_ms, 300);
        assert_eq!((scheduling.wakeups, scheduling.late_wakeups), (101, 2));
        assert_eq!(scheduling.max_late_ms, 300);
    }

    #[test]
    fn only_the_newest_notable_wakeups_are_kept_oldest_first() {
        let mut window = Window::new();
        window.record(Duration::from_millis(999), 1, 1);
        assert!(window.scheduling().recent.is_empty());
        for n in 0..20u64 {
            window.record(Duration::from_secs(1 + n), n, n as i64);
        }
        let recent = window.scheduling().recent;
        assert_eq!(recent.len(), RECENT);
        assert_eq!(recent.first().unwrap().late_ms, 5_000);
        assert_eq!(recent.last().unwrap().late_ms, 20_000);
        assert_eq!(window.scheduling().max_late_ms, 20_000);
    }
}
