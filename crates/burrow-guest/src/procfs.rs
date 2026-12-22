//! Parsing what a Linux guest's `/proc` and kernel log say about its health,
//! for [`crate::linux`]'s Diagnose. Plain text in, figures out, so it is
//! tested on any machine.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use burrow_proto::guest::v1 as guestpb;

/// Kernel log lines kept, the newest.
const KERNEL_LINES: usize = 32;
/// Lines kept after an RCU stall's first, which names only the CPUs: the
/// ones after say how long and in what.
const STALL_DETAIL_LINES: usize = 4;
const TOP: usize = 5;

/// One CPU's line of `/proc/stat`, in clock ticks.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CpuTimes {
    total: u64,
    idle: u64,
    iowait: u64,
    steal: u64,
}

impl CpuTimes {
    pub fn use_since(&self, before: &Self, hz: u64, cpu: i32) -> guestpb::CpuUse {
        let total = self.total.saturating_sub(before.total);
        let percent = |ticks: u64| match total {
            0 => 0.0,
            total => ticks as f64 * 100.0 / total as f64,
        };
        let idle = self.idle.saturating_sub(before.idle);
        let iowait = self.iowait.saturating_sub(before.iowait);
        guestpb::CpuUse {
            cpu,
            busy_percent: percent(total.saturating_sub(idle + iowait)),
            steal_percent: percent(self.steal.saturating_sub(before.steal)),
            iowait_percent: percent(iowait),
            steal_ms: self.steal * 1_000 / hz,
        }
    }
}

/// The `cpu` lines of `/proc/stat`: -1 for the total, then each CPU. Guest
/// time is already counted in user and nice, so it is left out of the total.
pub fn cpu_times(stat: &str) -> Vec<(i32, CpuTimes)> {
    stat.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?.strip_prefix("cpu")?;
            let cpu = match name {
                "" => -1,
                index => index.parse().ok()?,
            };
            let ticks: Vec<u64> = fields.take(8).map_while(|f| f.parse().ok()).collect();
            let at = |index: usize| ticks.get(index).copied().unwrap_or(0);
            Some((
                cpu,
                CpuTimes {
                    total: ticks.iter().sum(),
                    idle: at(3),
                    iowait: at(4),
                    steal: at(7),
                },
            ))
        })
        .collect()
}

pub fn loadavg(text: &str) -> Option<(f64, f64, f64)> {
    let mut fields = text.split_whitespace().map(|f| f.parse().ok());
    Some((fields.next()??, fields.next()??, fields.next()??))
}

/// A `/proc/pressure` file; not known where the kernel keeps none.
pub fn pressure(text: &str) -> guestpb::Pressure {
    let mut pressure = guestpb::Pressure::default();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let kind = fields.next();
        let (mut avg10, mut total) = (0.0, 0);
        for field in fields {
            match field.split_once('=') {
                Some(("avg10", value)) => avg10 = value.parse().unwrap_or(0.0),
                Some(("total", value)) => total = value.parse().unwrap_or(0),
                _ => {}
            }
        }
        match kind {
            Some("some") => (pressure.some_avg10, pressure.some_total_us) = (avg10, total),
            Some("full") => (pressure.full_avg10, pressure.full_total_us) = (avg10, total),
            _ => continue,
        }
        pressure.is_known = true;
    }
    pressure
}

/// A `/dev/kmsg` record: `level,seq,usec,flags;text`, then any
/// continuation lines of key=value pairs, which are dropped.
fn kernel_line(record: &str) -> Option<guestpb::KernelLine> {
    let (prefix, rest) = record.split_once(';')?;
    let usec: u64 = prefix.split(',').nth(2)?.parse().ok()?;
    let text = rest.split('\n').next().unwrap_or_default();
    Some(guestpb::KernelLine {
        at_secs: usec as f64 / 1e6,
        text: text.replace("\\x09", "\t"),
    })
}

fn is_stall(text: &str) -> bool {
    const PATTERNS: [&str; 7] = [
        "stall",
        "lockup",
        "LOCKUP",
        "blocked for more than",
        "hung_task",
        "Out of memory",
        "Killed process",
    ];
    PATTERNS.iter().any(|pattern| text.contains(pattern)) || text.contains("oom-kill")
}

/// Whether a line follows an RCU stall report's first: the CPUs held, the
/// grace period's age in jiffies, the tasks blocking it.
fn is_stall_detail(text: &str) -> bool {
    text.starts_with("rcu:") || text.starts_with('\t') || text.contains("jiffies")
}

/// The newest stall reports in `records`, oldest first.
pub fn stalls<'a>(records: impl Iterator<Item = &'a str>) -> Vec<guestpb::KernelLine> {
    let mut kept = VecDeque::with_capacity(KERNEL_LINES);
    let mut detail = 0;
    for line in records.filter_map(kernel_line) {
        let is_kept = if is_stall(&line.text) {
            detail = if line.text.contains("rcu") {
                STALL_DETAIL_LINES
            } else {
                0
            };
            true
        } else if detail > 0 && is_stall_detail(&line.text) {
            detail -= 1;
            true
        } else {
            detail = 0;
            false
        };
        if is_kept {
            if kept.len() == KERNEL_LINES {
                kept.pop_front();
            }
            kept.push_back(line);
        }
    }
    kept.into()
}

/// The name and utime + stime of a `/proc/<pid>/stat` line. The name is in
/// parentheses and may hold either, so the fields after it are found from
/// the last.
pub fn process_ticks(stat: &str) -> Option<(String, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let mut fields = stat.get(close + 1..)?.split_whitespace().skip(11);
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some((name, utime + stime))
}

pub fn top(
    before: &HashMap<u32, (String, u64)>,
    after: &HashMap<u32, (String, u64)>,
    sample: Duration,
    hz: u64,
) -> Vec<guestpb::ProcessUse> {
    let secs = sample.as_secs_f64().max(f64::EPSILON);
    let mut used: Vec<_> = after
        .iter()
        .filter_map(|(pid, (name, ticks))| {
            let delta = ticks.saturating_sub(before.get(pid)?.1);
            (delta > 0).then(|| guestpb::ProcessUse {
                pid: *pid,
                name: name.clone(),
                cpu_percent: delta as f64 / hz as f64 / secs * 100.0,
            })
        })
        .collect();
    used.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent));
    used.truncate(TOP);
    used
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  100 0 50 800 20 0 0 30 0 0\n\
                        cpu0 60 0 30 380 10 0 0 20 0 0\n\
                        cpu1 40 0 20 420 10 0 0 10 0 0\n\
                        intr 12345\n";

    #[test]
    fn cpu_lines_are_read_with_the_total_first() {
        let times = cpu_times(STAT);
        assert_eq!(
            times.iter().map(|(cpu, _)| *cpu).collect::<Vec<_>>(),
            [-1, 0, 1]
        );
        assert_eq!(
            times[0].1,
            CpuTimes {
                total: 1000,
                idle: 800,
                iowait: 20,
                steal: 30,
            }
        );
    }

    #[test]
    fn use_is_the_share_of_ticks_over_the_sample() {
        let before = CpuTimes {
            total: 1000,
            idle: 800,
            iowait: 20,
            steal: 30,
        };
        let after = CpuTimes {
            total: 1200,
            idle: 850,
            iowait: 30,
            steal: 130,
        };
        let used = after.use_since(&before, 100, 0);
        assert_eq!(used.busy_percent, 70.0);
        assert_eq!(used.steal_percent, 50.0);
        assert_eq!(used.iowait_percent, 5.0);
        assert_eq!(used.steal_ms, 1_300);
    }

    #[test]
    fn pressure_reads_some_and_full() {
        let text = "some avg10=12.50 avg60=3.00 avg300=1.00 total=4500000\n\
                    full avg10=2.25 avg60=0.00 avg300=0.00 total=900\n";
        let pressure = pressure(text);
        assert!(pressure.is_known);
        assert_eq!(
            (pressure.some_avg10, pressure.some_total_us),
            (12.5, 4_500_000)
        );
        assert_eq!((pressure.full_avg10, pressure.full_total_us), (2.25, 900));
        assert!(!super::pressure("").is_known);
    }

    #[test]
    fn load_averages_are_the_first_three_fields() {
        assert_eq!(
            loadavg("7.98 4.12 1.50 9/210 4242\n"),
            Some((7.98, 4.12, 1.5))
        );
        assert_eq!(loadavg(""), None);
    }

    #[test]
    fn a_kernel_record_gives_its_time_and_first_line() {
        let line =
            kernel_line("4,1234,177061000,-;watchdog: BUG: soft lockup\n SUBSYSTEM=cpu\n").unwrap();
        assert_eq!(line.at_secs, 177.061);
        assert_eq!(line.text, "watchdog: BUG: soft lockup");
        assert!(kernel_line("garbage").is_none());
    }

    #[test]
    fn stall_reports_are_kept_with_their_detail() {
        let records = [
            "6,1,1000000,-;rcu: Hierarchical RCU implementation.\n",
            "3,2,250000000,-;rcu: INFO: rcu_preempt self-detected stall on CPU\n",
            "3,3,250000001,-;rcu: \\x094-....: (44267 ticks this GP) idle=1234\n",
            "3,4,250000002,-;\\x09(t=44267 jiffies g=8001 q=12 ncpus=8)\n",
            "6,5,250000003,-;eth0: link up\n",
            "3,6,260000000,-;INFO: task kworker:12 blocked for more than 120 seconds.\n",
            "3,7,270000000,-;Out of memory: Killed process 77 (blender)\n",
            "6,8,270000001,-;rcu: RCU callbacks offloaded\n",
        ];
        let kept = stalls(records.into_iter());
        let texts: Vec<_> = kept.iter().map(|line| line.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "rcu: INFO: rcu_preempt self-detected stall on CPU",
                "rcu: \t4-....: (44267 ticks this GP) idle=1234",
                "\t(t=44267 jiffies g=8001 q=12 ncpus=8)",
                "INFO: task kworker:12 blocked for more than 120 seconds.",
                "Out of memory: Killed process 77 (blender)",
            ]
        );
        assert_eq!(kept[0].at_secs, 250.0);
    }

    #[test]
    fn only_the_newest_stall_lines_are_kept() {
        let records: Vec<String> = (0..40)
            .map(|n| format!("3,{n},{n}000000,-;watchdog: BUG: soft lockup #{n}\n"))
            .collect();
        let kept = stalls(records.iter().map(String::as_str));
        assert_eq!(kept.len(), KERNEL_LINES);
        assert_eq!(kept[0].text, "watchdog: BUG: soft lockup #8");
    }

    #[test]
    fn a_process_name_may_hold_parentheses_and_spaces() {
        let stat = "4242 (my (odd) proc) R 1 4242 4242 0 -1 4194304 100 0 0 0 150 25 0 0 20 0 1";
        assert_eq!(
            process_ticks(stat),
            Some(("my (odd) proc".to_string(), 175))
        );
    }

    #[test]
    fn the_top_processes_are_by_cpu_over_the_sample() {
        let before = HashMap::from([
            (1, ("init".to_string(), 10)),
            (2, ("blender".to_string(), 100)),
            (3, ("idle".to_string(), 5)),
        ]);
        let after = HashMap::from([
            (1, ("init".to_string(), 12)),
            (2, ("blender".to_string(), 300)),
            (3, ("idle".to_string(), 5)),
            (4, ("new".to_string(), 50)),
        ]);
        let top = top(&before, &after, Duration::from_millis(500), 100);
        assert_eq!(
            top.iter()
                .map(|p| (p.name.as_str(), p.cpu_percent))
                .collect::<Vec<_>>(),
            [("blender", 400.0), ("init", 4.0)]
        );
    }
}
