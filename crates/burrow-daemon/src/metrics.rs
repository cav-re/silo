//! Per-sandbox usage as OpenTelemetry metrics, for charts.
//!
//! The reaper publishes every sandbox's totals on its tick and the exporter
//! reads the latest of them on the same period, so each sandbox gets one point
//! per tick. The counters are the same totals the events and the ledger carry,
//! so a chart and the ledger cannot disagree about what was counted, only
//! about when it was read. Each is named `burrow.<entity>.<field>` after the
//! API field it exports, with its unit in the name and counts of events
//! suffixed `_count`, so a Prometheus export reads
//! `burrow_sandbox_cpu_usage_usec_total` rather than growing a suffix. Every
//! figure is the host's: nothing the guest reports is exported.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use opentelemetry::KeyValue;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reading {
    pub sandbox_id: String,
    pub template: String,
    pub lessee: String,
    pub tags: HashMap<String, String>,
    pub cpu_usage_usec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub egress_throttled: u64,
    pub ingress_throttled: u64,
    pub disk_throttled: u64,
    /// Memory the running VM was given, its limit; 0 while it is suspended
    /// or stopped.
    pub memory_mib: u64,
    /// Host memory the VMM holds, as its cgroup or process reads.
    pub memory_resident_bytes: u64,
    pub vcpus: u32,
    /// Over the time since the last publish; filled in by
    /// [`SandboxMetrics::publish`].
    pub cpu_percent: f64,
    /// The running VM's cgroup and page-fault handler, since it started;
    /// filled in by [`SandboxMetrics::publish`] from [`SandboxMetrics::record_vm`].
    pub vm: VmCounters,
}

/// What the host counts of one running VM, from its start: a resumed
/// sandbox's VM is a new one and counts from zero again.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct VmCounters {
    pub cpu_throttled_usec: u64,
    pub cpu_throttled_periods: u64,
    pub cpu_pressure_some_usec: u64,
    pub memory_pressure_some_usec: u64,
    pub io_pressure_some_usec: u64,
    pub memory_faults: u64,
    pub memory_fault_usec: u64,
}

impl VmCounters {
    pub fn of(sample: &burrow_vmm::probe::Sample) -> Self {
        let cgroup = sample.cgroup.unwrap_or_default();
        let faults = sample.faults.unwrap_or_default();
        Self {
            cpu_throttled_usec: cgroup.throttled_usec,
            cpu_throttled_periods: cgroup.nr_throttled,
            cpu_pressure_some_usec: cgroup.cpu.some_usec,
            memory_pressure_some_usec: cgroup.memory.some_usec,
            io_pressure_some_usec: cgroup.io.some_usec,
            memory_faults: faults.served.count,
            memory_fault_usec: faults.served.total_us,
        }
    }
}

impl Reading {
    /// The fixed attributes, then every label as `label.<key>`, so a collector
    /// can group by it and no label can stand in for a fixed one.
    fn attributes(&self, node_id: &str) -> Vec<KeyValue> {
        let mut attributes = vec![
            KeyValue::new("sandbox_id", self.sandbox_id.clone()),
            KeyValue::new("template", self.template.clone()),
            KeyValue::new("node_id", node_id.to_string()),
            KeyValue::new("lessee", self.lessee.clone()),
        ];
        attributes.extend(
            self.tags
                .iter()
                .map(|(key, value)| KeyValue::new(format!("label.{key}"), value.clone())),
        );
        attributes
    }
}

/// The node's warm snapshots and standbys at the reaper's last tick.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WarmReading {
    /// How many snapshots, or builds of them, there are of each build
    /// digest, shape and state.
    pub snapshots: Vec<(WarmKey, u64)>,
    pub standbys: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WarmKey {
    pub build_digest: String,
    /// `<vcpus>x<memory MiB>x<disk MiB>`.
    pub shape: String,
    /// ready, queued, warming or failed.
    pub state: &'static str,
}

impl WarmReading {
    pub fn of(shapes: &[burrow_proto::common::v1::WarmShape], standbys: u64) -> Self {
        let mut counts: std::collections::BTreeMap<WarmKey, u64> = Default::default();
        for shape in shapes {
            let resources = shape.resources.clone().unwrap_or_default();
            let key = WarmKey {
                build_digest: shape.build_digest.clone(),
                shape: format!(
                    "{}x{}x{}",
                    resources.vcpus, resources.mem_mib, resources.disk_mib
                ),
                state: match shape.state() {
                    burrow_proto::common::v1::WarmState::Ready => "ready",
                    burrow_proto::common::v1::WarmState::Queued => "queued",
                    burrow_proto::common::v1::WarmState::Warming => "warming",
                    burrow_proto::common::v1::WarmState::Failed => "failed",
                    burrow_proto::common::v1::WarmState::Unspecified => "unspecified",
                },
            };
            *counts.entry(key).or_default() += 1;
        }
        Self {
            snapshots: counts.into_iter().collect(),
            standbys,
        }
    }
}

/// How a create was served: from a standby, a warm snapshot, or a cold boot,
/// and for a cold boot why no snapshot served it.
pub fn record_create(path: &'static str, cold_reason: &'static str) {
    static CREATES: std::sync::OnceLock<opentelemetry::metrics::Counter<u64>> =
        std::sync::OnceLock::new();
    CREATES
        .get_or_init(|| {
            opentelemetry::global::meter("burrowd")
                .u64_counter("burrow.node.creates_count")
                .with_description(
                    "Creates by how they were served: standby, warm or cold, and for a cold \
                     one why no warm snapshot served it",
                )
                .build()
        })
        .add(
            1,
            &[
                KeyValue::new("path", path),
                KeyValue::new("cold_reason", cold_reason),
            ],
        );
}

/// A suspended sandbox's local state evicted, why, and the disk it freed.
pub fn record_eviction(reason: &'static str, freed_bytes: u64) {
    static EVICTIONS: std::sync::OnceLock<(
        opentelemetry::metrics::Counter<u64>,
        opentelemetry::metrics::Counter<u64>,
    )> = std::sync::OnceLock::new();
    let (evictions, freed) = EVICTIONS.get_or_init(|| {
        let meter = opentelemetry::global::meter("burrowd");
        (
            meter
                .u64_counter("burrow.node.evictions_count")
                .with_description(
                    "Suspended sandboxes whose local state was evicted, by why: watermark, \
                     on_demand or idle",
                )
                .build(),
            meter
                .u64_counter("burrow.node.evicted_bytes")
                .with_description("Disk freed by evicting suspended sandboxes, by why")
                .build(),
        )
    });
    let reason = [KeyValue::new("reason", reason)];
    evictions.add(1, &reason);
    freed.add(freed_bytes, &reason);
}

/// How the node's object-store collector is faring. A collector that cannot
/// finish a pass deletes nothing, so the store grows until it can.
const MAX_ERROR_BYTES: usize = 512;

#[derive(Debug, Default)]
pub struct Collector {
    state: Mutex<CollectorState>,
}

#[derive(Debug, Default, Clone)]
struct CollectorState {
    /// Unix seconds; 0 before the first pass here succeeds.
    succeeded_at: i64,
    error: Option<String>,
    failures: u32,
}

impl Collector {
    pub fn succeeded(&self, at: i64) {
        *self.state.lock().unwrap() = CollectorState {
            succeeded_at: at,
            error: None,
            failures: 0,
        };
    }

    /// Records a failed pass and says how many have failed in a row. The
    /// error is cut to [`MAX_ERROR_BYTES`], since it rides every heartbeat.
    pub fn failed(&self, mut err: String) -> u32 {
        if err.len() > MAX_ERROR_BYTES {
            let mut end = MAX_ERROR_BYTES;
            while !err.is_char_boundary(end) {
                end -= 1;
            }
            err.truncate(end);
        }
        let mut state = self.state.lock().unwrap();
        state.error = Some(err);
        state.failures += 1;
        state.failures
    }

    pub fn succeeded_at(&self) -> i64 {
        self.state.lock().unwrap().succeeded_at
    }

    /// Why the latest pass failed, while it is the latest.
    pub fn error(&self) -> Option<String> {
        self.state.lock().unwrap().error.clone()
    }
}

#[derive(Clone, Default)]
pub struct SandboxMetrics {
    readings: Arc<Mutex<Vec<Reading>>>,
    /// Each sandbox's CPU total at the last publish, and when.
    cpu_marks: Arc<Mutex<HashMap<String, (u64, std::time::Instant)>>>,
    /// Each running VM's counters as the reaper last read them.
    vms: Arc<Mutex<HashMap<String, VmCounters>>>,
    /// The node's CPU ledger at the last reaper tick: (committed, sleeping) millis.
    cpu_ledger: Arc<Mutex<(u64, u64)>>,
    /// Unix seconds the current drain began, or 0 when the node is not draining.
    drain_started: Arc<std::sync::atomic::AtomicI64>,
    warm: Arc<Mutex<WarmReading>>,
    pub collector: Arc<Collector>,
}

impl SandboxMetrics {
    /// Records the node's CPU ledger, which the heartbeat also carries, so an
    /// operator can see a suspended sandbox still holding committed CPU.
    pub fn publish_cpu_ledger(&self, committed_millis: u64, sleeping_millis: u64) {
        *self.cpu_ledger.lock().unwrap() = (committed_millis, sleeping_millis);
    }

    /// Records the node's warm snapshots and standbys.
    pub fn publish_warm(&self, warm: WarmReading) {
        *self.warm.lock().unwrap() = warm;
    }

    /// Records a drain transition. The first second of a drain is kept until it
    /// ends, so repeated `set_drain(true)` calls do not restart the clock.
    pub fn publish_drain(&self, draining: bool, at_unix_s: i64) {
        use std::sync::atomic::Ordering;
        if draining {
            let _ = self.drain_started.compare_exchange(
                0,
                at_unix_s,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        } else {
            self.drain_started.store(0, Ordering::Relaxed);
        }
    }

    /// Records what the host counts of sandbox `id`'s running VM, or that it
    /// has none.
    pub fn record_vm(&self, id: &str, counters: Option<VmCounters>) {
        let mut vms = self.vms.lock().unwrap();
        match counters {
            Some(counters) => vms.insert(id.to_string(), counters),
            None => vms.remove(id),
        };
    }

    pub fn publish(&self, mut readings: Vec<Reading>) {
        let now = std::time::Instant::now();
        {
            let mut vms = self.vms.lock().unwrap();
            vms.retain(|id, _| readings.iter().any(|reading| &reading.sandbox_id == id));
            for reading in &mut readings {
                reading.vm = vms.get(&reading.sandbox_id).copied().unwrap_or_default();
            }
        }
        let mut marks = self.cpu_marks.lock().unwrap();
        for reading in &mut readings {
            if let Some((usec, at)) = marks.get(&reading.sandbox_id) {
                reading.cpu_percent = crate::sandbox::stats::cpu_percent(
                    reading.cpu_usage_usec.saturating_sub(*usec),
                    now.saturating_duration_since(*at),
                    reading.vcpus,
                );
            }
        }
        *marks = readings
            .iter()
            .map(|reading| (reading.sandbox_id.clone(), (reading.cpu_usage_usec, now)))
            .collect();
        *self.readings.lock().unwrap() = readings;
    }

    /// Registers the instruments on the global meter. Without an exporter the
    /// global meter is a no-op and nothing is read.
    pub fn register(
        &self,
        node_id: Arc<Mutex<String>>,
        cold_boots: Arc<crate::coldboot::ColdBoots>,
    ) {
        let meter = opentelemetry::global::meter("burrowd");
        let observe = |pick: fn(&Reading) -> u64| {
            let readings = Arc::clone(&self.readings);
            let node_id = Arc::clone(&node_id);
            move |observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>| {
                let node_id = node_id.lock().unwrap().clone();
                for reading in readings.lock().unwrap().iter() {
                    observer.observe(pick(reading), &reading.attributes(&node_id));
                }
            }
        };
        meter
            .u64_observable_counter("burrow.sandbox.cpu_usage_usec")
            .with_description("Host CPU time the sandbox's VM has used")
            .with_callback(observe(|r| r.cpu_usage_usec))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.rx_bytes")
            .with_description("Bytes the sandbox has received")
            .with_callback(observe(|r| r.rx_bytes))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.tx_bytes")
            .with_description("Bytes the sandbox has sent, allowed or not")
            .with_callback(observe(|r| r.tx_bytes))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.egress_throttled_count")
            .with_description("Times the sandbox's egress limit held back what it sent")
            .with_callback(observe(|r| r.egress_throttled))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.ingress_throttled_count")
            .with_description("Times the sandbox's ingress limit held back what it received")
            .with_callback(observe(|r| r.ingress_throttled))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.disk_throttled_count")
            .with_description("Times the sandbox's disk limit held back its drives' requests")
            .with_callback(observe(|r| r.disk_throttled))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.cpu_throttled_usec")
            .with_description(
                "Time the sandbox's VM was held back by its CPU cap, since the VM started",
            )
            .with_callback(observe(|r| r.vm.cpu_throttled_usec))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.cpu_throttled_periods_count")
            .with_description(
                "Scheduling periods in which the sandbox's VM used up its CPU cap, since the VM started",
            )
            .with_callback(observe(|r| r.vm.cpu_throttled_periods))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.cpu_pressure_usec")
            .with_description(
                "Time some of the sandbox's VM threads were waiting for a CPU, since the VM started",
            )
            .with_callback(observe(|r| r.vm.cpu_pressure_some_usec))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.memory_pressure_usec")
            .with_description(
                "Time some of the sandbox's VM threads were stalled on host memory, since the VM started",
            )
            .with_callback(observe(|r| r.vm.memory_pressure_some_usec))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.io_pressure_usec")
            .with_description(
                "Time some of the sandbox's VM threads were stalled on host I/O, since the VM started",
            )
            .with_callback(observe(|r| r.vm.io_pressure_some_usec))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.memory_faults_count")
            .with_description(
                "Guest memory faults served from a snapshot on demand, since the VM was restored",
            )
            .with_callback(observe(|r| r.vm.memory_faults))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.memory_fault_usec")
            .with_description(
                "Time spent serving guest memory faults from a snapshot, since the VM was restored",
            )
            .with_callback(observe(|r| r.vm.memory_fault_usec))
            .build();
        meter
            .u64_observable_gauge("burrow.sandbox.memory_mib")
            .with_description("Memory the sandbox's running VM was given: its limit")
            .with_callback(observe(|r| r.memory_mib))
            .build();
        meter
            .u64_observable_gauge("burrow.sandbox.memory_resident_bytes")
            .with_description("Host memory the sandbox's running VM holds")
            .with_callback(observe(|r| r.memory_resident_bytes))
            .build();
        {
            let readings = Arc::clone(&self.readings);
            let node_id = Arc::clone(&node_id);
            meter
                .f64_observable_gauge("burrow.sandbox.cpu_percent")
                .with_description(
                    "Host CPU the sandbox's VM used since the last reading, as a percentage of its vCPUs",
                )
                .with_callback(move |observer| {
                    let node_id = node_id.lock().unwrap().clone();
                    for reading in readings.lock().unwrap().iter() {
                        observer.observe(reading.cpu_percent, &reading.attributes(&node_id));
                    }
                })
                .build();
        }

        let node = |pick: fn(&SandboxMetrics) -> u64| {
            let metrics = self.clone();
            let node_id = Arc::clone(&node_id);
            move |observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>| {
                let node_id = node_id.lock().unwrap().clone();
                observer.observe(pick(&metrics), &[KeyValue::new("node_id", node_id)]);
            }
        };
        meter
            .u64_observable_gauge("burrow.node.gc_succeeded_at_unix_ms")
            .with_description(
                "When the node's object-store collector last finished a pass; 0 before the first",
            )
            .with_callback(node(|m| (m.collector.succeeded_at().max(0) as u64) * 1000))
            .build();
        meter
            .u64_observable_gauge("burrow.node.gc_stalled")
            .with_description("1 while the node's latest object-store collection failed")
            .with_callback(node(|m| u64::from(m.collector.error().is_some())))
            .build();

        let boots = |pick: fn(&crate::coldboot::ColdBoots) -> u64| {
            let cold_boots = Arc::clone(&cold_boots);
            let node_id = Arc::clone(&node_id);
            move |observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>| {
                let node_id = node_id.lock().unwrap().clone();
                observer.observe(pick(&cold_boots), &[KeyValue::new("node_id", node_id)]);
            }
        };
        meter
            .u64_observable_gauge("burrow.node.cold_boots_waiting")
            .with_description("Cold boots waiting for a --cold-boots slot")
            .with_callback(boots(crate::coldboot::ColdBoots::waiting))
            .build();
        meter
            .u64_observable_gauge("burrow.node.cold_boots_running")
            .with_description("Cold boots holding a --cold-boots slot")
            .with_callback(boots(crate::coldboot::ColdBoots::running))
            .build();

        meter
            .u64_observable_gauge("burrow.node.committed_cpu_millis")
            .with_description(
                "Host CPU committed on this node, in millicores: its running sandboxes, creates \
                 and standbys, and its suspended sandboxes unless --cpu-suspend-release is on",
            )
            .with_callback(node(|m| m.cpu_ledger.lock().unwrap().0))
            .build();
        meter
            .u64_observable_gauge("burrow.node.sleeping_cpu_millis")
            .with_description(
                "Host CPU this node's suspended sandboxes would need if they all woke, in millicores",
            )
            .with_callback(node(|m| m.cpu_ledger.lock().unwrap().1))
            .build();
        meter
            .u64_observable_gauge("burrow.node.drain_started_at_unix_ms")
            .with_description("When the node's current drain began; 0 when it is not draining")
            .with_callback(node(|m| {
                u64::try_from(m.drain_started.load(std::sync::atomic::Ordering::Relaxed))
                    .unwrap_or(0)
                    * 1000
            }))
            .build();
        meter
            .u64_observable_gauge("burrow.node.standbys")
            .with_description("Warm snapshots restored and paused, waiting for a create")
            .with_callback(node(|m| m.warm.lock().unwrap().standbys))
            .build();
        {
            let warm = Arc::clone(&self.warm);
            let node_id = Arc::clone(&node_id);
            meter
                .u64_observable_gauge("burrow.node.warm_snapshots")
                .with_description(
                    "Warm snapshots on the node, and builds of them, by build digest, shape and \
                     state",
                )
                .with_callback(move |observer| {
                    let node_id = node_id.lock().unwrap().clone();
                    for (key, count) in &warm.lock().unwrap().snapshots {
                        observer.observe(
                            *count,
                            &[
                                KeyValue::new("node_id", node_id.clone()),
                                KeyValue::new("build_digest", key.build_digest.clone()),
                                KeyValue::new("shape", key.shape.clone()),
                                KeyValue::new("state", key.state),
                            ],
                        );
                    }
                })
                .build();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_collector_is_stalled_from_a_failed_pass_until_one_succeeds() {
        let collector = Collector::default();
        assert_eq!((collector.succeeded_at(), collector.error()), (0, None));
        collector.succeeded(100);
        assert_eq!(collector.failed("unreadable manifest".into()), 1);
        assert_eq!(collector.failed("unreadable manifest".into()), 2);
        assert_eq!(collector.succeeded_at(), 100);
        assert_eq!(collector.error().as_deref(), Some("unreadable manifest"));
        collector.succeeded(200);
        assert_eq!((collector.succeeded_at(), collector.error()), (200, None));
        assert_eq!(collector.failed("again".into()), 1);
    }

    #[test]
    fn a_collector_error_is_cut_on_a_character_boundary() {
        let collector = Collector::default();
        collector.failed(format!("x{}", "é".repeat(600)));
        let error = collector.error().unwrap();
        assert_eq!(error.len(), 511);
        assert!(error.ends_with('é'));
    }

    #[test]
    fn cpu_percent_is_over_the_time_between_publishes() {
        let metrics = SandboxMetrics::default();
        let reading = |cpu_usage_usec| Reading {
            sandbox_id: "sbx_1".into(),
            vcpus: 2,
            cpu_usage_usec,
            ..Default::default()
        };
        metrics.publish(vec![reading(0)]);
        assert_eq!(metrics.readings.lock().unwrap()[0].cpu_percent, 0.0);
        std::thread::sleep(std::time::Duration::from_millis(50));
        metrics.publish(vec![reading(100_000)]);
        let percent = metrics.readings.lock().unwrap()[0].cpu_percent;
        assert!(percent > 0.0 && percent <= 100.0, "{percent}");
    }

    #[test]
    fn a_drain_keeps_its_first_start_until_it_ends() {
        let metrics = SandboxMetrics::default();
        metrics.publish_drain(true, 100);
        assert_eq!(
            metrics
                .drain_started
                .load(std::sync::atomic::Ordering::Relaxed),
            100
        );
        metrics.publish_drain(true, 200);
        assert_eq!(
            metrics
                .drain_started
                .load(std::sync::atomic::Ordering::Relaxed),
            100
        );
        metrics.publish_drain(false, 300);
        assert_eq!(
            metrics
                .drain_started
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn a_vms_counters_ride_its_reading_until_it_has_none() {
        let metrics = SandboxMetrics::default();
        let reading = |id: &str| Reading {
            sandbox_id: id.into(),
            ..Default::default()
        };
        let counters = VmCounters {
            cpu_throttled_usec: 5,
            ..Default::default()
        };
        metrics.record_vm("sbx_1", Some(counters));
        metrics.record_vm("sbx_2", Some(counters));
        metrics.publish(vec![reading("sbx_1")]);
        assert_eq!(metrics.readings.lock().unwrap()[0].vm, counters);
        assert!(!metrics.vms.lock().unwrap().contains_key("sbx_2"));
        metrics.record_vm("sbx_1", None);
        metrics.publish(vec![reading("sbx_1")]);
        assert_eq!(
            metrics.readings.lock().unwrap()[0].vm,
            VmCounters::default()
        );
    }

    #[test]
    fn the_cpu_ledger_keeps_committed_and_sleeping_apart() {
        let metrics = SandboxMetrics::default();
        metrics.publish_cpu_ledger(4_000, 1_500);
        assert_eq!(*metrics.cpu_ledger.lock().unwrap(), (4_000, 1_500));
    }

    #[test]
    fn labels_become_prefixed_attributes_beside_the_fixed_ones() {
        let reading = Reading {
            sandbox_id: "sbx_1".into(),
            template: "alpine".into(),
            tags: HashMap::from([
                ("customer".into(), "acme".into()),
                ("template".into(), "spoofed".into()),
            ]),
            ..Default::default()
        };
        let attributes: HashMap<String, String> = reading
            .attributes("node_a")
            .into_iter()
            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
            .collect();
        assert_eq!(attributes["label.customer"], "acme");
        assert_eq!(attributes["label.template"], "spoofed");
        assert_eq!(attributes["template"], "alpine");
        assert_eq!(attributes["node_id"], "node_a");
        assert_eq!(attributes["sandbox_id"], "sbx_1");
        assert_eq!(attributes["lessee"], "");
        assert_eq!(attributes.len(), 6);
    }
}
