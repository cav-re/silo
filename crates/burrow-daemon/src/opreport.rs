//! Where a sandbox's create, boot, resume, suspend or exec start spends its time, and
//! what the host and guest looked like while it did.
//!
//! An operation carries an [`OpTrace`] that its steps mark as they finish.
//! Its VM, once there is one, is read at the start and at the end: the
//! cgroup's CPU and pressure counters, the vCPU threads and the page-fault
//! handler's counts, so the report holds what changed in between for the
//! price of two readings. Each handshake streams the guest's steps beside
//! it, so the last step the guest reached is known even when no answer
//! comes. Only once an operation is slower than the node's threshold does
//! anything more happen: the host is read once a second, and the guest is
//! asked about itself. A slow operation's report is kept with its sandbox
//! and announced as an event.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use burrow_proto::api::v1 as api;
use burrow_proto::guest::v1 as guestpb;
use burrow_vmm::probe::{HostReading, Probe, Sample};

/// `--slow-operation-secs`'s default.
pub const DEFAULT_THRESHOLD: Duration = Duration::from_secs(10);
/// Where a sandbox's last slow report is kept, in its working directory.
pub const REPORT_FILE: &str = "operation-report.pb";
/// How often a slow operation's host is read.
const SAMPLE_EVERY: Duration = Duration::from_secs(1);
/// A slow operation's readings kept at most; past it the newest are dropped.
const MAX_SAMPLES: usize = 300;
/// How often a slow operation asks its guest about itself until it answers.
const DIAGNOSE_EVERY: Duration = Duration::from_secs(5);
/// How long the guest gets to answer, its sample included.
pub const DIAGNOSE_TIMEOUT: Duration = Duration::from_secs(10);
/// The CPU sample a diagnosis asks the guest for.
pub const DIAGNOSE_SAMPLE_MS: u32 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Create,
    Boot,
    Resume,
    Suspend,
    Exec,
}

impl Operation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Boot => "boot",
            Self::Resume => "resume",
            Self::Suspend => "suspend",
            Self::Exec => "exec",
        }
    }
}

/// One operation on one sandbox, timed as it goes. Clones share it, so a
/// task watching the operation sees what the operation marks. One made with
/// [`OpTrace::off`] records nothing.
#[derive(Clone, Default)]
pub struct OpTrace(Option<Arc<Traced>>);

struct Traced {
    operation: Operation,
    sandbox_id: String,
    began: Instant,
    began_unix_ms: i64,
    threshold: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    hypervisor: String,
    stages: Vec<api::OperationStage>,
    last_mark: Duration,
    guest: GuestTimeline,
    probe: Option<Probe>,
    baseline: Option<Reading>,
    previous: Option<Reading>,
    samples: Vec<api::HostSample>,
    guest_evidence: Option<api::GuestEvidence>,
    is_finished: bool,
}

#[derive(Clone)]
struct Reading {
    at: Instant,
    vm: Sample,
    host: HostReading,
}

impl Reading {
    fn take(probe: &Probe) -> Self {
        Self {
            at: Instant::now(),
            vm: probe.sample(),
            host: HostReading::read(),
        }
    }
}

/// The guest's steps of the handshake under way, placed on the host's clock.
#[derive(Default)]
struct GuestTimeline {
    handshake_id: u64,
    /// When the handshake was sent, from the operation's start.
    sent: Duration,
    /// The host's clock minus the guest's, in nanoseconds, at its smallest:
    /// the update that spent least time in transit.
    offset_ns: Option<i128>,
    began_monotonic_ns: u64,
    steps: Vec<guestpb::HandshakeStep>,
}

impl GuestTimeline {
    /// Each step, its start moved onto the operation's clock: by the
    /// clocks' offset where an update said it, otherwise from when the
    /// handshake was sent.
    fn placed(&self) -> Vec<api::OperationStage> {
        let began_us = match self.offset_ns {
            Some(offset) => ((i128::from(self.began_monotonic_ns) + offset) / 1000).max(0) as u64,
            None => self.sent.as_micros() as u64,
        };
        self.steps
            .iter()
            .map(|step| api::OperationStage {
                name: step.name.clone(),
                started_us: began_us + step.started_us,
                took_us: step.took_us,
                detail: match (step.is_done, step.error.is_empty()) {
                    (false, _) => "still running".into(),
                    (true, false) => step.error.clone(),
                    (true, true) => String::new(),
                },
            })
            .collect()
    }
}

impl OpTrace {
    pub fn start(operation: Operation, sandbox_id: &str, threshold: Duration) -> Self {
        Self(Some(Arc::new(Traced {
            operation,
            sandbox_id: sandbox_id.to_string(),
            began: Instant::now(),
            began_unix_ms: burrow_common::unix_now_ms(),
            threshold,
            state: Mutex::default(),
        })))
    }

    pub fn off() -> Self {
        Self(None)
    }

    fn with<T: Default>(&self, act: impl FnOnce(&Traced, &mut State) -> T) -> T {
        match &self.0 {
            Some(traced) => act(traced, &mut traced.state.lock().unwrap()),
            None => T::default(),
        }
    }

    pub fn operation(&self) -> Option<Operation> {
        self.0.as_ref().map(|traced| traced.operation)
    }

    pub fn sandbox_id(&self) -> &str {
        self.0.as_ref().map_or("", |traced| &traced.sandbox_id)
    }

    pub fn threshold(&self) -> Duration {
        self.0
            .as_ref()
            .map_or(Duration::MAX, |traced| traced.threshold)
    }

    pub fn elapsed(&self) -> Duration {
        self.0
            .as_ref()
            .map_or(Duration::ZERO, |traced| traced.began.elapsed())
    }

    pub fn set_hypervisor(&self, hypervisor: &str) {
        self.with(|_, state| state.hypervisor = hypervisor.to_string());
    }

    /// Charges the time since the last mark to `name`.
    pub fn mark(&self, name: &str) {
        self.with(|traced, state| {
            let now = traced.began.elapsed();
            state
                .stages
                .push(stage(name, state.last_mark, now, String::new()));
            state.last_mark = now;
        });
    }

    /// Takes `phases`, timed from the operation's start, as its stages, one
    /// after another. A phase that ran inside or beside the one before it
    /// is told in that one's detail.
    pub fn import(&self, phases: &burrow_vmm::Phases) {
        self.with(|_, state| {
            let mut at = Duration::ZERO;
            let mut stages: Vec<api::OperationStage> = Vec::new();
            for phase in phases.marks() {
                match stages.last_mut().filter(|_| phase.is_nested) {
                    Some(last) => {
                        let sep = if last.detail.is_empty() { "" } else { " " };
                        last.detail += &format!(
                            "{sep}{}={:.1}ms",
                            phase.name,
                            phase.took.as_secs_f64() * 1000.0
                        );
                    }
                    None => {
                        stages.push(stage(phase.name, at, at + phase.took, String::new()));
                        at += phase.took;
                    }
                }
            }
            stages.extend(std::mem::take(&mut state.stages));
            stages.sort_by_key(|stage| stage.started_us);
            state.stages = stages;
            state.last_mark = state.last_mark.max(at);
        });
    }

    /// [`Self::mark`], saying what else is known of the stage.
    pub fn mark_with(&self, name: &str, detail: String) {
        self.with(|traced, state| {
            let now = traced.began.elapsed();
            state.stages.push(stage(name, state.last_mark, now, detail));
            state.last_mark = now;
        });
    }

    /// Records a stage that began at `started` and ends now, without moving
    /// the mark: one of several attempts inside a marked stage.
    pub fn span(&self, name: &str, started: Instant, detail: String) {
        self.with(|traced, state| {
            let from = started.saturating_duration_since(traced.began);
            let now = traced.began.elapsed();
            state.stages.push(stage(name, from, now, detail));
        });
    }

    /// Reads the VM `probe` reaches from now on, starting with the reading
    /// the report's figures are measured from. A few small file reads.
    pub fn attach(&self, probe: Probe) {
        self.with(|_, state| {
            let reading = Reading::take(&probe);
            state.previous = Some(reading.clone());
            state.baseline = Some(reading);
            state.probe = Some(probe);
        });
    }

    /// Reads the VM `probe` reaches only if the operation turns slow, from
    /// then on: for an operation too frequent to read the host twice for
    /// every time.
    pub fn attach_if_slow(&self, probe: Probe) {
        self.with(|_, state| state.probe = Some(probe));
    }

    /// Starts following a new handshake, returning the id it is sent with.
    pub fn handshake(&self) -> u64 {
        self.with(|traced, state| {
            let id = uuid::Uuid::new_v4().as_u64_pair().0.max(1);
            state.guest = GuestTimeline {
                handshake_id: id,
                sent: traced.began.elapsed(),
                ..Default::default()
            };
            id
        })
    }

    /// Takes an update from the guest's progress stream, if it is of the
    /// handshake being followed.
    pub fn progress(&self, update: &guestpb::ProgressUpdate) {
        self.with(|traced, state| {
            let guest = &mut state.guest;
            if update.handshake_id == 0 || update.handshake_id != guest.handshake_id {
                return;
            }
            let host_ns = traced.began.elapsed().as_nanos() as i128;
            let offset = host_ns - i128::from(update.monotonic_ns);
            guest.offset_ns = Some(guest.offset_ns.map_or(offset, |known| known.min(offset)));
            guest.began_monotonic_ns = update.began_monotonic_ns;
            guest.steps = bounded_steps(&update.steps);
        });
    }

    /// Takes the steps the handshake's answer lists, which are final.
    pub fn answered(&self, steps: &[guestpb::HandshakeStep]) {
        if steps.is_empty() {
            return;
        }
        self.with(|_, state| state.guest.steps = bounded_steps(steps));
    }

    pub fn is_finished(&self) -> bool {
        self.with(|_, state| state.is_finished)
    }

    /// Reads the host once more for a slow operation. Blocking.
    pub fn sample(&self) {
        self.with(|traced, state| {
            if state.is_finished || state.samples.len() >= MAX_SAMPLES {
                return;
            }
            let Some(probe) = &state.probe else {
                return;
            };
            let reading = Reading::take(probe);
            state.baseline.get_or_insert_with(|| reading.clone());
            if let Some(previous) = &state.previous {
                let at_us = reading
                    .at
                    .saturating_duration_since(traced.began)
                    .as_micros() as u64;
                state.samples.push(host_sample(at_us, previous, &reading));
            }
            state.previous = Some(reading);
        });
    }

    /// Where the operation reads its VM, once it has one.
    pub fn probe(&self) -> Option<Probe> {
        self.with(|_, state| state.probe.clone())
    }

    pub fn set_guest_evidence(&self, evidence: api::GuestEvidence) {
        self.with(|_, state| state.guest_evidence = Some(evidence));
    }

    /// Ends the operation and reports it: what it took, where, and what
    /// changed on the host meanwhile. `None` for a trace that is off.
    /// Blocking for one reading of the host.
    pub fn finish(&self, error: Option<&str>) -> Option<api::OperationReport> {
        let traced = self.0.as_ref()?;
        let mut state = traced.state.lock().unwrap();
        if state.is_finished {
            return None;
        }
        state.is_finished = true;
        Some(traced.report(&state, error, true))
    }

    /// The operation as far as it has got, leaving it running.
    pub fn so_far(&self) -> Option<api::OperationReport> {
        let traced = self.0.as_ref()?;
        let state = traced.state.lock().unwrap();
        Some(traced.report(&state, None, false))
    }

    /// Whether `other` is this same operation.
    pub fn is(&self, other: &OpTrace) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Traced {
    /// The report of the operation now. A final one takes what it can from
    /// the state; one so far leaves it.
    fn report(&self, state: &State, error: Option<&str>, is_final: bool) -> api::OperationReport {
        let took = self.began.elapsed();
        let host = match (&state.baseline, &state.probe) {
            (Some(baseline), Some(probe)) => Some(host_evidence(baseline, &Reading::take(probe))),
            _ => None,
        };
        let (guest_last_step, is_guest_last_step_done) = state
            .guest
            .steps
            .last()
            .map(|step| (step.name.clone(), step.is_done))
            .unwrap_or_default();
        let mut stages = state.stages.clone();
        if !is_final {
            stages.push(stage("(running)", state.last_mark, took, String::new()));
        }
        api::OperationReport {
            sandbox_id: self.sandbox_id.clone(),
            node_id: String::new(),
            operation: self.operation.label().into(),
            started_at_unix_ms: self.began_unix_ms,
            took_ms: took.as_millis() as u64,
            threshold_ms: self.threshold.as_millis() as u64,
            is_slow: took >= self.threshold,
            error: error.unwrap_or_default().to_string(),
            stages,
            guest_steps: state.guest.placed(),
            guest_last_step,
            is_guest_last_step_done,
            host,
            guest: state.guest_evidence.clone(),
            hypervisor: state.hypervisor.clone(),
            samples: state.samples.clone(),
        }
    }
}

fn stage(name: &str, from: Duration, to: Duration, detail: String) -> api::OperationStage {
    api::OperationStage {
        name: name.to_string(),
        started_us: from.as_micros() as u64,
        took_us: to.saturating_sub(from).as_micros() as u64,
        detail,
    }
}

fn host_sample(at_us: u64, before: &Reading, after: &Reading) -> api::HostSample {
    let cgroup = match (&before.vm.cgroup, &after.vm.cgroup) {
        (Some(before), Some(after)) => (
            after.usage_usec.saturating_sub(before.usage_usec),
            after.throttled_usec.saturating_sub(before.throttled_usec),
            after.nr_throttled.saturating_sub(before.nr_throttled),
        ),
        _ => (0, 0, 0),
    };
    let faults = match (&before.vm.faults, &after.vm.faults) {
        (Some(before), Some(after)) => after.since(before).served,
        _ => Default::default(),
    };
    api::HostSample {
        at_us,
        cpu_usage_usec: cgroup.0,
        cpu_throttled_usec: cgroup.1,
        cpu_throttled_periods: cgroup.2,
        vcpu_states: after.vm.vcpus.iter().map(|vcpu| vcpu.state).collect(),
        memory_faults: faults.count,
        memory_serve_usec: faults.total_us,
    }
}

/// What changed on the host between two readings.
fn host_evidence(before: &Reading, after: &Reading) -> api::HostEvidence {
    let mut evidence = api::HostEvidence {
        window_ms: after.at.saturating_duration_since(before.at).as_millis() as u64,
        ..Default::default()
    };
    if let (Some(b), Some(a)) = (&before.vm.cgroup, &after.vm.cgroup) {
        let (cpu, memory, io) = (
            a.cpu.since(&b.cpu),
            a.memory.since(&b.memory),
            a.io.since(&b.io),
        );
        evidence.is_cgroup_read = true;
        evidence.cpu_usage_usec = a.usage_usec.saturating_sub(b.usage_usec);
        evidence.cpu_periods = a.nr_periods.saturating_sub(b.nr_periods);
        evidence.cpu_throttled_periods = a.nr_throttled.saturating_sub(b.nr_throttled);
        evidence.cpu_throttled_usec = a.throttled_usec.saturating_sub(b.throttled_usec);
        evidence.cpu_cap_millis = a.cap_millis;
        evidence.cpu_pressure_some_usec = cpu.some_usec;
        evidence.cpu_pressure_full_usec = cpu.full_usec;
        evidence.memory_pressure_some_usec = memory.some_usec;
        evidence.memory_pressure_full_usec = memory.full_usec;
        evidence.io_pressure_some_usec = io.some_usec;
        evidence.io_pressure_full_usec = io.full_usec;
    }
    evidence.vcpus = after
        .vm
        .vcpus
        .iter()
        .map(|vcpu| {
            let before = before.vm.vcpus.iter().find(|b| b.index == vcpu.index);
            let since = |pick: fn(&burrow_vmm::probe::VcpuReading) -> u64| {
                pick(vcpu).saturating_sub(before.map_or(0, pick))
            };
            api::VcpuThread {
                index: vcpu.index,
                run_usec: since(|v| v.run_ns) / 1000,
                wait_usec: since(|v| v.wait_ns) / 1000,
                timeslices: since(|v| v.timeslices),
                state: vcpu.state.to_string(),
            }
        })
        .collect();
    if let (Some(b), Some(a)) = (&before.vm.faults, &after.vm.faults) {
        evidence.memory = Some(memory_serving(&a.since(b)));
    }
    let (b, a) = (&before.host, &after.host);
    let total = a.total_ticks.saturating_sub(b.total_ticks);
    if total > 0 {
        let percent =
            |after: u64, before: u64| after.saturating_sub(before) as f64 * 100.0 / total as f64;
        evidence.host_steal_percent = percent(a.steal_ticks, b.steal_ticks);
        evidence.host_busy_percent = percent(a.busy_ticks, b.busy_ticks);
    }
    evidence.host_load1 = a.load1;
    evidence.host_cpus = a.cpus;
    evidence.host_cpu_pressure_some_usec = a
        .cpu_pressure_some_usec
        .saturating_sub(b.cpu_pressure_some_usec);
    evidence
}

fn memory_serving(window: &burrow_vmm::probe::FaultReading) -> api::MemoryServing {
    api::MemoryServing {
        faults: window.served.count,
        bytes: window.bytes,
        serve_usec: window.served.total_us,
        serve_max_usec: window.served.max_us(),
        serve_p99_usec: window.served.quantile_us(0.99),
        fetch_waits: window.fetches.count,
        fetch_wait_usec: window.fetches.total_us,
        fetch_wait_max_usec: window.fetches.max_us(),
        queue_max: window.queue_max,
        prefetch_pending_pages: window.prefetch_pending,
        fault_threads: window.threads as u32,
        huge_page_fill: window.is_huge_page_fill,
        in_flight_max: window.in_flight_max,
        prefetched_pages: window.prefetched,
        late_faults: window.late,
        disk_reads: window.reads.count,
        disk_read_usec: window.reads.total_us,
        disk_read_max_usec: window.reads.max_us(),
        lock_waits: window.lock_waits.count,
        lock_wait_usec: window.lock_waits.total_us,
        lock_wait_max_usec: window.lock_waits.max_us(),
        settled_usec: window.settled_us,
    }
}

/// The host over `window`, read at both ends. Blocking for the window.
pub fn measure(probe: &Probe, window: Duration) -> api::HostEvidence {
    let before = Reading::take(probe);
    std::thread::sleep(window);
    host_evidence(&before, &Reading::take(probe))
}

/// What the guest said of itself, as the API reports it.
pub fn guest_evidence(diagnosis: guestpb::Diagnosis) -> api::GuestEvidence {
    let scheduling = diagnosis.scheduling.unwrap_or_default();
    let pressure = |pressure: Option<guestpb::Pressure>| {
        pressure.map(|p| api::GuestPressure {
            is_known: p.is_known,
            some_avg10: p.some_avg10,
            full_avg10: p.full_avg10,
            some_total_us: p.some_total_us,
            full_total_us: p.full_total_us,
        })
    };
    let total = diagnosis.total.unwrap_or_default();
    api::GuestEvidence {
        collected_at_unix_ms: burrow_common::unix_now_ms(),
        error: String::new(),
        timer_period_ms: scheduling.period_ms,
        timer_wakeups: scheduling.wakeups,
        timer_late_wakeups: scheduling.late_wakeups,
        timer_max_late_ms: scheduling.max_late_ms,
        timer_p99_late_ms: scheduling.p99_late_ms,
        timer_recent_late: scheduling
            .recent
            .into_iter()
            .map(|late| api::GuestLateWakeup {
                at_unix_ms: late.at_unix_ms,
                late_ms: late.late_ms,
            })
            .collect(),
        sample_ms: diagnosis.sample_ms,
        busy_percent: total.busy_percent,
        steal_percent: total.steal_percent,
        cpus: diagnosis
            .cpus
            .into_iter()
            .map(|cpu| api::GuestCpu {
                cpu: cpu.cpu.max(0) as u32,
                busy_percent: cpu.busy_percent,
                steal_percent: cpu.steal_percent,
                iowait_percent: cpu.iowait_percent,
                steal_ms: cpu.steal_ms,
            })
            .collect(),
        load1: diagnosis.load1,
        load5: diagnosis.load5,
        load15: diagnosis.load15,
        cpu_pressure: pressure(diagnosis.cpu_pressure),
        memory_pressure: pressure(diagnosis.memory_pressure),
        io_pressure: pressure(diagnosis.io_pressure),
        kernel_stalls: diagnosis
            .kernel_stalls
            .into_iter()
            .take(GUEST_LINES)
            .map(|line| api::GuestKernelLine {
                at_secs: line.at_secs,
                text: crate::nodeapi::bounded(line.text, GUEST_TEXT),
            })
            .collect(),
        top: diagnosis
            .top
            .into_iter()
            .take(GUEST_LINES)
            .map(|process| api::GuestProcess {
                pid: process.pid,
                name: crate::nodeapi::bounded(process.name, GUEST_TEXT),
                cpu_percent: process.cpu_percent,
            })
            .collect(),
        unavailable: diagnosis
            .unavailable
            .into_iter()
            .take(GUEST_LINES)
            .map(|what| crate::nodeapi::bounded(what, GUEST_TEXT))
            .collect(),
    }
}

/// Lines of each kind a guest's report is kept to, and the length of each.
const GUEST_LINES: usize = 64;
const GUEST_TEXT: usize = 512;

/// A guest's handshake steps, as many and as long as a report keeps.
fn bounded_steps(steps: &[guestpb::HandshakeStep]) -> Vec<guestpb::HandshakeStep> {
    steps
        .iter()
        .take(GUEST_LINES)
        .cloned()
        .map(|mut step| {
            step.name = crate::nodeapi::bounded(std::mem::take(&mut step.name), GUEST_TEXT);
            step.error = crate::nodeapi::bounded(std::mem::take(&mut step.error), GUEST_TEXT);
            step
        })
        .collect()
}

/// Asks the guest at `guest` about itself, on a connection of its own.
pub async fn diagnose(guest: burrow_vmm::GuestAddr) -> api::GuestEvidence {
    let asked = async {
        let mut agent = crate::guestconn::connect(guest, DIAGNOSE_TIMEOUT).await?;
        let diagnosis = agent
            .diagnose(guestpb::DiagnoseRequest {
                sample_ms: DIAGNOSE_SAMPLE_MS,
            })
            .await?
            .into_inner();
        Ok::<_, anyhow::Error>(diagnosis)
    };
    match tokio::time::timeout(DIAGNOSE_TIMEOUT, asked).await {
        Ok(Ok(diagnosis)) => guest_evidence(diagnosis),
        Ok(Err(err)) => unanswered(format!("{err:#}")),
        Err(_) => unanswered(format!(
            "the guest did not answer within {}s",
            DIAGNOSE_TIMEOUT.as_secs()
        )),
    }
}

fn unanswered(error: String) -> api::GuestEvidence {
    api::GuestEvidence {
        collected_at_unix_ms: burrow_common::unix_now_ms(),
        error,
        ..Default::default()
    }
}

/// Watches `trace` from its threshold on: reads the host once a second and
/// asks the guest at `guest`, when there is one, until it answers or the
/// operation ends. Nothing at all for an operation that ends in time.
pub fn watch(trace: &OpTrace, guest: Option<burrow_vmm::GuestAddr>) {
    let Some(operation) = trace.operation() else {
        return;
    };
    let trace = trace.clone();
    tokio::spawn(async move {
        tokio::time::sleep(trace.threshold().saturating_sub(trace.elapsed())).await;
        // Apart from the readings, which a guest slow to answer must not
        // hold up.
        if let Some(guest) = guest {
            tokio::spawn(ask_until_answered(trace.clone(), operation, guest));
        }
        while !trace.is_finished() {
            let sampling = trace.clone();
            let _ = tokio::task::spawn_blocking(move || sampling.sample()).await;
            tokio::time::sleep(SAMPLE_EVERY).await;
        }
    });
}

async fn ask_until_answered(trace: OpTrace, operation: Operation, guest: burrow_vmm::GuestAddr) {
    while !trace.is_finished() {
        let asked = Instant::now();
        let evidence = diagnose(guest.clone()).await;
        if evidence.error.is_empty() {
            if !trace.is_finished() {
                trace.set_guest_evidence(evidence);
            }
            return;
        }
        tracing::debug!(
            sandbox = trace.sandbox_id(),
            operation = operation.label(),
            err = evidence.error,
            "a slow operation's guest did not answer a diagnosis"
        );
        tokio::time::sleep(DIAGNOSE_EVERY.saturating_sub(asked.elapsed())).await;
    }
}

/// Follows the guest's progress through the handshake `id` on `agent`,
/// until the returned guard is dropped. An agent without the stream is left
/// alone: its handshake still answers with its steps.
pub fn follow(
    trace: &OpTrace,
    agent: &burrow_proto::guest::v1::guest_client::GuestClient<tonic::transport::Channel>,
) -> Option<AbortOnDrop> {
    trace.operation()?;
    let (trace, mut agent) = (trace.clone(), agent.clone());
    let task = tokio::spawn(async move {
        let Ok(response) = agent.progress(guestpb::ProgressRequest {}).await else {
            return;
        };
        let mut updates = response.into_inner();
        while let Ok(Some(update)) = updates.message().await {
            trace.progress(&update);
        }
    });
    Some(AbortOnDrop(task))
}

pub struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One line on where a slow operation's time went, for its event.
pub fn summary(report: &api::OperationReport) -> String {
    let mut parts = vec![format!(
        "{} took {:.1}s",
        report.operation,
        report.took_ms as f64 / 1000.0
    )];
    if let Some(longest) = report.stages.iter().max_by_key(|stage| stage.took_us) {
        parts.push(format!(
            "longest stage {} {:.1}s",
            longest.name,
            longest.took_us as f64 / 1e6
        ));
    }
    if !report.guest_last_step.is_empty() {
        let state = if report.is_guest_last_step_done {
            "done"
        } else {
            "running"
        };
        parts.push(format!(
            "guest last step {} ({state})",
            report.guest_last_step
        ));
    }
    if let Some(host) = &report.host
        && host.cpu_throttled_periods > 0
    {
        parts.push(format!(
            "cpu throttled {:.1}s in {} of {} periods",
            host.cpu_throttled_usec as f64 / 1e6,
            host.cpu_throttled_periods,
            host.cpu_periods
        ));
    }
    if let Some(memory) = report.host.as_ref().and_then(|host| host.memory.as_ref())
        && memory.faults > 0
    {
        parts.push(format!(
            "{} memory faults, slowest {}ms",
            memory.faults,
            memory.serve_max_usec.div_ceil(1000)
        ));
    }
    if let Some(guest) = &report.guest {
        if guest.timer_late_wakeups > 0 {
            parts.push(format!(
                "guest timer {} late, worst {}ms",
                guest.timer_late_wakeups, guest.timer_max_late_ms
            ));
        }
        if !guest.kernel_stalls.is_empty() {
            parts.push(format!(
                "{} guest kernel stall lines",
                guest.kernel_stalls.len()
            ));
        }
    }
    if !report.error.is_empty() {
        parts.push(format!("failed: {}", report.error));
    }
    parts.join("; ")
}

/// Each sandbox's operations under way, the latest of each kind, and the
/// latest slow one of each kind, which is also kept in its working directory.
#[derive(Default)]
pub struct Reports {
    active: Mutex<HashMap<String, Vec<OpTrace>>>,
    latest: Mutex<HashMap<String, Vec<api::OperationReport>>>,
    slow: Mutex<HashMap<String, Vec<api::OperationReport>>>,
}

/// Puts `report` in place of the one of its kind in `reports`.
fn replace(reports: &mut Vec<api::OperationReport>, report: api::OperationReport) {
    reports.retain(|held| held.operation != report.operation);
    reports.push(report);
}

impl Reports {
    /// Holds `trace` as an operation under way on its sandbox, in place of
    /// one of its kind before it.
    pub fn begin(&self, trace: &OpTrace) {
        let Some(operation) = trace.operation() else {
            return;
        };
        let mut active = self.active.lock().unwrap();
        let held = active.entry(trace.sandbox_id().to_string()).or_default();
        held.retain(|other| other.operation() != Some(operation));
        held.push(trace.clone());
    }

    /// Lets go of `trace`, unless another of its kind has begun since.
    pub fn end(&self, trace: &OpTrace) {
        let mut active = self.active.lock().unwrap();
        if let Some(held) = active.get_mut(trace.sandbox_id()) {
            held.retain(|other| !other.is(trace));
            if held.is_empty() {
                active.remove(trace.sandbox_id());
            }
        }
    }

    /// The sandbox's operations under way.
    pub fn active(&self, id: &str) -> Vec<OpTrace> {
        self.active
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn record(&self, report: &api::OperationReport) {
        let mut latest = self.latest.lock().unwrap();
        replace(
            latest.entry(report.sandbox_id.clone()).or_default(),
            report.clone(),
        );
    }

    /// Keeps `report` as its sandbox's latest slow one of its kind, in
    /// memory and in `workdir`.
    pub async fn record_slow(&self, workdir: &Path, report: api::OperationReport) {
        use prost::Message as _;
        let id = report.sandbox_id.clone();
        let mut kept = self.slow_of(&id, workdir).await;
        replace(&mut kept, report);
        let file = api::GetOperationReportResponse {
            latest_slow: kept.clone(),
            ..Default::default()
        };
        if let Err(err) = tokio::fs::write(workdir.join(REPORT_FILE), file.encode_to_vec()).await {
            tracing::debug!(sandbox = id, %err, "could not keep a slow operation's report");
        }
        self.slow.lock().unwrap().insert(id, kept);
    }

    /// The sandbox's latest slow reports, read from `workdir` when this node
    /// has not kept one since it started.
    async fn slow_of(&self, id: &str, workdir: &Path) -> Vec<api::OperationReport> {
        use prost::Message as _;
        if let Some(held) = self.slow.lock().unwrap().get(id) {
            return held.clone();
        }
        tokio::fs::read(workdir.join(REPORT_FILE))
            .await
            .ok()
            .and_then(|bytes| api::GetOperationReportResponse::decode(bytes.as_slice()).ok())
            .map(|file| file.latest_slow)
            .unwrap_or_default()
    }

    /// The sandbox's latest reports and latest slow ones.
    pub async fn of(
        &self,
        id: &str,
        workdir: &Path,
    ) -> (Vec<api::OperationReport>, Vec<api::OperationReport>) {
        let latest = self
            .latest
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .unwrap_or_default();
        (latest, self.slow_of(id, workdir).await)
    }

    pub fn forget(&self, id: &str) {
        self.active.lock().unwrap().remove(id);
        self.latest.lock().unwrap().remove(id);
        self.slow.lock().unwrap().remove(id);
    }
}

/// The operation's figures as metrics: how long each kind took, its stages,
/// and how many were slow. Low in cardinality: no sandbox is named.
pub fn record_metrics(report: &api::OperationReport) {
    use opentelemetry::KeyValue;
    struct Instruments {
        took: opentelemetry::metrics::Histogram<f64>,
        stage: opentelemetry::metrics::Histogram<f64>,
        slow: opentelemetry::metrics::Counter<u64>,
    }
    static INSTRUMENTS: std::sync::OnceLock<Instruments> = std::sync::OnceLock::new();
    let instruments = INSTRUMENTS.get_or_init(|| {
        let meter = opentelemetry::global::meter("burrowd");
        Instruments {
            took: meter
                .f64_histogram("burrow.sandbox.operation_ms")
                .with_description("How long a create, boot, resume, suspend or exec start took")
                .with_boundaries(vec![
                    10.0, 25.0, 50.0, 100.0, 200.0, 250.0, 500.0, 1_000.0, 2_500.0, 5_000.0,
                    10_000.0, 30_000.0, 60_000.0, 120_000.0, 180_000.0, 300_000.0,
                ])
                .build(),
            stage: meter
                .f64_histogram("burrow.sandbox.operation_stage_ms")
                .with_description("How long each stage of a create, boot, resume or suspend took")
                .with_boundaries(vec![
                    1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1_000.0, 2_500.0,
                    5_000.0, 10_000.0, 30_000.0, 60_000.0, 180_000.0,
                ])
                .build(),
            slow: meter
                .u64_counter("burrow.sandbox.slow_operations_count")
                .with_description("Operations that took longer than the slow-operation threshold")
                .build(),
        }
    });
    let outcome = if report.error.is_empty() {
        "ok"
    } else {
        "error"
    };
    let attributes = [
        KeyValue::new("operation", report.operation.clone()),
        KeyValue::new("hypervisor", report.hypervisor.clone()),
        KeyValue::new("outcome", outcome),
    ];
    instruments.took.record(report.took_ms as f64, &attributes);
    for stage in &report.stages {
        instruments.stage.record(
            stage.took_us as f64 / 1e3,
            &[
                KeyValue::new("operation", report.operation.clone()),
                KeyValue::new("stage", stage.name.clone()),
            ],
        );
    }
    if report.is_slow {
        instruments.slow.add(1, &attributes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_vmm::probe::{CgroupReading, VcpuReading};

    fn step(name: &str, started_us: u64, took_us: u64, is_done: bool) -> guestpb::HandshakeStep {
        guestpb::HandshakeStep {
            name: name.into(),
            started_us,
            took_us,
            is_done,
            error: String::new(),
        }
    }

    #[test]
    fn marks_charge_the_time_since_the_last() {
        let trace = OpTrace::start(Operation::Resume, "sbx_1", Duration::from_secs(10));
        trace.mark("restore");
        std::thread::sleep(Duration::from_millis(20));
        trace.mark("handshake");
        let report = trace.finish(None).unwrap();
        let names: Vec<_> = report.stages.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["restore", "handshake"]);
        assert!(report.stages[1].took_us >= 20_000);
        assert_eq!(report.stages[1].started_us, report.stages[0].took_us);
        assert!(!report.is_slow);
        assert_eq!(report.operation, "resume");
        assert!(trace.is_finished());
    }

    #[test]
    fn an_operation_past_its_threshold_is_slow() {
        let trace = OpTrace::start(Operation::Create, "sbx_1", Duration::ZERO);
        let report = trace.finish(Some("the guest did not come back")).unwrap();
        assert!(report.is_slow);
        assert_eq!(report.error, "the guest did not come back");
        assert!(OpTrace::off().finish(None).is_none());
    }

    #[test]
    fn only_the_followed_handshakes_progress_is_taken() {
        let trace = OpTrace::start(Operation::Resume, "sbx_1", Duration::from_secs(10));
        let id = trace.handshake();
        std::thread::sleep(Duration::from_millis(5));
        trace.progress(&guestpb::ProgressUpdate {
            steps: vec![step("old", 0, 5, true)],
            handshake_id: id + 1,
            ..Default::default()
        });
        trace.progress(&guestpb::ProgressUpdate {
            steps: vec![
                step("network", 100, 50, true),
                step("identity", 200, 0, false),
            ],
            monotonic_ns: 5_000_000_000,
            began_monotonic_ns: 4_999_000_000,
            handshake_id: id,
            is_done: false,
        });
        let report = trace.finish(None).unwrap();
        assert_eq!(report.guest_last_step, "identity");
        assert!(!report.is_guest_last_step_done);
        assert_eq!(report.guest_steps.len(), 2);
        assert_eq!(report.guest_steps[1].detail, "still running");
        // The handshake began 1 ms before the update arrived, at least 5 ms
        // into the operation.
        assert!(report.guest_steps[0].started_us >= 4_100);
    }

    #[test]
    fn the_clocks_offset_is_the_least_transit_seen() {
        let mut timeline = GuestTimeline {
            offset_ns: Some(1_000_000),
            began_monotonic_ns: 10_000_000,
            steps: vec![step("clock", 500, 10, true)],
            ..Default::default()
        };
        assert_eq!(timeline.placed()[0].started_us, 11_000 + 500);
        timeline.offset_ns = None;
        timeline.sent = Duration::from_millis(3);
        assert_eq!(timeline.placed()[0].started_us, 3_000 + 500);
    }

    #[test]
    fn an_answer_replaces_the_streamed_steps() {
        let trace = OpTrace::start(Operation::Boot, "sbx_1", Duration::from_secs(10));
        trace.handshake();
        trace.answered(&[step("reseed", 0, 3, true), step("systemd", 3, 90, true)]);
        let report = trace.finish(None).unwrap();
        assert_eq!(report.guest_last_step, "systemd");
        assert!(report.is_guest_last_step_done);
    }

    fn reading(at: Instant, usage: u64, throttled: u64, periods: u64, vcpu_run: u64) -> Reading {
        Reading {
            at,
            vm: Sample {
                cgroup: Some(CgroupReading {
                    usage_usec: usage,
                    nr_periods: periods,
                    nr_throttled: periods / 2,
                    throttled_usec: throttled,
                    cap_millis: 4000,
                    ..Default::default()
                }),
                vcpus: vec![VcpuReading {
                    index: 0,
                    run_ns: vcpu_run,
                    wait_ns: vcpu_run / 4,
                    timeslices: 10,
                    state: 'R',
                }],
                faults: None,
            },
            host: HostReading {
                busy_ticks: usage / 10_000,
                steal_ticks: 5,
                total_ticks: 1000 + usage / 10_000,
                load1: 3.5,
                cpus: 4,
                cpu_pressure_some_usec: 0,
            },
        }
    }

    #[test]
    fn host_evidence_is_the_change_between_readings() {
        let at = Instant::now();
        let before = reading(at, 1_000_000, 0, 0, 0);
        let after = reading(
            at + Duration::from_secs(2),
            9_000_000,
            3_000_000,
            20,
            2_000_000_000,
        );
        let evidence = host_evidence(&before, &after);
        assert_eq!(evidence.window_ms, 2000);
        assert_eq!(evidence.cpu_usage_usec, 8_000_000);
        assert_eq!(evidence.cpu_throttled_usec, 3_000_000);
        assert_eq!(evidence.cpu_periods, 20);
        assert_eq!(evidence.cpu_throttled_periods, 10);
        assert_eq!(evidence.cpu_cap_millis, 4000);
        assert_eq!(evidence.vcpus[0].run_usec, 2_000_000);
        assert_eq!(evidence.vcpus[0].wait_usec, 500_000);
        assert_eq!(evidence.vcpus[0].state, "R");
        assert_eq!(evidence.host_busy_percent, 100.0);
        assert!(evidence.is_cgroup_read);

        let sample = host_sample(7, &before, &after);
        assert_eq!(sample.cpu_throttled_usec, 3_000_000);
        assert_eq!(sample.vcpu_states, "R");
    }

    #[test]
    fn a_summary_names_where_the_time_went() {
        let report = api::OperationReport {
            operation: "resume".into(),
            took_ms: 177_900,
            stages: vec![
                stage(
                    "vmm",
                    Duration::ZERO,
                    Duration::from_millis(200),
                    String::new(),
                ),
                stage(
                    "handshake",
                    Duration::from_millis(200),
                    Duration::from_millis(177_900),
                    String::new(),
                ),
            ],
            guest_last_step: "identity".into(),
            host: Some(api::HostEvidence {
                cpu_throttled_usec: 120_000_000,
                cpu_throttled_periods: 1500,
                cpu_periods: 1700,
                ..Default::default()
            }),
            guest: Some(api::GuestEvidence {
                timer_late_wakeups: 3,
                timer_max_late_ms: 170_000,
                kernel_stalls: vec![api::GuestKernelLine::default()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            summary(&report),
            "resume took 177.9s; longest stage handshake 177.7s; guest last step identity \
             (running); cpu throttled 120.0s in 1500 of 1700 periods; guest timer 3 late, \
             worst 170000ms; 1 guest kernel stall lines"
        );
    }

    #[tokio::test]
    async fn a_slow_report_outlives_the_node_in_its_workdir() {
        let dir = tempfile::tempdir().unwrap();
        let reports = Reports::default();
        let report = |operation: &str, took_ms| api::OperationReport {
            sandbox_id: "sbx_1".into(),
            operation: operation.into(),
            took_ms,
            is_slow: true,
            ..Default::default()
        };
        reports.record(&report("resume", 1));
        reports.record(&report("exec", 2));
        reports.record(&report("resume", 3));
        reports.record_slow(dir.path(), report("resume", 3)).await;
        reports.record_slow(dir.path(), report("exec", 2)).await;
        let restarted = Reports::default();
        let (latest, slow) = restarted.of("sbx_1", dir.path()).await;
        assert!(latest.is_empty());
        assert_eq!(slow, vec![report("resume", 3), report("exec", 2)]);
        let (latest, _) = reports.of("sbx_1", dir.path()).await;
        assert_eq!(latest, vec![report("exec", 2), report("resume", 3)]);
    }

    #[test]
    fn an_operation_under_way_is_held_until_it_ends() {
        let reports = Reports::default();
        let resume = OpTrace::start(Operation::Resume, "sbx_1", DEFAULT_THRESHOLD);
        let exec = OpTrace::start(Operation::Exec, "sbx_1", DEFAULT_THRESHOLD);
        let next_exec = OpTrace::start(Operation::Exec, "sbx_1", DEFAULT_THRESHOLD);
        reports.begin(&resume);
        reports.begin(&exec);
        reports.begin(&next_exec);
        assert_eq!(reports.active("sbx_1").len(), 2);
        reports.end(&exec);
        assert_eq!(reports.active("sbx_1").len(), 2);
        reports.end(&next_exec);
        reports.end(&resume);
        assert!(reports.active("sbx_1").is_empty());
        reports.begin(&OpTrace::off());
        assert!(reports.active.lock().unwrap().is_empty());
    }
}
