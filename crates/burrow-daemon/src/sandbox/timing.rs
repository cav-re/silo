//! A sandbox's operations, timed and reported; see [`crate::opreport`].

use std::sync::Arc;

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use tonic::Status;

use super::{RunningSandbox, SandboxManager};
use crate::opreport::{self, OpTrace, Operation};

const EVENT_SLOW_OPERATION: common::EventKind = common::EventKind::SlowOperation;
/// How long a probe reads the host for.
const PROBE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

impl RunningSandbox {
    /// Where its VM is read from, unless a lifecycle call holds the VM.
    pub(crate) fn probe(&self) -> Option<burrow_vmm::probe::Probe> {
        self.vm.try_lock().ok()?.as_ref().map(burrow_vmm::Vm::probe)
    }
}

impl SandboxManager {
    /// Starts timing `operation` on sandbox `id`, and watching it from the
    /// node's threshold on.
    pub(crate) fn trace(&self, operation: Operation, sandbox: &RunningSandbox) -> OpTrace {
        let trace = OpTrace::start(
            operation,
            sandbox.id(),
            self.config.slow_operation_threshold,
        );
        trace.set_hypervisor(&sandbox.hypervisor.to_string());
        // A suspend's guest is not asked about itself: a connection opened
        // while its memory is captured would be captured with it.
        let guest = (operation != Operation::Suspend)
            .then(|| burrow_vmm::GuestAddr::in_workdir(&sandbox.workdir));
        opreport::watch(&trace, guest);
        self.reports.begin(&trace);
        trace
    }

    /// Ends `trace` and reports it: as metrics and a log line always, and
    /// for a slow one with what the guest says of itself, kept with the
    /// sandbox and announced as an event. Only the part that cannot wait
    /// runs before this returns; asking the guest happens behind it.
    pub(crate) fn finish_trace(
        &self,
        sandbox: &Arc<RunningSandbox>,
        trace: &OpTrace,
        error: Option<&str>,
    ) {
        self.reports.end(trace);
        let Some(mut report) = trace.finish(error) else {
            return;
        };
        report.node_id = sandbox.record().node_id;
        opreport::record_metrics(&report);
        let host = report.host.clone().unwrap_or_default();
        // An exec start is too frequent to log unless it was slow.
        if trace.operation() == Some(Operation::Exec) && !report.is_slow {
            self.reports.record(&report);
            return;
        }
        tracing::info!(
            sandbox = report.sandbox_id,
            operation = report.operation,
            took_ms = report.took_ms,
            is_slow = report.is_slow,
            cpu_throttled_usec = host.cpu_throttled_usec,
            cpu_throttled_periods = host.cpu_throttled_periods,
            cpu_pressure_some_usec = host.cpu_pressure_some_usec,
            memory_faults = host.memory.as_ref().map_or(0, |m| m.faults),
            guest_last_step = report.guest_last_step,
            "operation timing"
        );
        self.reports.record(&report);
        if !report.is_slow {
            return;
        }
        let (manager, sandbox) = (self.clone(), Arc::clone(sandbox));
        tokio::spawn(async move {
            // The guest is asked again once it is through, which sees the
            // whole of what it logged: a stall is reported after it ends.
            if report.error.is_empty() || report.guest.is_none() {
                let guest = burrow_vmm::GuestAddr::in_workdir(&sandbox.workdir);
                let evidence = opreport::diagnose(guest).await;
                if evidence.error.is_empty() || report.guest.is_none() {
                    report.guest = Some(evidence);
                }
            }
            let summary = opreport::summary(&report);
            tracing::warn!(
                sandbox = report.sandbox_id,
                operation = report.operation,
                took_ms = report.took_ms,
                summary,
                "slow operation"
            );
            manager.reports.record_slow(&sandbox.workdir, report).await;
            manager.emit(&sandbox, EVENT_SLOW_OPERATION, &summary).await;
        });
    }

    /// A sandbox's latest report and latest slow one, and with `is_probed`
    /// its host and guest as they are now.
    pub async fn operation_report(
        &self,
        id: &str,
        is_probed: bool,
    ) -> Result<api::GetOperationReportResponse, Status> {
        let sandbox = self.get(id).await?;
        let (latest, latest_slow) = self.reports.of(id, &sandbox.workdir).await;
        let active = self.reports.active(id);
        let node_id = sandbox.record().node_id;
        let mut response = api::GetOperationReportResponse {
            latest,
            latest_slow,
            in_progress: active
                .iter()
                .filter_map(OpTrace::so_far)
                .map(|report| api::OperationReport {
                    node_id: node_id.clone(),
                    ..report
                })
                .collect(),
            ..Default::default()
        };
        if !is_probed {
            return Ok(response);
        }
        // An operation under way holds the VM it is bringing up, so its
        // probe is the one to read.
        let probe = match active.iter().find_map(OpTrace::probe) {
            Some(probe) => probe,
            None => match sandbox.probe() {
                Some(probe) => probe,
                None if sandbox.is_running() => {
                    return Err(Status::unavailable(format!(
                        "sandbox {id} is between states; probe it again shortly"
                    )));
                }
                None => {
                    return Err(Status::failed_precondition(format!(
                        "sandbox {id} is not running, so there is nothing to probe"
                    )));
                }
            },
        };
        let host = tokio::task::spawn_blocking(move || opreport::measure(&probe, PROBE_WINDOW));
        let guest = opreport::diagnose(burrow_vmm::GuestAddr::in_workdir(&sandbox.workdir));
        let (host, guest) = tokio::join!(host, guest);
        response.probe_host = host.ok();
        response.probe_guest = Some(guest);
        Ok(response)
    }
}
