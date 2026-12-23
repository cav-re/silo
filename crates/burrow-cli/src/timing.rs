//! `burrow inspect --operations`: where a sandbox's operations spent their time,
//! and what its host and guest looked like while they did.

use std::fmt::Write as _;

use burrow_proto::api::v1 as api;

/// The whole response as text: operations under way, then the latest slow
/// one of each kind, then the latest of each kind that is not also the
/// latest slow one, then the probe.
pub fn text(response: &api::GetOperationReportResponse) -> String {
    let mut out = String::new();
    for report in &response.in_progress {
        section(&mut out, "in progress", report);
    }
    for report in &response.latest_slow {
        section(&mut out, "latest slow", report);
    }
    for report in &response.latest {
        let is_slow_shown = response.latest_slow.iter().any(|slow| {
            slow.operation == report.operation
                && slow.started_at_unix_ms == report.started_at_unix_ms
        });
        if !is_slow_shown {
            section(&mut out, "latest", report);
        }
    }
    if let Some(host) = &response.probe_host {
        let _ = writeln!(out, "probe: host over {}", secs_ms(host.window_ms));
        host_text(&mut out, host);
    }
    if let Some(guest) = &response.probe_guest {
        let _ = writeln!(out, "probe: guest");
        guest_text(&mut out, guest);
    }
    if out.is_empty() {
        out.push_str("no operation has been timed on this sandbox since its node started\n");
    }
    out
}

fn section(out: &mut String, title: &str, report: &api::OperationReport) {
    let verdict = match report.is_slow {
        true => format!("slow, over {}", secs_ms(report.threshold_ms)),
        false => format!("under {}", secs_ms(report.threshold_ms)),
    };
    let _ = writeln!(
        out,
        "{title}: {} on {} ({}), started {}: {} ({verdict})",
        report.operation,
        report.node_id,
        report.hypervisor,
        crate::format::rfc3339_from_unix_ms(report.started_at_unix_ms),
        secs_ms(report.took_ms),
    );
    if !report.error.is_empty() {
        let _ = writeln!(out, "  error       {}", report.error);
    }
    if !report.stages.is_empty() {
        let _ = writeln!(out, "  stages");
        stages(out, &report.stages);
    }
    if !report.guest_steps.is_empty() {
        let state = match report.is_guest_last_step_done {
            true => "done",
            false => "still running",
        };
        let _ = writeln!(
            out,
            "  guest steps, on the node's clock (last: {}, {state})",
            report.guest_last_step
        );
        stages(out, &report.guest_steps);
    }
    if let Some(host) = &report.host {
        let _ = writeln!(out, "  host over {}", secs_ms(host.window_ms));
        host_text(out, host);
    }
    if !report.samples.is_empty() {
        let _ = writeln!(out, "  each second once slow");
        for sample in &report.samples {
            let _ = writeln!(
                out,
                "    +{:<9} cpu {} throttled {} in {} periods  vcpus {}  faults {} ({})",
                secs_us(sample.at_us),
                secs_us(sample.cpu_usage_usec),
                secs_us(sample.cpu_throttled_usec),
                sample.cpu_throttled_periods,
                if sample.vcpu_states.is_empty() {
                    "-"
                } else {
                    &sample.vcpu_states
                },
                sample.memory_faults,
                secs_us(sample.memory_serve_usec),
            );
        }
    }
    if let Some(guest) = &report.guest {
        let _ = writeln!(out, "  guest, as it reported itself");
        guest_text(out, guest);
    }
    out.push('\n');
}

fn stages(out: &mut String, stages: &[api::OperationStage]) {
    for stage in stages {
        let detail = match stage.detail.is_empty() {
            true => String::new(),
            false => format!("  {}", stage.detail),
        };
        let _ = writeln!(
            out,
            "    +{:<9} {:>9}  {}{detail}",
            secs_us(stage.started_us),
            secs_us(stage.took_us),
            stage.name,
        );
    }
}

fn host_text(out: &mut String, host: &api::HostEvidence) {
    if host.is_cgroup_read {
        let cap = match host.cpu_cap_millis {
            0 => "no cap".to_string(),
            millis => format!("cap {:.2} CPUs", millis as f64 / 1000.0),
        };
        let _ = writeln!(
            out,
            "    cpu         {} used, {cap}, throttled {} in {} of {} periods",
            secs_us(host.cpu_usage_usec),
            secs_us(host.cpu_throttled_usec),
            host.cpu_throttled_periods,
            host.cpu_periods,
        );
        let _ = writeln!(
            out,
            "    pressure    cpu some {} full {}, memory some {} full {}, io some {} full {}",
            secs_us(host.cpu_pressure_some_usec),
            secs_us(host.cpu_pressure_full_usec),
            secs_us(host.memory_pressure_some_usec),
            secs_us(host.memory_pressure_full_usec),
            secs_us(host.io_pressure_some_usec),
            secs_us(host.io_pressure_full_usec),
        );
    }
    for vcpu in &host.vcpus {
        let _ = writeln!(
            out,
            "    vcpu {:<6} {} on a CPU, {} waiting for one, {} slices, now {}",
            vcpu.index,
            secs_us(vcpu.run_usec),
            secs_us(vcpu.wait_usec),
            vcpu.timeslices,
            vcpu.state,
        );
    }
    if let Some(memory) = &host.memory {
        let _ = writeln!(
            out,
            "    memory      {} faults ({:.1} MiB) served in {}, p99 under {}, worst under {}",
            memory.faults,
            memory.bytes as f64 / (1 << 20) as f64,
            secs_us(memory.serve_usec),
            secs_us(memory.serve_p99_usec),
            secs_us(memory.serve_max_usec),
        );
        let _ = writeln!(
            out,
            "                {} waited {} for the object store (worst under {}), queue at most {}, {} planned pages pending",
            memory.fetch_waits,
            secs_us(memory.fetch_wait_usec),
            secs_us(memory.fetch_wait_max_usec),
            memory.queue_max,
            memory.prefetch_pending_pages,
        );
        let _ = writeln!(
            out,
            "                {} threads filling {}, at most {} faults at once; {} read from disk in {} (worst under {}), {} waited {} on a fill (worst under {})",
            memory.fault_threads,
            if memory.huge_page_fill {
                "2 MiB blocks"
            } else {
                "4 KiB pages"
            },
            memory.in_flight_max,
            memory.disk_reads,
            secs_us(memory.disk_read_usec),
            secs_us(memory.disk_read_max_usec),
            memory.lock_waits,
            secs_us(memory.lock_wait_usec),
            secs_us(memory.lock_wait_max_usec),
        );
        let _ = writeln!(
            out,
            "                {} planned pages filled ahead of the guest, {} faults on planned pages not yet in place",
            memory.prefetched_pages, memory.late_faults,
        );
        let _ = match memory.settled_usec {
            Some(usec) => writeln!(
                out,
                "                memory settled {} after the guest resumed",
                secs_us(usec)
            ),
            None if memory.prefetch_pending_pages > 0 => {
                writeln!(out, "                memory not settled yet")
            }
            None => Ok(()),
        };
    }
    if host.host_cpus > 0 {
        let _ = writeln!(
            out,
            "    node        {} CPUs, busy {:.1}%, steal {:.1}%, load {:.2}, cpu pressure {}",
            host.host_cpus,
            host.host_busy_percent,
            host.host_steal_percent,
            host.host_load1,
            secs_us(host.host_cpu_pressure_some_usec),
        );
    }
}

fn guest_text(out: &mut String, guest: &api::GuestEvidence) {
    if !guest.error.is_empty() {
        let _ = writeln!(out, "    unanswered  {}", guest.error);
        return;
    }
    let _ = writeln!(
        out,
        "    timer       every {}ms: {} of {} wakeups late, worst {}ms, p99 under {}ms",
        guest.timer_period_ms,
        guest.timer_late_wakeups,
        guest.timer_wakeups,
        guest.timer_max_late_ms,
        guest.timer_p99_late_ms,
    );
    for late in &guest.timer_recent_late {
        let _ = writeln!(
            out,
            "                {}ms late at {}",
            late.late_ms,
            crate::format::rfc3339_from_unix_ms(late.at_unix_ms)
        );
    }
    if guest.sample_ms > 0 && !guest.cpus.is_empty() {
        let _ = writeln!(
            out,
            "    cpu         busy {:.1}%, steal {:.1}% over {}ms; load {:.2} {:.2} {:.2}",
            guest.busy_percent,
            guest.steal_percent,
            guest.sample_ms,
            guest.load1,
            guest.load5,
            guest.load15,
        );
        let cpus: Vec<String> = guest
            .cpus
            .iter()
            .map(|cpu| {
                format!(
                    "{}:{:.0}%{}",
                    cpu.cpu,
                    cpu.busy_percent,
                    match cpu.steal_percent > 0.0 {
                        true => format!(" st {:.0}%", cpu.steal_percent),
                        false => String::new(),
                    }
                )
            })
            .collect();
        let _ = writeln!(out, "    cpus        {}", cpus.join("  "));
    } else if guest.load1 > 0.0 {
        let _ = writeln!(
            out,
            "    load        {:.2} {:.2} {:.2}",
            guest.load1, guest.load5, guest.load15
        );
    }
    let pressures = [
        ("cpu", &guest.cpu_pressure),
        ("memory", &guest.memory_pressure),
        ("io", &guest.io_pressure),
    ];
    let known: Vec<String> = pressures
        .iter()
        .filter_map(|(name, pressure)| {
            let pressure = pressure.as_ref().filter(|p| p.is_known)?;
            Some(format!(
                "{name} some {:.1}% full {:.1}%",
                pressure.some_avg10, pressure.full_avg10
            ))
        })
        .collect();
    if !known.is_empty() {
        let _ = writeln!(out, "    pressure    {} (10s averages)", known.join(", "));
    }
    for line in &guest.kernel_stalls {
        let _ = writeln!(
            out,
            "    kernel      [{:>10.3}] {}",
            line.at_secs, line.text
        );
    }
    if !guest.top.is_empty() {
        let top: Vec<String> = guest
            .top
            .iter()
            .map(|p| format!("{} {} {:.0}%", p.pid, p.name, p.cpu_percent))
            .collect();
        let _ = writeln!(out, "    top         {}", top.join(", "));
    }
    for what in &guest.unavailable {
        let _ = writeln!(out, "    unavailable {what}");
    }
}

/// Microseconds as seconds, to the millisecond.
fn secs_us(us: u64) -> String {
    format!("{:.3}s", us as f64 / 1e6)
}

fn secs_ms(ms: u64) -> String {
    format!("{:.1}s", ms as f64 / 1000.0)
}

pub fn json(response: &api::GetOperationReportResponse) -> String {
    let reports =
        |reports: &[api::OperationReport]| reports.iter().map(report_json).collect::<Vec<_>>();
    let value = serde_json::json!({
        "in_progress": reports(&response.in_progress),
        "latest_slow": reports(&response.latest_slow),
        "latest": reports(&response.latest),
        "probe_host": response.probe_host.as_ref().map(host_json),
        "probe_guest": response.probe_guest.as_ref().map(guest_json),
    });
    serde_json::to_string_pretty(&value).expect("a value renders")
}

fn stages_json(stages: &[api::OperationStage]) -> serde_json::Value {
    stages
        .iter()
        .map(|stage| {
            serde_json::json!({
                "name": stage.name,
                "started_us": stage.started_us,
                "took_us": stage.took_us,
                "detail": stage.detail,
            })
        })
        .collect()
}

fn report_json(report: &api::OperationReport) -> serde_json::Value {
    serde_json::json!({
        "sandbox_id": report.sandbox_id,
        "node_id": report.node_id,
        "operation": report.operation,
        "hypervisor": report.hypervisor,
        "started_at": crate::format::rfc3339_from_unix_ms(report.started_at_unix_ms),
        "took_ms": report.took_ms,
        "threshold_ms": report.threshold_ms,
        "slow": report.is_slow,
        "error": report.error,
        "stages": stages_json(&report.stages),
        "guest_steps": stages_json(&report.guest_steps),
        "guest_last_step": report.guest_last_step,
        "guest_last_step_done": report.is_guest_last_step_done,
        "host": report.host.as_ref().map(host_json),
        "samples": report.samples.iter().map(|sample| serde_json::json!({
            "at_us": sample.at_us,
            "cpu_usage_usec": sample.cpu_usage_usec,
            "cpu_throttled_usec": sample.cpu_throttled_usec,
            "cpu_throttled_periods": sample.cpu_throttled_periods,
            "vcpu_states": sample.vcpu_states,
            "memory_faults": sample.memory_faults,
            "memory_serve_usec": sample.memory_serve_usec,
        })).collect::<Vec<_>>(),
        "guest": report.guest.as_ref().map(guest_json),
    })
}

fn host_json(host: &api::HostEvidence) -> serde_json::Value {
    serde_json::json!({
        "window_ms": host.window_ms,
        "cgroup_read": host.is_cgroup_read,
        "cpu_usage_usec": host.cpu_usage_usec,
        "cpu_periods": host.cpu_periods,
        "cpu_throttled_periods": host.cpu_throttled_periods,
        "cpu_throttled_usec": host.cpu_throttled_usec,
        "cpu_cap_millis": host.cpu_cap_millis,
        "cpu_pressure_some_usec": host.cpu_pressure_some_usec,
        "cpu_pressure_full_usec": host.cpu_pressure_full_usec,
        "memory_pressure_some_usec": host.memory_pressure_some_usec,
        "memory_pressure_full_usec": host.memory_pressure_full_usec,
        "io_pressure_some_usec": host.io_pressure_some_usec,
        "io_pressure_full_usec": host.io_pressure_full_usec,
        "vcpus": host.vcpus.iter().map(|vcpu| serde_json::json!({
            "index": vcpu.index,
            "run_usec": vcpu.run_usec,
            "wait_usec": vcpu.wait_usec,
            "timeslices": vcpu.timeslices,
            "state": vcpu.state,
        })).collect::<Vec<_>>(),
        "memory": host.memory.as_ref().map(|memory| serde_json::json!({
            "faults": memory.faults,
            "bytes": memory.bytes,
            "serve_usec": memory.serve_usec,
            "serve_max_usec": memory.serve_max_usec,
            "serve_p99_usec": memory.serve_p99_usec,
            "fetch_waits": memory.fetch_waits,
            "fetch_wait_usec": memory.fetch_wait_usec,
            "fetch_wait_max_usec": memory.fetch_wait_max_usec,
            "queue_max": memory.queue_max,
            "prefetch_pending_pages": memory.prefetch_pending_pages,
            "fault_threads": memory.fault_threads,
            "huge_page_fill": memory.huge_page_fill,
            "in_flight_max": memory.in_flight_max,
            "prefetched_pages": memory.prefetched_pages,
            "late_faults": memory.late_faults,
            "disk_reads": memory.disk_reads,
            "disk_read_usec": memory.disk_read_usec,
            "disk_read_max_usec": memory.disk_read_max_usec,
            "lock_waits": memory.lock_waits,
            "lock_wait_usec": memory.lock_wait_usec,
            "lock_wait_max_usec": memory.lock_wait_max_usec,
            "settled_usec": memory.settled_usec,
        })),
        "host_steal_percent": host.host_steal_percent,
        "host_busy_percent": host.host_busy_percent,
        "host_load1": host.host_load1,
        "host_cpus": host.host_cpus,
        "host_cpu_pressure_some_usec": host.host_cpu_pressure_some_usec,
    })
}

fn guest_json(guest: &api::GuestEvidence) -> serde_json::Value {
    let pressure = |pressure: &Option<api::GuestPressure>| {
        pressure.as_ref().filter(|p| p.is_known).map(|p| {
            serde_json::json!({
                "some_avg10": p.some_avg10,
                "full_avg10": p.full_avg10,
                "some_total_us": p.some_total_us,
                "full_total_us": p.full_total_us,
            })
        })
    };
    serde_json::json!({
        "collected_at": crate::format::rfc3339_from_unix_ms(guest.collected_at_unix_ms),
        "error": guest.error,
        "timer_period_ms": guest.timer_period_ms,
        "timer_wakeups": guest.timer_wakeups,
        "timer_late_wakeups": guest.timer_late_wakeups,
        "timer_max_late_ms": guest.timer_max_late_ms,
        "timer_p99_late_ms": guest.timer_p99_late_ms,
        "timer_recent_late": guest.timer_recent_late.iter().map(|late| serde_json::json!({
            "at": crate::format::rfc3339_from_unix_ms(late.at_unix_ms),
            "late_ms": late.late_ms,
        })).collect::<Vec<_>>(),
        "sample_ms": guest.sample_ms,
        "busy_percent": guest.busy_percent,
        "steal_percent": guest.steal_percent,
        "cpus": guest.cpus.iter().map(|cpu| serde_json::json!({
            "cpu": cpu.cpu,
            "busy_percent": cpu.busy_percent,
            "steal_percent": cpu.steal_percent,
            "iowait_percent": cpu.iowait_percent,
            "steal_ms": cpu.steal_ms,
        })).collect::<Vec<_>>(),
        "load": [guest.load1, guest.load5, guest.load15],
        "cpu_pressure": pressure(&guest.cpu_pressure),
        "memory_pressure": pressure(&guest.memory_pressure),
        "io_pressure": pressure(&guest.io_pressure),
        "kernel_stalls": guest.kernel_stalls.iter().map(|line| serde_json::json!({
            "at_secs": line.at_secs,
            "text": line.text,
        })).collect::<Vec<_>>(),
        "top": guest.top.iter().map(|p| serde_json::json!({
            "pid": p.pid,
            "name": p.name,
            "cpu_percent": p.cpu_percent,
        })).collect::<Vec<_>>(),
        "unavailable": guest.unavailable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow_resume() -> api::OperationReport {
        api::OperationReport {
            sandbox_id: "sbx_1".into(),
            node_id: "node_a".into(),
            operation: "resume".into(),
            hypervisor: "firecracker".into(),
            took_ms: 23_400,
            threshold_ms: 10_000,
            is_slow: true,
            stages: vec![api::OperationStage {
                name: "handshake".into(),
                started_us: 300_000,
                took_us: 23_000_000,
                detail: String::new(),
            }],
            guest_steps: vec![api::OperationStage {
                name: "identity".into(),
                started_us: 400_000,
                took_us: 0,
                detail: "still running".into(),
            }],
            guest_last_step: "identity".into(),
            host: Some(api::HostEvidence {
                window_ms: 23_100,
                is_cgroup_read: true,
                cpu_throttled_usec: 8_100_000,
                cpu_throttled_periods: 180,
                cpu_periods: 232,
                cpu_cap_millis: 4000,
                ..Default::default()
            }),
            guest: Some(api::GuestEvidence {
                timer_period_ms: 250,
                timer_late_wakeups: 3,
                timer_wakeups: 90,
                timer_max_late_ms: 2100,
                kernel_stalls: vec![api::GuestKernelLine {
                    at_secs: 123.5,
                    text: "rcu: INFO: rcu_sched self-detected stall on CPU".into(),
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_slow_report_reads_stage_by_stage() {
        let response = api::GetOperationReportResponse {
            latest: vec![slow_resume()],
            latest_slow: vec![slow_resume()],
            ..Default::default()
        };
        let text = text(&response);
        assert!(
            text.starts_with("latest slow: resume on node_a (firecracker)"),
            "{text}"
        );
        assert!(text.contains("23.4s (slow, over 10.0s)"), "{text}");
        assert!(text.contains("+0.300s      23.000s  handshake"), "{text}");
        assert!(text.contains("guest steps, on the node's clock (last: identity, still running)"));
        assert!(text.contains("cap 4.00 CPUs, throttled 8.100s in 180 of 232 periods"));
        assert!(text.contains("3 of 90 wakeups late, worst 2100ms"));
        assert!(text.contains("rcu_sched self-detected stall"));
        assert_eq!(text.matches("resume on node_a").count(), 1);
    }

    #[test]
    fn nothing_timed_says_so() {
        assert!(text(&Default::default()).starts_with("no operation has been timed"));
    }

    #[test]
    fn json_carries_the_whole_report() {
        let response = api::GetOperationReportResponse {
            latest_slow: vec![slow_resume()],
            ..Default::default()
        };
        let value: serde_json::Value = serde_json::from_str(&json(&response)).unwrap();
        let report = &value["latest_slow"][0];
        assert_eq!(report["operation"], "resume");
        assert_eq!(report["host"]["cpu_throttled_periods"], 180);
        assert_eq!(report["guest"]["kernel_stalls"][0]["at_secs"], 123.5);
        assert_eq!(report["guest_steps"][0]["detail"], "still running");
    }
}
