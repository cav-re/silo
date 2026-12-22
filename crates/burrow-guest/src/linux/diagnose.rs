//! What a Linux guest can say about its own health, read from `/proc` and the
//! kernel log: CPU and steal time over a short sample, load, pressure, the
//! kernel's stall reports and the busiest processes.

use std::collections::HashMap;
use std::time::Duration;

use burrow_proto::guest::v1 as guestpb;
use tonic::Status;

use crate::procfs::{cpu_times, loadavg, pressure, process_ticks, stalls, top};

pub async fn diagnose(sample: Duration) -> Result<guestpb::Diagnosis, Status> {
    tokio::task::spawn_blocking(move || collect(sample))
        .await
        .map_err(|err| Status::internal(format!("diagnosis did not run: {err}")))
}

fn collect(sample: Duration) -> guestpb::Diagnosis {
    // SAFETY: sysconf reads a constant.
    let hz = match unsafe { nix::libc::sysconf(nix::libc::_SC_CLK_TCK) } {
        hz if hz > 0 => hz as u64,
        _ => 100,
    };
    let stat_before = read("/proc/stat");
    let procs_before = processes();
    std::thread::sleep(sample);
    let stat_after = read("/proc/stat");
    let procs_after = processes();

    let mut diagnosis = guestpb::Diagnosis::default();
    let before = cpu_times(&stat_before);
    for (cpu, after) in cpu_times(&stat_after) {
        let Some(earlier) = before.iter().find(|(id, _)| *id == cpu).map(|(_, t)| t) else {
            continue;
        };
        let used = after.use_since(earlier, hz, cpu);
        match cpu {
            -1 => diagnosis.total = Some(used),
            _ => diagnosis.cpus.push(used),
        }
    }
    if let Some((load1, load5, load15)) = loadavg(&read("/proc/loadavg")) {
        (diagnosis.load1, diagnosis.load5, diagnosis.load15) = (load1, load5, load15);
    }
    diagnosis.cpu_pressure = Some(pressure(&read("/proc/pressure/cpu")));
    diagnosis.memory_pressure = Some(pressure(&read("/proc/pressure/memory")));
    diagnosis.io_pressure = Some(pressure(&read("/proc/pressure/io")));
    match kernel_records() {
        Ok(records) => diagnosis.kernel_stalls = stalls(records.iter().map(String::as_str)),
        Err(err) => diagnosis
            .unavailable
            .push(format!("kernel stall log: reading /dev/kmsg: {err}")),
    }
    diagnosis.top = top(&procs_before, &procs_after, sample, hz);
    diagnosis
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Every record the kernel log still holds, as `/dev/kmsg` gives them: one
/// per read, until there are no more.
fn kernel_records() -> std::io::Result<Vec<String>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut kmsg = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open("/dev/kmsg")?;
    let mut records = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        match kmsg.read(&mut buf) {
            Ok(0) => return Ok(records),
            Ok(len) => records.push(String::from_utf8_lossy(&buf[..len]).into_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(records),
            // Overwritten while it was being read; the next is there.
            Err(err) if err.raw_os_error() == Some(nix::libc::EPIPE) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

/// Each process's name and CPU ticks so far, from `/proc/<pid>/stat`.
fn processes() -> HashMap<u32, (String, u64)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return HashMap::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            Some((pid, process_ticks(&stat)?))
        })
        .collect()
}
