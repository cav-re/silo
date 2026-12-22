use std::io::{IsTerminal, Write};

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;
use tokio_stream::StreamExt;

use crate::client::Client;
use crate::cmd::sandbox::is_running;
use crate::format::{bytes, rate, rfc3339_from_unix_ms};

#[derive(ClapArgs)]
pub struct StatsArgs {
    /// Sandboxes to report on. None covers every running sandbox.
    ids: Vec<String>,
    /// With no ids, include sandboxes that are not running.
    #[arg(long = "all", short = 'a')]
    is_all_shown: bool,
    /// Print one reading and exit rather than refreshing.
    #[arg(long = "no-stream")]
    is_single: bool,
    /// Emit JSON: an array with --no-stream, otherwise one reading per
    /// line as each arrives.
    #[arg(long = "json")]
    is_json_requested: bool,
    /// Seconds between readings.
    #[arg(long, default_value_t = 1)]
    interval: u32,
}

pub async fn stats(
    client: Client,
    StatsArgs {
        ids,
        is_all_shown: all,
        is_single: single,
        is_json_requested: json,
        interval,
    }: StatsArgs,
) -> anyhow::Result<()> {
    show_stats(&client, ids, all, single, json, interval).await?;
    Ok(())
}

/// `stats`: each sandbox's live usage as its node reads it from the host.
///
/// Streaming opens one watch per sandbox and redraws the table as readings
/// arrive; a sandbox whose watch ends, deleted or moved, leaves the table.
async fn show_stats(
    client: &Client,
    ids: Vec<String>,
    all: bool,
    single: bool,
    json: bool,
    interval: u32,
) -> anyhow::Result<()> {
    let mut client = client.clone();
    let mut sandboxes: Vec<(String, String)> = Vec::new();
    if ids.is_empty() {
        for sandbox in client
            .list_sandboxes(api::ListSandboxesRequest::default())
            .await?
            .into_inner()
            .sandboxes
        {
            if all || is_running(&sandbox) {
                sandboxes.push((sandbox.id, sandbox.name));
            }
        }
    } else {
        for id in ids {
            let sandbox = client
                .get_sandbox(api::SandboxRef { sandbox_id: id })
                .await?
                .into_inner();
            sandboxes.push((sandbox.id, sandbox.name));
        }
    }
    if sandboxes.is_empty() {
        if json {
            println!("[]");
        } else {
            println!("no sandboxes");
        }
        return Ok(());
    }

    if single {
        let readings: Vec<_> = sandboxes
            .iter()
            .map(|(id, _)| {
                let mut client = client.clone();
                let id = id.clone();
                tokio::spawn(async move {
                    client
                        .get_sandbox_stats(api::SandboxRef { sandbox_id: id })
                        .await
                        .map(tonic::Response::into_inner)
                })
            })
            .collect();
        let mut rows = Vec::new();
        for ((id, name), reading) in sandboxes.iter().zip(readings) {
            match reading.await? {
                Ok(stats) => rows.push((name.clone(), stats)),
                Err(err) => eprintln!("{id}: {}", err.message()),
            }
        }
        if json {
            let docs: Vec<_> = rows
                .iter()
                .map(|(name, stats)| stats_json(name, stats))
                .collect();
            println!("{}", serde_json::Value::Array(docs));
        } else {
            print!("{}", stats_table(&rows));
        }
        return Ok(());
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<(usize, Option<api::SandboxStats>)>(64);
    for (index, (id, _)) in sandboxes.iter().enumerate() {
        let mut client = client.clone();
        let tx = tx.clone();
        let request = api::WatchSandboxStatsRequest {
            sandbox_id: id.clone(),
            interval_ms: interval.saturating_mul(1000),
        };
        let id = id.clone();
        tokio::spawn(async move {
            match client.watch_sandbox_stats(request).await {
                Ok(stream) => {
                    let mut stream = stream.into_inner();
                    while let Some(reading) = stream.next().await {
                        match reading {
                            Ok(stats) => {
                                if tx.send((index, Some(stats))).await.is_err() {
                                    return;
                                }
                            }
                            Err(err) => {
                                eprintln!("{id}: {}", err.message());
                                break;
                            }
                        }
                    }
                }
                Err(err) => eprintln!("{id}: {}", err.message()),
            }
            let _ = tx.send((index, None)).await;
        });
    }
    drop(tx);

    let is_terminal = std::io::stdout().is_terminal();
    let mut latest: Vec<Option<api::SandboxStats>> = vec![None; sandboxes.len()];
    let mut open = sandboxes.len();
    while let Some((index, reading)) = rx.recv().await {
        match reading {
            Some(stats) if json => {
                println!("{}", stats_json(&sandboxes[index].1, &stats));
                continue;
            }
            Some(stats) => latest[index] = Some(stats),
            None => {
                latest[index] = None;
                open -= 1;
            }
        }
        if !json {
            let rows: Vec<_> = sandboxes
                .iter()
                .zip(&latest)
                .filter_map(|((_, name), stats)| Some((name.clone(), stats.clone()?)))
                .collect();
            let mut out = std::io::stdout().lock();
            if is_terminal {
                write!(out, "\x1b[2J\x1b[H")?;
            }
            write!(out, "{}", stats_table(&rows))?;
            out.flush()?;
        }
        if open == 0 {
            break;
        }
    }
    Ok(())
}

/// The `stats` table, header included.
fn stats_table(rows: &[(String, api::SandboxStats)]) -> String {
    let rendered: Vec<[String; 7]> = rows
        .iter()
        .map(|(name, stats)| {
            let (read, write) = block_rates(stats);
            [
                stats.sandbox_id.clone(),
                if name.is_empty() {
                    "-".into()
                } else {
                    name.clone()
                },
                format!("{:.1}%", stats.cpu_percent),
                format!(
                    "{} / {}",
                    bytes(stats.mem_resident_bytes),
                    bytes(stats.mem_limit_bytes)
                ),
                format!("{:.1}%", mem_percent(stats)),
                format!(
                    "{} / {}",
                    rate(stats.rx_bytes_per_sec),
                    rate(stats.tx_bytes_per_sec)
                ),
                format!("{} / {}", rate(read), rate(write)),
            ]
        })
        .collect();
    let header = [
        "SANDBOX",
        "NAME",
        "CPU %",
        "MEM USAGE / LIMIT",
        "MEM %",
        "NET I/O",
        "BLOCK I/O",
    ]
    .map(String::from);
    let mut widths = header.clone().map(|cell| cell.len());
    for row in &rendered {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in std::iter::once(&header).chain(&rendered) {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .enumerate()
            .map(|(column, (cell, width))| match column {
                2 | 4 => format!("{cell:>width$}"),
                _ => format!("{cell:<width$}"),
            })
            .collect();
        out.push_str(cells.join("   ").trim_end());
        out.push('\n');
    }
    out
}

fn mem_percent(stats: &api::SandboxStats) -> f64 {
    match stats.mem_limit_bytes {
        0 => 0.0,
        limit => stats.mem_resident_bytes as f64 / limit as f64 * 100.0,
    }
}

/// Every drive's read and write rates, added up.
fn block_rates(stats: &api::SandboxStats) -> (f64, f64) {
    stats
        .drives
        .iter()
        .fold((0.0, 0.0), |(read, write), drive| {
            (
                read + drive.read_bytes_per_sec,
                write + drive.write_bytes_per_sec,
            )
        })
}

/// `inspect`'s usage line.
pub fn usage_line(stats: &api::SandboxStats) -> String {
    let mut cpu = format!("cpu {:.1}% of {} vCPUs", stats.cpu_percent, stats.vcpus);
    if stats.cpu_max_millis > 0 {
        cpu.push_str(&format!(
            ", capped at {:.2} CPUs",
            stats.cpu_max_millis as f64 / 1000.0
        ));
    }
    let (read, write) = block_rates(stats);
    format!(
        "{cpu}; memory {} resident of {} ({:.1}%); network {} in / {} out; disk {} read / {} written",
        bytes(stats.mem_resident_bytes),
        bytes(stats.mem_limit_bytes),
        mem_percent(stats),
        rate(stats.rx_bytes_per_sec),
        rate(stats.tx_bytes_per_sec),
        rate(read),
        rate(write),
    )
}

/// One reading as JSON, for `stats --json`.
fn stats_json(name: &str, stats: &api::SandboxStats) -> serde_json::Value {
    let state = common::SandboxState::try_from(stats.state)
        .map(|state| {
            state
                .as_str_name()
                .trim_start_matches("SANDBOX_STATE_")
                .to_lowercase()
        })
        .unwrap_or_default();
    serde_json::json!({
        "id": stats.sandbox_id,
        "name": name,
        "state": state,
        "sampled_at": rfc3339_from_unix_ms(stats.sampled_at_unix_ms),
        "sampled_at_unix_ms": stats.sampled_at_unix_ms,
        "interval_ms": stats.interval_ms,
        "cpu": {
            "percent": stats.cpu_percent,
            "usage_usec": stats.cpu_usage_usec,
            "vcpus": stats.vcpus,
            "max_millis": stats.cpu_max_millis,
            "reserve_millis": stats.cpu_reserve_millis,
        },
        "memory": {
            "resident_bytes": stats.mem_resident_bytes,
            "limit_bytes": stats.mem_limit_bytes,
            "percent": mem_percent(stats),
        },
        "network": {
            "rx_bytes": stats.rx_bytes,
            "tx_bytes": stats.tx_bytes,
            "rx_bytes_per_sec": stats.rx_bytes_per_sec,
            "tx_bytes_per_sec": stats.tx_bytes_per_sec,
        },
        "drives": stats.drives.iter().map(|drive| serde_json::json!({
            "id": drive.id,
            "read_bytes": drive.read_bytes,
            "write_bytes": drive.write_bytes,
            "reads": drive.reads,
            "writes": drive.writes,
            "read_bytes_per_sec": drive.read_bytes_per_sec,
            "write_bytes_per_sec": drive.write_bytes_per_sec,
            "reads_per_sec": drive.reads_per_sec,
            "writes_per_sec": drive.writes_per_sec,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stats_table_sizes_its_columns_to_the_widest_cell() {
        let stats = api::SandboxStats {
            sandbox_id: "sbx_44c96f16337f4939bec749af9604085f".into(),
            cpu_percent: 99.64,
            mem_limit_bytes: 2 << 30,
            mem_resident_bytes: 1 << 30,
            rx_bytes_per_sec: 1536.0,
            drives: vec![
                api::DriveStats {
                    write_bytes_per_sec: 1024.0,
                    ..Default::default()
                },
                api::DriveStats {
                    write_bytes_per_sec: 1024.0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let table = super::stats_table(&[("ch1".into(), stats)]);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(
            lines[1],
            "sbx_44c96f16337f4939bec749af9604085f   ch1    99.6%   1.0 GiB / 2.0 GiB   \
             50.0%   1.5 KiB/s / 0 B/s   0 B/s / 2.0 KiB/s"
        );
        assert_eq!(lines[0].find("NAME"), lines[1].find("ch1"));
    }
}
