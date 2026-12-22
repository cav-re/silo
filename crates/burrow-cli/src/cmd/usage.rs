use burrow_proto::api::v1 as api;
use clap::Args as ClapArgs;

use crate::client::Client;
use crate::format::{bytes, duration_ms, rfc3339_from_unix_ms, sanitize, truncate};
use crate::parse::unix_ms_from_utc;

#[derive(ClapArgs)]
pub struct UsageArgs {
    /// Start of the window, UTC: `2026-10-01` or `2026-10-01T12:00:00Z`.
    /// An interval belongs to the window it started in.
    #[arg(long)]
    from: Option<String>,
    /// End of the window, exclusive, in the same form.
    #[arg(long)]
    to: Option<String>,
    /// Restrict to one sandbox, by id or by the name of one that exists.
    #[arg(long)]
    sandbox: Option<String>,
    /// Only sandboxes that carried this key=value tag. Repeatable.
    #[arg(long = "tag", value_name = "KEY=VALUE")]
    tags: Vec<String>,
    /// Only sandboxes run for this lessee.
    #[arg(long)]
    lessee: Option<String>,
    /// Sum by `sandbox`, `template`, `node`, `state`, `lessee` or
    /// `tag:<key>`, per state. Omitted lists the intervals themselves.
    #[arg(long)]
    group_by: Option<String>,
    #[arg(long, value_enum, default_value_t = UsageFormat::Table)]
    format: UsageFormat,
    /// Leave out the stretch since each open interval began.
    #[arg(long = "closed")]
    is_closed_only: bool,
    /// Continue an export after this interval id, from a previous
    /// page's `next_after`. Open intervals are never included with one.
    #[arg(long, default_value_t = 0)]
    after: u64,
    /// Intervals per page; sums are never paged.
    #[arg(long, default_value_t = 1000)]
    limit: u32,
}

pub async fn usage(
    mut client: Client,
    UsageArgs {
        from,
        to,
        sandbox,
        tags,
        lessee,
        group_by,
        format,
        is_closed_only,
        after,
        limit,
    }: UsageArgs,
) -> anyhow::Result<()> {
    let bound = |value: Option<String>, flag: &str| -> anyhow::Result<i64> {
        match value {
            None => Ok(0),
            Some(text) => unix_ms_from_utc(&text).ok_or_else(|| {
                anyhow::anyhow!(
                    "--{flag} {text:?} is not a UTC date like 2026-10-01 or 2026-10-01T12:00:00Z"
                )
            }),
        }
    };
    let tags = tags
        .iter()
        .map(|tag| {
            tag.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| anyhow::anyhow!("--tag {tag:?} is not KEY=VALUE"))
        })
        .collect::<anyhow::Result<_>>()?;
    let (group, group_by_tag) = match group_by.as_deref() {
        None => (api::UsageGroup::Unspecified, String::new()),
        Some("sandbox") => (api::UsageGroup::Sandbox, String::new()),
        Some("template") => (api::UsageGroup::Template, String::new()),
        Some("node") => (api::UsageGroup::Node, String::new()),
        Some("state") => (api::UsageGroup::State, String::new()),
        Some("lessee") => (api::UsageGroup::Lessee, String::new()),
        Some(other) => match other.strip_prefix("tag:") {
            Some(key) => (api::UsageGroup::Tag, key.to_string()),
            None => anyhow::bail!(
                "--group-by {other:?} is not sandbox, template, node, state, lessee or \
                 tag:<key>"
            ),
        },
    };
    let resp = client
        .query_usage(api::QueryUsageRequest {
            from_unix_ms: bound(from, "from")?,
            to_unix_ms: bound(to, "to")?,
            sandbox_id: sandbox.unwrap_or_default(),
            tags,
            group_by: group as i32,
            group_by_tag,
            after_id: after,
            limit,
            is_open_included: !is_closed_only,
            lessee: lessee.unwrap_or_default(),
        })
        .await?
        .into_inner();
    match (format, group_by.is_some()) {
        (UsageFormat::Json, true) => {
            let sums: Vec<_> = resp.sums.iter().map(usage_sum_json).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "sums": sums }))
                    .expect("a value renders")
            );
        }
        (UsageFormat::Json, false) => {
            let intervals: Vec<_> = resp.intervals.iter().map(usage_interval_json).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "intervals": intervals,
                    "next_after": resp.next_after_id,
                }))
                .expect("a value renders")
            );
        }
        (UsageFormat::Table, true) => {
            println!(
                "{:<24} {:<10} {:>5} {:>12} {:>9} {:>9} {:>10} {:>10} {:>10}",
                "GROUP", "STATE", "ROWS", "DURATION", "VCPU-H", "GIB-H", "CPU", "RX", "TX"
            );
            for sum in &resp.sums {
                println!(
                    "{:<24} {:<10} {:>5} {:>12} {:>9.3} {:>9.3} {:>10} {:>10} {:>10}",
                    truncate(&sanitize(&sum.group), 24),
                    usage_state(sum.state),
                    sum.intervals,
                    duration_ms(sum.duration_ms),
                    sum.vcpu_ms as f64 / 3_600_000.0,
                    sum.mem_mib_ms as f64 / 1024.0 / 3_600_000.0,
                    cpu_secs(sum.cpu_usage_usec),
                    bytes(sum.rx_bytes),
                    bytes(sum.tx_bytes),
                );
            }
        }
        (UsageFormat::Table, false) => {
            println!(
                "{:>6} {:<24} {:<10} {:>4} {:>6} {:<20} {:>12} {:>10} {:>10} {:>10} CLOSED",
                "ID", "SANDBOX", "STATE", "VCPU", "MEM", "STARTED", "DURATION", "CPU", "RX", "TX"
            );
            for interval in &resp.intervals {
                println!(
                    "{:>6} {:<24} {:<10} {:>4} {:>6} {:<20} {:>12} {:>10} {:>10} {:>10} {}",
                    if interval.is_open {
                        "open".to_string()
                    } else {
                        interval.id.to_string()
                    },
                    truncate(&sanitize(&interval.sandbox_id), 24),
                    usage_state(interval.state),
                    interval.vcpus,
                    interval.mem_mib,
                    rfc3339_from_unix_ms(interval.started_at_unix_ms),
                    duration_ms(
                        (interval.ended_at_unix_ms - interval.started_at_unix_ms).max(0) as u64
                    ),
                    cpu_secs(interval.cpu_usage_usec),
                    bytes(interval.rx_bytes),
                    bytes(interval.tx_bytes),
                    sanitize(&interval.closed_by),
                );
            }
            if resp.next_after_id != 0 {
                eprintln!("more intervals follow: --after {}", resp.next_after_id);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum UsageFormat {
    Table,
    Json,
}

fn usage_interval_json(interval: &api::UsageInterval) -> serde_json::Value {
    serde_json::json!({
        "id": interval.id,
        "sandbox_id": interval.sandbox_id,
        "node_id": interval.node_id,
        "template": interval.template,
        "tags": interval.tags,
        "state": usage_state(interval.state),
        "vcpus": interval.vcpus,
        "mem_mib": interval.mem_mib,
        "started_at_unix_ms": interval.started_at_unix_ms.max(0),
        "ended_at_unix_ms": interval.ended_at_unix_ms.max(0),
        "cpu_usage_usec": interval.cpu_usage_usec,
        "rx_bytes": interval.rx_bytes,
        "tx_bytes": interval.tx_bytes,
        "closed_by": interval.closed_by,
        "is_open": interval.is_open,
        "lessee": interval.lessee,
    })
}

fn usage_sum_json(sum: &api::UsageSum) -> serde_json::Value {
    serde_json::json!({
        "group": sum.group,
        "state": usage_state(sum.state),
        "intervals": sum.intervals,
        "duration_ms": sum.duration_ms,
        "vcpu_ms": sum.vcpu_ms,
        "mem_mib_ms": sum.mem_mib_ms,
        "cpu_usage_usec": sum.cpu_usage_usec,
        "rx_bytes": sum.rx_bytes,
        "tx_bytes": sum.tx_bytes,
    })
}

fn cpu_secs(usec: u64) -> String {
    format!("{:.1}s", usec as f64 / 1e6)
}

fn usage_state(state: i32) -> &'static str {
    api::UsageState::try_from(state).unwrap_or_default().label()
}
