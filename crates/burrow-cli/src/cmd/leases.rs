use burrow_proto::api::v1 as api;
use clap::Subcommand;

use crate::client::Client;
use crate::format::{rfc3339_from_unix_ms, sanitize, truncate};
use crate::parse::{parse_lease_duration, unix_ms_from_utc};

#[derive(Subcommand)]
pub enum LeasesCommand {
    /// Lease a node to a lessee. Refused while the node holds anything of
    /// anyone else's. Operators only.
    Grant {
        node_id: String,
        #[arg(long)]
        lessee: String,
        /// The shortest the lease runs, as 90s, 15m, 24h or 7d. A release
        /// before then is refused.
        #[arg(long, value_parser = parse_lease_duration, default_value = "0")]
        min_duration: u64,
    },
    /// End a lease. Refused before its earliest release, and while any
    /// sandbox or snapshot of the lessee is on the node. Operators only.
    Release {
        node_id: String,
        #[arg(long)]
        lessee: String,
    },
    /// List current leases, with each lessee's slots in use.
    #[command(visible_alias = "ls")]
    List {
        #[arg(long)]
        lessee: Option<String>,
        #[arg(long)]
        node: Option<String>,
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// List leases granted and released, and releases refused, newest first.
    Events {
        #[arg(long)]
        lessee: Option<String>,
        #[arg(long)]
        node: Option<String>,
        /// UTC lower bound, e.g. 2026-08-27 or 2026-08-27T00:00:00Z.
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
}

pub async fn leases(client: &mut Client, command: LeasesCommand) -> anyhow::Result<()> {
    match command {
        LeasesCommand::Grant {
            node_id,
            lessee,
            min_duration,
        } => {
            let lease = client
                .lease_node(api::LeaseNodeRequest {
                    node_id,
                    lessee,
                    min_duration_secs: min_duration,
                })
                .await?
                .into_inner();
            println!(
                "leased {} to {} until at least {}",
                lease.node_id,
                sanitize(&lease.lessee),
                rfc3339_from_unix_ms(lease.min_release_at_unix_ms)
            );
        }
        LeasesCommand::Release { node_id, lessee } => {
            client
                .release_node(api::ReleaseNodeRequest {
                    node_id: node_id.clone(),
                    lessee: lessee.clone(),
                })
                .await?;
            println!("released {node_id} from {}", sanitize(&lessee));
        }
        LeasesCommand::List {
            lessee,
            node,
            is_json_requested,
        } => {
            let leases = client
                .list_leases(api::ListLeasesRequest {
                    lessee: lessee.unwrap_or_default(),
                    node_id: node.unwrap_or_default(),
                })
                .await?
                .into_inner()
                .leases;
            if is_json_requested {
                let leases: Vec<_> = leases
                    .iter()
                    .map(|lease| {
                        serde_json::json!({
                            "node_id": lease.node_id,
                            "lessee": lease.lessee,
                            "started_at": rfc3339_from_unix_ms(lease.started_at_unix_ms),
                            "min_release_at": rfc3339_from_unix_ms(lease.min_release_at_unix_ms),
                            "slots": lease.slots.iter().map(|slot| serde_json::json!({
                                "class": slot.class,
                                "used": slot.used,
                                "max": slot.max,
                            })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&leases).expect("a value renders")
                );
                return Ok(());
            }
            if leases.is_empty() {
                println!("no leases");
                return Ok(());
            }
            println!(
                "{:<38} {:<24} {:<20} {:<20} SLOTS",
                "NODE", "LESSEE", "STARTED", "EARLIEST RELEASE"
            );
            for lease in leases {
                let slots = lease
                    .slots
                    .iter()
                    .map(|slot| match slot.class.as_str() {
                        "" => format!("{}/{}", slot.used, slot.max),
                        class => format!("{class} {}/{}", slot.used, slot.max),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "{:<38} {:<24} {:<20} {:<20} {}",
                    lease.node_id,
                    truncate(&sanitize(&lease.lessee), 24),
                    rfc3339_from_unix_ms(lease.started_at_unix_ms),
                    rfc3339_from_unix_ms(lease.min_release_at_unix_ms),
                    if slots.is_empty() { "-" } else { &slots }
                );
            }
        }
        LeasesCommand::Events {
            lessee,
            node,
            since,
            limit,
        } => {
            let from_unix_ms = match since {
                None => 0,
                Some(text) => unix_ms_from_utc(&text).ok_or_else(|| {
                    anyhow::anyhow!("--since {text:?} is not a UTC date like 2026-10-01")
                })?,
            };
            let events = client
                .list_lease_events(api::ListLeaseEventsRequest {
                    node_id: node.unwrap_or_default(),
                    lessee: lessee.unwrap_or_default(),
                    from_unix_ms,
                    to_unix_ms: 0,
                    limit,
                })
                .await?
                .into_inner()
                .events;
            if events.is_empty() {
                println!("no lease events");
                return Ok(());
            }
            println!(
                "{:<20} {:<16} {:<38} {:<24} {:<16} REASON",
                "AT", "EVENT", "NODE", "LESSEE", "ACTOR"
            );
            for event in events {
                let kind = match event.kind() {
                    api::LeaseEventKind::Granted => "granted",
                    api::LeaseEventKind::Released => "released",
                    api::LeaseEventKind::ReleaseRefused => "release refused",
                    api::LeaseEventKind::Unspecified => "-",
                };
                println!(
                    "{:<20} {:<16} {:<38} {:<24} {:<16} {}",
                    rfc3339_from_unix_ms(event.at_unix_ms),
                    kind,
                    event.node_id,
                    truncate(&sanitize(&event.lessee), 24),
                    event.actor,
                    sanitize(&event.reason)
                );
            }
        }
    }
    Ok(())
}
