use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;
use tokio_stream::StreamExt;

use crate::client::Client;
use crate::format::{rfc3339_from_unix_ms, sanitize, truncate};
use crate::parse::unix_ms_from_utc;

#[derive(ClapArgs)]
pub struct EventsArgs {
    /// Restrict to one sandbox.
    #[arg(long)]
    sandbox: Option<String>,
    /// Start after this position, from a previous listing's SEQ column.
    #[arg(long, default_value_t = 0)]
    after: u64,
    /// Keep printing new events as they happen.
    #[arg(long, short = 'f')]
    follow: bool,
    #[arg(long, default_value_t = 100)]
    limit: u32,
}

#[derive(ClapArgs)]
pub struct AuditArgs {
    /// Restrict to one sandbox.
    #[arg(long)]
    sandbox: Option<String>,
    /// Only attempts the proxy refused.
    #[arg(long = "denied")]
    is_denied_only: bool,
    /// UTC lower bound, e.g. 2026-08-27 or 2026-08-27T00:00:00Z.
    #[arg(long)]
    since: Option<String>,
    #[arg(long, default_value_t = 50)]
    limit: u32,
}

pub async fn events(
    mut client: Client,
    EventsArgs {
        sandbox,
        after,
        follow,
        limit,
    }: EventsArgs,
) -> anyhow::Result<()> {
    println!(
        "{:>6} {:<24} {:<24} {:<17} {:<10} DETAIL",
        "SEQ", "AT", "SANDBOX", "EVENT", "STATE"
    );
    // The log is resumable by position, so a follow whose connection
    // drops, as it does when the replica serving it goes away,
    // reconnects and carries on from the last event it printed.
    let mut last = after;
    loop {
        let opened = client
            .tail_events(api::TailEventsRequest {
                after_seq: last,
                sandbox_id: sandbox.clone().unwrap_or_default(),
                is_follow: follow,
                limit,
            })
            .await;
        let mut stream = match opened {
            Ok(stream) => stream.into_inner(),
            Err(status) if follow && is_transient(&status) => {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
            Err(status) => return Err(status.into()),
        };
        let ended = loop {
            match stream.next().await {
                Some(Ok(event)) => {
                    last = event.seq;
                    let state = common::SandboxState::try_from(event.state)
                        .map(|s| {
                            s.as_str_name()
                                .trim_start_matches("SANDBOX_STATE_")
                                .to_lowercase()
                        })
                        .unwrap_or_default();
                    println!(
                        "{:>6} {:<24} {:<24} {:<17} {:<10} {}",
                        event.seq,
                        rfc3339_from_unix_ms(event.at_unix_ms),
                        truncate(&sanitize(&event.sandbox_id), 24),
                        common::EventKind::try_from(event.kind)
                            .unwrap_or_default()
                            .label(),
                        state,
                        sanitize(&event.detail),
                    );
                }
                Some(Err(status)) => break Some(status),
                None => break None,
            }
        };
        match ended {
            Some(status) if follow && is_transient(&status) => {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Some(status) => return Err(status.into()),
            None => break,
        }
    }
    Ok(())
}

pub async fn audit(
    mut client: Client,
    AuditArgs {
        sandbox,
        is_denied_only: denied,
        since,
        limit,
    }: AuditArgs,
) -> anyhow::Result<()> {
    let mut stream = client
        .query_audit(api::AuditQuery {
            sandbox_id: sandbox.unwrap_or_default(),
            is_denied_only: denied,
            since_unix_ms: match since {
                None => 0,
                Some(text) => unix_ms_from_utc(&text).ok_or_else(|| {
                    anyhow::anyhow!(
                        "--since {text:?} is not a UTC date like 2026-10-01 or 2026-10-01T12:00:00Z"
                    )
                })?,
            },
            limit,
        })
        .await?
        .into_inner();
    println!(
        "{:<21} {:<24} {:<7} {:<28} REASON",
        "AT", "SANDBOX", "ALLOWED", "HOST",
    );
    while let Some(event) = stream.next().await {
        let event = event?;
        println!(
            "{:<21} {:<24} {:<7} {:<28} {}",
            rfc3339_from_unix_ms(event.at_unix_ms),
            truncate(&sanitize(&event.sandbox_id), 24),
            if event.is_allowed { "yes" } else { "no" },
            truncate(
                &sanitize(if event.host.is_empty() {
                    &event.destination
                } else {
                    &event.host
                }),
                28
            ),
            sanitize(&event.reason),
        );
    }
    Ok(())
}

/// Whether a failed call is worth repeating: the server went away or the
/// connection did, rather than the request being refused.
fn is_transient(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::Internal
    ) && (status.code() == tonic::Code::Unavailable
        || status.message().contains("transport")
        || status.message().contains("broken pipe")
        || status.message().contains("h2 protocol"))
}
