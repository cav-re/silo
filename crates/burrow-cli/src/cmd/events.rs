use burrow_proto::api::v1 as api;
use burrow_proto::audit::{Payload, Record};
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
    /// One JSON object per line instead of a table.
    #[arg(long = "json")]
    is_json_requested: bool,
}

#[derive(ClapArgs)]
pub struct AuditArgs {
    /// Restrict to one sandbox.
    #[arg(long)]
    sandbox: Option<String>,
    /// Only what was refused.
    #[arg(long = "denied")]
    is_denied_only: bool,
    /// UTC lower bound, e.g. 2026-08-27 or 2026-08-27T00:00:00Z.
    #[arg(long)]
    since: Option<String>,
    /// Only records of this kind, e.g. egress, exec, file, secret_used.
    /// Repeat for several.
    #[arg(long = "kind", value_parser = parse_audit_kind)]
    kinds: Vec<api::AuditKind>,
    #[arg(long, default_value_t = 50)]
    limit: u32,
    /// One JSON object per line instead of a table.
    #[arg(long = "json")]
    is_json_requested: bool,
}

fn parse_audit_kind(text: &str) -> Result<api::AuditKind, String> {
    api::AuditKind::from_str_name(&format!("AUDIT_KIND_{}", text.to_ascii_uppercase()))
        .filter(|kind| *kind != api::AuditKind::Unspecified)
        .ok_or_else(|| {
            format!(
                "{text:?} is not an audit kind; expected egress, exec, file, access, display, \
                 recording, access_issued, access_revoked, secret_used, secret_set or \
                 secret_deleted"
            )
        })
}

pub async fn events(
    mut client: Client,
    EventsArgs {
        sandbox,
        after,
        follow,
        limit,
        is_json_requested,
    }: EventsArgs,
) -> anyhow::Result<()> {
    if !is_json_requested {
        println!(
            "{:>6} {:<20} {:<36} {:<17} {:<10} DETAIL",
            "SEQ", "AT", "SANDBOX", "EVENT", "STATE"
        );
    }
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
                    match is_json_requested {
                        true => println!("{}", event_json(&event)),
                        false => println!(
                            "{:>6} {:<20} {:<36} {:<17} {:<10} {}",
                            event.seq,
                            rfc3339_from_unix_ms(event.at_unix_ms),
                            sanitize(&event.sandbox_id),
                            event.kind().label(),
                            event.state().label(),
                            sanitize(&event_detail(&event)),
                        ),
                    }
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

/// What the DETAIL column says: the typed cause where the event has one.
fn event_detail(event: &common::Event) -> String {
    let started_by = event.started_by();
    let ended_by = event.ended_by();
    let cause = if started_by != common::SessionStart::Unspecified {
        started_by.label().to_string()
    } else if ended_by != common::SessionEnd::Unspecified {
        ended_by.label().to_string()
    } else if !event.source_sandbox_id.is_empty() {
        format!("from {}", event.source_sandbox_id)
    } else if event.evicted_by() != common::EvictReason::Unspecified {
        format!(
            "{}, freed {} MiB",
            event.evicted_by().label(),
            event.freed_bytes.div_ceil(1 << 20)
        )
    } else {
        String::new()
    };
    match (cause.is_empty(), event.detail.is_empty()) {
        (_, true) => cause,
        (true, false) => event.detail.clone(),
        (false, false) => format!("{cause}: {}", event.detail),
    }
}

/// An event with the field names the SDKs read it with.
fn event_json(event: &common::Event) -> serde_json::Value {
    let label = |label: &str| match label {
        "unspecified" => String::new(),
        label => label.to_string(),
    };
    serde_json::json!({
        "seq": event.seq,
        "node_id": event.node_id,
        "node_seq": event.node_seq,
        "at_unix_ms": event.at_unix_ms,
        "sandbox_id": event.sandbox_id,
        "kind": event.kind().label(),
        "state": event.state().label(),
        "started_by": label(event.started_by().label()),
        "ended_by": label(event.ended_by().label()),
        "source_sandbox_id": event.source_sandbox_id,
        "evicted_by": label(event.evicted_by().label()),
        "freed_bytes": event.freed_bytes,
        "detail": event.detail,
        "template": event.template,
        "tags": event.tags,
        "lessee": event.lessee,
        "cpu_usage_usec": event.cpu_usage_usec,
        "rx_bytes": event.rx_bytes,
        "tx_bytes": event.tx_bytes,
        "vcpus": event.vcpus,
        "memory_mib": event.mem_mib,
    })
}

pub async fn audit(
    mut client: Client,
    AuditArgs {
        sandbox,
        is_denied_only: denied,
        since,
        kinds,
        limit,
        is_json_requested,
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
            kinds: kinds.into_iter().map(|kind| kind as i32).collect(),
        })
        .await?
        .into_inner();
    if !is_json_requested {
        println!(
            "{:<20} {:<14} {:<36} {:<12} {:<7} WHAT",
            "AT", "KIND", "SANDBOX", "ACTOR", "ALLOWED",
        );
    }
    while let Some(record) = stream.next().await {
        let Ok(record) = Record::try_from(record?) else {
            continue;
        };
        if is_json_requested {
            println!("{}", serde_json::to_string(&record)?);
            continue;
        }
        let what = match record.reason.is_empty() {
            true => summary(&record.payload),
            false => format!("{} ({})", summary(&record.payload), record.reason),
        };
        println!(
            "{:<20} {:<14} {:<36} {:<12} {:<7} {}",
            rfc3339_from_unix_ms(record.at_unix_ms),
            record.kind().label(),
            sanitize(if record.sandbox_id.is_empty() {
                "-"
            } else {
                &record.sandbox_id
            }),
            sanitize(&record.actor),
            if record.is_allowed { "yes" } else { "no" },
            truncate(&sanitize(&what), 80),
        );
    }
    Ok(())
}

/// One line on what a record is about.
fn summary(payload: &Payload) -> String {
    let at = |user: &str| match user {
        "" => String::new(),
        user => format!(" as {user}"),
    };
    match payload {
        Payload::Egress(egress) => match egress.host.is_empty() {
            true => egress.destination.clone(),
            false => format!("{}:{}", egress.host, egress.port),
        },
        Payload::Exec(exec) if exec.is_attach => {
            format!("attach {}{}", exec.command_id, at(&exec.user))
        }
        Payload::Exec(exec) => format!("{} {}{}", exec.program, exec.command_id, at(&exec.user)),
        Payload::File(file) if file.destination.is_empty() => {
            format!("{} {}{}", file.op, file.path, at(&file.user))
        }
        Payload::File(file) => format!(
            "{} {} {}{}",
            file.op,
            file.path,
            file.destination,
            at(&file.user)
        ),
        Payload::Access(access) => format!("{}{}", access.op, at(&access.user)),
        Payload::Display(display) => format!("{} over {}", display.access, display.protocol),
        Payload::Recording(recording) => format!("{} {}", recording.action, recording.path),
        Payload::AccessIssued(issued) => format!(
            "{} until {}{}",
            issued.ops.join(","),
            rfc3339_from_unix_ms(issued.expires_at_unix_ms),
            at(&issued.user)
        ),
        Payload::AccessRevoked(revoked) => format!(
            "{} sessions ended, {} commands killed",
            revoked.ended_sessions, revoked.killed_commands
        ),
        Payload::SecretUsed(secret) => format!("{} for {}", secret.name, secret.purpose),
        Payload::SecretSet(secret) | Payload::SecretDeleted(secret) => secret.name.clone(),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_kinds_parse_by_their_json_names() {
        assert_eq!(parse_audit_kind("egress"), Ok(api::AuditKind::Egress));
        assert_eq!(
            parse_audit_kind("secret_used"),
            Ok(api::AuditKind::SecretUsed)
        );
        assert!(parse_audit_kind("unspecified").is_err());
        assert!(parse_audit_kind("tokens").is_err());
    }

    #[test]
    fn the_detail_column_names_the_typed_cause() {
        let mut event = common::Event {
            started_by: common::SessionStart::Resume as i32,
            ..Default::default()
        };
        assert_eq!(event_detail(&event), "resume");
        event.started_by = 0;
        event.source_sandbox_id = "sbx_a".into();
        assert_eq!(event_detail(&event), "from sbx_a");
        event.source_sandbox_id.clear();
        event.detail = "lost".into();
        event.ended_by = common::SessionEnd::Unknown as i32;
        assert_eq!(event_detail(&event), "unknown: lost");
    }

    #[test]
    fn an_event_renders_with_the_sdk_field_names() {
        let event = common::Event {
            seq: 4,
            kind: common::EventKind::Forked as i32,
            source_sandbox_id: "sbx_a".into(),
            ..Default::default()
        };
        let json = event_json(&event);
        assert_eq!(json["kind"], "forked");
        assert_eq!(json["source_sandbox_id"], "sbx_a");
        assert_eq!(json["started_by"], "");
    }
}
