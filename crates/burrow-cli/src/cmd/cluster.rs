use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::Client;
use crate::cmd::nodes::readiness_failures;
use crate::format::rfc3339_from_unix_ms;

#[derive(ClapArgs)]
pub struct StatusArgs {
    #[arg(long = "json")]
    is_json_requested: bool,
}

pub async fn status(
    mut client: Client,
    StatusArgs { is_json_requested }: StatusArgs,
) -> anyhow::Result<()> {
    let status = client
        .get_cluster_status(api::GetClusterStatusRequest {})
        .await?
        .into_inner();
    match is_json_requested {
        true => println!("{}", cluster_status_json(&status)),
        false => print!("{}", cluster_status_text(&status)),
    }
    Ok(())
}

pub async fn upgrade(mut client: Client, command: UpgradeCommand) -> anyhow::Result<()> {
    match command {
        UpgradeCommand::Check { is_json_requested } => {
            let check = client
                .upgrade_check(api::UpgradeCheckRequest {})
                .await?
                .into_inner();
            match is_json_requested {
                true => println!("{}", upgrade_check_json(&check)),
                false => print!("{}", upgrade_check_text(&check)),
            }
            if !check.is_ready {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

pub async fn health(mut client: Client) -> anyhow::Result<()> {
    let resp = client.health(api::HealthRequest {}).await?.into_inner();
    println!("ok (orchestrator v{})", resp.version);
    Ok(())
}

#[derive(Subcommand)]
pub enum UpgradeCommand {
    /// Whether the cluster can move to the next release: every node and
    /// replica runs this one and every one-time migration pass is done.
    /// Lists what stands in the way otherwise, and exits non-zero.
    Check {
        #[arg(long = "json")]
        is_json_requested: bool,
    },
}

/// A migration pass as `name: detail`.
fn migration_line(migration: &common::Migration) -> String {
    format!("{}: {}", migration.name, migration.detail)
}

/// `status`: the replicas, the nodes and the migration passes.
fn cluster_status_text(status: &api::ClusterStatus) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "orchestrator {}", status.version);
    if !status.replicas.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<40} {:<22} {:<12} ROLE",
            "REPLICA", "ADDRESS", "VERSION"
        );
        for replica in &status.replicas {
            let role = match (replica.is_leader, replica.is_self) {
                (true, true) => "leader, answering",
                (true, false) => "leader",
                (false, true) => "answering",
                (false, false) => "",
            };
            let address = match replica.address.as_str() {
                "" => "-",
                address => address,
            };
            let _ = writeln!(
                out,
                "{:<40} {:<22} {:<12} {role}",
                replica.id, address, replica.version
            );
        }
    }
    let _ = writeln!(out);
    if status.nodes.is_empty() {
        let _ = writeln!(out, "no nodes registered");
    } else {
        let _ = writeln!(
            out,
            "{:<38} {:<12} {:<9} MIGRATIONS",
            "NODE", "VERSION", "READY"
        );
        for node in &status.nodes {
            let ready = match (node.is_healthy, node.is_ready) {
                (false, _) => "offline",
                (true, true) => "yes",
                (true, false) => "no",
            };
            let migrations = node
                .migrations
                .iter()
                .map(migration_line)
                .collect::<Vec<_>>()
                .join("; ");
            let _ = writeln!(
                out,
                "{:<38} {:<12} {:<9} {}",
                node.id,
                node.version,
                ready,
                if migrations.is_empty() {
                    "-"
                } else {
                    &migrations
                }
            );
            if node.is_healthy && !node.is_ready {
                let _ = writeln!(out, "  not ready: {}", readiness_failures(&node.readiness));
            }
        }
    }
    let _ = writeln!(out);
    for migration in &status.migrations {
        let _ = writeln!(out, "orchestrator migration {}", migration_line(migration));
    }
    let _ = writeln!(
        out,
        "migrations: {}",
        match status.is_migrated {
            true => "done",
            false => "in progress; `burrow upgrade check` lists what is left",
        }
    );
    out
}

fn readiness_json(checks: &[common::ReadinessCheck]) -> serde_json::Value {
    checks
        .iter()
        .map(|check| {
            serde_json::json!({
                "name": check.name,
                "passing": check.is_passing,
                "reason": check.reason,
            })
        })
        .collect()
}

fn migrations_json(migrations: &[common::Migration]) -> serde_json::Value {
    migrations
        .iter()
        .map(|m| {
            serde_json::json!({
                "name": m.name,
                "scope": m.scope,
                "remaining": m.remaining,
                "done": m.is_done,
                "detail": m.detail,
            })
        })
        .collect()
}

fn cluster_status_json(status: &api::ClusterStatus) -> String {
    let value = serde_json::json!({
        "version": status.version,
        "migrated": status.is_migrated,
        "migrations": migrations_json(&status.migrations),
        "replicas": status.replicas.iter().map(|r| serde_json::json!({
            "id": r.id,
            "address": r.address,
            "version": r.version,
            "leader": r.is_leader,
            "answering": r.is_self,
            "last_seen_at": rfc3339_from_unix_ms(r.last_seen_at_unix_ms),
        })).collect::<Vec<_>>(),
        "nodes": status.nodes.iter().map(|n| serde_json::json!({
            "id": n.id,
            "version": n.version,
            "healthy": n.is_healthy,
            "ready": n.is_ready,
            "draining": n.is_draining,
            "readiness": readiness_json(&n.readiness),
            "migrations": migrations_json(&n.migrations),
            "last_heartbeat_at": rfc3339_from_unix_ms(n.last_heartbeat_at_unix_ms),
        })).collect::<Vec<_>>(),
    });
    serde_json::to_string_pretty(&value).expect("a value renders")
}

/// `upgrade check`: a tick, or each blocker with what to do about it.
fn upgrade_check_text(check: &api::UpgradeCheckResponse) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if check.is_ready {
        let _ = writeln!(
            out,
            "✓ ready: the cluster runs {} everywhere and every migration is done; it can move to the next release",
            check.version
        );
        return out;
    }
    let _ = writeln!(
        out,
        "✗ not ready to move past {}: {} to resolve",
        check.version,
        match check.blockers.len() {
            1 => "1 blocker".to_string(),
            n => format!("{n} blockers"),
        }
    );
    for blocker in &check.blockers {
        let _ = writeln!(out, "  - {} {}", blocker.subject, blocker.problem);
        let _ = writeln!(out, "    {}", blocker.action);
    }
    out
}

fn upgrade_check_json(check: &api::UpgradeCheckResponse) -> String {
    let value = serde_json::json!({
        "ready": check.is_ready,
        "version": check.version,
        "blockers": check.blockers.iter().map(|b| serde_json::json!({
            "subject": b.subject,
            "problem": b.problem,
            "action": b.action,
        })).collect::<Vec<_>>(),
    });
    serde_json::to_string_pretty(&value).expect("a value renders")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upgrade_check_prints_a_tick_or_each_blocker_with_its_action() {
        let ready = api::UpgradeCheckResponse {
            is_ready: true,
            version: "0.4.0".into(),
            blockers: vec![],
        };
        assert!(upgrade_check_text(&ready).starts_with("✓ ready"));
        let blocked = api::UpgradeCheckResponse {
            is_ready: false,
            version: "0.4.0".into(),
            blockers: vec![api::UpgradeBlocker {
                subject: "node-3".into(),
                problem: "reseal-0.3-snapshots: 2 snapshots left to reseal".into(),
                action: "keep node-3 running until the pass is done; a restart runs it again"
                    .into(),
            }],
        };
        assert_eq!(
            upgrade_check_text(&blocked),
            "✗ not ready to move past 0.4.0: 1 blocker to resolve\n  - node-3 \
             reseal-0.3-snapshots: 2 snapshots left to reseal\n    keep node-3 running until \
             the pass is done; a restart runs it again\n"
        );
    }
}
