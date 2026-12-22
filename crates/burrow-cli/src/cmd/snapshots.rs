use burrow_proto::api::v1 as api;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::Client;
use crate::format::{rfc3339_from_unix_ms, sanitize, truncate};

#[derive(ClapArgs)]
pub struct CommitArgs {
    /// Sandbox to snapshot, by id or name.
    sandbox: String,
    /// Seconds from last use before the snapshot is swept. Omitted falls
    /// back to the sandbox's --snapshot-expiration-secs, and to no expiry
    /// when that is unset too.
    #[arg(long, default_value_t = 0)]
    expiration_secs: u64,
}

pub async fn commit(
    mut client: Client,
    CommitArgs {
        sandbox,
        expiration_secs,
    }: CommitArgs,
) -> anyhow::Result<()> {
    create_snapshot(&mut client, sandbox, expiration_secs).await?;
    Ok(())
}

pub async fn run(mut client: Client, command: SnapshotCommand) -> anyhow::Result<()> {
    match command {
        SnapshotCommand::Create {
            sandbox,
            expiration_secs,
        } => create_snapshot(&mut client, sandbox, expiration_secs).await?,
        SnapshotCommand::Ls { sandbox, lessee } => {
            let resp = client
                .list_snapshots(api::ListSnapshotsRequest {
                    sandbox_id: sandbox.unwrap_or_default(),
                    lessee: lessee.unwrap_or_default(),
                })
                .await?
                .into_inner();
            if resp.snapshots.is_empty() {
                println!("no snapshots");
            } else {
                println!(
                    "{:<38} {:<24} {:<16} {:>8}  {:<21} {:<21} {:<16} EXPIRES",
                    "SNAPSHOT", "SANDBOX", "TEMPLATE", "SIZE", "CREATED", "WHERE", "LESSEE"
                );
                for snapshot in resp.snapshots {
                    let location = match (snapshot.node_id.is_empty(), snapshot.is_durable) {
                        (false, true) => format!("{} +store", snapshot.node_id),
                        (false, false) => snapshot.node_id.clone(),
                        (true, _) => "object store".to_string(),
                    };
                    println!(
                        "{:<38} {:<24} {:<16} {:>7}M  {:<21} {:<21} {:<16} {}",
                        snapshot.id,
                        truncate(&snapshot.sandbox_id, 24),
                        truncate(&snapshot.template, 16),
                        snapshot.size_bytes / (1024 * 1024),
                        rfc3339_from_unix_ms(snapshot.created_at_unix_ms),
                        truncate(&location, 21),
                        match snapshot.lessee.as_str() {
                            "" => "-".to_string(),
                            lessee => truncate(&sanitize(lessee), 16),
                        },
                        match snapshot.expires_at_unix_ms {
                            0 => "never".to_string(),
                            at => rfc3339_from_unix_ms(at),
                        },
                    );
                }
            }
        }
        SnapshotCommand::Rm { ids } => {
            let mut failed = false;
            for id in ids {
                match client
                    .delete_snapshot(api::SnapshotRef { id: id.clone() })
                    .await
                {
                    Ok(_) => println!("deleted {id}"),
                    Err(err) => {
                        eprintln!("{id}: {}", err.message());
                        failed = true;
                    }
                }
            }
            if failed {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum SnapshotCommand {
    /// Save a sandbox's state as a snapshot. The sandbox keeps running.
    Create {
        /// Sandbox to snapshot, by id or name.
        sandbox: String,
        /// Seconds from last use before the snapshot is swept. Omitted falls
        /// back to the sandbox's --snapshot-expiration-secs, and to no expiry
        /// when that is unset too.
        #[arg(long, default_value_t = 0)]
        expiration_secs: u64,
    },
    /// List snapshots, newest first.
    #[command(alias = "list")]
    Ls {
        /// Only snapshots taken of this sandbox.
        sandbox: Option<String>,
        /// Only snapshots of this lessee's sandboxes.
        #[arg(long)]
        lessee: Option<String>,
    },
    /// Delete snapshots, freeing their disk on the node holding them.
    #[command(alias = "delete")]
    Rm {
        #[arg(required = true)]
        ids: Vec<String>,
    },
}

async fn create_snapshot(
    client: &mut Client,
    sandbox: String,
    expiration_secs: u64,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let snapshot = client
        .create_snapshot(api::CreateSnapshotRequest {
            sandbox_id: sandbox,
            expiration_secs,
        })
        .await?
        .into_inner();
    println!(
        "{} ({}M) in {}ms",
        snapshot.id,
        snapshot.size_bytes / (1024 * 1024),
        started.elapsed().as_millis()
    );
    Ok(())
}
