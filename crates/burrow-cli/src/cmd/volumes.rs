use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Subcommand;

use crate::client::Client;
use crate::format::{pairs_json, rfc3339_from_unix_ms, truncate};
use crate::parse::{parse_mib, parse_pairs};

pub async fn run(mut client: Client, command: VolumeCommand) -> anyhow::Result<()> {
    match command {
        VolumeCommand::Create {
            name,
            size_mib,
            node_labels,
            lessee,
        } => {
            let volume = client
                .create_volume(api::CreateVolumeRequest {
                    name,
                    size_mib,
                    node_labels: parse_pairs("--node-label", &node_labels)?,
                    labels: Default::default(),
                    lessee: lessee.unwrap_or_default(),
                })
                .await?
                .into_inner();
            println!(
                "{} ({}MiB) on {}",
                volume.name, volume.size_mib, volume.node_id
            );
        }
        VolumeCommand::Ls {
            node,
            is_json_requested: json,
        } => {
            let resp = client
                .list_volumes(api::ListVolumesRequest {
                    node_id: node.unwrap_or_default(),
                })
                .await?
                .into_inner();
            if json {
                println!("{}", volumes_json(&resp.volumes));
            } else if resp.volumes.is_empty() {
                println!("no volumes");
            } else {
                println!(
                    "{:<24} {:<22} {:>8}  {:<21} ATTACHED TO",
                    "VOLUME", "NODE", "SIZE", "CREATED"
                );
                for volume in resp.volumes {
                    println!(
                        "{:<24} {:<22} {:>7}M  {:<21} {}",
                        truncate(&volume.name, 24),
                        truncate(&display_volume_node(&volume), 22),
                        volume.size_mib,
                        rfc3339_from_unix_ms(volume.created_at_unix_ms),
                        if volume.attached_to.is_empty() {
                            "-"
                        } else {
                            &volume.attached_to
                        },
                    );
                }
            }
        }
        VolumeCommand::Inspect { name } => {
            let volume = client
                .get_volume(api::VolumeRef { name })
                .await?
                .into_inner();
            println!("name        {}", volume.name);
            println!("node        {}", display_volume_node(&volume));
            println!("size        {}MiB", volume.size_mib);
            println!(
                "stored      {}",
                match volume.uploaded_at_unix_ms {
                    0 => "no".to_string(),
                    at => rfc3339_from_unix_ms(at),
                }
            );
            println!(
                "created     {}",
                rfc3339_from_unix_ms(volume.created_at_unix_ms)
            );
            println!(
                "attached to {}",
                if volume.attached_to.is_empty() {
                    "nothing"
                } else {
                    &volume.attached_to
                }
            );
        }
        VolumeCommand::Rm { names } => {
            let mut failed = false;
            for name in names {
                match client
                    .delete_volume(api::VolumeRef { name: name.clone() })
                    .await
                {
                    Ok(_) => println!("deleted {name}"),
                    Err(err) => {
                        eprintln!("{name}: {}", err.message());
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

/// Parses repeated `--mount name:/path[:ro|rw]` and
/// `--mount tmpfs:/path[:size=512m][:mode=1777]` flags.
///
/// The options are last so the common case reads as `name:/path`, and a path
/// may itself contain colons: the volume name is taken up to the first colon,
/// and a trailing `:ro`, `:rw`, `:size=` or `:mode=` off the end.
pub fn parse_mounts(mounts: &[String]) -> anyhow::Result<Vec<common::VolumeMount>> {
    let mut out = Vec::new();
    for raw in mounts {
        let (volume, rest) = raw.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("--mount {raw:?} must be name:/path, optionally with :ro or :rw")
        })?;
        if volume == "tmpfs" {
            out.push(parse_tmpfs_mount(raw, rest)?);
            continue;
        }
        let (path, read_only) = match rest.rsplit_once(':') {
            Some((path, "ro" | "read-only")) => (path, true),
            Some((path, "rw" | "read-write")) => (path, false),
            // No mode, or a colon that is part of the path.
            _ => (rest, false),
        };
        if volume.is_empty() || path.is_empty() {
            anyhow::bail!("--mount {raw:?} must be name:/path, optionally with :ro or :rw");
        }
        out.push(common::VolumeMount {
            volume: volume.to_string(),
            path: path.to_string(),
            is_read_only: read_only,
            ..Default::default()
        });
    }
    Ok(out)
}

/// The `/path[:size=512m][:mode=1777]` part of a tmpfs mount, in either order.
fn parse_tmpfs_mount(raw: &str, mut rest: &str) -> anyhow::Result<common::VolumeMount> {
    let usage = || {
        anyhow::anyhow!(
            "--mount {raw:?} must be tmpfs:/path, optionally with :size=512m or :mode=1777"
        )
    };
    let mut size_mib = 0;
    let mut mode = String::new();
    while let Some((path, option)) = rest.rsplit_once(':') {
        if let Some(size) = option.strip_prefix("size=") {
            size_mib = parse_mib(size).ok_or_else(usage)?;
        } else if let Some(octal) = option.strip_prefix("mode=") {
            mode = octal.to_string();
        } else {
            // A colon that is part of the path.
            break;
        }
        rest = path;
    }
    if rest.is_empty() {
        return Err(usage());
    }
    Ok(common::VolumeMount {
        path: rest.to_string(),
        is_tmpfs: true,
        size_mib,
        mode,
        ..Default::default()
    })
}

#[derive(Subcommand)]
pub enum VolumeCommand {
    /// Create a volume on one node, which is then where it lives.
    Create {
        name: String,
        /// Size in MiB.
        #[arg(long, default_value_t = 1024)]
        size_mib: u64,
        /// Labels the node holding it must carry, as key=value. Repeatable.
        /// Only a durable volume, on a node with an object store, ever moves:
        /// with a sandbox that mounts it, or to another node once its own is
        /// written off. Any other volume stays where this places it.
        #[arg(long = "node-label")]
        node_labels: Vec<String>,
        /// The lessee the volume belongs to: it is placed only on a node
        /// leased to this lessee, and only its sandboxes mount it.
        #[arg(long)]
        lessee: Option<String>,
    },
    /// List volumes.
    #[command(alias = "list")]
    Ls {
        /// Only volumes on this node.
        #[arg(long)]
        node: Option<String>,
        /// Emit the list as JSON, labels included.
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Show one volume, including which sandbox holds it writable.
    Inspect { name: String },
    /// Delete volumes and everything stored in them.
    #[command(alias = "delete")]
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

/// Where a volume is, in the terms `ps -a` uses: `+store` once it is in the
/// object store, and the store alone for one no node holds, which the next
/// sandbox to mount it places.
fn display_volume_node(volume: &common::Volume) -> String {
    match (volume.node_id.is_empty(), volume.is_durable) {
        (false, true) => format!("{} +store", volume.node_id),
        (false, false) => volume.node_id.clone(),
        (true, _) => "object store".to_string(),
    }
}

fn volumes_json(volumes: &[common::Volume]) -> String {
    let items: Vec<_> = volumes
        .iter()
        .map(|volume| {
            serde_json::json!({
                "name": volume.name,
                "node": volume.node_id,
                "size_mib": volume.size_mib,
                "created_at": rfc3339_from_unix_ms(volume.created_at_unix_ms),
                "attached_to": volume.attached_to,
                "labels": pairs_json(&volume.labels),
                "lessee": volume.lessee,
                "durable": volume.is_durable,
                "uploaded_at": match volume.uploaded_at_unix_ms {
                    0 => serde_json::Value::Null,
                    at => rfc3339_from_unix_ms(at).into(),
                },
            })
        })
        .collect();
    serde_json::to_string_pretty(&items).expect("a value renders")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_mount_is_read_write_unless_it_says_otherwise() {
        let parsed = super::parse_mounts(&[
            "cache:/data".into(),
            "shared:/ro:ro".into(),
            "other:/rw:read-write".into(),
        ])
        .unwrap();
        assert_eq!(parsed[0].volume, "cache");
        assert_eq!(parsed[0].path, "/data");
        assert!(!parsed[0].is_read_only, "read-write is the default");
        assert!(parsed[1].is_read_only);
        assert_eq!(parsed[1].path, "/ro");
        assert!(!parsed[2].is_read_only);

        // A colon that is part of the path is not a mode.
        let odd = super::parse_mounts(&["v:/data/a:b".into()]).unwrap();
        assert_eq!(odd[0].path, "/data/a:b");
        assert!(!odd[0].is_read_only);

        for bad in ["cache", "", ":/data", "cache:"] {
            assert!(
                super::parse_mounts(&[bad.into()]).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn a_tmpfs_mount_takes_a_size_and_a_mode() {
        let parsed = super::parse_mounts(&[
            "tmpfs:/scratch".into(),
            "tmpfs:/big:size=2g".into(),
            "tmpfs:/shared:mode=1777:size=512m".into(),
            "tmpfs:/odd:x:size=64".into(),
        ])
        .unwrap();
        assert!(parsed.iter().all(|m| m.is_tmpfs && m.volume.is_empty()));
        assert_eq!(parsed[0].path, "/scratch");
        assert_eq!(parsed[0].size_mib, 0);
        assert_eq!(parsed[1].size_mib, 2048);
        assert_eq!(parsed[2].path, "/shared");
        assert_eq!(parsed[2].size_mib, 512);
        assert_eq!(parsed[2].mode, "1777");
        assert_eq!(parsed[3].path, "/odd:x");
        assert_eq!(parsed[3].size_mib, 64);

        for bad in [
            "tmpfs:",
            "tmpfs:/x:size=",
            "tmpfs:/x:size=0",
            "tmpfs:/x:size=lots",
        ] {
            assert!(
                super::parse_mounts(&[bad.into()]).is_err(),
                "{bad:?} should be refused"
            );
        }
    }
}
