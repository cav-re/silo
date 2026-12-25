use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::Client;
use crate::cmd::access::AccessUpdateFlags;
use crate::cmd::network::{NetworkFlags, network_policy, parse_memberships};
use crate::cmd::ports::set_ports;
use crate::cmd::sandbox::{print_config, sandbox_json};
use crate::format::bytes;
use crate::parse::{parse_bytes, parse_pairs, parse_size_mib};

pub async fn run(mut client: Client, command: ConfigCommand) -> anyhow::Result<()> {
    match command {
        ConfigCommand::List {
            id,
            is_json_requested: json,
        } => {
            let sandbox = client
                .get_sandbox(api::SandboxRef { sandbox_id: id })
                .await?
                .into_inner();
            if json {
                println!("{}", sandbox_json(&sandbox));
            } else {
                print_config(&sandbox);
            }
        }
        ConfigCommand::NetworkPolicy { id, network } => {
            let sandbox = client
                .update_network_policy(api::UpdateNetworkPolicyRequest {
                    sandbox_id: id,
                    network: Some(network_policy(network)?),
                })
                .await?
                .into_inner();
            println!("{} network policy updated", sandbox.id);
        }
        ConfigCommand::Disk { id, mib } => {
            let request = api::UpdateResourcesRequest {
                sandbox_id: id,
                disk_mib: Some(mib),
                ..Default::default()
            };
            update_resources(&mut client, request).await?;
        }
        ConfigCommand::Resources {
            id,
            vcpus,
            mem_mib,
            disk_mib,
            limits,
            is_started,
        } => {
            let request = api::UpdateResourcesRequest {
                sandbox_id: id,
                vcpus,
                mem_mib,
                disk_mib,
                cpus: limits.cpus,
                reserved_cpus: limits.reserved_cpus,
                cpu_shares: limits.cpu_shares,
                cpuset_cpus: limits.cpuset_cpus,
                blkio_weight: limits.blkio_weight,
                boot: is_started,
            };
            update_resources(&mut client, request).await?;
        }
        ConfigCommand::Bandwidth { id, bandwidth } => {
            let Some(policy) = bandwidth.policy() else {
                anyhow::bail!(
                    "name at least one of --egress-rate, --egress-burst, --ingress-rate and --ingress-burst"
                );
            };
            let updated = client
                .update_bandwidth(api::UpdateBandwidthRequest {
                    sandbox_id: id,
                    egress: policy.egress,
                    ingress: policy.ingress,
                })
                .await?
                .into_inner();
            let sandbox = updated.sandbox.unwrap_or_default();
            let bandwidth = sandbox
                .policy
                .unwrap_or_default()
                .bandwidth
                .unwrap_or_default();
            let when = match api::ResourceChange::try_from(updated.change).unwrap_or_default() {
                api::ResourceChange::Unchanged => "unchanged",
                api::ResourceChange::Live => "live",
                _ => "when it next runs",
            };
            println!(
                "{} egress {}, ingress {} ({when})",
                sandbox.id,
                bandwidth_text(bandwidth.egress.as_ref()),
                bandwidth_text(bandwidth.ingress.as_ref()),
            );
        }
        ConfigCommand::DiskIo { id, disk_io } => {
            let Some(policy) = disk_io.policy() else {
                anyhow::bail!(
                    "name at least one of --disk-rate, --disk-burst, --disk-iops and --disk-iops-burst"
                );
            };
            let updated = client
                .update_disk_io(api::UpdateDiskIoRequest {
                    sandbox_id: id,
                    disk_io: Some(policy),
                })
                .await?
                .into_inner();
            let sandbox = updated.sandbox.unwrap_or_default();
            let disk_io = sandbox
                .policy
                .unwrap_or_default()
                .disk_io
                .unwrap_or_default();
            let when = match api::ResourceChange::try_from(updated.change).unwrap_or_default() {
                api::ResourceChange::Unchanged => "unchanged",
                api::ResourceChange::Live => "live",
                _ => "when it next runs",
            };
            println!("{} disk {} ({when})", sandbox.id, disk_io_text(&disk_io));
        }
        ConfigCommand::Lifetime {
            id,
            max_lifetime_secs,
            idle_suspend_secs,
            suspended_ttl_secs,
            snapshot_expiration_secs,
            keep_last_snapshots,
            keep_evicted_snapshots,
            checkpoint_secs,
            checkpoint_memory,
            keep_local,
        } => {
            let sandbox = client
                .update_lifetime(api::UpdateLifetimeRequest {
                    sandbox_id: id,
                    max_lifetime_secs,
                    idle_suspend_secs,
                    suspended_ttl_secs,
                    snapshot_expiration_secs,
                    snapshot_keep_last: keep_last_snapshots,
                    is_evicted_snapshot_kept: keep_evicted_snapshots,
                    checkpoint_secs,
                    is_memory_checkpointed: checkpoint_memory,
                    is_kept_local: keep_local,
                })
                .await?
                .into_inner();
            let lifetime = sandbox
                .policy
                .unwrap_or_default()
                .lifetime
                .unwrap_or_default();
            let clock = |secs: u64| match secs {
                0 => "unlimited".to_string(),
                secs => format!("{secs}s"),
            };
            let checkpoint = match (lifetime.checkpoint_secs, lifetime.is_memory_checkpointed) {
                (0, _) => "off".to_string(),
                (secs, false) => format!("{secs}s, disk"),
                (secs, true) => format!("{secs}s, memory"),
            };
            println!(
                "{} max-lifetime {}, idle-suspend {}, suspended-ttl {}, checkpoint {}",
                sandbox.id,
                clock(lifetime.max_lifetime_secs),
                clock(lifetime.idle_suspend_secs),
                clock(lifetime.suspended_ttl_secs),
                checkpoint
            );
        }
        ConfigCommand::Access { id, access } => {
            let exec = access.exec_policy();
            let fs = access.fs_policy();
            if exec.is_none() && fs.is_none() {
                anyhow::bail!(
                    "name at least one of --no-exec/--allow-exec, --no-upload/--allow-upload, \
                     --no-download/--allow-download, --fs-scope or --max-upload-bytes"
                );
            }
            let sandbox = client
                .update_access_policy(api::UpdateAccessPolicyRequest {
                    sandbox_id: id,
                    exec,
                    fs,
                })
                .await?
                .into_inner();
            let policy = sandbox.policy.clone().unwrap_or_default();
            println!(
                "{} exec {} · upload {} · download {}",
                sandbox.id,
                // An absent section is no restriction, here as everywhere.
                match &policy.exec {
                    Some(exec) if !exec.is_exec_allowed => "denied",
                    _ => "allowed",
                },
                match &policy.fs {
                    Some(fs) if !fs.is_upload_allowed => "denied",
                    _ => "allowed",
                },
                match &policy.fs {
                    Some(fs) if !fs.is_download_allowed => "denied",
                    _ => "allowed",
                },
            );
        }
        ConfigCommand::Networks {
            id,
            networks,
            alias,
        } => {
            let sandbox = client
                .update_networks(api::UpdateNetworksRequest {
                    sandbox_id: id,
                    networks: parse_memberships(&networks, alias.as_deref())?,
                })
                .await?
                .into_inner();
            let networks = sandbox.policy.unwrap_or_default().networks;
            println!("{} is on {} private networks", sandbox.id, networks.len());
        }
        ConfigCommand::Tags { id, tags } => {
            let sandbox = client
                .update_tags(api::UpdateTagsRequest {
                    sandbox_id: id,
                    tags: parse_pairs("--tag", &tags)?,
                })
                .await?
                .into_inner();
            println!("{} now has {} tags", sandbox.id, sandbox.tags.len());
        }
        ConfigCommand::Ports { id, ports } => set_ports(&mut client, &id, &ports).await?,
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Print a sandbox's current configuration. Same output as `burrow
    /// inspect`.
    List {
        id: String,
        /// Emit the record as JSON instead of the readable field list.
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Replace a running sandbox's egress policy.
    NetworkPolicy {
        id: String,
        #[command(flatten)]
        network: NetworkFlags,
    },
    /// Move a sandbox's lifetime clocks and snapshot retention. A flag you
    /// leave out is left as it is; 0 is unlimited, as on a create.
    #[command(alias = "lifetimes")]
    Lifetime {
        id: String,
        /// Delete the sandbox this many seconds after it was created.
        #[arg(long, alias = "max-lifetime")]
        max_lifetime_secs: Option<u64>,
        /// Suspend it after this many idle seconds.
        #[arg(long, alias = "idle-suspend")]
        idle_suspend_secs: Option<u64>,
        /// Delete it once it has been suspended this long.
        #[arg(long, alias = "suspended-ttl")]
        suspended_ttl_secs: Option<u64>,
        /// Sweep a snapshot this long after it was last used.
        #[arg(long)]
        snapshot_expiration_secs: Option<u64>,
        /// Keep only this many snapshots, evicting the oldest.
        #[arg(long)]
        keep_last_snapshots: Option<u32>,
        /// Let an evicted snapshot expire on its own instead of being deleted.
        #[arg(long)]
        keep_evicted_snapshots: Option<bool>,
        /// Checkpoint the running sandbox into the object store this often;
        /// 0 stops checkpointing.
        #[arg(long)]
        checkpoint_secs: Option<u64>,
        /// Whether checkpoints capture memory too, so a recovery resumes the
        /// guest's processes rather than booting on its disk.
        #[arg(long)]
        checkpoint_memory: Option<bool>,
        /// Whether its state stays on its node while it is suspended, which
        /// a node evicting suspended sandboxes to free disk passes over.
        #[arg(long)]
        keep_local: Option<bool>,
    },
    /// Change a sandbox's vCPUs, memory, root disk and host limits.
    ///
    /// A running sandbox takes what its hypervisor can hotplug: a bigger disk,
    /// memory, and vCPUs up to its max vCPUs (`create --max-vcpus`) under
    /// Firecracker and Cloud Hypervisor. A Windows guest takes more vCPUs
    /// only, and only on x86_64. Memory moves between what the sandbox
    /// booted with and its max memory (`create --max-mem-mib`); a shrink stops
    /// short when the guest cannot empty enough memory, and says how far it
    /// got. A stopped one (`burrow stop`) takes everything: vCPUs and memory
    /// on its next `start`, and its disk at once, shrunk by a helper VM that
    /// checks the filesystem first and refuses a size below what it needs. A
    /// suspended sandbox takes none of it without `--start`. A macOS
    /// sandbox's disk grows while it is stopped and shrinks while it runs,
    /// and its guest finishes either on its next boot. The host limits (--cpus,
    /// --cpu-shares, --cpuset-cpus, --blkio-weight) move together: live on a
    /// running sandbox, otherwise when it next runs. Each change is reported
    /// as live, partial, next boot, offline or refused with the reason; any
    /// refusal or partial change exits non-zero.
    ///
    /// A suspended or stopped sandbox is resized only if the new shape fits
    /// its node: a shape that does not is refused with the shortfall and
    /// nothing changes. `--start` resizes one that is not running and starts
    /// it in the same call; a suspended one is resumed and stopped cleanly
    /// first, once the new shape is known to fit.
    Resources {
        id: String,
        #[arg(long)]
        vcpus: Option<u32>,
        /// Memory in MiB, or a number with m or g.
        #[arg(long = "mem-mib", alias = "mem", value_parser = parse_size_mib)]
        mem_mib: Option<u32>,
        /// Root disk: MiB, or a number with m or g, e.g. 20g.
        #[arg(long = "disk-mib", alias = "disk", value_parser = parse_size_mib)]
        disk_mib: Option<u32>,
        #[command(flatten)]
        limits: HostLimitFlags,
        /// Start the sandbox on its new shape if it is not running.
        #[arg(long = "start")]
        is_started: bool,
    },
    /// Change a sandbox's network bandwidth limits. A flag you leave out is
    /// left as it is, except that a rate without a burst takes the default
    /// burst for that rate. A running sandbox takes the change at once. Above
    /// the node's maximum is refused.
    Bandwidth {
        id: String,
        #[command(flatten)]
        bandwidth: BandwidthFlags,
    },
    /// Change a sandbox's disk I/O limits, which each of its drives takes on
    /// its own. A flag you leave out is left as it is, except that a rate
    /// without a burst takes the default burst for that rate. A running
    /// sandbox takes the change at once. Above the node's maximum is refused.
    DiskIo {
        id: String,
        #[command(flatten)]
        disk_io: DiskIoFlags,
    },
    /// Grow or shrink a sandbox's root disk: `config resources --disk-mib`.
    Disk {
        id: String,
        /// The disk's new size: MiB, or a number with m or g, e.g. 20g.
        #[arg(value_parser = parse_size_mib)]
        mib: u32,
    },
    /// Replace a running sandbox's exec and file policies.
    ///
    /// A section you name is replaced wholesale; a section you do not name is
    /// left exactly as it is, so tightening files cannot re-open exec. Within
    /// the fs section every field is replaced together: restate the parts you
    /// want kept.
    Access {
        id: String,
        #[command(flatten)]
        access: AccessUpdateFlags,
    },
    /// Replace a sandbox's private network memberships, running or not.
    ///
    /// The list you pass is the whole set: a network left out is left, and
    /// passing none leaves every network. Peers on every node take the change
    /// at once, and a connection it denies is cut at both ends.
    Networks {
        id: String,
        /// NAME[:OPTION,...], where an option is alias=NAME, port=PORT
        /// (repeatable; only these ports accept peers' connections),
        /// ingress=false or egress=false. Repeatable; replaces the whole set.
        #[arg(long = "network")]
        networks: Vec<String>,
        /// Name this sandbox answers to on networks that set no alias.
        #[arg(long)]
        alias: Option<String>,
    },
    /// Replace a sandbox's tags. Passing none clears them.
    Tags {
        id: String,
        /// Tag as key=value. Repeatable; replaces the whole set.
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// Replace a sandbox's published ports. Passing none closes them all.
    Ports {
        id: String,
        /// Guest port to publish. Repeatable; replaces the whole set.
        #[arg(long = "port", short = 'p')]
        ports: Vec<u32>,
    },
}

/// A sandbox's host CPU and IO limits, named and measured as `docker run`
/// names them. They confine the VMM's cgroup; `--vcpus` stays the CPUs the
/// guest sees.
#[derive(ClapArgs, Default)]
pub struct HostLimitFlags {
    /// Host CPU the sandbox may use across its vCPUs, e.g. 0.5 or 1.5, as
    /// `docker run --cpus`: a hard cap, and what placement charges a node, so
    /// `--vcpus 2 --cpus 0.5` takes half a CPU of it. At most --vcpus; 0 is
    /// no cap.
    #[arg(long)]
    pub cpus: Option<f64>,
    /// Host CPU reserved for the sandbox, e.g. 4, as Compose's
    /// `deploy.resources.reservations.cpus` and Swarm's `--reserve-cpu`:
    /// what placement charges a node instead of --cpus, and what its CPU
    /// weight follows. It bursts past it up to --cpus, or to --vcpus without
    /// a cap, so `--vcpus 8 --reserve-cpus 4` gives the guest 8 CPUs and
    /// charges the node 4. At most --cpus and --vcpus; 0 clears it.
    #[arg(long = "reserve-cpus")]
    pub reserved_cpus: Option<f64>,
    /// Relative CPU weight under contention, as `docker run --cpu-shares`
    /// (2-262144). Unset is 1024 for each CPU charged.
    #[arg(long = "cpu-shares")]
    pub cpu_shares: Option<u32>,
    /// Host CPUs to run on, e.g. 0-3,6, as `docker run --cpuset-cpus`. An
    /// empty list clears it.
    #[arg(long = "cpuset-cpus")]
    pub cpuset_cpus: Option<String>,
    /// Relative disk IO weight, as `docker run --blkio-weight` (10-1000). 0
    /// clears it. Refused on a node without cgroup io.weight.
    #[arg(long = "blkio-weight")]
    pub blkio_weight: Option<u32>,
}

impl HostLimitFlags {
    pub fn is_stated(&self) -> bool {
        self.cpus.is_some()
            || self.reserved_cpus.is_some()
            || self.cpu_shares.is_some()
            || self.cpuset_cpus.is_some()
            || self.blkio_weight.is_some()
    }
}

/// A sandbox's network bandwidth, shared by `create`, `run`, `fork` and
/// `config bandwidth`. Rates and bursts are bytes, or a number with k, m or g
/// for thousands, millions or billions of bytes, or with kbit, mbit or gbit
/// for bits: `100mbit` is 12,500,000 bytes per second.
#[derive(ClapArgs, Default)]
pub struct BandwidthFlags {
    /// What the sandbox may send per second, e.g. 100mbit. 0 is unlimited.
    /// Unset takes the node's default.
    #[arg(long = "egress-rate", value_parser = parse_bytes)]
    egress_rate: Option<u64>,
    /// What it may send at once after a quiet spell, refilled at the rate;
    /// at least a fifth of a second at it and 65536. Unset with a rate is
    /// half a second at it.
    #[arg(long = "egress-burst", value_parser = parse_bytes)]
    egress_burst: Option<u64>,
    /// What the sandbox may receive per second, replies to its own
    /// connections included. 0 is unlimited. Unset takes the node's default.
    #[arg(long = "ingress-rate", value_parser = parse_bytes)]
    ingress_rate: Option<u64>,
    /// What it may receive at once after a quiet spell, with the same bounds.
    #[arg(long = "ingress-burst", value_parser = parse_bytes)]
    ingress_burst: Option<u64>,
}

impl BandwidthFlags {
    pub fn policy(&self) -> Option<common::BandwidthPolicy> {
        let limit = |rate: Option<u64>, burst: Option<u64>| {
            (rate.is_some() || burst.is_some()).then_some(common::BandwidthLimit {
                bytes_per_sec: rate,
                burst_bytes: burst,
            })
        };
        let policy = common::BandwidthPolicy {
            egress: limit(self.egress_rate, self.egress_burst),
            ingress: limit(self.ingress_rate, self.ingress_burst),
        };
        (policy.egress.is_some() || policy.ingress.is_some()).then_some(policy)
    }
}

/// One direction's limit as `inspect` and `config bandwidth` print it.
pub fn bandwidth_text(limit: Option<&common::BandwidthLimit>) -> String {
    match limit.and_then(|limit| limit.bytes_per_sec) {
        None | Some(0) => "unlimited".into(),
        Some(rate) => format!(
            "{}/s ({} Mbit/s), burst {}",
            bytes(rate),
            rate as f64 * 8.0 / 1e6,
            bytes(limit.and_then(|limit| limit.burst_bytes).unwrap_or(0))
        ),
    }
}

/// A sandbox's disk I/O, shared by `create`, `run`, `fork` and `config
/// disk-io`. Each of the sandbox's drives, its root disk and every block
/// volume, takes these limits on its own; reads and writes draw on the same
/// ones.
#[derive(ClapArgs, Default)]
pub struct DiskIoFlags {
    /// Bytes each drive may read and write per second: bytes, or a number
    /// with k, m or g for thousands, millions or billions (`200m`). 0 is
    /// unlimited. Unset takes the node's default.
    #[arg(long = "disk-rate", value_parser = parse_bytes)]
    disk_rate: Option<u64>,
    /// Bytes a drive may move at once after a quiet spell, refilled at the
    /// rate; at least a fifth of a second at it and 1310720. Unset with a rate
    /// is half a second at it.
    #[arg(long = "disk-burst", value_parser = parse_bytes)]
    disk_burst: Option<u64>,
    /// Requests each drive may serve per second, reads, writes and flushes
    /// alike. 0 is unlimited. Unset takes the node's default.
    #[arg(long = "disk-iops")]
    disk_iops: Option<u64>,
    /// Requests a drive may serve at once after a quiet spell; at least a
    /// fifth of a second at the rate. Unset with a rate is half a second at it.
    #[arg(long = "disk-iops-burst")]
    disk_iops_burst: Option<u64>,
}

impl DiskIoFlags {
    pub fn policy(&self) -> Option<common::DiskIoPolicy> {
        let policy = common::DiskIoPolicy {
            bytes_per_sec: self.disk_rate,
            burst_bytes: self.disk_burst,
            ops_per_sec: self.disk_iops,
            burst_ops: self.disk_iops_burst,
        };
        (policy != common::DiskIoPolicy::default()).then_some(policy)
    }
}

/// A sandbox's disk I/O limits as `inspect` and `config disk-io` print them.
pub fn disk_io_text(disk_io: &common::DiskIoPolicy) -> String {
    let bytes = match disk_io.bytes_per_sec {
        None | Some(0) => "unlimited bytes".into(),
        Some(rate) => format!(
            "{}/s (burst {})",
            bytes(rate),
            bytes(disk_io.burst_bytes.unwrap_or(0))
        ),
    };
    let ops = match disk_io.ops_per_sec {
        None | Some(0) => "unlimited ops".into(),
        Some(rate) => format!("{rate} ops/s (burst {})", disk_io.burst_ops.unwrap_or(0)),
    };
    format!("{bytes} and {ops} per drive")
}

/// Sends a resources update and prints what became of each field, failing
/// when any was refused.
async fn update_resources(
    client: &mut Client,
    request: api::UpdateResourcesRequest,
) -> anyhow::Result<()> {
    let updated = client.update_resources(request).await?.into_inner();
    let id = updated.sandbox.as_ref().map_or("", |s| &s.id);
    for line in describe_update(&updated) {
        println!("{id} {line}");
    }
    let is_short = [&updated.vcpus, &updated.mem_mib, &updated.disk_mib]
        .into_iter()
        .flatten()
        .any(|outcome| {
            matches!(
                api::ResourceChange::try_from(outcome.change),
                Ok(api::ResourceChange::Refused | api::ResourceChange::Partial)
            )
        });
    if is_short {
        anyhow::bail!("not every change was applied");
    }
    Ok(())
}

/// What a resources update did, a line per field asked for and one for the
/// host limits.
fn describe_update(updated: &api::UpdateResourcesResponse) -> Vec<String> {
    let fields = [
        ("vcpus", "", &updated.vcpus),
        ("memory", " MiB", &updated.mem_mib),
        ("disk", " MiB", &updated.disk_mib),
    ];
    let limits = updated.limits.as_ref().map(|outcome| {
        let resources = updated
            .sandbox
            .as_ref()
            .and_then(|sandbox| sandbox.policy.as_ref())
            .and_then(|policy| policy.resources.clone())
            .unwrap_or_default();
        let now = host_limits_text(&resources);
        match api::ResourceChange::try_from(outcome.change).unwrap_or_default() {
            api::ResourceChange::Unchanged => format!("limits already {now}"),
            api::ResourceChange::Live => format!("limits {now} live"),
            api::ResourceChange::NextBoot => format!("limits {now} when it next runs"),
            _ => format!("limits refused: {}", outcome.reason),
        }
    });
    fields
        .into_iter()
        .filter_map(|(name, unit, outcome)| {
            let outcome = outcome.as_ref()?;
            let (from, to) = (outcome.previous, outcome.value);
            let filesystem = match (name, updated.filesystem_bytes) {
                ("disk", bytes) if bytes > 0 => format!(", filesystem {} MiB", bytes >> 20),
                _ => String::new(),
            };
            let change = api::ResourceChange::try_from(outcome.change).unwrap_or_default();
            let note = match change {
                api::ResourceChange::Refused | api::ResourceChange::Partial => String::new(),
                _ if outcome.reason.is_empty() => String::new(),
                _ => format!("; {}", outcome.reason),
            };
            Some(
                match change {
                    api::ResourceChange::Unchanged => format!("{name} already {to}{unit}"),
                    api::ResourceChange::Live => {
                        format!("{name} {from} -> {to}{unit} live{filesystem}")
                    }
                    api::ResourceChange::NextBoot => {
                        format!("{name} {from} -> {to}{unit} on its next boot{filesystem}")
                    }
                    api::ResourceChange::Offline if to > from => format!(
                        "{name} {from} -> {to}{unit} while stopped; the guest fills it on its \
                         next boot"
                    ),
                    api::ResourceChange::Offline => {
                        format!("{name} {from} -> {to}{unit} offline{filesystem}")
                    }
                    api::ResourceChange::Partial => {
                        format!(
                            "{name} {from} -> {to}{unit} live, part way: {}",
                            outcome.reason
                        )
                    }
                    api::ResourceChange::Pending => {
                        format!("{name} stays {to}{unit} until its next boot")
                    }
                    _ => format!("{name} refused: {}", outcome.reason),
                } + &note,
            )
        })
        .chain(limits)
        .collect()
}

/// A sandbox's host limits as `docker run` flags would state them.
pub fn host_limits_text(resources: &common::ResourcePolicy) -> String {
    let mut parts = Vec::new();
    if resources.cpus > 0.0 {
        parts.push(format!("cpus {}", resources.cpus));
    } else {
        parts.push("cpus uncapped".to_string());
    }
    if resources.reserved_cpus > 0.0 {
        parts.push(format!("reserve-cpus {}", resources.reserved_cpus));
    }
    if resources.cpu_shares > 0 {
        parts.push(format!("cpu-shares {}", resources.cpu_shares));
    }
    if !resources.cpuset_cpus.is_empty() {
        parts.push(format!("cpuset-cpus {}", resources.cpuset_cpus));
    }
    if resources.blkio_weight > 0 {
        parts.push(format!("blkio-weight {}", resources.blkio_weight));
    }
    if resources.is_nested_virt_enabled {
        parts.push("nested-virt".to_string());
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use crate::format::cpus_text;
    use crate::parse::parse_size_mib;

    #[test]
    fn config_resources_reads_sizes_and_says_what_it_did() {
        assert_eq!(parse_size_mib("20g").unwrap(), 20 * 1024);
        assert_eq!(parse_size_mib("20G").unwrap(), 20 * 1024);
        assert_eq!(parse_size_mib("512m").unwrap(), 512);
        assert_eq!(parse_size_mib("4096").unwrap(), 4096);
        assert!(parse_size_mib("0").is_err());
        assert!(parse_size_mib("5000000g").is_err());
        let field = |change: api::ResourceChange, previous, value, reason: &str| {
            Some(api::ResourceOutcome {
                change: change as i32,
                previous,
                value,
                reason: reason.into(),
            })
        };
        let lines = super::describe_update(&api::UpdateResourcesResponse {
            vcpus: field(api::ResourceChange::Live, 1, 2, ""),
            mem_mib: field(api::ResourceChange::Refused, 512, 512, "cannot"),
            disk_mib: field(api::ResourceChange::Live, 1024, 2048, ""),
            filesystem_bytes: 2040 << 20,
            ..Default::default()
        });
        assert_eq!(
            lines,
            [
                "vcpus 1 -> 2 live",
                "memory refused: cannot",
                "disk 1024 -> 2048 MiB live, filesystem 2040 MiB",
            ]
        );
        let lines = super::describe_update(&api::UpdateResourcesResponse {
            mem_mib: field(
                api::ResourceChange::Partial,
                8192,
                2048,
                "pages it could not move",
            ),
            ..Default::default()
        });
        assert_eq!(
            lines,
            ["memory 8192 -> 2048 MiB live, part way: pages it could not move"]
        );
        let lines = super::describe_update(&api::UpdateResourcesResponse {
            mem_mib: field(api::ResourceChange::NextBoot, 512, 1024, ""),
            disk_mib: field(api::ResourceChange::Offline, 2048, 1024, ""),
            filesystem_bytes: 1024 << 20,
            ..Default::default()
        });
        assert_eq!(
            lines,
            [
                "memory 512 -> 1024 MiB on its next boot",
                "disk 2048 -> 1024 MiB offline, filesystem 1024 MiB",
            ]
        );
        let grown = super::describe_update(&api::UpdateResourcesResponse {
            disk_mib: field(api::ResourceChange::Offline, 1024, 2048, ""),
            ..Default::default()
        });
        assert!(grown[0].contains("next boot"), "{grown:?}");
        let shrunk = super::describe_update(&api::UpdateResourcesResponse {
            disk_mib: field(api::ResourceChange::NextBoot, 65536, 40960, "cut on boot"),
            filesystem_bytes: 39000 << 20,
            ..Default::default()
        });
        assert_eq!(
            shrunk,
            ["disk 65536 -> 40960 MiB on its next boot, filesystem 39000 MiB; cut on boot"]
        );
    }

    /// The host limits are one line, stated as `docker run` flags.
    #[test]
    fn host_limits_read_as_docker_flags() {
        let updated = |change: api::ResourceChange, reason: &str| api::UpdateResourcesResponse {
            sandbox: Some(common::Sandbox {
                policy: Some(common::Policy {
                    resources: Some(common::ResourcePolicy {
                        vcpus: 2,
                        cpus: 0.5,
                        cpu_shares: 512,
                        cpuset_cpus: "0-1".into(),
                        blkio_weight: 500,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            limits: Some(api::LimitsOutcome {
                change: change as i32,
                reason: reason.into(),
            }),
            ..Default::default()
        };
        assert_eq!(
            super::describe_update(&updated(api::ResourceChange::Live, "")),
            ["limits cpus 0.5, cpu-shares 512, cpuset-cpus 0-1, blkio-weight 500 live"]
        );
        assert_eq!(
            super::describe_update(&updated(api::ResourceChange::Refused, "no room")),
            ["limits refused: no room"]
        );
        assert_eq!(
            super::host_limits_text(&common::ResourcePolicy::default()),
            "cpus uncapped"
        );
        assert_eq!(
            super::host_limits_text(&common::ResourcePolicy {
                vcpus: 8,
                reserved_cpus: 4.0,
                ..Default::default()
            }),
            "cpus uncapped, reserve-cpus 4"
        );
        assert_eq!(cpus_text(1500), "1.5");
    }

    /// Contradicting yourself is refused by the parser rather than resolved by
    /// argument order.
    #[test]
    fn an_exec_allowance_cannot_be_stated_both_ways() {
        use clap::Parser as _;

        assert!(
            Args::try_parse_from(["burrow", "config", "access", "sbx_1", "--no-exec"]).is_ok(),
            "one spelling alone must parse"
        );
        for contradiction in [
            ["--no-exec", "--allow-exec"],
            ["--no-upload", "--allow-upload"],
            ["--no-download", "--allow-download"],
        ] {
            assert!(
                Args::try_parse_from([
                    "burrow",
                    "config",
                    "access",
                    "sbx_1",
                    contradiction[0],
                    contradiction[1],
                ])
                .is_err(),
                "{contradiction:?} should be refused"
            );
        }
    }
}
