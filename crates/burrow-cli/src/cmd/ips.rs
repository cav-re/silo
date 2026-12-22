use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::Client;
use crate::format::{pairs_json, truncate};
use crate::parse::parse_pairs;

#[derive(Subcommand)]
pub enum IpCommand {
    /// Take an address from a pool, within this credential's quota.
    Allocate {
        /// The pool to take from; the first that can serve when left out.
        #[arg(long)]
        pool: Option<String>,
        /// An IPv6 subnet rather than an IPv4 address.
        #[arg(long = "v6")]
        is_v6: bool,
        /// Take one that reaches this sandbox's node, and attach it there.
        #[arg(long = "for")]
        sandbox: Option<String>,
    },
    /// Give an address back. It is quarantined before anyone gets it again.
    Release { address: String },
    /// Route an address to a sandbox.
    Attach { address: String, sandbox: String },
    /// Take an address off its sandbox, keeping it allocated.
    Detach { address: String },
    /// List the addresses this credential holds.
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        pool: Option<String>,
        /// Only those attached to this sandbox.
        #[arg(long)]
        sandbox: Option<String>,
        /// Quarantined addresses too (operators only).
        #[arg(long = "quarantined")]
        is_quarantine_included: bool,
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Address pools, operator credentials only.
    #[command(subcommand)]
    Pool(IpPoolCommand),
}

#[derive(Subcommand)]
pub enum IpPoolCommand {
    /// Define a pool on one node or on the nodes carrying a set of labels.
    Create(IpPoolFlags),
    /// Replace a pool's definition; its allocated addresses must stay in it.
    Update(IpPoolFlags),
    /// List pools with how much of each is allocated.
    #[command(alias = "list")]
    Ls {
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Remove a pool with nothing allocated from it.
    #[command(alias = "delete")]
    Rm { name: String },
}

#[derive(ClapArgs)]
pub struct IpPoolFlags {
    name: String,
    /// The one node the pool's addresses reach.
    #[arg(long)]
    node: Option<String>,
    /// Labels every node the pool covers carries, as key=value. Repeatable.
    #[arg(long = "node-label")]
    node_labels: Vec<String>,
    /// IPv4 addresses, as first-last. Repeatable.
    #[arg(long = "range")]
    ranges: Vec<String>,
    /// Single IPv4 addresses. Repeatable.
    #[arg(long = "address")]
    addresses: Vec<String>,
    /// The uplink gateway these addresses route through.
    #[arg(long)]
    gateway: Option<String>,
    /// The prefix of the gateway's network, e.g. 24.
    #[arg(long, default_value_t = 0)]
    prefix: u32,
    /// Resolvers to hand out with the addresses. Repeatable.
    #[arg(long = "nameserver")]
    nameservers: Vec<String>,
    /// An IPv6 prefix to carve per-sandbox subnets from, e.g. 2001:db8::/48.
    #[arg(long)]
    prefix6: Option<String>,
    /// The size of each sandbox's IPv6 share, e.g. 64 or 128.
    #[arg(long, default_value_t = 64)]
    per_sandbox: u32,
    /// The upstream looks addresses up on the uplink (ARP, NDP), so the node
    /// answers for them there.
    #[arg(long = "on-link")]
    is_on_link: bool,
    /// Allow outbound TCP 25 from these addresses.
    #[arg(long = "allow-smtp")]
    is_smtp_allowed: bool,
    /// Resume a suspended holder on its first admitted packet.
    #[arg(long = "wake-on-traffic")]
    is_wake_on_traffic: bool,
    /// Seconds a released address waits; the orchestrator's default when 0.
    #[arg(long, default_value_t = 0)]
    quarantine_secs: i64,
}

impl IpPoolFlags {
    fn pool(self) -> anyhow::Result<common::IpPool> {
        Ok(common::IpPool {
            name: self.name,
            node_id: self.node.unwrap_or_default(),
            node_labels: parse_pairs("--node-label", &self.node_labels)?,
            ranges: self.ranges,
            addresses: self.addresses,
            gateway: self.gateway.unwrap_or_default(),
            prefix_len: self.prefix,
            nameservers: self.nameservers,
            prefix6: self.prefix6.clone().unwrap_or_default(),
            per_sandbox: if self.prefix6.is_some() {
                self.per_sandbox
            } else {
                0
            },
            is_on_link: self.is_on_link,
            is_smtp_allowed: self.is_smtp_allowed,
            is_wake_on_traffic: self.is_wake_on_traffic,
            quarantine_secs: self.quarantine_secs,
            ..Default::default()
        })
    }
}

/// One address as `ip ls` prints it.
fn ip_line(ip: &common::PublicIp) -> String {
    let address = match ip.family {
        6 => format!("{}/{}", ip.address, ip.prefix_len),
        _ => ip.address.clone(),
    };
    let state = if ip.state() == common::PublicIpState::Quarantined {
        "quarantined"
    } else if ip.sandbox_id.is_empty() {
        "detached"
    } else {
        "attached"
    };
    format!(
        "{:<40} {:<14} {:<12} {:<20} {}",
        truncate(&address, 40),
        truncate(&ip.pool, 14),
        state,
        if ip.sandbox_id.is_empty() {
            "-"
        } else {
            &ip.sandbox_id
        },
        if ip.node_id.is_empty() {
            "-"
        } else {
            &ip.node_id
        },
    )
}

fn ip_json(ip: &common::PublicIp) -> serde_json::Value {
    serde_json::json!({
        "address": ip.address,
        "family": ip.family,
        "prefix_len": ip.prefix_len,
        "pool": ip.pool,
        "sandbox": ip.sandbox_id,
        "node": ip.node_id,
        "quarantined_until_unix_ms": ip.quarantined_until_unix_ms,
    })
}

pub async fn run_ip(client: &mut Client, command: IpCommand) -> anyhow::Result<()> {
    const HEADER: &str = "ADDRESS                                  POOL           STATE        SANDBOX              NODE";
    match command {
        IpCommand::Allocate {
            pool,
            is_v6,
            sandbox,
        } => {
            let ip = client
                .allocate_ip(api::AllocateIpRequest {
                    pool: pool.unwrap_or_default(),
                    family: if is_v6 { 6 } else { 4 },
                    sandbox_id: sandbox.unwrap_or_default(),
                })
                .await?
                .into_inner();
            match ip.sandbox_id.is_empty() {
                true => println!("{}", ip.address),
                false => println!("{} attached to {}", ip.address, ip.sandbox_id),
            }
        }
        IpCommand::Release { address } => {
            client
                .release_ip(api::IpRef {
                    address: address.clone(),
                })
                .await?;
            println!("released {address}; quarantined before it is handed out again");
        }
        IpCommand::Attach { address, sandbox } => {
            let ip = client
                .attach_ip(api::AttachIpRequest {
                    address,
                    sandbox_id: sandbox,
                })
                .await?
                .into_inner();
            println!(
                "{} attached to {} on {}",
                ip.address, ip.sandbox_id, ip.node_id
            );
        }
        IpCommand::Detach { address } => {
            let ip = client.detach_ip(api::IpRef { address }).await?.into_inner();
            println!("{} detached", ip.address);
        }
        IpCommand::Ls {
            pool,
            sandbox,
            is_quarantine_included,
            is_json_requested,
        } => {
            let ips = client
                .list_ips(api::ListIpsRequest {
                    pool: pool.unwrap_or_default(),
                    sandbox_id: sandbox.unwrap_or_default(),
                    is_quarantine_included,
                })
                .await?
                .into_inner()
                .ips;
            if is_json_requested {
                let items: Vec<_> = ips.iter().map(ip_json).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).expect("a value renders")
                );
            } else if ips.is_empty() {
                println!("no public ips");
            } else {
                println!("{HEADER}");
                for ip in &ips {
                    println!("{}", ip_line(ip));
                }
            }
        }
        IpCommand::Pool(IpPoolCommand::Create(flags)) => {
            let pool = client.create_ip_pool(flags.pool()?).await?.into_inner();
            println!("{} ({} addresses)", pool.name, pool.total);
        }
        IpCommand::Pool(IpPoolCommand::Update(flags)) => {
            let pool = client.update_ip_pool(flags.pool()?).await?.into_inner();
            println!("{} ({} addresses)", pool.name, pool.total);
        }
        IpCommand::Pool(IpPoolCommand::Rm { name }) => {
            client
                .delete_ip_pool(api::IpPoolRef { name: name.clone() })
                .await?;
            println!("removed {name}");
        }
        IpCommand::Pool(IpPoolCommand::Ls { is_json_requested }) => {
            let pools = client
                .list_ip_pools(api::ListIpPoolsRequest {})
                .await?
                .into_inner()
                .pools;
            if is_json_requested {
                let items: Vec<_> = pools
                    .iter()
                    .map(|pool| {
                        serde_json::json!({
                            "name": pool.name,
                            "node": pool.node_id,
                            "node_labels": pairs_json(&pool.node_labels),
                            "total": pool.total,
                            "allocated": pool.allocated,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).expect("a value renders")
                );
            } else if pools.is_empty() {
                println!("no ip pools");
            } else {
                println!(
                    "{:<16} {:<24} {:>9}  ADDRESSES",
                    "POOL", "SCOPE", "ALLOCATED"
                );
                for pool in &pools {
                    let scope = match pool.node_id.is_empty() {
                        false => pool.node_id.clone(),
                        true => {
                            let mut labels: Vec<String> = pool
                                .node_labels
                                .iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect();
                            labels.sort();
                            labels.join(",")
                        }
                    };
                    let addresses = match pool.prefix6.is_empty() {
                        false => format!("{} per /{}", pool.prefix6, pool.per_sandbox),
                        true => pool
                            .ranges
                            .iter()
                            .chain(&pool.addresses)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(","),
                    };
                    println!(
                        "{:<16} {:<24} {:>4}/{:<4}  {}",
                        truncate(&pool.name, 16),
                        truncate(&scope, 24),
                        pool.allocated,
                        pool.total,
                        addresses
                    );
                }
            }
        }
    }
    Ok(())
}
