use burrow_proto::api::v1 as api;
use clap::Args as ClapArgs;

use crate::client::Client;

#[derive(ClapArgs)]
pub struct ExposeArgs {
    id: String,
    guest_port: u32,
    /// Preferred host port; omitted lets the node pick.
    #[arg(long, default_value_t = 0)]
    host_port: u32,
    /// Forward UDP rather than TCP. Publishing both takes two mappings.
    #[arg(long = "udp")]
    is_udp: bool,
}

#[derive(ClapArgs)]
pub struct PortArgs {
    id: String,
}

#[derive(ClapArgs)]
pub struct UnexposeArgs {
    id: String,
    host_port: u32,
}

#[derive(ClapArgs)]
pub struct ShareArgs {
    id: String,
    /// Guest TCP port reachable through the share. Repeatable; omitted
    /// shares every port.
    #[arg(long = "port", value_delimiter = ',')]
    ports: Vec<u32>,
    /// Client node key admitted, as `nodekey:<hex>`. Repeatable; omitted
    /// admits anyone holding the address.
    #[arg(long = "allow")]
    allowed_clients: Vec<String>,
    /// Issue new keys, and so a new address, to an existing share.
    #[arg(long = "rotate")]
    is_rotating: bool,
    /// Source connections from the gateway instead of from the client's
    /// own address, which is what the guest sees by default.
    #[arg(long = "no-transparent-ip")]
    is_transparent_ip_disabled: bool,
    /// Guest UDP port reachable through the share, or `all`. Repeatable;
    /// omitted shares no UDP.
    #[arg(long = "udp-port", value_delimiter = ',')]
    udp_ports: Vec<String>,
    /// Print the existing share without changing it.
    #[arg(long = "show", conflicts_with_all = ["ports", "allowed_clients", "is_rotating", "udp_ports", "is_transparent_ip_disabled"])]
    is_showing: bool,
}

#[derive(ClapArgs)]
pub struct UnshareArgs {
    id: String,
}

pub async fn expose(
    mut client: Client,
    ExposeArgs {
        id,
        guest_port,
        host_port,
        is_udp: udp,
    }: ExposeArgs,
) -> anyhow::Result<()> {
    let mapping = client
        .expose_port(api::ExposePortRequest {
            sandbox_id: id,
            guest_port,
            host_port,
            is_udp: udp,
        })
        .await?
        .into_inner();
    print_port(&mapping);
    Ok(())
}

pub async fn port(mut client: Client, PortArgs { id }: PortArgs) -> anyhow::Result<()> {
    let resp = client
        .list_ports(api::SandboxRef { sandbox_id: id })
        .await?
        .into_inner();
    if resp.ports.is_empty() {
        println!("no published ports");
    }
    for mapping in &resp.ports {
        print_port(mapping);
    }
    Ok(())
}

pub async fn unexpose(
    mut client: Client,
    UnexposeArgs { id, host_port }: UnexposeArgs,
) -> anyhow::Result<()> {
    client
        .close_port(api::ClosePortRequest {
            sandbox_id: id,
            host_port,
        })
        .await?;
    println!("closed {host_port}");
    Ok(())
}

pub async fn share(
    mut client: Client,
    ShareArgs {
        id,
        ports,
        allowed_clients,
        is_rotating,
        udp_ports,
        is_transparent_ip_disabled,
        is_showing,
    }: ShareArgs,
) -> anyhow::Result<()> {
    let share = if is_showing {
        client
            .get_share(api::SandboxRef { sandbox_id: id })
            .await?
            .into_inner()
    } else {
        let all_udp = udp_ports.iter().any(|p| p == "all");
        let udp_ports = udp_ports
            .iter()
            .filter(|p| *p != "all")
            .map(|p| {
                p.parse::<u32>()
                    .map_err(|_| anyhow::anyhow!("invalid UDP port {p:?}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        client
            .share_sandbox(api::ShareRequest {
                sandbox_id: id,
                ports,
                allowed_clients,
                is_rotating,
                udp_ports,
                is_all_udp: all_udp,
                is_transparent_ip: is_transparent_ip_disabled.then_some(false),
            })
            .await?
            .into_inner()
    };
    print_share(&share);
    Ok(())
}

pub async fn unshare(mut client: Client, UnshareArgs { id }: UnshareArgs) -> anyhow::Result<()> {
    client
        .unshare_sandbox(api::SandboxRef { sandbox_id: id })
        .await?;
    println!("share revoked");
    Ok(())
}

/// One published port.
///
/// The node address is where the port actually is, and the edge URL is the name
/// its node's edge answers for, so both are shown. A node running no edge has no
/// hostname routing, and the address is then printed alone.
fn print_port(mapping: &api::PortMapping) {
    let proto = if mapping.is_udp { "/udp" } else { "" };
    match mapping.edge_url.as_str() {
        // A UDP mapping never has an edge URL: the edge carries HTTP.
        "" => println!(
            "{} -> guest :{}{proto}",
            mapping.host_address, mapping.guest_port
        ),
        url => println!(
            "{} -> guest :{}{proto} ({})",
            url, mapping.guest_port, mapping.host_address
        ),
    }
}

/// The address goes on stdout by itself, so `burrow share <id>` composes with
/// a pipe; what it admits goes to stderr.
fn print_share(share: &api::Share) {
    println!("{}", share.address);
    let ports = if share.ports.is_empty() {
        "all".to_string()
    } else {
        share
            .ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    eprintln!("# ports: {ports}");
    if share.is_all_udp {
        eprintln!("# udp ports: all");
    } else if !share.udp_ports.is_empty() {
        let udp = share
            .udp_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        eprintln!("# udp ports: {udp}");
    }
    if !share.allowed_clients.is_empty() {
        eprintln!("# allowed clients: {}", share.allowed_clients.join(", "));
    }
    if share.is_transparent_ip {
        eprintln!("# source: the client's last verified public IPv4");
    } else {
        eprintln!("# source: the gateway");
    }
    eprintln!("# connect with: tailcat {} <port>", share.address);
}

/// Publishes each guest port `-p` named against a sandbox that already exists.
///
/// Returns false when any of them failed. The sandbox is left alone either
/// way: it was created, and tearing it down over a port would lose work the
/// caller never asked to lose.
pub async fn publish_ports(client: &mut Client, id: &str, ports: &[u32]) -> anyhow::Result<bool> {
    let mut published = true;
    for port in ports {
        match client
            .expose_port(api::ExposePortRequest {
                sandbox_id: id.to_string(),
                guest_port: *port,
                host_port: 0,
                is_udp: false,
            })
            .await
        {
            Ok(resp) => print_port(&resp.into_inner()),
            Err(err) => {
                eprintln!(
                    "sandbox {id} exists, but publishing guest :{port} failed: {}",
                    err.message()
                );
                published = false;
            }
        }
    }
    Ok(published)
}

/// Replaces a sandbox's published ports with exactly the guest ports named.
///
/// Composed from expose and close rather than a single RPC, so it closes what
/// is no longer wanted before publishing what is: a node that runs out of host
/// ports mid-way leaves the sandbox with a subset of the request, never with
/// ports the caller asked to withdraw.
pub async fn set_ports(client: &mut Client, id: &str, ports: &[u32]) -> anyhow::Result<()> {
    let current = client
        .list_ports(api::SandboxRef {
            sandbox_id: id.to_string(),
        })
        .await?
        .into_inner()
        .ports;

    for mapping in &current {
        if !ports.contains(&mapping.guest_port) {
            client
                .close_port(api::ClosePortRequest {
                    sandbox_id: id.to_string(),
                    host_port: mapping.host_port,
                })
                .await?;
            println!("closed guest :{}", mapping.guest_port);
        }
    }
    for port in ports {
        if current.iter().any(|m| m.guest_port == *port) {
            continue;
        }
        let mapping = client
            .expose_port(api::ExposePortRequest {
                sandbox_id: id.to_string(),
                guest_port: *port,
                host_port: 0,
                is_udp: false,
            })
            .await?
            .into_inner();
        print_port(&mapping);
    }
    if ports.is_empty() {
        println!("no published ports");
    }
    Ok(())
}
