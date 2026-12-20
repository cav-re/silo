//! What gives the guest the address the host chose.
//!
//! An adapter still on DHCP is moved off it with `netsh`, because
//! `set address source=static` is the one call that also turns DHCP off: an
//! address added beside a running DHCP client is one the client may take away
//! again. Once the adapter is static, as it is in every template and every
//! restore of one, the addresses and routes it holds are compared with the
//! ones wanted and only the difference is applied, through the IP Helper API,
//! with no process started. Deciding what to run is kept apart from running
//! it so it can be tested here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use burrow_proto::guest::v1::NetworkConfig;

/// One netsh call, and whether its failure fails the handshake. Removing
/// something that may not be there is allowed to fail.
#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    pub args: Vec<String>,
    pub is_required: bool,
}

fn step(is_required: bool, args: &[&str]) -> Step {
    Step {
        args: args.iter().map(|arg| arg.to_string()).collect(),
        is_required,
    }
}

pub fn mask(prefix_len: u32) -> Ipv4Addr {
    let prefix = prefix_len.clamp(1, 32);
    Ipv4Addr::from(u32::MAX << (32 - prefix))
}

/// Everything that moves interface `index` onto `config`, given the global
/// IPv6 addresses it holds now.
///
/// Every address is parsed before it reaches an argv: the values come from
/// the host, and netsh would read a stray `name=` inside one as its own.
pub fn steps(
    index: u32,
    config: &NetworkConfig,
    held_v6: &[Ipv6Addr],
) -> anyhow::Result<Vec<Step>> {
    let ip: Ipv4Addr = config.ip.parse()?;
    let interface = index.to_string();
    let mut out = Vec::new();

    let address = format!("address={ip}");
    let mask = format!("mask={}", mask(config.prefix_len));
    let name = format!("name={interface}");
    let iface = format!("interface={interface}");
    out.push(step(
        true,
        &[
            "interface",
            "ipv4",
            "set",
            "address",
            &name,
            "source=static",
            &address,
            &mask,
            "gateway=none",
        ],
    ));

    // The address is a /32 and the gateway is outside it, which a static
    // gateway cannot be: the gateway is routed on the link and the default
    // route goes through it. Both are removed first, so a restore that finds
    // them in place adds them again.
    if !config.gateway.is_empty() {
        let gateway: Ipv4Addr = config.gateway.parse()?;
        let on_link = format!("prefix={gateway}/32");
        let nexthop = format!("nexthop={gateway}");
        let routes = [
            (on_link.as_str(), "nexthop=0.0.0.0"),
            ("prefix=0.0.0.0/0", nexthop.as_str()),
        ];
        for (prefix, nexthop) in routes.iter().rev() {
            out.push(step(
                false,
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    prefix,
                    &iface,
                    nexthop,
                ],
            ));
        }
        for (prefix, nexthop) in routes {
            out.push(step(
                true,
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    prefix,
                    &iface,
                    nexthop,
                    "store=active",
                ],
            ));
        }
    }

    // Beside the private address and never chosen as a source on its own,
    // so the gateway's resolver and private-network peers keep seeing the
    // lease. Egress through the default route is translated to the first
    // public address by the node.
    for public in &config.public_addresses {
        if let Ok(address) = public.address.parse::<Ipv4Addr>() {
            let address = format!("address={address}");
            out.push(step(
                true,
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "address",
                    &name,
                    &address,
                    "mask=255.255.255.255",
                    "skipassource=true",
                ],
            ));
        }
    }

    out.push(dns_step(index, config)?);

    for held in held_v6 {
        let address = format!("address={held}");
        out.push(step(
            false,
            &["interface", "ipv6", "delete", "address", &iface, &address],
        ));
    }
    out.push(step(
        false,
        &[
            "interface",
            "ipv6",
            "delete",
            "route",
            "prefix=::/0",
            &iface,
        ],
    ));
    if !config.ip6.is_empty() {
        let ip6: Ipv6Addr = config.ip6.parse()?;
        let address = format!("address={ip6}/{}", config.prefix_len6.clamp(1, 128));
        out.push(step(
            true,
            &["interface", "ipv6", "add", "address", &iface, &address],
        ));
        for public in &config.public_addresses {
            if let Ok(address) = public.address.parse::<Ipv6Addr>() {
                let address = format!("address={address}/128");
                out.push(step(
                    true,
                    &["interface", "ipv6", "add", "address", &iface, &address],
                ));
            }
        }
        if !config.gateway6.is_empty() {
            let nexthop = format!("nexthop={}", config.gateway6.parse::<Ipv6Addr>()?);
            out.push(step(
                true,
                &[
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    "prefix=::/0",
                    &iface,
                    &nexthop,
                ],
            ));
        }
    }
    Ok(out)
}

/// The netsh call that sets the adapter's resolver to `config`'s.
pub fn dns_step(index: u32, config: &NetworkConfig) -> anyhow::Result<Step> {
    let name = format!("name={index}");
    let dns = if config.dns.is_empty() {
        "address=none".to_string()
    } else {
        format!("address={}", config.dns.parse::<IpAddr>()?)
    };
    Ok(step(
        true,
        &[
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &name,
            "source=static",
            &dns,
            "register=none",
            "validate=no",
        ],
    ))
}

/// The resolvers `config` names, as the adapter reports them.
pub fn dns_servers(config: &NetworkConfig) -> anyhow::Result<Vec<IpAddr>> {
    match config.dns.is_empty() {
        true => Ok(Vec::new()),
        false => Ok(vec![config.dns.parse()?]),
    }
}

/// A unicast address on the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub is_skip_as_source: bool,
}

/// A route through the adapter. An unspecified next hop is on the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub prefix: IpAddr,
    pub prefix_len: u8,
    pub next_hop: IpAddr,
}

impl Route {
    /// Whether the guest manages this route: a default route, or one added
    /// by management rather than for an address of the adapter's own.
    pub fn is_managed(&self, is_management_protocol: bool) -> bool {
        self.prefix_len == 0 || is_management_protocol
    }
}

/// The addresses an adapter holds under `config`, the same ones [`steps`]
/// gives it.
pub fn addresses(config: &NetworkConfig) -> anyhow::Result<Vec<Address>> {
    let address = |ip: IpAddr, prefix_len: u32, is_skip_as_source| Address {
        ip,
        prefix_len: prefix_len as u8,
        is_skip_as_source,
    };
    let ip: Ipv4Addr = config.ip.parse()?;
    let mut out = vec![address(ip.into(), config.prefix_len.clamp(1, 32), false)];
    for public in &config.public_addresses {
        if let Ok(public) = public.address.parse::<Ipv4Addr>() {
            out.push(address(public.into(), 32, true));
        }
    }
    if !config.ip6.is_empty() {
        let ip6: Ipv6Addr = config.ip6.parse()?;
        out.push(address(ip6.into(), config.prefix_len6.clamp(1, 128), false));
        for public in &config.public_addresses {
            if let Ok(public) = public.address.parse::<Ipv6Addr>() {
                out.push(address(public.into(), 128, false));
            }
        }
    }
    Ok(out)
}

/// The routes an adapter holds under `config`, the same ones [`steps`] adds,
/// the gateway's own route ahead of the default route through it.
pub fn routes(config: &NetworkConfig) -> anyhow::Result<Vec<Route>> {
    let mut out = Vec::new();
    if !config.gateway.is_empty() {
        let gateway: Ipv4Addr = config.gateway.parse()?;
        out.push(Route {
            prefix: gateway.into(),
            prefix_len: 32,
            next_hop: Ipv4Addr::UNSPECIFIED.into(),
        });
        out.push(Route {
            prefix: Ipv4Addr::UNSPECIFIED.into(),
            prefix_len: 0,
            next_hop: gateway.into(),
        });
    }
    if !config.ip6.is_empty() && !config.gateway6.is_empty() {
        out.push(Route {
            prefix: Ipv6Addr::UNSPECIFIED.into(),
            prefix_len: 0,
            next_hop: config.gateway6.parse::<Ipv6Addr>()?.into(),
        });
    }
    Ok(out)
}

/// Whether the adapter keeps an address whatever the configuration: an IPv6
/// link-local address is its own.
pub fn is_kept(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
}

/// What to take away from `held` and what to add to it to have `wanted`.
pub fn changes<T: Copy + PartialEq>(held: &[T], wanted: &[T]) -> (Vec<T>, Vec<T>) {
    let remove = held
        .iter()
        .filter(|item| !wanted.contains(item))
        .copied()
        .collect();
    let add = wanted
        .iter()
        .filter(|item| !held.contains(item))
        .copied()
        .collect();
    (remove, add)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> NetworkConfig {
        NetworkConfig {
            ip: "10.64.0.2".into(),
            prefix_len: 32,
            gateway: "169.254.0.1".into(),
            dns: "169.254.0.1".into(),
            ..Default::default()
        }
    }

    #[test]
    fn prefixes_become_masks() {
        assert_eq!(mask(30), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(mask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(mask(0), Ipv4Addr::new(128, 0, 0, 0));
    }

    /// A /32 cannot hold its gateway, so the gateway is routed on the link
    /// and the default route set through it, each replacing any left from
    /// before a restore.
    #[test]
    fn ipv4_is_one_address_behind_an_on_link_gateway() {
        let steps = steps(7, &config(), &[]).unwrap();
        let lines: Vec<(String, bool)> = steps
            .iter()
            .map(|step| (step.args.join(" "), step.is_required))
            .collect();
        let expected = [
            (
                "interface ipv4 set address name=7 source=static address=10.64.0.2 mask=255.255.255.255 gateway=none",
                true,
            ),
            (
                "interface ipv4 delete route prefix=0.0.0.0/0 interface=7 nexthop=169.254.0.1",
                false,
            ),
            (
                "interface ipv4 delete route prefix=169.254.0.1/32 interface=7 nexthop=0.0.0.0",
                false,
            ),
            (
                "interface ipv4 add route prefix=169.254.0.1/32 interface=7 nexthop=0.0.0.0 store=active",
                true,
            ),
            (
                "interface ipv4 add route prefix=0.0.0.0/0 interface=7 nexthop=169.254.0.1 store=active",
                true,
            ),
            (
                "interface ipv4 set dnsservers name=7 source=static address=169.254.0.1 register=none validate=no",
                true,
            ),
            // No v6 link: only the stale default route goes.
            ("interface ipv6 delete route prefix=::/0 interface=7", false),
        ];
        assert_eq!(
            lines,
            expected.map(|(line, is_required)| (line.to_string(), is_required))
        );
    }

    #[test]
    fn ipv6_replaces_what_the_snapshot_held() {
        let config = NetworkConfig {
            ip6: "fd00::2".into(),
            prefix_len6: 64,
            gateway6: "fd00::1".into(),
            ..config()
        };
        let held: Ipv6Addr = "fd00::99".parse().unwrap();
        let steps = steps(3, &config, &[held]).unwrap();
        let lines: Vec<String> = steps.iter().map(|step| step.args.join(" ")).collect();
        assert!(
            lines.contains(&"interface ipv6 delete address interface=3 address=fd00::99".into())
        );
        assert!(
            lines.contains(&"interface ipv6 add address interface=3 address=fd00::2/64".into())
        );
        assert!(
            lines.contains(
                &"interface ipv6 add route prefix=::/0 interface=3 nexthop=fd00::1".into()
            )
        );
    }

    #[test]
    fn public_addresses_are_added_beside_the_private_ones() {
        let config = NetworkConfig {
            ip6: "fd00::2".into(),
            prefix_len6: 64,
            public_addresses: vec![
                burrow_proto::guest::v1::PublicAddress {
                    address: "203.0.113.17".into(),
                    prefix_len: 32,
                },
                burrow_proto::guest::v1::PublicAddress {
                    address: "2001:db8::1".into(),
                    prefix_len: 128,
                },
            ],
            ..config()
        };
        let lines: Vec<String> = steps(4, &config, &[])
            .unwrap()
            .iter()
            .map(|step| step.args.join(" "))
            .collect();
        assert!(lines.contains(
            &"interface ipv4 add address name=4 address=203.0.113.17 mask=255.255.255.255 skipassource=true"
                .into()
        ));
        assert!(
            lines
                .contains(&"interface ipv6 add address interface=4 address=2001:db8::1/128".into())
        );
    }

    #[test]
    fn a_value_that_is_not_an_address_is_refused() {
        let config = NetworkConfig {
            dns: "1.1.1.1 name=x".into(),
            ..config()
        };
        assert!(steps(1, &config, &[]).is_err());
    }

    /// A restore keeps what it already holds and moves only the private
    /// address, from the template's to the sandbox's.
    #[test]
    fn a_restore_changes_only_what_differs() {
        let template = config();
        let sandbox = NetworkConfig {
            ip: "10.64.0.9".into(),
            ..config()
        };
        let held = addresses(&template).unwrap();
        let (remove, add) = changes(&held, &addresses(&sandbox).unwrap());
        let address = |ip: &str| Address {
            ip: ip.parse().unwrap(),
            prefix_len: 32,
            is_skip_as_source: false,
        };
        assert_eq!(remove, [address("10.64.0.2")]);
        assert_eq!(add, [address("10.64.0.9")]);
        let routes = routes(&sandbox).unwrap();
        assert_eq!(changes(&routes, &routes), (vec![], vec![]));
    }

    /// The fast path wants what the netsh path sets up.
    #[test]
    fn addresses_and_routes_match_the_netsh_steps() {
        let config = NetworkConfig {
            ip6: "fd00::2".into(),
            prefix_len6: 64,
            gateway6: "fd00::1".into(),
            public_addresses: vec![burrow_proto::guest::v1::PublicAddress {
                address: "203.0.113.17".into(),
                prefix_len: 32,
            }],
            ..config()
        };
        let addresses: Vec<String> = addresses(&config)
            .unwrap()
            .iter()
            .map(|a| format!("{}/{} {}", a.ip, a.prefix_len, a.is_skip_as_source))
            .collect();
        assert_eq!(
            addresses,
            [
                "10.64.0.2/32 false",
                "203.0.113.17/32 true",
                "fd00::2/64 false"
            ]
        );
        let routes: Vec<String> = routes(&config)
            .unwrap()
            .iter()
            .map(|r| format!("{}/{} via {}", r.prefix, r.prefix_len, r.next_hop))
            .collect();
        assert_eq!(
            routes,
            [
                "169.254.0.1/32 via 0.0.0.0",
                "0.0.0.0/0 via 169.254.0.1",
                "::/0 via fd00::1"
            ]
        );
    }

    #[test]
    fn only_default_and_management_routes_are_managed() {
        let route = |prefix: &str, prefix_len| Route {
            prefix: prefix.parse().unwrap(),
            prefix_len,
            next_hop: "0.0.0.0".parse().unwrap(),
        };
        assert!(route("0.0.0.0", 0).is_managed(false));
        assert!(route("169.254.0.1", 32).is_managed(true));
        assert!(!route("10.64.0.2", 32).is_managed(false));
        assert!(is_kept("fe80::1".parse().unwrap()));
        assert!(!is_kept("fd00::1".parse().unwrap()));
    }

    #[test]
    fn no_resolver_is_an_empty_list() {
        let resolver: IpAddr = "169.254.0.1".parse().unwrap();
        assert_eq!(dns_servers(&config()).unwrap(), [resolver]);
        let config = NetworkConfig {
            dns: String::new(),
            ..config()
        };
        assert!(dns_servers(&config).unwrap().is_empty());
    }
}
