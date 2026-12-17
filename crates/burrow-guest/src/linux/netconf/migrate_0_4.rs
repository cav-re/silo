//! The upgrade bridge from 0.4's addressing, deleted in 0.6.0.
//!
//! An agent from 0.4 booting a guest from its disk gives the interface the
//! boot's /32 but cannot route through the shared gateway outside it. The
//! agent the node replaces it with finds an address held and would leave the
//! interface unrouted.

use std::net::IpAddr;

use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::route::RouteMessage;
use rtnetlink::Handle;

use super::{Current, Network};

/// What the interface holds, read by an agent that just replaced another.
/// The read is retried while the kernel refuses it as busy, which it does
/// for a moment after the replacement.
pub(super) async fn current(
    handle: &Handle,
    index: u32,
) -> anyhow::Result<(Current, Vec<RouteMessage>, Vec<AddressMessage>)> {
    let mut tries = 0;
    loop {
        match super::current(handle, index).await {
            Err(err) if tries < 20 && err.to_string().contains("Resource busy") => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            read => return read,
        }
    }
}

/// Whether `current` holds the boot's own address with no default route
/// through its gateway, as a 0.4 agent leaves it.
pub(super) fn is_unrouted(current: &Current, network: &Network) -> bool {
    let Some(gateway) = network.gateway else {
        return false;
    };
    let is_own = current.addresses.iter().any(|held| {
        held.address == IpAddr::V4(network.ip) && held.prefix_len == network.prefix_len
    });
    let is_routed = current
        .routes
        .iter()
        .any(|route| route.destination.is_none() && route.gateway == Some(IpAddr::V4(gateway)));
    is_own && !is_routed
}

#[cfg(test)]
mod tests {
    use super::super::{Held, Route};
    use super::*;
    use std::net::Ipv4Addr;

    fn network() -> Network {
        Network {
            ip: Ipv4Addr::new(10, 64, 0, 2),
            prefix_len: 32,
            gateway: Some(Ipv4Addr::new(169, 254, 0, 1)),
            ip6: None,
            gateway6: None,
            public: Vec::new(),
            pool: None,
            pool6: None,
        }
    }

    fn holding(address: Ipv4Addr, prefix_len: u8, routes: Vec<Route>) -> Current {
        Current {
            addresses: vec![Held {
                address: IpAddr::V4(address),
                prefix_len,
            }],
            routes,
            is_up: true,
        }
    }

    #[test]
    fn only_the_boots_own_address_without_its_default_route_is_unrouted() {
        let own = Ipv4Addr::new(10, 64, 0, 2);
        assert!(is_unrouted(&holding(own, 32, Vec::new()), &network()));
        let routed = Route {
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1))),
            oif: Some(2),
            source: None,
        };
        assert!(!is_unrouted(&holding(own, 32, vec![routed]), &network()));
        // A restored guest holds the address its handshake gave it, which
        // the handshake reconciles.
        assert!(!is_unrouted(
            &holding(Ipv4Addr::new(10, 99, 0, 6), 30, Vec::new()),
            &network()
        ));
    }
}
