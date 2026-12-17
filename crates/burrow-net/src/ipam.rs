//! Address allocation for sandbox networking.
//!
//! Every sandbox gets one IPv4 address, a /32, on a tap of its own rather
//! than a shared bridge. Two reasons: sandboxes restored from one snapshot
//! share a MAC address, and a shared L2 domain would make them collide; and a
//! tap per sandbox makes nftables rules match on address alone, with no need
//! to correlate interfaces.
//!
//! The host end of every tap holds the same link-local [`GATEWAY`], which the
//! guest reaches on-link and routes everything through, and the host routes
//! the guest's /32 to its tap.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::error::{NetError, Result};

/// The address the host end of every tap holds, and every guest's gateway,
/// resolver and proxy.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 1);

/// The fleet's sandbox address pool, and how it is sliced between nodes.
///
/// Every sandbox address on every node in the fleet is in here, which is what
/// makes it the range a policy has to name when it means "any sandbox
/// anywhere" rather than "a sandbox on this node". The orchestrator owns it and
/// hands it to each node at registration, because everything that routes
/// between nodes assumes they agree on it: the mesh's routes and its refusal
/// of a peer claiming more than a slice, the firewall's pool-wide rules, and
/// the route a guest takes to every other sandbox.
///
/// Nodes allocate independently and never coordinate, so their ranges must
/// not overlap: two nodes handing out the same guest address would make
/// cross-node routing ambiguous and let one node's sandbox impersonate
/// another's. Slicing the pool by node index into `addresses_per_node`
/// addresses each makes that impossible by construction, at the cost of a
/// fixed ceiling per node.
///
/// The v6 pool mirrors it: one /64 per address, indexed by the same index, so
/// a sandbox's two families always name the same sandbox. A ULA rather than a
/// routed prefix: a sandbox's egress goes through the host exactly as it does
/// over IPv4, so nothing here needs to be globally routable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressPool {
    v4: Ipv4Addr,
    v4_prefix: u8,
    v6: Ipv6Addr,
    v6_prefix: u8,
    addresses_per_node: u32,
}

pub const DEFAULT_POOL: &str = "10.64.0.0/10";
pub const DEFAULT_POOL6: &str = "fd99:b070::/42";
pub const DEFAULT_ADDRESSES_PER_NODE: u32 = 4096;

/// The shortest v4 pool: a /10 holds 2^22 addresses, as many as
/// [`crate::firewall::egress_mark`] has room for.
const MIN_PREFIX: u8 = 10;
/// The most addresses a pool holds, and so the highest index a lease has.
pub const MAX_ADDRESSES: u32 = 1 << (32 - MIN_PREFIX);
/// One `/64` per sandbox, which is the smallest prefix anything in IPv6 land
/// expects to be handed.
const GUEST6_PREFIX: u8 = 64;

/// What a v4 pool may be carved from: RFC 1918 and the CGNAT range.
const PRIVATE: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
];

impl Default for AddressPool {
    fn default() -> Self {
        Self {
            v4: Ipv4Addr::new(10, 64, 0, 0),
            v4_prefix: 10,
            v6: Ipv6Addr::new(0xfd99, 0xb070, 0, 0, 0, 0, 0, 0),
            v6_prefix: 42,
            addresses_per_node: DEFAULT_ADDRESSES_PER_NODE,
        }
    }
}

impl AddressPool {
    /// A pool of the v4 and v6 CIDRs given, each node taking
    /// `addresses_per_node` of it.
    ///
    /// The v4 pool must be private, no larger than a /10, and hold at least
    /// one node's slice; the slice a power of two of at least 4 addresses; the
    /// v6 pool a ULA with room for a /64 per v4 address.
    pub fn new(v4: &str, v6: &str, addresses_per_node: u32) -> std::result::Result<Self, String> {
        let (address, v4_prefix) = parse_cidr(v4)?;
        let IpAddr::V4(address4) = address else {
            return Err(format!("{v4} is not an IPv4 CIDR"));
        };
        let (address, v6_prefix) = parse_cidr(v6)?;
        let IpAddr::V6(address6) = address else {
            return Err(format!("{v6} is not an IPv6 CIDR"));
        };
        if v4_prefix > 30 || u32::from(address4) & !mask4(v4_prefix) != 0 {
            return Err(format!(
                "{v4} is not a network address with a prefix of /30 or shorter"
            ));
        }
        if !PRIVATE
            .iter()
            .any(|&(range, prefix)| prefix <= v4_prefix && within4(address4, range, prefix))
        {
            return Err(format!(
                "{v4} is not private: a pool goes inside 10.0.0.0/8, 172.16.0.0/12, \
                 192.168.0.0/16 or 100.64.0.0/10"
            ));
        }
        if v4_prefix < MIN_PREFIX {
            return Err(format!(
                "{v4} is larger than a /{MIN_PREFIX}, the most addresses a sandbox's egress \
                 mark can name"
            ));
        }
        if addresses_per_node < 4 || !addresses_per_node.is_power_of_two() {
            return Err(format!(
                "{addresses_per_node} addresses per node is not a power of two of at least 4"
            ));
        }
        let pool = Self {
            v4: address4,
            v4_prefix,
            v6: address6,
            v6_prefix,
            addresses_per_node,
        };
        if pool.addresses() < addresses_per_node + 2 {
            return Err(format!(
                "{v4} holds {} addresses, too few for one node's {addresses_per_node} and the \
                 two a warm build takes",
                pool.addresses()
            ));
        }
        if v6_prefix > GUEST6_PREFIX
            || u128::from(address6) & !mask6(v6_prefix) != 0
            || address6.segments()[0] & 0xfe00 != 0xfc00
        {
            return Err(format!(
                "{v6} is not a unique local (fc00::/7) network address"
            ));
        }
        let room = GUEST6_PREFIX - pool.index_bits();
        if v6_prefix > room {
            return Err(format!(
                "{v6} cannot give each of {v4}'s {} addresses a /64: the v6 pool must be a \
                 /{room} or shorter",
                pool.addresses()
            ));
        }
        Ok(pool)
    }

    /// The v4 pool as a CIDR.
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.v4, self.v4_prefix)
    }

    /// The v6 pool as a CIDR.
    pub fn cidr6(&self) -> String {
        format!("{}/{}", self.v6, self.v6_prefix)
    }

    pub fn network(&self) -> (Ipv4Addr, u8) {
        (self.v4, self.v4_prefix)
    }

    pub fn network6(&self) -> (Ipv6Addr, u8) {
        (self.v6, self.v6_prefix)
    }

    pub fn addresses_per_node(&self) -> u32 {
        self.addresses_per_node
    }

    fn index_bits(&self) -> u8 {
        32 - self.v4_prefix
    }

    /// Every address in the pool.
    pub fn addresses(&self) -> u32 {
        1 << self.index_bits()
    }

    /// Nodes the pool has a slice for. The top two addresses are left out of
    /// every slice for [`Self::warm_lease`] and [`Self::profiling_lease`].
    pub fn max_nodes(&self) -> u32 {
        (self.addresses() - 2) / self.addresses_per_node
    }

    /// Prefix of one node's slice.
    ///
    /// A mesh peer claiming a range shorter than this is claiming more than a
    /// node can own, so [`crate::mesh`] refuses it.
    pub fn node_prefix(&self) -> u8 {
        32 - self.addresses_per_node.trailing_zeros() as u8
    }

    /// Node `index`'s slice as a CIDR. Peers route it to the node over the
    /// mesh, and the node's mesh interface holds its first address.
    pub fn node_subnet(&self, index: u32) -> String {
        let base = u32::from(self.v4) + index * self.addresses_per_node;
        format!("{}/{}", Ipv4Addr::from(base), self.node_prefix())
    }

    /// Whether `address` is a sandbox address of either family.
    pub fn contains(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(v4) => within4(v4, self.v4, self.v4_prefix),
            IpAddr::V6(v6) => u128::from(v6) & mask6(self.v6_prefix) == u128::from(self.v6),
        }
    }

    /// The first of `addresses` inside the pool, which a node holding it
    /// would route into its sandboxes instead of to wherever it is.
    pub fn overlap(&self, addresses: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
        addresses
            .into_iter()
            .find(|address| self.contains(*address))
    }

    /// Whether the network `address/prefix` and the pool share an address.
    pub fn overlaps(&self, address: IpAddr, prefix: u8) -> bool {
        let pool = match address {
            IpAddr::V4(_) => IpAddr::V4(self.v4),
            IpAddr::V6(_) => IpAddr::V6(self.v6),
        };
        self.contains(address) || within(pool, address, prefix)
    }

    /// A fixed lease for the transient VM used to build a warm snapshot.
    ///
    /// Taken from the top of the pool so it cannot collide with an allocated
    /// address, and never registered with the allocator: the warm VM exists
    /// only long enough to be snapshotted.
    pub fn warm_lease(&self) -> Lease {
        self.lease(self.addresses() - 2)
    }

    /// A fixed lease for the restore that profiles a warm snapshot: another
    /// than [`Self::warm_lease`], so its guest is re-addressed as every
    /// clone's is.
    pub fn profiling_lease(&self) -> Lease {
        self.lease(self.addresses() - 1)
    }

    fn lease(&self, index: u32) -> Lease {
        Lease {
            index,
            guest_ip: Ipv4Addr::from(u32::from(self.v4) + index),
            pool: *self,
        }
    }
}

/// `v4 v6 addresses_per_node`, as a node records the pool it was given.
impl std::fmt::Display for AddressPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.cidr(),
            self.cidr6(),
            self.addresses_per_node
        )
    }
}

impl std::str::FromStr for AddressPool {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [v4, v6, addresses] = fields[..] else {
            return Err(format!("{text:?} is not `v4 v6 addresses_per_node`"));
        };
        let addresses = addresses
            .parse()
            .map_err(|_| format!("{addresses:?} is not a number of addresses"))?;
        Self::new(v4, v6, addresses)
    }
}

fn parse_cidr(text: &str) -> std::result::Result<(IpAddr, u8), String> {
    let (address, prefix) = text
        .split_once('/')
        .ok_or_else(|| format!("{text} is not a CIDR"))?;
    let address: IpAddr = address
        .parse()
        .map_err(|_| format!("{text} is not a CIDR"))?;
    let prefix: u8 = prefix
        .parse()
        .ok()
        .filter(|prefix| *prefix <= if address.is_ipv4() { 32 } else { 128 })
        .ok_or_else(|| format!("{text} is not a CIDR"))?;
    Ok((address, prefix))
}

fn mask4(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

fn mask6(prefix: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
}

fn within4(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    u32::from(address) & mask4(prefix) == u32::from(network)
}

/// Whether `address` is in the network `network/prefix` names, whatever the
/// host bits of either.
fn within(address: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            u32::from(address) & mask4(prefix) == u32::from(network) & mask4(prefix)
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            u128::from(address) & mask6(prefix) == u128::from(network) & mask6(prefix)
        }
        _ => false,
    }
}

/// This host's addresses outside burrow's own taps and mesh, each with the
/// prefix of the network it is connected to, which the pool must not overlap.
pub fn host_networks() -> Vec<(IpAddr, u8)> {
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    interfaces
        .filter(|entry| {
            !entry
                .interface_name
                .starts_with(crate::firewall::TAP_PREFIX)
                && entry.interface_name != crate::mesh::MESH_INTERFACE
        })
        .filter_map(|entry| {
            let addr = entry.address?;
            let mask = entry.netmask;
            if let Some(v4) = addr.as_sockaddr_in() {
                let prefix = mask
                    .as_ref()
                    .and_then(|mask| mask.as_sockaddr_in())
                    .map_or(32, |mask| mask.ip().to_bits().count_ones() as u8);
                Some((IpAddr::V4(v4.ip()), prefix))
            } else if let Some(v6) = addr.as_sockaddr_in6() {
                let prefix = mask
                    .as_ref()
                    .and_then(|mask| mask.as_sockaddr_in6())
                    .map_or(128, |mask| mask.ip().to_bits().count_ones() as u8);
                Some((IpAddr::V6(v6.ip()), prefix))
            } else {
                None
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// Index of the address in the pool, which is what makes the lease
    /// releasable.
    pub index: u32,
    pub guest_ip: Ipv4Addr,
    pool: AddressPool,
}

impl Lease {
    /// The pool the lease is from.
    pub fn pool(&self) -> AddressPool {
        self.pool
    }

    /// The sandbox's `/64`, indexed by the same index as its v4 address so
    /// the two families name the same sandbox and neither can drift from the
    /// other.
    fn subnet6(&self) -> u128 {
        u128::from(self.pool.v6) | u128::from(self.index) << 64
    }

    /// Host side of the link, `::1` in the sandbox's `/64`.
    pub fn host_ip6(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.subnet6() | 1)
    }

    /// Guest side, `::2`.
    pub fn guest_ip6(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.subnet6() | 2)
    }

    pub fn prefix_len6(&self) -> u8 {
        GUEST6_PREFIX
    }

    /// Deterministic locally-administered MAC. The low bytes come from the
    /// guest address, so a sandbox keeps its MAC across restarts.
    pub fn guest_mac(&self) -> String {
        let o = self.guest_ip.octets();
        format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}", o[0], o[1], o[2], o[3])
    }

    /// Kernel command line fragment the guest agent addresses its interface
    /// from at boot, before anything asks for the network.
    pub fn boot_args(&self) -> String {
        format!(
            "burrow.ip4={}/32 burrow.ip4gw={GATEWAY} burrow.ip6={}/{} burrow.ip6gw={}",
            self.guest_ip,
            self.guest_ip6(),
            self.prefix_len6(),
            self.host_ip6()
        )
    }
}

#[derive(Debug, Default)]
pub struct Ipam {
    /// sandbox id -> allocated index
    allocated: Mutex<HashMap<String, u32>>,
    pool: AddressPool,
    /// First index this node owns.
    base: u32,
}

impl Ipam {
    /// Creates an allocator confined to one node's slice of `pool`.
    ///
    /// `node_index` is assigned by the orchestrator and stable for a node's
    /// lifetime, so a node keeps its addresses across restarts.
    ///
    /// An index at or past [`AddressPool::max_nodes`] is an error rather than
    /// something to clamp: clamping would put it on the same slice as the last
    /// legitimate node, so both would hand out the same guest addresses and
    /// cross-node routing would be ambiguous.
    pub fn for_node(pool: AddressPool, node_index: u32) -> Result<Self> {
        if node_index >= pool.max_nodes() {
            return Err(NetError::NodeIndexOutOfRange {
                index: node_index,
                max: pool.max_nodes(),
            });
        }
        Ok(Self {
            allocated: Mutex::new(HashMap::new()),
            pool,
            base: node_index * pool.addresses_per_node,
        })
    }

    pub fn pool(&self) -> AddressPool {
        self.pool
    }

    /// The slice of the pool this allocator owns.
    pub fn node_index(&self) -> u32 {
        self.base / self.pool.addresses_per_node
    }

    /// The address range this node allocates from, as a CIDR.
    ///
    /// Peers route this range to the node over the mesh.
    pub fn subnet(&self) -> String {
        self.pool.node_subnet(self.node_index())
    }

    /// Allocates the lowest free address. Re-allocating for a sandbox that
    /// already holds one returns the same lease, so resume keeps a stable
    /// address.
    pub fn allocate(&self, sandbox_id: &str) -> Result<Lease> {
        let mut allocated = self.allocated.lock().unwrap();
        if let Some(index) = allocated.get(sandbox_id) {
            return Ok(self.pool.lease(*index));
        }
        let used: std::collections::HashSet<u32> = allocated.values().copied().collect();
        let index = self
            .indices()
            .find(|i| !used.contains(i))
            .ok_or(NetError::AddressPoolExhausted)?;
        allocated.insert(sandbox_id.to_string(), index);
        Ok(self.pool.lease(index))
    }

    /// Hands the lease `from` holds to `to`, which holds none. Returns the
    /// lease, or `None` when `from` holds none or `to` already does.
    pub fn transfer(&self, from: &str, to: &str) -> Option<Lease> {
        let mut allocated = self.allocated.lock().unwrap();
        if allocated.contains_key(to) {
            return None;
        }
        let index = allocated.remove(from)?;
        allocated.insert(to.to_string(), index);
        Some(self.pool.lease(index))
    }

    pub fn release(&self, sandbox_id: &str) {
        self.allocated.lock().unwrap().remove(sandbox_id);
    }

    pub fn get(&self, sandbox_id: &str) -> Option<Lease> {
        self.allocated
            .lock()
            .unwrap()
            .get(sandbox_id)
            .map(|i| self.pool.lease(*i))
    }

    /// Restores a lease recorded elsewhere (e.g. loaded from disk at startup),
    /// so recovered sandboxes do not have their addresses handed to others.
    ///
    /// An index outside this node's slice, or one another sandbox holds, is
    /// refused and nothing changes.
    pub fn reserve(&self, sandbox_id: &str, index: u32) -> Result<()> {
        let indices = self.indices();
        if !indices.contains(&index) {
            return Err(NetError::LeaseIndexOutOfRange {
                index,
                first: indices.start,
                end: indices.end,
            });
        }
        let mut allocated = self.allocated.lock().unwrap();
        if let Some((holder, _)) = allocated
            .iter()
            .find(|(id, held)| **held == index && id.as_str() != sandbox_id)
        {
            return Err(NetError::LeaseIndexInUse {
                index,
                sandbox_id: holder.clone(),
            });
        }
        allocated.insert(sandbox_id.to_string(), index);
        Ok(())
    }

    /// The indices this node may lease: its slice less the first address,
    /// which its mesh interface holds and which is the pool's own network
    /// address on the first node.
    fn indices(&self) -> std::ops::Range<u32> {
        self.base + 1..self.base + self.pool.addresses_per_node
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both families are indexed by the same index, so a sandbox's v4 and v6
    /// addresses always name the same sandbox and a released index frees
    /// both.
    #[test]
    fn a_lease_carries_a_matching_v6_link() {
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        let lease = ipam.allocate("sbx_a").unwrap();
        assert_eq!(lease.prefix_len6(), 64);
        assert_eq!(
            lease.host_ip6(),
            format!("fd99:b070:0:{:x}::1", lease.index)
                .parse::<Ipv6Addr>()
                .unwrap()
        );
        assert_eq!(
            lease.guest_ip6(),
            format!("fd99:b070:0:{:x}::2", lease.index)
                .parse::<Ipv6Addr>()
                .unwrap()
        );
        // Distinct sandboxes never share a /64.
        let other = ipam.allocate("sbx_b").unwrap();
        assert_ne!(lease.guest_ip6(), other.guest_ip6());
        assert_ne!(lease.host_ip6(), other.host_ip6());
    }

    #[test]
    fn a_lease_is_one_address_behind_the_shared_gateway() {
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        let lease = ipam.allocate("sbx_a").unwrap();
        assert_eq!(lease.guest_ip, Ipv4Addr::new(10, 64, 0, 1));
        assert_eq!(
            lease.boot_args(),
            "burrow.ip4=10.64.0.1/32 burrow.ip4gw=169.254.0.1 \
             burrow.ip6=fd99:b070:0:1::2/64 burrow.ip6gw=fd99:b070:0:1::1"
        );
        assert!(!AddressPool::default().contains(IpAddr::V4(GATEWAY)));
    }

    #[test]
    fn a_transferred_lease_is_the_new_holders_alone() {
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        let lease = ipam.allocate("standby-1").unwrap();
        ipam.allocate("sbx_held").unwrap();
        assert!(ipam.transfer("standby-1", "sbx_held").is_none());
        assert_eq!(ipam.transfer("standby-1", "sbx_a"), Some(lease));
        assert_eq!(ipam.get("sbx_a"), Some(lease));
        assert!(ipam.get("standby-1").is_none());
        assert!(ipam.transfer("standby-1", "sbx_b").is_none());
    }

    #[test]
    fn nodes_allocate_from_disjoint_ranges() {
        // Two nodes never coordinate, so overlapping addresses would be
        // undetectable until traffic went to the wrong sandbox.
        let a = Ipam::for_node(AddressPool::default(), 0).unwrap();
        let b = Ipam::for_node(AddressPool::default(), 1).unwrap();
        let from_a = a.allocate("x").unwrap();
        let from_b = b.allocate("y").unwrap();
        assert_ne!(from_a.guest_ip, from_b.guest_ip);
        assert_eq!(from_b.guest_ip, Ipv4Addr::new(10, 64, 16, 1));
    }

    #[test]
    fn a_node_subnet_covers_exactly_its_addresses() {
        assert_eq!(
            Ipam::for_node(AddressPool::default(), 0).unwrap().subnet(),
            "10.64.0.0/20"
        );
        assert_eq!(
            Ipam::for_node(AddressPool::default(), 1).unwrap().subnet(),
            "10.64.16.0/20"
        );
        assert_eq!(
            Ipam::for_node(AddressPool::default(), 2).unwrap().subnet(),
            "10.64.32.0/20"
        );
    }

    /// Far past the 256 sandboxes a node once held, and never the slice's
    /// first address, which the node's mesh interface holds.
    #[test]
    fn a_node_allocates_every_address_of_its_slice_but_the_first() {
        let ipam = Ipam::for_node(AddressPool::default(), 3).unwrap();
        let leases: Vec<Lease> = (0..DEFAULT_ADDRESSES_PER_NODE - 1)
            .map(|i| ipam.allocate(&format!("s{i}")).unwrap())
            .collect();
        assert!(ipam.allocate("one-too-many").is_err());
        let base = 3 * DEFAULT_ADDRESSES_PER_NODE;
        assert_eq!(leases[0].index, base + 1);
        assert_eq!(leases[0].guest_ip, Ipv4Addr::new(10, 64, 48, 1));
        assert_eq!(leases[255].guest_ip, Ipv4Addr::new(10, 64, 49, 0));
        assert_eq!(leases[300].guest_ip, Ipv4Addr::new(10, 64, 49, 45));
        assert_eq!(
            leases.last().unwrap().guest_ip,
            Ipv4Addr::new(10, 64, 63, 255)
        );
        let distinct: std::collections::HashSet<_> =
            leases.iter().map(|lease| lease.guest_ip).collect();
        assert_eq!(distinct.len(), leases.len());
    }

    /// An index the pool cannot hold is refused, since clamping it would put
    /// the node on a slice another node already owns.
    #[test]
    fn an_out_of_range_node_index_is_refused_rather_than_clamped() {
        let max_nodes = || AddressPool::default().max_nodes();
        // The bound is exclusive, so the last index is still legitimate.
        assert_eq!(
            Ipam::for_node(AddressPool::default(), max_nodes() - 1)
                .unwrap()
                .node_index(),
            max_nodes() - 1
        );
        for index in [max_nodes(), u32::MAX] {
            let err = Ipam::for_node(AddressPool::default(), index).unwrap_err();
            assert!(
                matches!(err, NetError::NodeIndexOutOfRange { index: got, .. } if got == index),
                "{index} must be refused, got {err}"
            );
        }
    }

    #[test]
    fn addresses_are_adjacent_and_distinct() {
        let ipam = Ipam::default();
        let a = ipam.allocate("a").unwrap();
        let b = ipam.allocate("b").unwrap();
        assert_eq!(a.guest_ip, Ipv4Addr::new(10, 64, 0, 1));
        assert_eq!(b.guest_ip, Ipv4Addr::new(10, 64, 0, 2));
    }

    #[test]
    fn allocation_is_idempotent_per_sandbox() {
        let ipam = Ipam::default();
        let first = ipam.allocate("a").unwrap();
        assert_eq!(first, ipam.allocate("a").unwrap());
    }

    #[test]
    fn released_addresses_are_reused() {
        let ipam = Ipam::default();
        let a = ipam.allocate("a").unwrap();
        ipam.release("a");
        let b = ipam.allocate("b").unwrap();
        assert_eq!(a.guest_ip, b.guest_ip);
    }

    #[test]
    fn a_restored_index_held_by_another_sandbox_is_refused() {
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        ipam.reserve("sbx_a", 1).unwrap();
        let err = ipam.reserve("sbx_b", 1).unwrap_err();
        assert!(
            matches!(&err, NetError::LeaseIndexInUse { index: 1, sandbox_id } if sandbox_id == "sbx_a"),
            "got {err}"
        );
        assert_eq!(ipam.get("sbx_a").unwrap().index, 1);
        assert!(ipam.get("sbx_b").is_none());
    }

    #[test]
    fn a_restored_index_from_another_node_is_refused() {
        let per_node = DEFAULT_ADDRESSES_PER_NODE;
        let ipam = Ipam::for_node(AddressPool::default(), 1).unwrap();
        for index in [1, per_node - 1, per_node, 2 * per_node] {
            let err = ipam.reserve("sbx", index).unwrap_err();
            assert!(
                matches!(err, NetError::LeaseIndexOutOfRange { index: got, first, end }
                    if got == index && first == per_node + 1 && end == 2 * per_node),
                "{index} must be refused, got {err}"
            );
        }
        assert!(ipam.get("sbx").is_none());
    }

    #[test]
    fn the_first_address_of_a_slice_cannot_be_restored() {
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        for index in [0, u32::MAX] {
            assert!(matches!(
                ipam.reserve("", index),
                Err(NetError::LeaseIndexOutOfRange { first: 1, .. })
            ));
        }
    }

    #[test]
    fn restoring_a_held_index_again_is_a_no_op() {
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        ipam.reserve("sbx", 7).unwrap();
        ipam.reserve("sbx", 7).unwrap();
        assert_eq!(ipam.get("sbx"), Some(AddressPool::default().lease(7)));
        assert_ne!(ipam.allocate("other").unwrap().index, 7);
    }

    #[test]
    fn every_allocated_index_can_be_restored() {
        let ipam = Ipam::for_node(AddressPool::default(), 2).unwrap();
        let restored = Ipam::for_node(AddressPool::default(), 2).unwrap();
        while let Ok(lease) = ipam.allocate(&format!("s{}", lease_count(&ipam))) {
            restored.reserve("sbx", lease.index).unwrap();
        }
        assert_eq!(lease_count(&ipam), DEFAULT_ADDRESSES_PER_NODE as usize - 1);
    }

    fn lease_count(ipam: &Ipam) -> usize {
        ipam.allocated.lock().unwrap().len()
    }

    #[test]
    fn mac_is_derived_from_the_guest_address() {
        let ipam = Ipam::default();
        let lease = ipam.allocate("a").unwrap();
        assert_eq!(lease.guest_mac(), "02:00:0a:40:00:01");
    }

    #[test]
    fn the_default_pool_is_a_slash_10_of_4096_address_slices() {
        let pool = AddressPool::default();
        assert_eq!(
            pool,
            AddressPool::new(DEFAULT_POOL, DEFAULT_POOL6, DEFAULT_ADDRESSES_PER_NODE).unwrap()
        );
        assert_eq!(pool.addresses(), MAX_ADDRESSES);
        assert_eq!(pool.max_nodes(), 1023);
        assert_eq!(pool.node_prefix(), 20);
        assert_eq!(pool.cidr(), "10.64.0.0/10");
        assert_eq!(pool.cidr6(), "fd99:b070::/42");
        let warm = pool.warm_lease();
        assert_eq!(
            (warm.index, warm.guest_ip),
            (MAX_ADDRESSES - 2, Ipv4Addr::new(10, 127, 255, 254))
        );
        assert_eq!(
            pool.profiling_lease().guest_ip,
            Ipv4Addr::new(10, 127, 255, 255)
        );
        assert_eq!(
            warm.guest_ip6(),
            "fd99:b070:3f:fffe::2".parse::<Ipv6Addr>().unwrap()
        );
        // The last node's slice stops short of the two warm addresses.
        let last = pool.max_nodes() - 1;
        assert_eq!(pool.node_subnet(last), "10.127.224.0/20");
        assert!((last + 1) * pool.addresses_per_node() <= warm.index);
        assert!(format!("bt{}", pool.profiling_lease().index).len() <= 15);
        assert_eq!(
            crate::firewall::egress_mark(pool.profiling_lease().index),
            0x0b7f_ffff
        );
    }

    /// A CGNAT pool sliced 1024 addresses a node: slices are disjoint and
    /// adjacent, each a /22, and v6 follows the same indices.
    #[test]
    fn a_custom_pool_slices_by_its_own_numbers() {
        let pool = AddressPool::new("100.64.0.0/16", "fd00:b070::/48", 1024).unwrap();
        assert_eq!(pool.max_nodes(), 63);
        assert_eq!(pool.node_prefix(), 22);
        assert_eq!(pool.node_subnet(0), "100.64.0.0/22");
        assert_eq!(pool.node_subnet(1), "100.64.4.0/22");
        let a = Ipam::for_node(pool, 0).unwrap();
        let b = Ipam::for_node(pool, 1).unwrap();
        let (from_a, from_b) = (a.allocate("x").unwrap(), b.allocate("y").unwrap());
        assert_eq!(from_a.guest_ip, Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(from_b.guest_ip, Ipv4Addr::new(100, 64, 4, 1));
        assert_eq!(from_b.index, 1025);
        assert_eq!(
            from_b.guest_ip6(),
            "fd00:b070:0:401::2".parse::<Ipv6Addr>().unwrap()
        );
        for i in 0..1022 {
            a.allocate(&format!("s{i}")).unwrap();
        }
        assert!(a.allocate("one-too-many").is_err());
        assert!(Ipam::for_node(pool, 63).is_err());
        assert!(pool.contains(IpAddr::V4(Ipv4Addr::new(100, 64, 255, 255))));
        assert!(!pool.contains(IpAddr::V4(Ipv4Addr::new(100, 65, 0, 1))));
        assert!(pool.contains("fd00:b070:0:ffff::2".parse().unwrap()));
        assert!(!pool.contains("fd00:b071::2".parse().unwrap()));
    }

    #[test]
    fn a_pool_that_cannot_work_is_refused() {
        let refused = |v4: &str, v6: &str, addresses: u32| {
            AddressPool::new(v4, v6, addresses).expect_err(&format!("{v4} {v6} {addresses}"))
        };
        assert!(refused("8.8.0.0/16", "fd99::/48", 256).contains("not private"));
        assert!(refused("172.32.0.0/16", "fd99::/48", 256).contains("not private"));
        assert!(refused("100.128.0.0/16", "fd99::/48", 256).contains("not private"));
        assert!(refused("10.0.0.0/8", "fd99::/32", 256).contains("larger than a /10"));
        assert!(refused("10.99.0.1/16", "fd99::/48", 256).contains("network address"));
        assert!(refused("10.99.0.0", "fd99::/48", 256).contains("not a CIDR"));
        assert!(refused("fd99::/48", "fd99::/48", 256).contains("not an IPv4"));
        assert!(refused("10.99.0.0/16", "fd99::/48", 300).contains("power of two"));
        assert!(refused("10.99.0.0/16", "fd99::/48", 2).contains("power of two"));
        assert!(refused("10.99.0.0/24", "fd99::/48", 256).contains("too few"));
        assert!(refused("10.99.0.0/30", "fd99::/48", 4).contains("too few"));
        assert!(refused(DEFAULT_POOL, "2001:db8::/42", 256).contains("unique local"));
        assert!(refused(DEFAULT_POOL, "fd99:b070::1/42", 256).contains("unique local"));
        assert!(refused(DEFAULT_POOL, "fd99:b070::/48", 4096).contains("/42 or shorter"));
        assert!(refused("10.96.0.0/12", "fd99::/48", 256).contains("/44 or shorter"));
        AddressPool::new("10.96.0.0/12", "fd99::/44", 256).unwrap();
        AddressPool::new("192.168.0.0/24", "fd99:b070::/56", 4).unwrap();
        AddressPool::new("192.168.0.0/29", "fd99:b070::/56", 4).unwrap();
    }

    /// A node records its pool as text and reads the same pool back.
    #[test]
    fn a_pool_survives_its_text_form() {
        let pool = AddressPool::new("100.64.0.0/16", "fd00:b070::/48", 1024).unwrap();
        assert_eq!(pool.to_string(), "100.64.0.0/16 fd00:b070::/48 1024");
        assert_eq!(pool.to_string().parse::<AddressPool>(), Ok(pool));
        assert!(
            "100.64.0.0/16 fd00:b070::/48"
                .parse::<AddressPool>()
                .is_err()
        );
    }

    #[test]
    fn a_connected_network_overlapping_the_pool_is_found() {
        let pool = AddressPool::default();
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        assert!(pool.overlaps(v4(10, 0, 0, 5), 8), "a /8 around the pool");
        assert!(pool.overlaps(v4(10, 99, 7, 1), 24), "a /24 inside it");
        assert!(!pool.overlaps(v4(10, 128, 0, 1), 16));
        assert!(!pool.overlaps(v4(10, 63, 0, 1), 16));
        assert!(!pool.overlaps(v4(192, 168, 5, 15), 24));
        assert!(!pool.overlaps(v4(100, 64, 0, 1), 10), "Tailscale's range");
        assert!(pool.overlaps("fd99::1".parse().unwrap(), 16));
        assert!(!pool.overlaps("fd98::1".parse().unwrap(), 16));
        assert!(host_networks().iter().all(|(_, prefix)| *prefix <= 128));
    }

    #[test]
    fn overlap_finds_an_address_inside_either_family() {
        let pool = AddressPool::default();
        let host = [
            IpAddr::V4(Ipv4Addr::new(192, 168, 5, 15)),
            "fd99:b070:0:1::5".parse().unwrap(),
        ];
        assert_eq!(pool.overlap(host), Some(host[1]));
        assert_eq!(pool.overlap(host[..1].iter().copied()), None);
    }
}
