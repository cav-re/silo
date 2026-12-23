//! The network driver: a sandbox's tap, address, published ports, private
//! networks, public addresses and bandwidth, and the node's ruleset and
//! proxy table that enforce its policy.
//!
//! The manager decides which sandboxes exist and what their policies say;
//! this module turns that into taps, leases and rules.

use std::collections::HashMap;
use std::sync::Arc;

use burrow_net::ipam::AddressPool;
use burrow_net::{Ipam, Lease, firewall, tap};
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt};
use tokio::sync::Mutex;
use tonic::Status;

use super::{HOST_PORT_RANGE, NodeConfig, RunningSandbox, rules};

/// What the firewall needs of a sandbox, which a create has before its VM.
#[derive(Clone)]
pub(super) struct Ruled {
    pub(super) id: String,
    pub(super) tap: String,
    pub(super) lease: Lease,
    pub(super) hypervisor: Hypervisor,
    pub(super) record: common::Sandbox,
    pub(super) rules: Rules,
}

/// Which of its rules a sandbox ruled ahead brings to the ruleset.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Rules {
    /// All of its own.
    Own,
    /// A standby's: those every policy shares, none of which accepts.
    Standby,
    /// The rest of its own, for a sandbox that took over the standby named,
    /// whose rules are in place.
    TakenOver(String),
}

impl Ruled {
    pub(super) fn of(sandbox: &RunningSandbox) -> Self {
        Self {
            id: sandbox.id().to_string(),
            tap: sandbox.tap.clone(),
            lease: sandbox.lease,
            hypervisor: sandbox.hypervisor,
            record: sandbox.record(),
            rules: Rules::Own,
        }
    }

    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn record(&self) -> common::Sandbox {
        self.record.clone()
    }
}

/// The public addresses one tapped sandbox holds, taken with the ruleset.
pub(super) struct Publics {
    pub(super) sandbox_id: String,
    pub(super) ips: Vec<common::PublicIp>,
}

pub(super) type PeeringsByGuest = HashMap<std::net::Ipv4Addr, Vec<burrow_net::policy::Peering>>;

/// Makes the tap called `name` for a VM under `hypervisor` holding `lease`:
/// in a network namespace of the VM's own for Firecracker, which opens it by
/// name, and on the host for Cloud Hypervisor, which is handed it open.
pub(crate) async fn create_tap_named(
    name: &str,
    lease: &Lease,
    hypervisor: Hypervisor,
    owner: Option<(u32, u32)>,
) -> burrow_net::Result<String> {
    match (hypervisor, owner) {
        (Hypervisor::Firecracker, Some(owner)) => {
            burrow_net::netns::create(name, lease, owner).await
        }
        _ => {
            let is_multi_queue = hypervisor.capabilities().is_tap_multi_queue;
            tap::create_named(name, lease, is_multi_queue, owner).await
        }
    }
}

/// A sandbox's declared egress mode. An unset policy means no egress: a
/// sandbox that never stated what it needs gets nothing, rather than
/// inheriting whatever the default happens to be.
pub(super) fn policy_mode(record: &common::Sandbox) -> firewall::Mode {
    record
        .policy
        .as_ref()
        .and_then(|p| p.network.as_ref())
        .and_then(|n| firewall::Mode::try_from(n.mode).ok())
        .unwrap_or_default()
}

pub(crate) struct Net {
    pub(super) config: NodeConfig,
    /// `None` until the node is given a slice of the fleet's pool.
    pub(super) ipam: Arc<Mutex<Option<Arc<Ipam>>>>,
    /// sandbox id -> published ports.
    pub(super) ports: Arc<Mutex<HashMap<String, Vec<firewall::PortMap>>>>,
    /// The userspace network stacks of sandboxes without a tap, which the
    /// firewall sync drives instead of nftables.
    pub(super) usernets: crate::macnode::UserNets,
    /// Source-address -> egress policy, consulted by the proxy.
    pub(super) proxy_policies: Arc<burrow_proxy::PolicyTable>,
    /// DNS pins, pruned alongside the policy table so a recycled address never
    /// inherits the previous sandbox's resolutions.
    pub(super) resolutions: Arc<burrow_proxy::Resolutions>,
    /// What the proxy refuses to dial on any sandbox's behalf.
    ///
    /// The same set [`Self::denied_addresses`] renders into the ruleset, and
    /// written from the same place: the proxy runs on the host, outside the
    /// chain that denies these, so a rule the proxy did not hear about is a
    /// rule a sandbox can walk around.
    pub(super) denied: Arc<burrow_proxy::DeniedAddresses>,
    /// Guest addresses on other nodes that share a private network with a
    /// sandbox here. Refreshed from the orchestrator on every heartbeat.
    pub(super) remote_members:
        Arc<Mutex<HashMap<String, Vec<burrow_proto::node::v1::NetworkMember>>>>,
    /// Private-network names, served by this node's resolver. Rebuilt from the
    /// same membership the firewall is rendered from, so what resolves and what
    /// is reachable cannot drift apart.
    pub(super) directory: Arc<burrow_proxy::directory::Directory>,
    /// Addresses of the fleet's edge routers, denied to every sandbox
    /// alongside the control plane.
    ///
    /// Learned on the heartbeat rather than configured: an edge is opt-in per
    /// node, so this node cannot know from its own flags which of its peers
    /// serves one. Its own is in here too.
    pub(super) edge_addresses: Arc<std::sync::Mutex<Vec<std::net::IpAddr>>>,
    /// Where node-side policy events, a request rule expiring among them, are
    /// recorded beside the proxy's. Set once at startup.
    pub(super) audit: Arc<std::sync::Mutex<Option<burrow_proxy::AuditLog>>>,
    /// Every change to the ruleset, applied in batches by one task at a time.
    ///
    /// The render is taken from a snapshot of the sandbox map, but applying it
    /// touches nftables, the proxy's policy table and the resolver's pins, none
    /// of which are under that lock. Two renders that overlapped could
    /// therefore apply in the opposite order to the one they rendered in,
    /// leaving the node enforcing an older ruleset than it believes, including
    /// one that still names a sandbox that has been deleted. One batch at a
    /// time, each snapshot taken after its changes are made, so the last
    /// render to start is the last to land.
    pub(super) firewall_queue: Arc<crate::coalesce::Coalescer<rules::Change, Result<(), Status>>>,
    /// Held by the batch being applied, for what adds to the ruleset outside
    /// it; see [`InspectionRedirect`].
    pub(super) firewall: Arc<tokio::sync::Mutex<()>>,
    /// Where rendered rules are applied.
    pub(super) nftables: Arc<dyn rules::Nftables>,
    /// Creates whose rules are in force before their sandbox is in the map;
    /// see [`SandboxManager::rule_ahead`].
    pub(super) ruled_ahead: Arc<std::sync::Mutex<HashMap<String, Ruled>>>,
    /// The control plane the last full render denied, which is what an
    /// incremental add relies on being in force; `None` before one lands.
    pub(super) applied_denied: Arc<std::sync::Mutex<Option<Vec<std::net::IpAddr>>>>,
    /// Each sandbox's peerings as the ruleset last applied them, by guest
    /// address, so flows a membership no longer admits can be cut.
    pub(super) applied_peerings: Arc<tokio::sync::Mutex<Option<PeeringsByGuest>>>,
    /// Which sandbox each tap is, for the drops the firewall logs.
    pub(super) drop_owners: Arc<crate::droplog::Owners>,
    /// The routes bringing public addresses to their taps, synced with every
    /// ruleset.
    pub(super) host_routes: Arc<burrow_net::public::HostRoutes>,
    /// Which sandbox holds each public address, for waking and auditing.
    pub(super) public_index: Arc<crate::publicip::PublicIndex>,
}

impl Net {
    pub(super) fn new(
        config: &NodeConfig,
        proxy_policies: Arc<burrow_proxy::PolicyTable>,
        resolutions: Arc<burrow_proxy::Resolutions>,
        denied: Arc<burrow_proxy::DeniedAddresses>,
        directory: Arc<burrow_proxy::directory::Directory>,
    ) -> Self {
        Self {
            config: config.clone(),
            ipam: Default::default(),
            ports: Arc::new(Mutex::new(HashMap::new())),
            usernets: Default::default(),
            proxy_policies,
            resolutions,
            denied,
            remote_members: Arc::new(Mutex::new(HashMap::new())),
            directory,
            edge_addresses: Arc::new(std::sync::Mutex::new(Vec::new())),
            audit: Arc::new(std::sync::Mutex::new(None)),
            firewall_queue: Default::default(),
            firewall: Arc::new(tokio::sync::Mutex::new(())),
            nftables: Arc::new(rules::System),
            ruled_ahead: Default::default(),
            applied_denied: Default::default(),
            applied_peerings: Default::default(),
            drop_owners: Default::default(),
            host_routes: Default::default(),
            public_index: Default::default(),
        }
    }

    /// Makes a sandbox's tap.
    pub(super) async fn create_tap(
        &self,
        lease: &Lease,
        hypervisor: Hypervisor,
        owner: Option<(u32, u32)>,
    ) -> burrow_net::Result<String> {
        create_tap_named(&tap::tap_name(lease), lease, hypervisor, owner).await
    }

    /// Removes a sandbox's tap.
    pub(super) async fn delete_tap(&self, name: &str) {
        tap::delete(name).await;
    }

    /// A sandbox's byte counters: its userspace stack's, or the ruleset's
    /// `traffic`.
    pub(super) fn traffic_of(
        &self,
        sandbox: &RunningSandbox,
        traffic: &HashMap<std::net::Ipv4Addr, firewall::Traffic>,
    ) -> Option<firewall::Traffic> {
        // A sandbox on a userspace stack is counted there, not by nftables.
        self.usernets
            .traffic(sandbox.id())
            .or_else(|| traffic.get(&sandbox.lease.guest_ip).copied())
    }

    /// Every address a sandbox is denied outright, whatever its policy says.
    pub(super) fn denied_addresses(&self) -> Vec<std::net::IpAddr> {
        let mut denied = self.config.control_plane.clone();
        denied.extend(self.edge_addresses.lock().unwrap().iter().copied());
        denied.sort();
        denied.dedup();
        denied
    }

    /// This node's slice of the pool, once it has one.
    pub(super) async fn address_slice(&self) -> Option<(AddressPool, u32)> {
        self.ipam
            .lock()
            .await
            .as_ref()
            .map(|ipam| (ipam.pool(), ipam.node_index()))
    }

    /// The allocator for this node's slice.
    pub(super) async fn ipam(&self) -> Result<Arc<Ipam>, Status> {
        self.ipam.lock().await.clone().ok_or_else(|| {
            Status::unavailable(
                "this node has no sandbox address pool yet; the orchestrator gives it one when \
                 it registers",
            )
        })
    }

    /// Allocates `id` an address, as the status a create fails with.
    pub(super) async fn allocate_lease(&self, id: &str) -> Result<Lease, Status> {
        self.ipam()
            .await?
            .allocate(id)
            .map_err(|err| Status::resource_exhausted(format!("address allocation: {err}")))
    }

    /// Gives a sandbox's address back to the pool and forgets every
    /// connection conntrack still associates with it.
    ///
    /// The ruleset stops new packets, but conntrack keeps an established
    /// flow's NAT binding for days, and the address is reissued to the very
    /// next create. Without the flush, a tenant that inherits the address
    /// also inherits the previous sandbox's live connections, whatever its
    /// own policy says.
    pub(super) async fn release_lease(&self, id: &str) {
        let guest_ip = self.ipam.lock().await.clone().and_then(|ipam| {
            let lease = ipam.get(id);
            ipam.release(id);
            lease.map(|lease| (lease.guest_ip, lease.guest_ip6()))
        });
        if let Some((guest_ip, guest_ip6)) = guest_ip {
            firewall::flush_conntrack(guest_ip, guest_ip6).await;
        }
    }

    /// Adds sandboxes' rules to the ruleset this node applied, which holds
    /// every other's: all of a sandbox's own, a standby's, or, for a sandbox
    /// that took over a standby's, its policy bound through set elements where
    /// it can be and its remaining rules where it cannot. Each adds only what
    /// matches its own tap or address, where order cannot matter, so one
    /// script adds them all exactly as one script each would. `None` when
    /// any cannot be added alone.
    async fn add_alone(
        &self,
        added: &[(&firewall::SandboxRules, &Rules)],
    ) -> Option<burrow_net::Result<()>> {
        let log = self.config.drop_log;
        let mut script = String::new();
        let mut bindings = Vec::new();
        for (added, kind) in added {
            match kind {
                Rules::Own => script.push_str(&firewall::render_added(added, log)?),
                Rules::Standby => script.push_str(&firewall::render_premade(added, log)),
                Rules::TakenOver(_) => match firewall::binding(added) {
                    Some(binding) => bindings.push(binding),
                    None => script.push_str(&firewall::render_binding(added, log)?),
                },
            }
        }
        if !bindings.is_empty()
            && let Err(err) = self.nftables.bind(&bindings).await
        {
            return Some(Err(err));
        }
        if script.is_empty() {
            return Some(Ok(()));
        }
        Some(self.nftables.apply(&script).await)
    }

    /// Cuts the tracked flows between each sandbox and the peers whose
    /// peerings changed that the memberships no longer admit, as an update
    /// to its own policy flushes its conntrack entries, and frees the cut
    /// flows they admit again. Before the first render this run, what was in
    /// force is unknown, so every peer is judged. A flow still admitted keeps
    /// its entry.
    async fn cut_changed_peers(&self, rules: &[firewall::SandboxRules]) {
        let mut applied = self.applied_peerings.lock().await;
        let mut pairs = Vec::new();
        for sandbox in rules {
            let before = applied.as_ref().map(|by_guest| {
                by_guest
                    .get(&sandbox.guest_ip)
                    .map_or(&[][..], Vec::as_slice)
            });
            for address in burrow_net::policy::changed(before, &sandbox.peers) {
                let peering = sandbox
                    .peers
                    .iter()
                    .find(|p| p.address == address)
                    .cloned()
                    .unwrap_or(burrow_net::policy::Peering {
                        address,
                        outbound: Default::default(),
                        inbound: Default::default(),
                    });
                pairs.push((sandbox.guest_ip, peering));
            }
        }
        *applied = Some(
            rules
                .iter()
                .map(|sandbox| (sandbox.guest_ip, sandbox.peers.clone()))
                .collect(),
        );
        drop(applied);
        for (guest, peering) in pairs {
            firewall::cut_flows_with(guest, &peering).await;
        }
    }

    /// What the guest is told about its addresses: everything on a restore
    /// and on a Windows boot, which has no kernel command line to take them
    /// from, and otherwise only when it has public ones to configure, which
    /// the guest applies on any handshake.
    pub(super) fn guest_network(
        &self,
        lease: &Lease,
        ips: &[common::PublicIp],
        is_tapped: bool,
        is_always: bool,
    ) -> Option<burrow_proto::guest::v1::NetworkConfig> {
        let public_addresses = match is_tapped {
            true => crate::publicip::guest_addresses(ips),
            false => Vec::new(),
        };
        (is_always || !public_addresses.is_empty()).then(|| {
            burrow_proto::guest::v1::NetworkConfig {
                ip: lease.guest_ip.to_string(),
                prefix_len: 32,
                gateway: burrow_net::ipam::GATEWAY.to_string(),
                dns: burrow_net::ipam::GATEWAY.to_string(),
                ip6: lease.guest_ip6().to_string(),
                prefix_len6: lease.prefix_len6() as u32,
                gateway6: lease.host_ip6().to_string(),
                public_addresses,
                is_address_kept: false,
                pool: lease.pool().cidr(),
                pool6: lease.pool().cidr6(),
            }
        })
    }

    /// The sandbox's public side as the ruleset renders it.
    fn public_rules(&self, sandbox: &Ruled, record: &common::Sandbox) -> firewall::Public {
        if !sandbox.hypervisor.capabilities().is_tap_networked {
            return firewall::Public::default();
        }
        let public = &self.config.public;
        let mut out = firewall::Public {
            new_per_sec: public.new_per_sec,
            kbytes_per_sec: public.kbytes_per_sec,
            ..Default::default()
        };
        let (mut smtp4, mut smtp6) = (true, true);
        for ip in &record.public_ips {
            match ip.address.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(v4)) => {
                    out.v4.push(v4);
                    smtp4 &= ip.is_smtp_allowed;
                }
                Ok(std::net::IpAddr::V6(v6)) => {
                    out.v6.push((v6, ip.prefix_len.clamp(1, 128) as u8));
                    smtp6 &= ip.is_smtp_allowed;
                }
                Err(_) => {}
            }
        }
        out.is_smtp4_allowed = smtp4 && !out.v4.is_empty();
        out.is_smtp6_allowed = smtp6 && !out.v6.is_empty();
        out.ingress = record
            .policy
            .as_ref()
            .and_then(|p| p.network.as_ref())
            .map(|n| {
                n.ingress
                    .iter()
                    .map(burrow_net::policy::IngressRule::from)
                    .collect()
            })
            .unwrap_or_default();
        out.state = if record.state == common::SandboxState::Running as i32 {
            firewall::IngressState::Admit
        } else if record.state == common::SandboxState::Suspended as i32
            && record.public_ips.iter().any(|ip| ip.is_wake_on_traffic)
        {
            firewall::IngressState::Wake
        } else {
            firewall::IngressState::Closed
        };
        if !out.v4.is_empty() || !out.v6.is_empty() {
            out.mark = firewall::egress_mark(sandbox.lease.index);
        }
        out
    }

    /// Brings every public address in `rules` to its tap, and records who
    /// holds what for waking and auditing.
    async fn sync_public_routes(&self, rules: &[firewall::SandboxRules], publics: &[Publics]) {
        let public = &self.config.public;
        let mut routes = Vec::new();
        let mut holders = Vec::new();
        for held in publics {
            let Some(rule) = rules.iter().find(|r| r.sandbox_id == held.sandbox_id) else {
                continue;
            };
            let is_waking = rule.public.state == firewall::IngressState::Wake;
            for ip in &held.ips {
                let Ok(address) = ip.address.parse::<std::net::IpAddr>() else {
                    continue;
                };
                let prefix = match address {
                    std::net::IpAddr::V4(_) => 32,
                    std::net::IpAddr::V6(_) => ip.prefix_len.clamp(1, 128) as u8,
                };
                let gateway = ip.gateway.parse::<std::net::IpAddr>().ok();
                let uplink = public.uplink(gateway.unwrap_or(address)).await;
                routes.push(burrow_net::public::Route {
                    tap: rule.tap.clone(),
                    address,
                    prefix,
                    on_link: uplink.clone().filter(|_| ip.is_on_link),
                    egress: gateway
                        .zip(uplink)
                        .map(|(gateway, dev)| burrow_net::public::Egress {
                            gateway,
                            prefix: ip.gateway_prefix_len.clamp(1, 128) as u8,
                            dev,
                        }),
                    mark: rule.public.mark,
                });
                holders.push(crate::publicip::Holder {
                    address,
                    prefix,
                    sandbox_id: rule.sandbox_id.clone(),
                    is_waking,
                });
            }
        }
        self.public_index.replace(holders);
        if let Err(err) = self.host_routes.sync(&routes).await {
            tracing::error!(%err, "could not route every public address");
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn public_index(&self) -> &crate::publicip::PublicIndex {
        &self.public_index
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn drop_owners(&self) -> Arc<crate::droplog::Owners> {
        Arc::clone(&self.drop_owners)
    }

    /// Records what the node itself saw beside the proxy's records.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn audit(&self, event: burrow_proxy::EgressEvent) {
        if let Some(audit) = self.audit.lock().unwrap().as_ref() {
            audit.record(event);
        }
    }

    /// Records an audit record of any kind.
    pub(crate) fn audit_record(&self, record: burrow_proto::audit::Record) {
        if let Some(audit) = self.audit.lock().unwrap().as_ref() {
            audit.log(record);
        }
    }

    /// The audit log node-side policy events are written to.
    pub(super) fn set_audit(&self, audit: burrow_proxy::AuditLog) {
        *self.audit.lock().unwrap() = Some(audit);
    }

    /// What the resolver tells when it answers for a host an open-mode
    /// sandbox inspects: the node's half of selective inspection.
    pub(super) fn inspection_redirect(&self) -> Arc<dyn burrow_proxy::dns::Redirect> {
        Arc::new(InspectionRedirect {
            firewall: Arc::clone(&self.firewall),
            policies: Arc::clone(&self.proxy_policies),
        })
    }

    pub(super) async fn list_ports(&self, sandbox_id: &str) -> Vec<firewall::PortMap> {
        self.ports
            .lock()
            .await
            .get(sandbox_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Renders and applies the ruleset for `members`, every sandbox in the
    /// map and every one ruled ahead, in id order. `sandboxes` is the map's
    /// lock the snapshot was taken under, held until the rules are built.
    /// `added` are those ruled ahead since the last render, which are added
    /// alone where they can be unless `is_full`.
    pub(super) async fn render(
        &self,
        members: &[Ruled],
        sandboxes: tokio::sync::MutexGuard<'_, HashMap<String, Arc<RunningSandbox>>>,
        added: &[Ruled],
        is_full: bool,
    ) -> Result<(), Status> {
        let all: Vec<&Ruled> = members.iter().collect();
        // nftables is Linux's. A node elsewhere renders the same policies for
        // its sandboxes' userspace stacks and needs no ruleset so long as none
        // of them has a tap.
        let is_ruleset_needed = cfg!(target_os = "linux")
            || all
                .iter()
                .any(|sandbox| sandbox.hypervisor.capabilities().is_tap_networked);
        let untapped: std::collections::HashSet<String> = all
            .iter()
            .filter(|sandbox| !sandbox.hypervisor.capabilities().is_tap_networked)
            .map(|sandbox| sandbox.id().to_string())
            .collect();
        let ports = self.ports.lock().await;

        let remote = self.remote_members.lock().await;

        // Private-network membership, local and remote alike, with each
        // membership's rules: a flow between two members is decided by both,
        // whichever node holds either end.
        let mut members: Vec<burrow_net::policy::Member> = Vec::new();
        for sandbox in &all {
            let record = sandbox.record();
            for membership in record
                .policy
                .iter()
                .flat_map(|p| p.networks.iter())
                .filter(|m| !m.network.is_empty())
            {
                members.push(burrow_net::policy::Member {
                    address: sandbox.lease.guest_ip,
                    network: membership.network.clone(),
                    ingress_ports: membership.ingress_ports.clone(),
                    is_egress_allowed: membership.is_egress_allowed,
                    is_ingress_allowed: membership.is_ingress_allowed,
                });
            }
        }
        for (network, remote_members) in remote.iter() {
            for member in remote_members {
                let Ok(address) = member.guest_ip.parse() else {
                    continue;
                };
                members.push(burrow_net::policy::Member {
                    address,
                    network: network.clone(),
                    ingress_ports: member.ingress_ports.clone(),
                    is_egress_allowed: member.is_egress_allowed,
                    is_ingress_allowed: member.is_ingress_allowed,
                });
            }
        }

        // The directory is built from the same membership as the rules below.
        // Deriving names separately is how a name ends up resolving to
        // something the firewall then drops.
        let mut directory: std::collections::BTreeMap<
            String,
            Vec<burrow_proxy::directory::Member>,
        > = std::collections::BTreeMap::new();
        for sandbox in &all {
            let record = sandbox.record();
            for membership in record
                .policy
                .iter()
                .flat_map(|p| p.networks.iter())
                .filter(|m| !m.network.is_empty())
            {
                directory
                    .entry(membership.network.clone())
                    .or_default()
                    .push(burrow_proxy::directory::Member {
                        sandbox_id: sandbox.id().to_string(),
                        alias: if membership.alias.is_empty() {
                            sandbox.id().to_string()
                        } else {
                            membership.alias.clone()
                        },
                        address: sandbox.lease.guest_ip,
                    });
            }
        }
        for (network, remote_members) in remote.iter() {
            for member in remote_members {
                let Ok(address) = member.guest_ip.parse() else {
                    continue;
                };
                directory.entry(network.clone()).or_default().push(
                    burrow_proxy::directory::Member {
                        sandbox_id: member.sandbox_id.clone(),
                        alias: if member.alias.is_empty() {
                            member.sandbox_id.clone()
                        } else {
                            member.alias.clone()
                        },
                        address,
                    },
                );
            }
        }
        self.directory.replace(directory);
        let mut rules: Vec<firewall::SandboxRules> = all
            .iter()
            .map(|sandbox| {
                let own_ip = sandbox.lease.guest_ip;
                let record = sandbox.record();
                let peers = burrow_net::policy::peerings(own_ip, &members);

                firewall::SandboxRules {
                    sandbox_id: sandbox.id().to_string(),
                    tap: sandbox.tap.clone(),
                    guest_ip: own_ip,
                    host_ip6: sandbox.lease.host_ip6(),
                    guest_ip6: sandbox.lease.guest_ip6(),
                    pool: sandbox.lease.pool(),
                    mode: policy_mode(&record),
                    allow_cidrs: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| n.allow_cidrs.clone())
                        .unwrap_or_default(),
                    deny_cidrs: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| n.deny_cidrs.clone())
                        .unwrap_or_default(),
                    allow_ports: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| n.allow_ports.clone())
                        .unwrap_or_default(),
                    deny_ports: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| {
                            n.deny_ports
                                .iter()
                                .map(burrow_net::policy::PortDenial::from)
                                .collect()
                        })
                        .unwrap_or_default(),
                    is_ipv6_denied: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .is_some_and(|n| n.is_ipv6_denied),
                    peers,
                    ports: ports.get(sandbox.id()).cloned().unwrap_or_default(),
                    // Filled in below, from the proxy's view of the policy.
                    inspected: None,
                    public: self.public_rules(sandbox, &record),
                    is_bound: sandbox.rules != Rules::Standby,
                }
            })
            .collect();

        // The proxy identifies sandboxes by source address, so its table is
        // refreshed from the same snapshot that produced the firewall rules;
        // otherwise a sandbox could be redirected to a proxy that does not yet
        // know its policy and would deny everything.
        let sandbox_ip6: HashMap<std::net::Ipv4Addr, std::net::Ipv6Addr> = all
            .iter()
            .map(|sandbox| (sandbox.lease.guest_ip, sandbox.lease.guest_ip6()))
            .collect();
        let by_guest_ip: HashMap<std::net::Ipv4Addr, burrow_proxy::SandboxPolicy> = all
            .iter()
            .map(|sandbox| {
                let record = sandbox.record();
                let network = record.policy.as_ref().and_then(|p| p.network.as_ref());
                let egress_mark = rules
                    .iter()
                    .find(|r| r.sandbox_id == sandbox.id())
                    .map_or(0, |r| r.public.mark);
                // The stored record keeps the real values, redaction
                // happening on the way out to callers, so the proxy goes on
                // brokering across a restart and a recover.
                //
                // Patterns are compiled here, once per sync, rather than per
                // request: a policy must never make a request cost work a
                // guest can schedule. A rule that will not compile was refused
                // at the API door, so one arriving here means the policy in
                // force is not the one that was written; it becomes a refusal
                // rather than an allowance.
                let rules = std::sync::Arc::new(
                    network
                        .map(|n| {
                            n.rules
                                .iter()
                                .map(|rule| crate::nodeapi::load_rule(rule, sandbox.id()))
                                .collect()
                        })
                        .unwrap_or_default(),
                );
                (
                    sandbox.lease.guest_ip,
                    burrow_proxy::SandboxPolicy {
                        rules,
                        egress_mark,
                        ..burrow_proxy::SandboxPolicy::from_record(sandbox.id(), network)
                    },
                )
            })
            .collect();

        // Open mode's selective inspection, decided from the same compiled
        // rules the proxy will hold, expiry and binding included, so the
        // redirect and the proxy cannot disagree about which hosts it covers.
        // The addresses are the live pins for those hosts: everything the
        // resolver has redirected so far that is still owed a redirect.
        let now_ms = burrow_proxy::policy::now_unix_ms();
        for sandbox_rules in rules.iter_mut() {
            let Some(policy) = by_guest_ip.get(&sandbox_rules.guest_ip) else {
                continue;
            };
            let hosts = policy.selectively_inspected_hosts(now_ms);
            if hosts.is_empty() {
                continue;
            }
            sandbox_rules.inspected = Some(
                hosts
                    .iter()
                    .flat_map(|host| self.resolutions.live_addresses(&policy.sandbox_id, host))
                    .filter_map(|(address, left)| match address {
                        std::net::IpAddr::V4(v4) => Some((v4, left.as_secs().max(1))),
                        std::net::IpAddr::V6(_) => None,
                    })
                    .collect(),
            );
        }

        let publics: Vec<Publics> = all
            .iter()
            .filter(|sandbox| sandbox.hypervisor.capabilities().is_tap_networked)
            .map(|sandbox| Publics {
                sandbox_id: sandbox.id().to_string(),
                ips: sandbox.record.public_ips.clone(),
            })
            .collect();

        drop(remote);
        drop(ports);
        drop(sandboxes);

        // A sandbox without a tap is held to the very policy the proxy table
        // and the ruleset get, by its own stack.
        for sandbox_rules in rules.iter().filter(|r| untapped.contains(&r.sandbox_id)) {
            if let Some(proxy) = by_guest_ip.get(&sandbox_rules.guest_ip) {
                self.usernets.update(proxy, sandbox_rules).await;
            }
        }

        // Both of a sandbox's addresses map to its one policy: it is the same
        // sandbox whichever it reaches the proxy from, and an entry missing
        // for one family would read as an unknown source and deny everything.
        // So are its public addresses, which a guest sources from by default.
        let public_sources: HashMap<std::net::Ipv4Addr, Vec<std::net::IpAddr>> = rules
            .iter()
            .map(|r| {
                let mut sources: Vec<std::net::IpAddr> = r
                    .public
                    .v4
                    .iter()
                    .copied()
                    .map(std::net::IpAddr::V4)
                    .collect();
                sources.extend(
                    r.public
                        .v6
                        .iter()
                        .map(|(address, _)| std::net::IpAddr::V6(*address)),
                );
                (r.guest_ip, sources)
            })
            .collect();
        let proxy_table: HashMap<std::net::IpAddr, burrow_proxy::SandboxPolicy> = by_guest_ip
            .into_iter()
            .flat_map(|(guest_ip, policy)| {
                let guest_ip6 = sandbox_ip6.get(&guest_ip).copied();
                let public = public_sources.get(&guest_ip).cloned().unwrap_or_default();
                std::iter::once((std::net::IpAddr::V4(guest_ip), policy.clone()))
                    .chain(guest_ip6.map(|ip6| (std::net::IpAddr::V6(ip6), policy.clone())))
                    .chain(
                        public
                            .into_iter()
                            .map(move |address| (address, policy.clone())),
                    )
            })
            .collect();

        // Pins are keyed by sandbox id, so they are pruned from the same
        // snapshot that defines who exists; a deleted sandbox's promises must
        // not outlive it into whatever reuses its address.
        self.resolutions.retain_live(
            &proxy_table
                .values()
                .map(|policy| policy.sandbox_id.clone())
                .collect(),
        );
        self.proxy_policies.replace(proxy_table);
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
        let retired = self.drop_owners.replace(&rules);
        #[cfg(target_os = "linux")]
        if self.config.drop_log == firewall::DropLog::Nflog && !retired.is_empty() {
            crate::droplog::retire(self, retired).await;
        }
        let denied = self.denied_addresses();
        // The proxy is told before the ruleset is applied, not after: it is the
        // path that does not go through nftables at all, so the moment to have
        // it enforcing a wider deny list is ahead of the render, never behind.
        // Both families: the proxy dials v6 now, so a control plane reachable
        // over it has to be refused there as well as in the ruleset.
        self.denied.replace(denied.iter().copied());
        if !is_ruleset_needed {
            return Ok(());
        }
        let added: Vec<(&firewall::SandboxRules, &Rules)> = added
            .iter()
            .filter(|_| !is_full)
            .filter_map(|ruled| {
                rules
                    .iter()
                    .find(|r| r.sandbox_id == ruled.id)
                    .map(|added| (added, &ruled.rules))
            })
            .collect();
        // Added on their own to the ruleset this node last applied in full,
        // which holds everyone else already, when nothing else changes with
        // them. A failure falls back to the full render, which a half-known
        // state is no reason to skip.
        let is_current = self.applied_denied.lock().unwrap().as_ref() == Some(&denied);
        let is_added = !added.is_empty()
            && is_current
            && match self.add_alone(&added).await {
                Some(Ok(())) => true,
                Some(Err(err)) => {
                    tracing::warn!(%err, "adding sandboxes' rules alone failed; rendering them all");
                    false
                }
                None => false,
            };
        if !is_added {
            *self.applied_denied.lock().unwrap() = None;
            let ruleset = if is_full {
                firewall::render_with(&rules, &denied, self.config.drop_log)
            } else {
                let counted: Vec<&firewall::SandboxRules> = added
                    .iter()
                    .filter(|(_, kind)| !matches!(kind, Rules::TakenOver(_)))
                    .map(|(added, _)| *added)
                    .collect();
                firewall::render_adding(&rules, &denied, &counted, self.config.drop_log)
            };
            self.nftables.apply(&ruleset).await.map_err(|err| {
                tracing::error!(%err, "failed to apply firewall ruleset");
                Status::internal(format!("applying the firewall ruleset: {err}"))
            })?;
            *self.applied_denied.lock().unwrap() = Some(denied);
        }
        self.cut_changed_peers(&rules).await;
        self.sync_public_routes(&rules, &publics).await;
        Ok(())
    }

    /// Publishes `guest_port` on a host port: `requested_host_port`, or the
    /// first free one in the publishable range.
    pub(super) async fn publish_port(
        &self,
        sandbox_id: &str,
        guest_port: u16,
        requested_host_port: u16,
        protocol: firewall::Protocol,
    ) -> Result<u16, Status> {
        let mut ports = self.ports.lock().await;
        let taken: std::collections::HashSet<u16> =
            ports.values().flatten().map(|p| p.host_port).collect();

        let host_port = if requested_host_port != 0 {
            // A caller who names their own host port is still confined to the
            // publishing range. Without this a tenant could ask for 22, or the
            // daemon's own gRPC port, and have the node DNAT it into their
            // guest, taking over a service they do not own.
            if !HOST_PORT_RANGE.contains(&requested_host_port) {
                return Err(Status::invalid_argument(format!(
                    "host port {requested_host_port} is outside the publishable range {}-{}",
                    HOST_PORT_RANGE.start,
                    HOST_PORT_RANGE.end - 1
                )));
            }
            if taken.contains(&requested_host_port) {
                return Err(Status::already_exists(format!(
                    "host port {requested_host_port} is already published"
                )));
            }
            requested_host_port
        } else {
            HOST_PORT_RANGE
                .clone()
                .find(|p| !taken.contains(p))
                .ok_or_else(|| Status::resource_exhausted("no free host ports"))?
        };

        ports
            .entry(sandbox_id.to_string())
            .or_default()
            .push(firewall::PortMap {
                host_port,
                guest_port,
                protocol,
            });
        Ok(host_port)
    }

    /// Withdraws a published port.
    pub(super) async fn unpublish_port(
        &self,
        sandbox_id: &str,
        host_port: u16,
    ) -> Result<(), Status> {
        let mut ports = self.ports.lock().await;
        let entry = ports
            .get_mut(sandbox_id)
            .ok_or_else(|| Status::not_found("sandbox has no published ports"))?;
        let before = entry.len();
        entry.retain(|p| p.host_port != host_port);
        if entry.len() == before {
            return Err(Status::not_found(format!(
                "host port {host_port} is not published for this sandbox"
            )));
        }
        Ok(())
    }

    /// Removes tap devices named as burrow names them that are not in
    /// `live`.
    ///
    /// A tap is programmed before its sandbox is recorded, so a crash in that
    /// window leaves one with no store row to reclaim it by. The host's own
    /// interface list is the only record left, so it is what recovery
    /// reconciles against.
    pub(super) async fn collect_orphan_taps(&self, live: &std::collections::HashSet<String>) {
        let Ok(output) = tokio::process::Command::new("ip")
            .args(["-o", "link", "show"])
            .output()
            .await
        else {
            return;
        };
        if !output.status.success() {
            return;
        }

        let mut removed = 0;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            // `1: lo: <LOOPBACK…`: the name is the second field, and may carry
            // an `@parent` suffix for stacked devices.
            let Some(name) = line
                .split_whitespace()
                .nth(1)
                .map(|field| field.trim_end_matches(':'))
                .map(|field| field.split('@').next().unwrap_or(field))
            else {
                continue;
            };
            // Only burrow's own taps, which are named `bt<index>`.
            if !name.starts_with("bt")
                || name.len() == 2
                || !name[2..].bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if live.contains(name) {
                continue;
            }
            tap::delete(name).await;
            removed += 1;
        }
        if removed > 0 {
            tracing::info!(removed, "removed tap devices belonging to no sandbox");
        }
    }

    /// Confines address allocation to this node's slice of the fleet's pool.
    ///
    /// Applied before recovery from what the node last recorded, so sandboxes
    /// reload into the same range they were created in, and again at every
    /// registration. Until then the node has no slice and creates nothing.
    ///
    /// Moving to another slice or pool once sandboxes exist would strand
    /// their addresses, and a pool holding one of the node's own addresses or
    /// the control plane's would route them into sandboxes, so both are
    /// refused and the node keeps what it had.
    /// `count` is how many sandboxes this node holds.
    pub(super) async fn set_address_slice(
        &self,
        pool: AddressPool,
        index: u32,
        count: usize,
    ) -> Result<(), String> {
        let held = self.ipam.lock().await.clone();
        if let Some(held) = &held
            && held.pool() == pool
            && held.node_index() == index
        {
            return Ok(());
        }
        if let Some(held) = &held
            && count > 0
        {
            return Err(format!(
                "this node holds {count} sandboxes addressed from slice {} of the pool {} {}; \
                 it cannot move to slice {index} of {} {} until they are deleted",
                held.node_index(),
                held.pool().cidr(),
                held.pool().cidr6(),
                pool.cidr(),
                pool.cidr6()
            ));
        }
        if let Some((address, prefix)) = burrow_net::ipam::host_networks()
            .into_iter()
            .find(|(address, prefix)| pool.overlaps(*address, *prefix))
        {
            return Err(format!(
                "the pool {} {} overlaps {address}/{prefix}, a network this node is on, which \
                 its sandboxes would take over",
                pool.cidr(),
                pool.cidr6()
            ));
        }
        if pool.addresses() > self.config.jail.uids.count {
            return Err(format!(
                "the pool {} has {} addresses, more than --jail-uid-count {} gives VMMs uids for",
                pool.cidr(),
                pool.addresses(),
                self.config.jail.uids.count
            ));
        }
        let mut depended = self.denied_addresses();
        depended.extend(self.config.depends_on.iter().copied());
        if let Some(address) = pool.overlap(depended) {
            return Err(format!(
                "the pool {} {} holds {address}, which this node reaches for its control plane, \
                 a peer, its object store, a registry or its resolver",
                pool.cidr(),
                pool.cidr6()
            ));
        }
        let assigned = Ipam::for_node(pool, index).map_err(|err| err.to_string())?;
        tracing::info!(index, subnet = %assigned.subnet(), %pool, "address pool assigned");
        self.usernets.set_pool(pool);
        *self.ipam.lock().await = Some(Arc::new(assigned));
        Ok(())
    }

    pub(super) async fn set_edge_addresses(&self, addresses: Vec<std::net::IpAddr>) {
        if let Some((pool, _)) = self.address_slice().await
            && let Some(address) = pool.overlap(addresses.iter().copied())
        {
            tracing::error!(
                %address,
                %pool,
                "a fleet address is inside the sandbox pool, so this node routes it to a sandbox"
            );
        }
        *self.edge_addresses.lock().unwrap() = addresses;
    }

    /// Records which remote addresses share a private network with sandboxes
    /// here, saying whether that changed anything.
    pub(super) async fn set_remote_members(
        &self,
        members: HashMap<String, Vec<burrow_proto::node::v1::NetworkMember>>,
    ) -> bool {
        let mut current = self.remote_members.lock().await;
        if *current == members {
            return false;
        }
        *current = members;
        true
    }
}

/// Redirects an open-mode sandbox's HTTPS to an inspected host's addresses,
/// as the resolver hands them out. See [`burrow_proxy::dns::Redirect`].
struct InspectionRedirect {
    /// The same lock every render holds, so an element added here is never
    /// added in the middle of a render that would flush it.
    firewall: Arc<tokio::sync::Mutex<()>>,
    policies: Arc<burrow_proxy::PolicyTable>,
}

impl burrow_proxy::dns::Redirect for InspectionRedirect {
    fn redirect<'a>(
        &'a self,
        source: std::net::IpAddr,
        addresses: &'a [std::net::IpAddr],
        lifetime: std::time::Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            // The ruleset names sandboxes by their v4 address; a query that
            // arrived over v6 is the same sandbox.
            let guest = match burrow_proxy::policy::unmap(source) {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => self
                    .policies
                    .get(source)
                    .and_then(|policy| self.policies.ipv4_of(&policy.sandbox_id)),
            };
            let Some(guest) = guest else {
                return;
            };
            let v4: Vec<std::net::Ipv4Addr> = addresses
                .iter()
                .filter_map(|address| match burrow_proxy::policy::unmap(*address) {
                    std::net::IpAddr::V4(v4) => Some(v4),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect();
            let commands = firewall::redirect_inspected(guest, &v4, lifetime.as_secs());
            if commands.is_empty() {
                return;
            }
            let _ordered = self.firewall.lock().await;
            // Failing here costs the brokering, never the secret: the
            // connection leaves the node directly, as open mode's always
            // does, with no credential set on it.
            if let Err(err) = firewall::apply(&commands).await {
                tracing::warn!(%guest, %err, "could not redirect an inspected host's addresses");
            }
        })
    }
}
