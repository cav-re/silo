//! The upgrade bridge from 0.4's addressing, deleted in 0.6.0.
//!
//! 0.4 gave each sandbox a /30 with its gateway inside it; 0.5 gives it one
//! address behind the link-local gateway every tap holds. A sandbox 0.4
//! leased is recovered once the orchestrator has given this node its slice,
//! with an address of that slice. A guest whose memory or disk still runs
//! 0.4's agent cannot route through a gateway outside its address, so it is
//! handshaken without an IPv4 gateway, upgraded, and the upgraded agent is
//! handshaken with it.
//!
//! 0.4 also wrote agent, kernel and inspection-root digests as bare hex:
//! its agents are told what to expect of an upgrade in that form, and the
//! records it wrote are read with `sha256:` added.
//!
//! 0.4 could run Firecracker and Cloud Hypervisor unjailed, with a sandbox's
//! files under `sandboxes/`; 0.5 jails every one. Such a sandbox's files are
//! moved into its jail and given to its uid as it is recovered.
//!
//! 0.4 shrank a disk in a helper VM booted from an image it kept in the data
//! directory and linked into the sandbox's; 0.5 runs e2fsprogs in a jail on
//! the host, and the image is removed.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tonic::Status;
use tonic::transport::Channel;

use burrow_proto::common::v1 as common;
use burrow_proto::guest::v1 as guestpb;
use burrow_proto::guest::v1::guest_client::GuestClient;
use burrow_store::SandboxRow;
use burrow_store::migrate_0_4::leased_block;
use burrow_vmm::{GuestAddr, Hypervisor, HypervisorExt as _};

use super::{SandboxManager, storage};
use crate::guestconn;

/// How often a 0.4 agent that was busy is offered the upgrade again.
const IDLE_POLL: std::time::Duration = std::time::Duration::from_secs(15);

/// In a re-addressed sandbox's working directory until it resumes: its
/// memory, if it has any, holds the address 0.4 gave it.
const READDRESSED: &str = "readdressed-0-4";

/// Splits off the rows 0.4 leased, which recovery leaves to
/// [`SandboxManager::readdress_0_4`]: they name blocks of a pool this node
/// may no longer be given. Also returns their ids, whose files are kept.
pub(super) fn set_aside(rows: Vec<SandboxRow>) -> (Vec<SandboxRow>, Vec<String>) {
    let (leased, rows): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|row| leased_block(row).is_some());
    (rows, leased.into_iter().map(|row| row.id).collect())
}

impl SandboxManager {
    /// Moves a sandbox's files into its jail when 0.4 ran its VMM unjailed
    /// and left them outside it, under `sandboxes/`. Without this the sandbox
    /// would be found with no snapshot and discarded.
    pub(super) async fn move_into_jail_0_4(
        &self,
        id: &str,
        hypervisor: Hypervisor,
        index: u32,
        workdir: &Path,
    ) {
        let Some(owner) = self.config.jail_owner(hypervisor, index) else {
            return;
        };
        if tokio::fs::try_exists(workdir).await.unwrap_or(true) {
            return;
        }
        let found = self.config.data_dir.join("sandboxes").join(id);
        if found == workdir || !tokio::fs::try_exists(&found).await.unwrap_or(false) {
            return;
        }
        let moved = async {
            if let Some(parent) = workdir.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::rename(&found, workdir).await?;
            storage::grant_to_jail(workdir, owner, &crate::boot::shared()).await
        };
        match moved.await {
            Ok(()) => {
                tracing::info!(sandbox = id, %hypervisor, "moved the sandbox's files into its jail")
            }
            Err(err) => {
                tracing::error!(sandbox = id, %err, "could not move the sandbox's files into its jail")
            }
        }
    }

    /// Gives every sandbox 0.4 leased an address of this node's slice, and
    /// recovers it. Called at registration, once the node has its slice and
    /// before it reports what it holds.
    pub async fn readdress_0_4(&self) {
        let rows = match self.store.list_sandboxes().await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(%err, "cannot read the sandboxes 0.4 leased");
                return;
            }
        };
        let mut is_readdressed = false;
        for row in rows {
            if leased_block(&row).is_some() {
                self.readdress(row).await;
                is_readdressed = true;
            }
        }
        if is_readdressed && let Err(err) = self.sync_firewall().await {
            tracing::error!(%err, "re-addressed sandboxes have no firewall rules");
        }
    }

    async fn readdress(&self, mut row: SandboxRow) {
        let Some(block) = leased_block(&row) else {
            return;
        };
        let ipam = match self.net.ipam().await {
            Ok(ipam) => ipam,
            Err(err) => {
                tracing::error!(sandbox = row.id, err = err.message(), "cannot re-address");
                return;
            }
        };
        // One that does not decode is held by recovery, which says why.
        let decoded = <common::Sandbox as prost::Message>::decode(&row.record[..]).ok();
        let is_decoded = decoded.is_some();
        let mut stored = decoded.unwrap_or_default();
        let kept = stored
            .guest_ip
            .parse()
            .ok()
            .and_then(|ip| index_in(ipam.pool(), ip));
        let lease = match kept.filter(|index| ipam.reserve(&row.id, *index).is_ok()) {
            Some(_) => ipam.get(&row.id),
            None => ipam.allocate(&row.id).ok(),
        };
        let Some(lease) = lease else {
            tracing::error!(
                sandbox = row.id,
                "this node's slice has no address left for it"
            );
            return;
        };
        if let Some(hypervisor) = Hypervisor::from_record(&stored.hypervisor) {
            self.reown(&row.id, hypervisor, block, lease.index).await;
            // A sandbox 0.4 ran unjailed still has its files under
            // `sandboxes/`, which recovery moves into its jail with the mark.
            let mut workdir = self.config.sandbox_dir(&row.id, hypervisor);
            let unjailed = self.config.data_dir.join("sandboxes").join(&row.id);
            if !tokio::fs::try_exists(&workdir).await.unwrap_or(true)
                && tokio::fs::try_exists(&unjailed).await.unwrap_or(false)
            {
                workdir = unjailed;
            }
            if let Err(err) = tokio::fs::write(workdir.join(READDRESSED), b"").await {
                tracing::warn!(sandbox = row.id, %err, "could not mark the sandbox re-addressed");
            }
        }
        tracing::info!(
            sandbox = row.id,
            from = stored.guest_ip,
            to = %lease.guest_ip,
            "gave a sandbox 0.4 leased an address of this node's slice"
        );
        row.lease_index = lease.index;
        row.tap = burrow_net::tap::tap_name(&lease);
        if is_decoded {
            stored.guest_ip = lease.guest_ip.to_string();
            row.record = prost::Message::encode_to_vec(&stored);
        }
        if let Err(err) = self.store.put_sandbox(&row).await {
            tracing::error!(sandbox = row.id, %err, "could not record the sandbox's new address");
        }
        self.recover_one(row).await;
    }

    /// Tells a re-addressed sandbox's guest its new address on its first
    /// resume, which otherwise keeps the one its memory holds.
    pub(super) fn readdress_resume(
        &self,
        sandbox: &super::RunningSandbox,
        record: &common::Sandbox,
        request: &mut guestpb::HandshakeRequest,
    ) {
        if !sandbox.workdir.join(READDRESSED).exists() {
            return;
        }
        request.network = self.net.guest_network(
            &sandbox.lease,
            &record.public_ips,
            sandbox.hypervisor.capabilities().is_tap_networked,
            true,
        );
    }

    /// Clears the mark once a re-addressed sandbox's guest has its address.
    pub(super) async fn readdress_resumed(&self, sandbox: &super::RunningSandbox) {
        let _ = tokio::fs::remove_file(sandbox.workdir.join(READDRESSED)).await;
    }

    /// Gives a jailed VM's files to the uid its new lease runs it as.
    async fn reown(&self, id: &str, hypervisor: Hypervisor, block: u32, index: u32) {
        let Some(owner) = self.config.jail_owner(hypervisor, index) else {
            return;
        };
        let workdir = self.config.sandbox_dir(id, hypervisor);
        if self.config.jail_owner(hypervisor, block) == Some(owner)
            || !tokio::fs::try_exists(&workdir).await.unwrap_or(false)
        {
            return;
        }
        if let Err(err) = storage::grant_to_jail(&workdir, owner, &crate::boot::shared()).await {
            tracing::error!(sandbox = id, %err, "could not give its files to its new uid");
        }
    }
}

/// The index of `address` in `pool`, when it is one of the pool's.
fn index_in(pool: burrow_net::ipam::AddressPool, address: std::net::Ipv4Addr) -> Option<u32> {
    let (network, _) = pool.network();
    pool.contains(address.into())
        .then(|| u32::from(address) - u32::from(network))
}

/// Whether a handshake failed as a 0.4 agent fails one naming the shared
/// gateway: it adds a default route only through a gateway inside its own
/// address's network.
fn is_refused_gateway(request: &guestpb::HandshakeRequest, err: &Status) -> bool {
    let is_shared = request
        .network
        .as_ref()
        .is_some_and(|network| network.gateway == burrow_net::ipam::GATEWAY.to_string());
    let message = err.message();
    is_shared
        && err.code() == tonic::Code::Internal
        && (message.starts_with("applying the network:")
            || message.starts_with("applying network:"))
}

/// `request` as a 0.4 agent can apply it: no IPv4 gateway or pool route, and
/// the address set again, since the one its memory holds may be 0.4's.
fn without_gateway(request: &guestpb::HandshakeRequest) -> guestpb::HandshakeRequest {
    let mut request = request.clone();
    if let Some(network) = request.network.as_mut() {
        network.gateway.clear();
        network.pool.clear();
        network.is_address_kept = false;
    }
    request
}

/// The digest an agent reporting `running` is told to expect of an upgrade
/// to `shipped`: an agent from 0.4 reports and checks bare hex, and refuses
/// an upgrade it is told to expect `sha256:<hex>` of.
pub(crate) fn upgrade_digest(running: &str, shipped: &str) -> String {
    let prefix = burrow_common::build::DIGEST_PREFIX;
    match running.is_empty() || running.starts_with(prefix) {
        true => shipped.to_string(),
        false => burrow_common::build::key_form(shipped).to_string(),
    }
}

/// 0.4 recorded a sandbox's kernel and inspection-root digests as bare hex;
/// 0.5 records `sha256:<hex>`, which placement and restores compare.
pub(crate) fn prefix_digests(sandbox: &mut common::Sandbox) {
    if let Some(kernel) = sandbox.kernel.as_mut() {
        kernel.digest = burrow_common::build::prefixed(&kernel.digest);
    }
    sandbox.inspection_root_digest =
        burrow_common::build::prefixed(&sandbox.inspection_root_digest);
}

/// Answers a handshake `err` failed. A 0.4 agent refusing the shared gateway
/// is handshaken again without it, so that it can be upgraded; the caller
/// handshakes the upgraded agent with `request`. Any other failure, or a
/// guest already running `shipped`, the agent this node upgrades to, is
/// returned as it was.
pub(crate) async fn handshake(
    agent: &mut GuestClient<Channel>,
    request: &guestpb::HandshakeRequest,
    err: Status,
    shipped: Option<&str>,
) -> Result<guestpb::HandshakeResponse, Status> {
    if !is_refused_gateway(request, &err) {
        return Err(err);
    }
    if let Some(shipped) = shipped {
        let running = agent
            .health(guestpb::GuestHealthRequest {})
            .await?
            .into_inner()
            .agent_digest;
        if running == shipped {
            return Err(err);
        }
    }
    match shipped {
        Some(_) => tracing::warn!(
            "the guest runs an agent from 0.4; handshaking it without an IPv4 gateway and \
             upgrading it"
        ),
        None => tracing::warn!(
            "the guest runs an agent from 0.4 and this node ships none for it to upgrade to; it \
             has no IPv4 gateway until it runs a newer agent"
        ),
    }
    Ok(agent
        .handshake(guestconn::stamped(&without_gateway(request)))
        .await?
        .into_inner())
}

/// Offers a 0.4 agent that was busy the upgrade every [`IDLE_POLL`] until it
/// takes it or its VM is gone, then handshakes the upgraded agent with
/// `request`, which gives the guest its IPv4 gateway.
pub(crate) fn upgrade_when_idle(
    guest: GuestAddr,
    request: guestpb::HandshakeRequest,
    upgrade: guestconn::GuestUpgrade,
    timeout: std::time::Duration,
) {
    static WAITING: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
    let key = guest.socket_path().to_path_buf();
    if !WAITING
        .lock()
        .unwrap()
        .get_or_insert_default()
        .insert(key.clone())
    {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(IDLE_POLL).await;
            if guestconn::is_vmm_gone(&guest).await {
                break;
            }
            match upgrade_idle(&guest, &request, &upgrade, timeout).await {
                Ok(true) => {
                    tracing::info!(
                        guest = %key.display(),
                        "upgraded an agent from 0.4 once it was idle; the guest has its gateway"
                    );
                    break;
                }
                Ok(false) => {}
                Err(err) => tracing::warn!(err = err.message(), "upgrading an agent from 0.4"),
            }
        }
        if let Some(waiting) = WAITING.lock().unwrap().as_mut() {
            waiting.remove(&key);
        }
    });
}

/// One offer of the upgrade: false while the agent is busy.
async fn upgrade_idle(
    guest: &GuestAddr,
    request: &guestpb::HandshakeRequest,
    upgrade: &guestconn::GuestUpgrade,
    timeout: std::time::Duration,
) -> Result<bool, Status> {
    let unreachable = |err: anyhow::Error| Status::unavailable(err.to_string());
    let mut agent = guestconn::connect(guest.clone(), timeout)
        .await
        .map_err(unreachable)?;
    let bytes = tokio::fs::read(&upgrade.path)
        .await
        .map_err(|err| Status::internal(format!("reading {}: {err}", upgrade.path.display())))?;
    let digest = guestconn::agent_digest(&bytes);
    let running = agent
        .health(guestpb::GuestHealthRequest {})
        .await?
        .into_inner()
        .agent_digest;
    if running != digest {
        let chunks = bytes
            .chunks(256 * 1024)
            .map(|chunk| guestpb::UpgradeChunk {
                data: chunk.to_vec(),
                digest: upgrade_digest(&running, &digest),
            })
            .collect::<Vec<_>>();
        match agent.upgrade(tokio_stream::iter(chunks)).await {
            Err(err) if err.code() == tonic::Code::FailedPrecondition => return Ok(false),
            Err(err) if !matches!(err.code(), tonic::Code::Unknown | tonic::Code::Unavailable) => {
                return Err(err);
            }
            _ => {}
        }
    }
    drop(agent);
    let deadline = std::time::Instant::now() + guestconn::UPGRADE_TIMEOUT;
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let Ok((mut agent, _)) = guestconn::connect_when_ready(guest.clone(), timeout).await else {
            continue;
        };
        let Ok(health) = agent.health(guestpb::GuestHealthRequest {}).await else {
            continue;
        };
        if health.into_inner().agent_digest != digest {
            continue;
        }
        let request = guestpb::HandshakeRequest {
            agent_digest: digest,
            ..request.clone()
        };
        agent.handshake(guestconn::stamped(&request)).await?;
        return Ok(true);
    }
    Err(Status::deadline_exceeded(
        "the upgraded agent did not answer",
    ))
}

/// Removes the image 0.4 booted its disk resize helper from, and the links
/// to it a shrink cut short left in sandboxes' directories.
pub(super) async fn remove_resize_helper(data_dir: &Path, workdirs: &[PathBuf]) {
    const HELPER_IMAGE: &str = "resize.ext4";
    let _ = tokio::fs::remove_file(data_dir.join(HELPER_IMAGE)).await;
    let _ = tokio::fs::remove_dir_all(data_dir.join("resize-helper")).await;
    for workdir in workdirs {
        let _ = tokio::fs::remove_file(workdir.join(HELPER_IMAGE)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> guestpb::HandshakeRequest {
        guestpb::HandshakeRequest {
            is_restored: true,
            network: Some(guestpb::NetworkConfig {
                ip: "10.64.0.9".into(),
                prefix_len: 32,
                gateway: "169.254.0.1".into(),
                dns: "169.254.0.1".into(),
                ip6: "fd99:b070:0:9::2".into(),
                prefix_len6: 64,
                gateway6: "fd99:b070:0:9::1".into(),
                is_address_kept: true,
                pool: "10.64.0.0/10".into(),
                pool6: "fd99:b070::/42".into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn an_agent_from_0_4_is_told_to_expect_bare_hex() {
        let shipped = format!("sha256:{}", "a".repeat(64));
        assert_eq!(upgrade_digest(&"b".repeat(64), &shipped), "a".repeat(64));
        assert_eq!(
            upgrade_digest(&format!("sha256:{}", "b".repeat(64)), &shipped),
            shipped
        );
        assert_eq!(upgrade_digest("", &shipped), shipped);
    }

    #[test]
    fn digests_0_4_recorded_read_with_their_prefix() {
        let mut sandbox = common::Sandbox {
            kernel: Some(common::Kernel {
                digest: "c".repeat(64),
                ..Default::default()
            }),
            inspection_root_digest: "d".repeat(64),
            ..Default::default()
        };
        prefix_digests(&mut sandbox);
        let once = sandbox.clone();
        prefix_digests(&mut sandbox);
        assert_eq!(sandbox, once);
        assert_eq!(
            sandbox.kernel.unwrap().digest,
            format!("sha256:{}", "c".repeat(64))
        );
        assert_eq!(
            sandbox.inspection_root_digest,
            format!("sha256:{}", "d".repeat(64))
        );
        let mut uninspected = common::Sandbox::default();
        prefix_digests(&mut uninspected);
        assert!(uninspected.inspection_root_digest.is_empty());
    }

    /// Only a refused network, on a handshake naming the shared gateway, is
    /// taken for a 0.4 agent.
    #[test]
    fn a_0_4_agent_is_known_by_the_network_it_refuses() {
        let linux = Status::internal(
            "applying the network: set the default route via 169.254.0.1: Network is unreachable",
        );
        let windows = Status::internal("applying network: netsh exited 1");
        assert!(is_refused_gateway(&request(), &linux));
        assert!(is_refused_gateway(&request(), &windows));
        assert!(!is_refused_gateway(
            &request(),
            &Status::internal("mounting volumes: busy")
        ));
        assert!(!is_refused_gateway(
            &request(),
            &Status::unavailable("applying the network: gone")
        ));
        let mut own = request();
        own.network.as_mut().unwrap().gateway = "10.99.0.1".into();
        assert!(!is_refused_gateway(&own, &linux));
        assert!(!is_refused_gateway(
            &guestpb::HandshakeRequest::default(),
            &linux
        ));
    }

    /// A 0.4 agent is given its address again with no gateway to route
    /// through, and keeps its IPv6 link.
    #[test]
    fn a_0_4_agent_is_handshaken_without_an_ipv4_gateway() {
        let bridged = without_gateway(&request());
        let network = bridged.network.unwrap();
        assert!(network.gateway.is_empty() && network.pool.is_empty());
        assert!(!network.is_address_kept);
        assert_eq!(network.ip, "10.64.0.9");
        assert_eq!(network.gateway6, "fd99:b070:0:9::1");
        assert_eq!(network.dns, "169.254.0.1");
        assert!(bridged.is_restored);
    }

    #[test]
    fn rows_0_4_leased_are_set_aside() {
        let row = |id: &str, lease_index| SandboxRow {
            id: id.into(),
            template: "t".into(),
            record: Vec::new(),
            state: 1,
            lease_index,
            tap: String::new(),
            ports: Vec::new(),
            share: None,
            suspended_at: 0,
            generation: 0,
        };
        let (rows, leased) = set_aside(vec![row("sbx_new", 5), row("sbx_old", (1 << 31) + 3)]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "sbx_new");
        assert_eq!(leased, ["sbx_old"]);
    }

    /// A suspended sandbox 0.4 leased is kept out of recovery with its files,
    /// then given an address of the node's slice, its row, tap and record
    /// following it, and its jailed files given to its new uid.
    #[tokio::test]
    async fn a_sandbox_0_4_leased_is_readdressed_once_the_node_has_its_slice() {
        use super::super::tests::{recovering, row};
        let id = "ghost-from-0-4";
        let (mut manager, data_dir) = recovering("from-0-4").await;
        std::fs::create_dir_all(&data_dir).unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&data_dir).unwrap());
        manager.config_mut().jail = super::super::JailConfig {
            jailer: data_dir.join("jailer"),
            layout: burrow_vmm::JailLayout {
                chroot_base: data_dir.join("jail"),
            },
            uids: burrow_vmm::UidRange {
                base: uid.saturating_sub(1),
                count: burrow_net::ipam::MAX_ADDRESSES,
            },
        };
        let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
        std::fs::create_dir_all(&workdir).unwrap();
        let layout = Hypervisor::Firecracker.layout();
        for file in [layout.state, crate::rootdisk::ROOT_DISK] {
            std::fs::write(workdir.join(file), b"kept").unwrap();
        }
        let mut leased = row(id, common::SandboxState::Suspended, (1 << 31) + 3);
        leased.tap = "bt3".into();
        let record = common::Sandbox {
            id: id.into(),
            hypervisor: Hypervisor::Firecracker.as_str().into(),
            guest_ip: "10.99.0.6".into(),
            ..Default::default()
        };
        leased.record = prost::Message::encode_to_vec(&record);
        manager.store.put_sandbox(&leased).await.unwrap();

        manager.recover().await;
        assert!(manager.list().await.is_empty());
        assert!(workdir.join(layout.state).exists());

        manager.readdress_0_4().await;
        let rows = manager.store.list_sandboxes().await.unwrap();
        assert_eq!(leased_block(&rows[0]), None);
        assert_eq!((rows[0].lease_index, rows[0].tap.as_str()), (1, "bt1"));
        let stored: common::Sandbox = prost::Message::decode(&rows[0].record[..]).unwrap();
        assert_eq!(stored.guest_ip, "10.64.0.1");
        assert_eq!(manager.list().await.len(), 1);
        assert!(workdir.join(READDRESSED).exists());
        // Only Linux gives a jailed VM's files to its uid.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode =
                |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode(&workdir) & 0o777, 0o700);
            assert_eq!(mode(&workdir.join(layout.state)) & 0o777, 0o600);
        }

        manager.readdress_0_4().await;
        assert_eq!(
            manager.store.list_sandboxes().await.unwrap()[0].lease_index,
            1
        );
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    /// A sandbox whose VMM 0.4 ran unjailed is marked re-addressed in the
    /// files it left under `sandboxes/`, and keeps the mark in its jail, so
    /// that its resumed guest is told its new address.
    #[tokio::test]
    async fn a_sandbox_0_4_ran_unjailed_keeps_its_readdressed_mark_in_its_jail() {
        use super::super::tests::{recovering, row};
        let id = "ghost-unjailed-0-4";
        let (mut manager, data_dir) = recovering("unjailed-0-4").await;
        std::fs::create_dir_all(&data_dir).unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&data_dir).unwrap());
        manager.config_mut().jail = super::super::JailConfig {
            jailer: data_dir.join("jailer"),
            layout: burrow_vmm::JailLayout {
                chroot_base: data_dir.join("jail"),
            },
            uids: burrow_vmm::UidRange {
                base: uid.saturating_sub(1),
                count: burrow_net::ipam::MAX_ADDRESSES,
            },
        };
        let unjailed = data_dir.join("sandboxes").join(id);
        std::fs::create_dir_all(&unjailed).unwrap();
        let layout = Hypervisor::Firecracker.layout();
        for file in [layout.state, crate::rootdisk::ROOT_DISK] {
            std::fs::write(unjailed.join(file), b"kept").unwrap();
        }
        let mut leased = row(id, common::SandboxState::Suspended, (1 << 31) + 3);
        leased.tap = "bt3".into();
        let record = common::Sandbox {
            id: id.into(),
            hypervisor: Hypervisor::Firecracker.as_str().into(),
            guest_ip: "10.99.0.6".into(),
            ..Default::default()
        };
        leased.record = prost::Message::encode_to_vec(&record);
        manager.store.put_sandbox(&leased).await.unwrap();

        manager.recover().await;
        manager.readdress_0_4().await;
        let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
        assert!(workdir.join(layout.state).exists());
        assert!(workdir.join(READDRESSED).exists());
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    /// A fleet that keeps the pool 0.4 recorded keeps each sandbox's address
    /// where this node's slice holds it.
    #[tokio::test]
    async fn a_sandbox_keeps_its_address_in_the_pool_0_4_recorded() {
        use super::super::tests::{recovering, row};
        let (manager, data_dir) = recovering("kept-0-4").await;
        *manager.net.ipam.lock().await = None;
        let pool =
            burrow_net::ipam::AddressPool::new("10.99.0.0/16", "fd99:b070::/48", 1024).unwrap();
        manager.set_address_slice(pool, 0).await.unwrap();
        let mut leased = row("ghost-kept", common::SandboxState::Stopped, (1 << 31) + 1);
        let record = common::Sandbox {
            id: "ghost-kept".into(),
            guest_ip: "10.99.0.6".into(),
            ..Default::default()
        };
        leased.record = prost::Message::encode_to_vec(&record);
        manager.store.put_sandbox(&leased).await.unwrap();

        manager.readdress_0_4().await;
        let rows = manager.store.list_sandboxes().await.unwrap();
        assert_eq!((rows[0].lease_index, rows[0].tap.as_str()), (6, "bt6"));
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    #[test]
    fn an_address_of_the_pool_keeps_its_index() {
        let pool =
            burrow_net::ipam::AddressPool::new("10.99.0.0/16", "fd99:b070::/48", 1024).unwrap();
        assert_eq!(index_in(pool, "10.99.1.6".parse().unwrap()), Some(262));
        assert_eq!(index_in(pool, "10.64.0.6".parse().unwrap()), None);
    }
}
