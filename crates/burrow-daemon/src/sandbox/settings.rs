//! Changing a sandbox after it is created: its ports, shares, public
//! addresses, policies, display, access, lifetime, limits and machine shape.

use std::collections::HashMap;
use std::sync::Arc;

use tonic::Status;

use burrow_common::cpu::cpus_text;
use burrow_common::hypervisor::{MemoryHotplug, VcpuResize};
use burrow_net::firewall;
use burrow_proto::common::v1 as common;
use burrow_vmm::{HypervisorExt, Vm};

use burrow_proto::api::v1::{LimitsOutcome, ResourceChange, ResourceOutcome};

use super::{
    Lifetimes, LimitsUpdate, MAC_MEMORY_STAYS, ResourcesUpdated, RunningSandbox, SandboxManager,
    WINDOWS_KEEPS, apply_access_policy, can_plug_memory, can_resize_vcpus, cgroup_limits,
    container_agent, cpu_online_millis, memory_step_mib, no_virtio_mem, node_cpus, outcome,
    refused,
};

const EVENT_IP_ATTACHED: common::EventKind = common::EventKind::IpAttached;

const EVENT_IP_DETACHED: common::EventKind = common::EventKind::IpDetached;

/// Logged when a running sandbox's vCPUs or memory change, so its usage is
/// billed at the new shape from then on.
const EVENT_RESIZED: common::EventKind = common::EventKind::Resized;

/// How long a Windows guest's `slmgr` gets to activate: a KMS host that
/// does not answer holds it for most of a minute per attempt.
const ACTIVATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// The most of an activation status a sandbox's record keeps.
const ACTIVATION_STATUS_MAX: usize = 512;

/// What a guest agent able to take public addresses names among its features.
const PUBLIC_ADDRESSES: &str = "public-addresses";

/// What a guest agent able to bring vCPUs online names among its features.
const FEATURE_SET_CPUS: &str = "set-cpus";

impl SandboxManager {
    /// Writes a sandbox's current shape to the store.
    /// Persists `sandbox` while this node still holds that very copy of it,
    /// returning whether it did. Under the lock a delete takes it out with,
    /// so its row is never written back after the delete removed it.
    async fn persist_held(&self, sandbox: &Arc<RunningSandbox>) -> bool {
        let sandboxes = self.sandboxes.lock().await;
        if !sandboxes
            .get(sandbox.id())
            .is_some_and(|held| Arc::ptr_eq(held, sandbox))
        {
            return false;
        }
        self.persist(sandbox).await;
        true
    }

    /// Publishes a guest port on the node's address.
    pub async fn expose_port(
        &self,
        sandbox_id: &str,
        guest_port: u16,
        requested_host_port: u16,
        protocol: firewall::Protocol,
    ) -> Result<firewall::PortMap, Status> {
        if guest_port == 0 {
            return Err(Status::invalid_argument("guest_port is required"));
        }
        // Confirms the sandbox exists before any allocation happens.
        self.get(sandbox_id).await?;

        let host_port = self
            .net
            .publish_port(sandbox_id, guest_port, requested_host_port, protocol)
            .await?;

        self.sync_firewall().await?;
        tracing::info!(
            sandbox = sandbox_id,
            host_port,
            guest_port,
            protocol = protocol.keyword(),
            "port published"
        );
        Ok(firewall::PortMap {
            host_port,
            guest_port,
            protocol,
        })
    }

    pub async fn close_port(&self, sandbox_id: &str, host_port: u16) -> Result<(), Status> {
        self.net.unpublish_port(sandbox_id, host_port).await?;
        self.sync_firewall().await?;
        Ok(())
    }

    /// Shares a sandbox through a tailcat address, or reshapes an existing
    /// share. The keys, and so the address, are kept unless `rotate` asks for
    /// new ones.
    pub async fn share(
        &self,
        sandbox_id: &str,
        shape: crate::share::ShareShape,
        rotate: bool,
    ) -> Result<crate::share::ShareInfo, Status> {
        for key in &shape.allowed_clients {
            key.parse::<tailcat_rs::NodePublic>()
                .map_err(|_| Status::invalid_argument(format!("invalid client key {key:?}")))?;
        }
        let sandbox = self.get(sandbox_id).await?;
        let spec = match self.shares.spec(sandbox_id).await {
            Some(existing) if !rotate => shape.onto(existing),
            _ => crate::share::Shares::new_spec(shape),
        };
        let info = self.shares.start(self, sandbox_id, spec).await?;
        self.persist(&sandbox).await;
        Ok(info)
    }

    pub async fn get_share(&self, sandbox_id: &str) -> Result<crate::share::ShareInfo, Status> {
        self.get(sandbox_id).await?;
        self.shares
            .get(sandbox_id)
            .await
            .ok_or_else(|| Status::not_found("sandbox is not shared"))
    }

    pub async fn unshare(&self, sandbox_id: &str) -> Result<(), Status> {
        let sandbox = self.get(sandbox_id).await?;
        if !self.shares.stop(sandbox_id).await {
            return Err(Status::not_found("sandbox is not shared"));
        }
        self.persist(&sandbox).await;
        tracing::info!(sandbox = sandbox_id, "share revoked");
        Ok(())
    }

    /// Routes `ip` to a sandbox here and has its guest take it up.
    ///
    /// Refused for a sandbox without a tap, which has no route for a public
    /// address to arrive on, and for an address another sandbox here holds.
    /// Undone whole when any step fails, so the record never names an address
    /// that does not reach the guest.
    pub async fn attach_public_ip(
        &self,
        sandbox_id: &str,
        ip: common::PublicIp,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(sandbox_id).await?;
        if !sandbox.hypervisor.capabilities().is_tap_networked {
            return Err(Status::failed_precondition(
                "this sandbox has no tap: a macOS node's userspace network cannot receive a \
                 routed public address",
            ));
        }
        let address: std::net::IpAddr = ip
            .address
            .parse()
            .map_err(|_| Status::invalid_argument(format!("{:?} is not an address", ip.address)))?;
        for other in self.sandboxes.lock().await.values() {
            if other.id() != sandbox_id
                && other
                    .base_record
                    .lock()
                    .unwrap()
                    .public_ips
                    .iter()
                    .any(|held| held.address == ip.address)
            {
                return Err(Status::already_exists(format!(
                    "{address} is attached to sandbox {} here",
                    other.id()
                )));
            }
        }
        let previous = {
            let mut record = sandbox.base_record.lock().unwrap();
            let previous = record.public_ips.clone();
            record.public_ips.retain(|held| held.address != ip.address);
            record.public_ips.push(ip);
            previous
        };
        let applied = async {
            self.sync_firewall().await?;
            if !self.net.host_routes.is_applied(address).await {
                return Err(Status::internal(format!(
                    "{address} could not be routed to the sandbox; see the node's log"
                )));
            }
            if sandbox.is_running() {
                self.push_public_addresses(&sandbox).await?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = applied {
            sandbox.base_record.lock().unwrap().public_ips = previous;
            let _ = self.sync_firewall().await;
            return Err(err);
        }
        self.persist(&sandbox).await;
        self.emit(&sandbox, EVENT_IP_ATTACHED, &address.to_string())
            .await;
        Ok(sandbox.record())
    }

    pub async fn detach_public_ip(
        &self,
        sandbox_id: &str,
        address: &str,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(sandbox_id).await?;
        let is_held = {
            let mut record = sandbox.base_record.lock().unwrap();
            let before = record.public_ips.len();
            record.public_ips.retain(|held| held.address != address);
            record.public_ips.len() != before
        };
        if !is_held {
            return Ok(sandbox.record());
        }
        self.persist(&sandbox).await;
        self.sync_firewall().await?;
        if sandbox.is_running()
            && let Err(err) = self.push_public_addresses(&sandbox).await
        {
            tracing::warn!(
                sandbox = sandbox_id,
                err = err.message(),
                "guest kept a detached address"
            );
        }
        if let Ok(parsed) = address.parse::<std::net::IpAddr>() {
            firewall::flush_conntrack_address(parsed).await;
        }
        self.emit(&sandbox, EVENT_IP_DETACHED, address).await;
        Ok(sandbox.record())
    }

    /// Tells a running guest the public addresses its record holds.
    async fn push_public_addresses(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        let network = self
            .net
            .guest_network(
                &sandbox.lease,
                &sandbox.record().public_ips,
                sandbox.hypervisor.capabilities().is_tap_networked,
                true,
            )
            .expect("always given");
        if !sandbox.agent_has(PUBLIC_ADDRESSES).await? {
            return Err(Status::failed_precondition(
                "this sandbox's guest agent cannot take a public address; recreate it on a \
                 current template",
            ));
        }
        sandbox.agent().await?.set_public_addresses(network).await?;
        Ok(())
    }

    /// Replaces a sandbox's network policy and re-renders the boundary.
    ///
    /// Nothing in the guest is told: the policy is enforced entirely on the
    /// host, by the ruleset and the proxy that [`Self::sync_firewall`]
    /// re-renders here. The one thing that cannot be turned on this way is
    /// `is_tls_inspected`, because the guest trusts burrow's CA only through the
    /// handshake that installed it; enabling inspection later would break every
    /// TLS connection the sandbox makes rather than inspecting it.
    ///
    /// A failed render restores the previous policy: the ruleset is applied
    /// transactionally, so leaving the record ahead of it would have the
    /// daemon report a policy the node is not enforcing.
    pub async fn update_network_policy(
        &self,
        sandbox_id: &str,
        network: common::NetworkPolicy,
    ) -> Result<common::Sandbox, Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;

        let previous = {
            let mut record = sandbox.base_record.lock().unwrap();
            let policy = record.policy.get_or_insert_with(Default::default);
            let previous = policy.network.take();
            if network.is_tls_inspected && !previous.as_ref().is_some_and(|n| n.is_tls_inspected) {
                policy.network = previous;
                return Err(Status::invalid_argument(
                    "inspect_tls can only be enabled at creation: the guest is given the \
                     inspection CA at handshake",
                ));
            }
            let mut network = network;
            if let Err(err) = crate::nodeapi::restore_redacted(&mut network, previous.as_ref()) {
                policy.network = previous;
                return Err(err);
            }
            policy.network = Some(network);
            previous
        };

        self.persist(&sandbox).await;
        if let Err(err) = self.sync_firewall().await {
            sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default)
                .network = previous;
            self.persist(&sandbox).await;
            // Best effort: the failed apply changed nothing, so the ruleset
            // already matches the restored record.
            let _ = self.sync_firewall().await;
            return Err(err);
        }
        // The new rules govern new packets; connections opened under the old
        // policy would otherwise ride their conntrack entries past it.
        firewall::flush_conntrack_except_peers(sandbox.lease.guest_ip, sandbox.lease.guest_ip6())
            .await;
        tracing::info!(sandbox = sandbox_id, "network policy updated");
        Ok(sandbox.record())
    }

    /// Replaces a sandbox's private network memberships and re-renders, which
    /// cuts the flows the new memberships deny. A failed render restores the
    /// previous memberships.
    pub async fn update_networks(
        &self,
        sandbox_id: &str,
        networks: Vec<common::NetworkMembership>,
    ) -> Result<common::Sandbox, Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let previous = std::mem::replace(
            &mut sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default)
                .networks,
            networks,
        );
        self.persist(&sandbox).await;
        if let Err(err) = self.sync_firewall().await {
            sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default)
                .networks = previous;
            self.persist(&sandbox).await;
            let _ = self.sync_firewall().await;
            return Err(err);
        }
        tracing::info!(sandbox = sandbox_id, "private network memberships updated");
        Ok(sandbox.record())
    }

    /// Replaces a sandbox's tags.
    ///
    /// Nothing but the record changes: tags are labels the control plane reads
    /// back, not policy, so there is no ruleset to re-render and no reason to
    /// disturb the guest.
    pub async fn update_tags(
        &self,
        sandbox_id: &str,
        tags: HashMap<String, String>,
    ) -> Result<common::Sandbox, Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        sandbox.base_record.lock().unwrap().tags = tags;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Offers a sandbox's display `display` in place of its template's
    /// resolution, and keeps it for the sandbox's next boot.
    pub async fn set_display(
        &self,
        id: &str,
        display: &common::Display,
    ) -> Result<common::Sandbox, Status> {
        let wanted = crate::oci::Display::from_proto(display)?;
        let socket = self.display_socket(id).await?;
        crate::display::resize(&socket, wanted.width, wanted.height)
            .await
            .map_err(|err| Status::unavailable(format!("{id}'s display: {err}")))?;
        self.keep_display(id, wanted).await
    }

    /// Keeps `display` for a sandbox's next boot, once its display has been
    /// offered it.
    pub async fn keep_display(
        &self,
        id: &str,
        display: crate::oci::Display,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().display = Some(display.to_proto());
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Has a macOS sandbox's display scroll the way its guest's setting
    /// turns the wheel, before a viewer's input reaches it.
    pub async fn sync_scroll(&self, id: &str) {
        if let Ok(sandbox) = self.get(id).await {
            sandbox.sync_scroll().await;
        }
    }

    /// Where a sandbox's scrolls go when its guest's agent scrolls the
    /// desktop itself.
    pub async fn scroller(
        &self,
        id: &str,
    ) -> Option<tokio::sync::mpsc::Sender<burrow_proto::guest::v1::ScrollEvent>> {
        self.get(id).await.ok()?.scroller().await
    }

    /// Whether a sandbox's guest draws two pixels per point, as macOS does on
    /// the Retina display a Mac node gives it.
    pub async fn is_hidpi(&self, id: &str) -> bool {
        self.get(id)
            .await
            .is_ok_and(|sandbox| sandbox.guest_os().os() == burrow_vmm::GuestOs::MacOs)
    }

    /// Where a sandbox's display is served, for a sandbox whose template
    /// gives it one.
    pub async fn display_socket(&self, id: &str) -> Result<std::path::PathBuf, Status> {
        let sandbox = self.get(id).await?;
        if sandbox.base_record.lock().unwrap().display.is_none() {
            return Err(Status::failed_precondition(format!(
                "{id}'s template has no display"
            )));
        }
        if !sandbox.is_running() {
            return Err(Status::unavailable(format!(
                "{id} is not running, so neither is its display"
            )));
        }
        Ok(sandbox.workdir.join(burrow_vmm::DISPLAY_UDS))
    }

    /// Records how a Windows sandbox activates.
    pub async fn set_activation(
        &self,
        id: &str,
        activation: common::WindowsActivation,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().activation = Some(activation);
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Records the labels every placement of a sandbox holds to.
    pub async fn set_node_labels(
        &self,
        id: &str,
        node_labels: HashMap<String, String>,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().node_labels = node_labels;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Refuses a sandbox or build without a lessee on a node that requires
    /// a lease.
    pub fn require_lessee(&self, lessee: &str) -> Result<(), Status> {
        if self.config.is_lease_required && lessee.is_empty() {
            return Err(Status::failed_precondition(
                "this node requires a lease and takes only sandboxes and builds of its lessee",
            ));
        }
        Ok(())
    }

    /// Records the lessee a sandbox runs for.
    pub async fn set_lessee(&self, id: &str, lessee: String) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().lessee = lessee;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Has a Windows guest that carries an activation activate, installing
    /// `product_key` first when one is given, and records how it went. Off
    /// this task: activation against a KMS host that does not answer takes
    /// its time, and a create or boot does not wait on it.
    pub fn activate_in_background(&self, id: String, product_key: String) {
        let manager = self.clone();
        tokio::spawn(async move {
            let Ok(sandbox) = manager.get(&id).await else {
                return;
            };
            let kms_host = match &sandbox.base_record.lock().unwrap().activation {
                Some(activation) => activation.kms_host.clone(),
                None => return,
            };
            let outcome = tokio::time::timeout(ACTIVATION_TIMEOUT, async {
                let mut agent = sandbox.agent().await?;
                agent
                    .activate(burrow_proto::guest::v1::ActivateRequest {
                        product_key,
                        kms_host,
                    })
                    .await
                    .map(tonic::Response::into_inner)
            })
            .await;
            let (is_activated, status) = match outcome {
                Ok(Ok(done)) => (done.is_activated, done.status),
                Ok(Err(err)) => (false, format!("activation failed: {}", err.message())),
                Err(_) => (false, "activation did not finish in time".to_string()),
            };
            // The guest wrote it, and every heartbeat carries it.
            let status = crate::nodeapi::bounded(status, ACTIVATION_STATUS_MAX);
            if let Some(activation) = sandbox.base_record.lock().unwrap().activation.as_mut() {
                activation.is_activated = is_activated;
                activation.status = status.clone();
                activation.checked_at_unix_ms = burrow_common::unix_now_ms();
            }
            // Deleted, or replaced by another copy, while the guest worked.
            if !manager.persist_held(&sandbox).await {
                return;
            }
            tracing::info!(
                sandbox = id,
                is_activated,
                status,
                "windows activation attempted"
            );
        });
    }

    /// Stamps every Access token issued for a sandbox up to `at_ms` as
    /// revoked, returning the stamp in unix milliseconds.
    /// A stamp never moves back. Persisted with the record, which is what
    /// carries it to the next node when the sandbox moves.
    pub async fn revoke_access(&self, sandbox_id: &str, at_ms: i64) -> Result<i64, Status> {
        if at_ms <= 0 {
            return Err(Status::invalid_argument("a revoke needs its stamp"));
        }
        let sandbox = self.get(sandbox_id).await?;
        let stamp = {
            let mut record = sandbox.base_record.lock().unwrap();
            let stamp = at_ms.max(record.access_revoked_at_ms);
            record.access_revoked_at_ms = stamp;
            stamp
        };
        self.persist(&sandbox).await;
        Ok(stamp)
    }

    /// Replaces a sandbox's exec and file policies.
    ///
    /// A section given here replaces that section wholesale; a section left
    /// out is not touched. Absence is *not* "allow everything" on this path,
    /// unlike a create, where an unset section is what an unrestricted sandbox
    /// looks like: here it would turn tightening `fs` into a silent re-opening
    /// of `exec`.
    ///
    /// Only the record changes. Both policies are enforced by [`crate::nodeapi`]
    /// on the way in, before a command or a path reaches the guest, and the
    /// policy is read off the record on every call, so the new one governs the
    /// next call without anything having to be told.
    pub async fn update_access_policy(
        &self,
        sandbox_id: &str,
        exec: Option<common::ExecPolicy>,
        fs: Option<common::FsPolicy>,
    ) -> Result<common::Sandbox, Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        apply_access_policy(
            sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default),
            exec,
            fs,
        );
        self.persist(&sandbox).await;
        tracing::info!(sandbox = sandbox_id, "access policy updated");
        Ok(sandbox.record())
    }

    /// Moves the clocks a sandbox is measured against.
    ///
    /// Only the record changes. Nothing has to be told: the reaper reads the
    /// policy off the sandbox on every pass, so a lifetime extended here is in
    /// force at the next tick without a timer to cancel or reschedule; the
    /// snapshot retention is read when a snapshot is taken. `check` holds the
    /// result to what a create's policy is held to before it is kept.
    pub async fn update_lifetime(
        &self,
        sandbox_id: &str,
        lifetimes: Lifetimes,
        check: impl FnOnce(&common::SnapshotPolicy) -> Result<(), Status>,
    ) -> Result<common::Sandbox, Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        if lifetimes.checkpoint_secs.is_some_and(|secs| secs > 0) {
            self.require_checkpoint_store()?;
        }
        if lifetimes.is_memory_checkpointed == Some(true)
            && sandbox.guest_os().profile().is_disk_only_snapshot
        {
            return Err(Status::failed_precondition(MAC_MEMORY_STAYS));
        }
        {
            let mut record = sandbox.base_record.lock().unwrap();
            let policy = record.policy.get_or_insert_with(Default::default);
            let mut snapshots = policy.snapshots.unwrap_or_default();
            if let Some(secs) = lifetimes.snapshot_expiration_secs {
                snapshots.expiration_secs = secs;
            }
            if let Some(n) = lifetimes.snapshot_keep_last {
                snapshots.keep_last = n;
            }
            if let Some(kept) = lifetimes.is_evicted_snapshot_kept {
                snapshots.is_evicted_kept = kept;
            }
            check(&snapshots)?;
            policy.snapshots = Some(snapshots);
            let lifetime = policy.lifetime.get_or_insert_with(Default::default);
            if let Some(secs) = lifetimes.max_lifetime_secs {
                lifetime.max_lifetime_secs = secs;
            }
            if let Some(secs) = lifetimes.idle_suspend_secs {
                lifetime.idle_suspend_secs = secs;
            }
            if let Some(secs) = lifetimes.suspended_ttl_secs {
                lifetime.suspended_ttl_secs = secs;
            }
            if let Some(secs) = lifetimes.checkpoint_secs {
                lifetime.checkpoint_secs = secs;
            }
            if let Some(memory) = lifetimes.is_memory_checkpointed {
                lifetime.is_memory_checkpointed = memory;
            }
            if let Some(kept) = lifetimes.is_kept_local {
                lifetime.is_kept_local = kept;
            }
        }
        self.persist(&sandbox).await;
        tracing::info!(sandbox = sandbox_id, "lifetime policy updated");
        Ok(sandbox.record())
    }

    /// Changes a sandbox's network bandwidth limits: on its running VM's NIC
    /// at once, otherwise for its VM's next start or restore, which describes
    /// the NIC from the record.
    pub async fn update_bandwidth(
        &self,
        sandbox_id: &str,
        requested: common::BandwidthPolicy,
    ) -> Result<(common::Sandbox, ResourceChange), Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let current = crate::bandwidth::of(sandbox.base_record.lock().unwrap().policy.as_ref());
        let resolved = self.config.bandwidth.update(&requested, current)?;
        let next = crate::bandwidth::limits(Some(&resolved));
        if next == current {
            return Ok((sandbox.record(), ResourceChange::Unchanged));
        }
        let mut slot = sandbox.vm.lock().await;
        let change = match slot.as_mut() {
            Some(_) if !sandbox.hypervisor.capabilities().is_nic_limited => {
                self.net.usernets.set_bandwidth(sandbox_id, next);
                ResourceChange::Live
            }
            Some(vm) => {
                vm.set_bandwidth(&next).await.map_err(|err| {
                    Status::internal(format!("the VMM refused the new limits: {err}"))
                })?;
                ResourceChange::Live
            }
            None => ResourceChange::NextBoot,
        };
        if let Some(net) = sandbox.spec.lock().unwrap().devices.net.as_mut() {
            net.bandwidth = next;
        }
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .bandwidth = Some(resolved);
        drop(slot);
        self.persist(&sandbox).await;
        tracing::info!(
            sandbox = sandbox_id,
            egress = next.egress.bytes_per_sec,
            ingress = next.ingress.bytes_per_sec,
            change = change.as_str_name(),
            "bandwidth limits updated"
        );
        Ok((sandbox.record(), change))
    }

    /// Changes a sandbox's disk I/O limits: on every drive of its running VM
    /// at once, otherwise for its VM's next start or restore, which describes
    /// the drives from the record.
    pub async fn update_disk_io(
        &self,
        sandbox_id: &str,
        requested: common::DiskIoPolicy,
    ) -> Result<(common::Sandbox, ResourceChange), Status> {
        let _pin = self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let current = crate::diskio::of(sandbox.base_record.lock().unwrap().policy.as_ref());
        let resolved = self
            .config
            .disk_io
            .update(&requested, current, sandbox.hypervisor)?;
        let next = crate::diskio::limits(Some(&resolved));
        if next == current {
            return Ok((sandbox.record(), ResourceChange::Unchanged));
        }
        let mut slot = sandbox.vm.lock().await;
        let change = match slot.as_mut() {
            Some(vm) => {
                vm.set_disk_io(&next).await.map_err(|err| {
                    Status::internal(format!("the VMM refused the new limits: {err}"))
                })?;
                ResourceChange::Live
            }
            None => ResourceChange::NextBoot,
        };
        sandbox.spec.lock().unwrap().devices.disk_io = next;
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .disk_io = Some(resolved);
        drop(slot);
        self.persist(&sandbox).await;
        tracing::info!(
            sandbox = sandbox_id,
            bytes_per_sec = next.bytes.per_sec,
            ops_per_sec = next.ops.per_sec,
            change = change.as_str_name(),
            "disk I/O limits updated"
        );
        Ok((sandbox.record(), change))
    }

    /// Changes a sandbox's vCPUs, memory and root disk, each as far as its
    /// state and hypervisor allow, and says per field what was done. The disk
    /// goes first: a shrink is the one change that can be refused for what
    /// the guest wrote.
    ///
    /// A sandbox that is not running is resized only if the shape it ends
    /// with fits this node, checked before anything changes. With `boot`, a
    /// suspended one is then shut down cleanly so it can take the changes;
    /// booting it on them is the caller's.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_machine(
        &self,
        id: &str,
        vcpus: Option<u32>,
        mem_mib: Option<u32>,
        disk_mib: Option<u32>,
        limits: LimitsUpdate,
        boot: bool,
    ) -> Result<(common::Sandbox, ResourcesUpdated), Status> {
        let _pin = self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        if !sandbox.is_running() {
            self.admit_shape(
                &sandbox,
                vcpus,
                mem_mib,
                disk_mib,
                limits.cpus,
                limits.reserved_cpus,
                boot,
            )
            .await?;
            if boot && sandbox.is_suspended() {
                self.stop(id).await?;
            }
        }
        let mut updated = ResourcesUpdated::default();
        if let Some(mib) = disk_mib {
            let current = sandbox.disk_mib();
            updated.disk_mib = Some(match self.resize_disk(&sandbox, mib).await {
                Ok((change, filesystem_bytes, reason)) => {
                    updated.filesystem_bytes = filesystem_bytes;
                    ResourceOutcome {
                        reason,
                        ..outcome(change, current, mib)
                    }
                }
                Err(err) => refused(err, current)?,
            });
        }
        if vcpus.is_some() || mem_mib.is_some() {
            let current = sandbox.spec.lock().unwrap().limits.clone();
            let cap = limits
                .cpus
                .map_or(current.cpu_max_millis, burrow_common::cpu::cap_millis);
            let reserve = limits
                .reserved_cpus
                .map_or(current.cpu_reserve_millis, burrow_common::cpu::cap_millis);
            let (vcpus, mem_mib) = self.reshape(&sandbox, vcpus, mem_mib, cap, reserve).await?;
            updated.vcpus = vcpus;
            updated.mem_mib = mem_mib;
        }
        if !limits.is_empty() {
            updated.limits = Some(self.update_limits(&sandbox, limits).await?);
        }
        Ok((sandbox.record(), updated))
    }

    /// Refuses a shape for a sandbox that is not running which this node has
    /// no room for, naming the shortfall: the memory ceiling it would boot
    /// with (on a boot, or a grow), the CPU it would be charged, and the disk
    /// it would grow by.
    #[allow(clippy::too_many_arguments)]
    async fn admit_shape(
        &self,
        sandbox: &RunningSandbox,
        vcpus: Option<u32>,
        mem_mib: Option<u32>,
        disk_mib: Option<u32>,
        cpus: Option<f64>,
        reserved_cpus: Option<f64>,
        boot: bool,
    ) -> Result<(), Status> {
        let current_mem = sandbox.mem_mib();
        let mem = mem_mib.unwrap_or(current_mem);
        if boot || mem > current_mem {
            let ceiling = self.config.memory_ceiling_mib(sandbox.hypervisor, mem);
            self.admit_memory(0, ceiling)?;
        }
        let limits = sandbox.spec.lock().unwrap().limits.clone();
        let cap = cpus.map_or(limits.cpu_max_millis, burrow_common::cpu::cap_millis);
        let reserve =
            reserved_cpus.map_or(limits.cpu_reserve_millis, burrow_common::cpu::cap_millis);
        let charge =
            burrow_common::cpu::charge_millis(vcpus.unwrap_or(sandbox.vcpus()), cap, reserve);
        self.admit_cpu(sandbox.cpu_charge_millis(), charge).await?;
        if let Some(mib) = disk_mib.filter(|mib| *mib > sandbox.disk_mib()) {
            self.admit_disk(
                &sandbox.record().node_id,
                "grow a disk",
                u64::from(mib - sandbox.disk_mib()) * burrow_common::disk::MIB,
            )
            .await?;
        }
        Ok(())
    }

    /// Moves a sandbox's host CPU and IO limits: on its running VMM's cgroup
    /// at once, otherwise for when it next runs. Refused with the reason for
    /// a cap above its vCPUs, a charge the node has no room for, or a VMM
    /// whose cgroup cannot take them.
    async fn update_limits(
        &self,
        sandbox: &Arc<RunningSandbox>,
        limits: LimitsUpdate,
    ) -> Result<LimitsOutcome, Status> {
        let refuse = |reason: String| LimitsOutcome {
            change: ResourceChange::Refused as i32,
            reason,
        };
        if !sandbox.hypervisor.capabilities().is_cgroup_limited {
            return Ok(refuse(
                "a Mac node has no cgroup to hold a sandbox's host CPU or IO limits".into(),
            ));
        }
        let mut resources = sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .clone()
            .unwrap_or_default()
            .resources
            .unwrap_or_default();
        let previous = resources.clone();
        limits.apply(&mut resources);
        resources.vcpus = sandbox.vcpus();
        if let Err(reason) = burrow_common::cpu::validate(
            resources.vcpus,
            resources.cpus,
            resources.reserved_cpus,
            resources.cpu_shares,
            &resources.cpuset_cpus,
            resources.blkio_weight,
            Some(node_cpus()),
        ) {
            return Ok(refuse(reason));
        }
        let (memory_mib, current) = {
            let spec = sandbox.spec.lock().unwrap();
            (spec.limits.memory_mib, spec.limits.clone())
        };
        let next = cgroup_limits(&resources, memory_mib);
        let is_unchanged = (
            previous.cpus,
            previous.reserved_cpus,
            previous.cpu_shares,
            &previous.cpuset_cpus,
            previous.blkio_weight,
        ) == (
            resources.cpus,
            resources.reserved_cpus,
            resources.cpu_shares,
            &resources.cpuset_cpus,
            resources.blkio_weight,
        );
        if is_unchanged {
            return Ok(LimitsOutcome {
                change: ResourceChange::Unchanged as i32,
                reason: String::new(),
            });
        }
        let slot = sandbox.vm.lock().await;
        let charge = burrow_common::cpu::charge_millis(
            resources.vcpus,
            next.cpu_max_millis,
            next.cpu_reserve_millis,
        );
        if let Err(err) = self.admit_cpu(sandbox.cpu_charge_millis(), charge).await {
            return Ok(refuse(err.message().to_string()));
        }
        let change = match slot.as_ref() {
            Some(vm) => match vm.set_limits(&next) {
                Ok(()) => ResourceChange::Live,
                Err(err) => {
                    if let Err(err) = vm.set_limits(&current) {
                        tracing::warn!(sandbox = sandbox.id(), %err, "could not restore cgroup limits");
                    }
                    return Ok(refuse(format!("the VMM's cgroup refused them: {err}")));
                }
            },
            None => ResourceChange::NextBoot,
        };
        sandbox.spec.lock().unwrap().limits = next;
        {
            let mut record = sandbox.base_record.lock().unwrap();
            let stored = record
                .policy
                .get_or_insert_with(Default::default)
                .resources
                .get_or_insert_with(Default::default);
            stored.cpus = resources.cpus;
            stored.reserved_cpus = resources.reserved_cpus;
            stored.cpu_shares = resources.cpu_shares;
            stored.cpuset_cpus = resources.cpuset_cpus.clone();
            stored.blkio_weight = resources.blkio_weight;
        }
        drop(slot);
        self.persist(sandbox).await;
        tracing::info!(
            sandbox = sandbox.id(),
            cpus = resources.cpus,
            reserved_cpus = resources.reserved_cpus,
            cpu_shares = resources.cpu_shares,
            cpuset_cpus = resources.cpuset_cpus,
            blkio_weight = resources.blkio_weight,
            "moved a sandbox's host limits"
        );
        Ok(LimitsOutcome {
            change: change as i32,
            reason: String::new(),
        })
    }

    /// Resizes a sandbox's root disk to `mib`, returning what was done and
    /// the filesystem's size where a guest reported it.
    ///
    /// Growing: under a hypervisor that can announce it, a running guest is
    /// told at once and grows its filesystem online; a stopped sandbox's disk
    /// grows on the host, and its guest fills it on its next boot. Shrinking:
    /// only a stopped sandbox, through a helper VM ([`crate::resizer`]), whose
    /// tools are ext4's, so never a Windows guest's NTFS. A suspended guest
    /// holds its disk's size in memory, so its disk is not touched either
    /// way. A macOS guest's disk is resized in two halves; see
    /// [`Self::resize_mac_disk`].
    pub(super) async fn resize_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
        mib: u32,
    ) -> Result<(ResourceChange, u64, String), Status> {
        let id = sandbox.id();
        let record = sandbox.record();
        let guest_os = burrow_vmm::Guest::from_record(
            &record.guest_os,
            &record.template_kind,
            &record.template_boot,
        )
        .unwrap_or_default();
        let current = sandbox.disk_mib();
        if mib == current {
            return Ok((ResourceChange::Unchanged, 0, String::new()));
        }
        if !guest_os.profile().can_shrink_disk && mib < current {
            return Err(Status::failed_precondition(format!(
                "a Windows guest's disk only grows: NTFS is not shrunk offline; sandbox {id} \
                 keeps at least its {current} MiB"
            )));
        }
        let slot = sandbox.vm.lock().await;
        let is_stopped = slot.is_none()
            && sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
                == common::SandboxState::Stopped as i32;
        if slot.is_none() && !is_stopped {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is suspended, and its guest holds its disk's size in memory; \
                 resume it or stop it first"
            )));
        }
        if guest_os.os().is_machine() {
            return self
                .resize_mac_disk(sandbox, slot, current, mib, &record.node_id)
                .await;
        }
        let uploading = match is_stopped {
            true => Some(sandbox.durable.stop_uploading().await),
            false => None,
        };
        let applied = self
            .apply_resize(sandbox, slot, current, mib, &record.node_id)
            .await;
        if let Some(uploading) = uploading {
            if applied.is_ok() {
                sandbox.durable.invalidate();
            }
            drop(uploading);
            self.storage.spawn_upload(sandbox);
        }
        let (change, filesystem_bytes) = applied?;
        tracing::info!(
            sandbox = id,
            from_mib = current,
            disk_mib = mib,
            change = change.as_str_name(),
            filesystem_mib = filesystem_bytes / burrow_common::disk::MIB,
            "resized a sandbox's disk"
        );
        Ok((change, filesystem_bytes, String::new()))
    }

    /// Resizes a macOS guest's disk. Virtualization.framework changes a disk
    /// only under a stopped machine and APFS resizes the guest's container
    /// only from inside, so each direction takes a boot. A grow lengthens the
    /// shut-down sandbox's image and the guest's container takes the space on
    /// its next boot; a shrink shrinks the running guest's container, and the
    /// image is cut to the size recorded on its next boot. The recovery
    /// container stays last on the disk throughout, `diskutil` moving it as
    /// the image changes size, so the guest keeps recoveryOS.
    async fn resize_mac_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
        slot: tokio::sync::MutexGuard<'_, Option<Vm>>,
        current: u32,
        mib: u32,
        node_id: &str,
    ) -> Result<(ResourceChange, u64, String), Status> {
        let id = sandbox.id();
        let bytes = u64::from(mib) * burrow_common::disk::MIB;
        let applied = if mib > current {
            if slot.is_some() {
                return Err(Status::failed_precondition(format!(
                    "Virtualization.framework cannot resize a running guest's disk; stop {id} \
                     (`burrow stop {id}`), resize it, and start it"
                )));
            }
            let _grown = self
                .admit_disk(
                    node_id,
                    "grow a disk",
                    u64::from(mib - current) * burrow_common::disk::MIB,
                )
                .await?;
            crate::macnode::resize_disk(&sandbox.workdir, mib).await?;
            crate::macnode::request_fill(&sandbox.workdir).await?;
            (ResourceChange::Offline, 0, String::new())
        } else {
            let Some(vm) = slot.as_ref() else {
                return Err(Status::failed_precondition(format!(
                    "a macOS guest's APFS container shrinks only while it runs; boot {id}, \
                     resize it, and its disk is cut on the boot after"
                )));
            };
            let shrunk = container_agent(vm.guest())
                .await?
                .root_disk(burrow_proto::guest::v1::RootDiskRequest {
                    op: burrow_proto::guest::v1::root_disk_request::Op::Shrink as i32,
                    size_bytes: bytes,
                    ..Default::default()
                })
                .await?
                .into_inner();
            if shrunk.minimum_bytes > bytes {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id}'s disk needs at least {} MiB; {mib} MiB was asked for",
                    shrunk.minimum_bytes.div_ceil(burrow_common::disk::MIB)
                )));
            }
            (
                ResourceChange::NextBoot,
                shrunk.size_bytes,
                "the guest's APFS container is shrunk now; the disk is cut on its next boot"
                    .to_string(),
            )
        };
        drop(slot);
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .resources
            .get_or_insert_with(Default::default)
            .disk_mib = mib;
        self.persist(sandbox).await;
        tracing::info!(
            sandbox = id,
            from_mib = current,
            disk_mib = mib,
            change = applied.0.as_str_name(),
            "resized a macOS sandbox's disk"
        );
        Ok(applied)
    }

    /// The resize itself, on a sandbox that is running or stopped, with its
    /// VM slot held so it cannot start or stop underneath. Records the new
    /// size once the disk has it.
    async fn apply_resize(
        &self,
        sandbox: &Arc<RunningSandbox>,
        slot: tokio::sync::MutexGuard<'_, Option<Vm>>,
        current: u32,
        mib: u32,
        node_id: &str,
    ) -> Result<(ResourceChange, u64), Status> {
        let id = sandbox.id();
        let path = sandbox.disk_path();
        let bytes = u64::from(mib) * burrow_common::disk::MIB;
        let applied = if mib > current {
            let _grown = self
                .admit_disk(
                    node_id,
                    "grow a disk",
                    u64::from(mib - current) * burrow_common::disk::MIB,
                )
                .await?;
            match slot.as_ref() {
                Some(vm) => {
                    if !sandbox
                        .hypervisor
                        .capabilities()
                        .is_live_disk_growth_supported
                    {
                        return Err(Status::failed_precondition(format!(
                            "{} grows a disk only while its sandbox is stopped; stop {id}, resize it, \
                             and start it",
                            sandbox.hypervisor
                        )));
                    }
                    crate::rootdisk::grow(&path, mib).await?;
                    vm.resize_disk("rootfs", bytes)
                        .await
                        .map_err(|err| Status::internal(format!("resizing the disk: {err}")))?;
                    drop(slot);
                    let grown = sandbox
                        .agent()
                        .await?
                        .root_disk(burrow_proto::guest::v1::RootDiskRequest {
                            op: burrow_proto::guest::v1::root_disk_request::Op::Grow as i32,
                            size_bytes: bytes,
                            ..Default::default()
                        })
                        .await?
                        .into_inner();
                    (ResourceChange::Live, grown.size_bytes)
                }
                None => {
                    crate::rootdisk::grow(&path, mib).await?;
                    (ResourceChange::Offline, 0)
                }
            }
        } else {
            if slot.is_some() {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id} is running, and its filesystem shrinks only unmounted; stop it \
                     (`burrow stop {id}`), resize it, and start it"
                )));
            }
            let Some(upgrade) = self.config.upgrade_for(burrow_vmm::GuestOs::Linux) else {
                return Err(Status::failed_precondition(
                    "this node has no guest agent to boot a resize helper with",
                ));
            };
            let spec = sandbox.spec.lock().unwrap().clone();
            let overhead_mib = self.config.vmm_overhead_mib(spec.hypervisor());
            let shrunk = crate::rootdisk::shrink_by_copy(
                &path,
                bytes,
                self.config.disk.reserve_mib,
                |copy| async move {
                    let name = copy.file_name().unwrap_or_default().to_string_lossy();
                    let shrunk = self
                        .resizer
                        .shrink(
                            &self.config.data_dir,
                            &upgrade.path,
                            spec,
                            &name,
                            bytes,
                            overhead_mib,
                            sandbox.agent_timeout,
                        )
                        .await?;
                    if shrunk.size_bytes > bytes {
                        return Err(Status::failed_precondition(format!(
                            "sandbox {id}'s filesystem needs at least {} MiB; {mib} MiB was \
                             asked for",
                            shrunk.minimum_bytes.div_ceil(burrow_common::disk::MIB)
                        )));
                    }
                    crate::rootdisk::cut(&copy, mib).await?;
                    Ok(shrunk)
                },
            )
            .await?;
            drop(slot);
            (ResourceChange::Offline, shrunk.size_bytes)
        };
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .resources
            .get_or_insert_with(Default::default)
            .disk_mib = mib;
        self.persist(sandbox).await;
        Ok(applied)
    }

    /// Changes a sandbox's vCPUs and memory: live where the hypervisor can
    /// hotplug them, on a shut-down sandbox for its next boot, and refused on
    /// a suspended one, whose restore needs the machine its snapshot was
    /// taken of. A running Windows guest only grows; a smaller shape is
    /// recorded as pending and taken at its next boot.
    pub(super) async fn reshape(
        &self,
        sandbox: &Arc<RunningSandbox>,
        vcpus: Option<u32>,
        mem_mib: Option<u32>,
        cap_millis: u64,
        reserve_millis: u64,
    ) -> Result<(Option<ResourceOutcome>, Option<ResourceOutcome>), Status> {
        let id = sandbox.id();
        let (current_vcpus, current_mem) = (sandbox.vcpus(), sandbox.mem_mib());
        let guest_os = sandbox.guest_os();
        let (asked_vcpus, asked_mem) = (vcpus, mem_mib);
        let slot = sandbox.vm.lock().await;
        let is_stopped = slot.is_none()
            && sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
                == common::SandboxState::Stopped as i32;
        let is_kept = |want: u32, current: u32| {
            !guest_os.profile().can_shrink_running && slot.is_some() && want < current
        };
        let pending = |what: &str, previous: u32, want: u32| ResourceOutcome {
            change: ResourceChange::Pending as i32,
            previous,
            value: previous,
            reason: format!(
                "{WINDOWS_KEEPS} while it runs, so sandbox {id} boots with {want} {what} next \
                 time (`burrow stop {id}` and `burrow start {id}`)"
            ),
        };
        let blocked = if slot.is_none() && !is_stopped {
            Some(format!(
                "sandbox {id} is suspended, and its restore needs the machine its snapshot was \
                 taken of; resize it with start to have it stopped cleanly, resized and started"
            ))
        } else {
            None
        };
        let refuse = |reason: &str, previous| ResourceOutcome {
            change: ResourceChange::Refused as i32,
            previous,
            value: previous,
            reason: reason.to_string(),
        };
        let vcpus = match vcpus {
            None => None,
            Some(want) if want == current_vcpus => {
                Some(outcome(ResourceChange::Unchanged, current_vcpus, want))
            }
            Some(_) if let Some(reason) = &blocked => Some(refuse(reason, current_vcpus)),
            Some(want) if cap_millis.max(reserve_millis) > u64::from(want) * 1000 => Some(refuse(
                &format!(
                    "sandbox {id} is capped at or reserved {} cpus, more than {want} vcpus; \
                     lower its cpus or reserved_cpus with them",
                    cpus_text(cap_millis.max(reserve_millis))
                ),
                current_vcpus,
            )),
            Some(want) if is_kept(want, current_vcpus) => {
                Some(pending("vCPUs", current_vcpus, want))
            }
            Some(want) => Some(
                match self
                    .admit_vcpus(sandbox, want, cap_millis, reserve_millis)
                    .await
                {
                    Err(err) => refused(err, current_vcpus)?,
                    Ok(()) => match slot.as_ref() {
                        None => outcome(ResourceChange::NextBoot, current_vcpus, want),
                        Some(vm) => {
                            let max_vcpus = sandbox.max_vcpus();
                            if !can_resize_vcpus(sandbox.hypervisor, guest_os) {
                                refuse(
                                    &format!(
                                        "a {guest_os} guest under {} cannot change its vCPUs \
                                         while it runs; stop {id}, update it, and start it",
                                        sandbox.hypervisor
                                    ),
                                    current_vcpus,
                                )
                            } else if want > max_vcpus {
                                refuse(
                                    &format!(
                                        "sandbox {id} was booted able to go up to {max_vcpus} \
                                         vCPUs (its max_vcpus); stop it, update it, and \
                                         start it for more"
                                    ),
                                    current_vcpus,
                                )
                            } else {
                                match self.resize_vcpus(sandbox, vm, guest_os, want).await {
                                    Ok(()) => outcome(ResourceChange::Live, current_vcpus, want),
                                    Err(reason) => refuse(&reason, current_vcpus),
                                }
                            }
                        }
                    },
                },
            ),
        };
        let mem_mib = match mem_mib {
            None => None,
            Some(want) if want == current_mem => {
                Some(outcome(ResourceChange::Unchanged, current_mem, want))
            }
            Some(_) if let Some(reason) = &blocked => Some(refuse(reason, current_mem)),
            Some(want) if is_kept(want, current_mem) => Some(pending("MiB", current_mem, want)),
            Some(want) => Some(match slot.as_ref() {
                None => outcome(ResourceChange::NextBoot, current_mem, want),
                Some(vm) => self.replug(sandbox, vm, want).await?,
            }),
        };
        let applied = |outcome: &Option<ResourceOutcome>| {
            outcome.as_ref().and_then(|o| {
                matches!(
                    ResourceChange::try_from(o.change),
                    Ok(ResourceChange::Live | ResourceChange::NextBoot | ResourceChange::Partial)
                )
                .then_some(o.value)
            })
        };
        let (new_vcpus, new_mem) = (applied(&vcpus), applied(&mem_mib));
        // A field asked for again settles what was pending for it: pending
        // once more, or no longer.
        let settled = |asked: Option<u32>, outcome: &Option<ResourceOutcome>, was: u32| match (
            asked, outcome,
        ) {
            (Some(want), Some(o)) if o.change == ResourceChange::Pending as i32 => want,
            (Some(_), Some(o)) if o.change == ResourceChange::Refused as i32 => was,
            (Some(_), _) => 0,
            (None, _) => was,
        };
        let was = sandbox
            .base_record
            .lock()
            .unwrap()
            .pending_resources
            .unwrap_or_default();
        let next = common::PendingResources {
            vcpus: settled(asked_vcpus, &vcpus, was.vcpus),
            mem_mib: settled(asked_mem, &mem_mib, was.mem_mib),
        };
        let is_pending_moved = next != was;
        if is_pending_moved {
            sandbox.base_record.lock().unwrap().pending_resources =
                (next != common::PendingResources::default()).then_some(next);
        }
        if new_vcpus.is_some() || new_mem.is_some() {
            let is_live = slot.is_some();
            {
                let mut spec = sandbox.spec.lock().unwrap();
                if let Some(n) = new_vcpus {
                    spec.cpu.vcpus = n;
                }
                if let Some(mib) = new_mem {
                    match slot.is_some() {
                        true => spec.memory.plugged_mib = mib - spec.memory.mib,
                        false => (spec.memory.mib, spec.memory.plugged_mib) = (mib, 0),
                    }
                    spec.limits.memory_mib = self.config.memory_ceiling_mib(spec.hypervisor(), mib);
                }
            }
            {
                let mut record = sandbox.base_record.lock().unwrap();
                let resources = record
                    .policy
                    .get_or_insert_with(Default::default)
                    .resources
                    .get_or_insert_with(Default::default);
                if let Some(n) = new_vcpus {
                    resources.vcpus = n;
                }
                if let Some(mib) = new_mem {
                    resources.mem_mib = mib;
                }
            }
            drop(slot);
            self.persist(sandbox).await;
            if is_live {
                self.emit(sandbox, EVENT_RESIZED, "").await;
            }
            tracing::info!(
                sandbox = id,
                vcpus = new_vcpus,
                mem_mib = new_mem,
                "reshaped a sandbox"
            );
        } else if is_pending_moved {
            drop(slot);
            self.persist(sandbox).await;
        }
        Ok((vcpus, mem_mib))
    }

    /// Changes a running guest's vCPUs within its ceiling: a Linux guest's
    /// agent brings parked ones online or parks them again, with its cgroup
    /// following them, and a Windows guest is given more by ACPI hotplug.
    async fn resize_vcpus(
        &self,
        sandbox: &RunningSandbox,
        vm: &Vm,
        guest_os: burrow_vmm::Guest,
        want: u32,
    ) -> Result<(), String> {
        let is_acpi = guest_os.profile().vcpu_resize == Some(VcpuResize::Acpi);
        if !is_acpi {
            match sandbox.agent_has(FEATURE_SET_CPUS).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "the agent in sandbox {} cannot bring vCPUs online; start it again to have \
                         it upgraded",
                        sandbox.id()
                    ));
                }
                Err(err) => return Err(err.message().to_string()),
            }
        }
        let limits = sandbox.spec.lock().unwrap().limits.clone();
        let next = burrow_vmm::Limits {
            cpu_online_millis: cpu_online_millis(want, sandbox.max_vcpus()),
            ..limits.clone()
        };
        // A VMM the node runs without a cgroup has no cap to move.
        let cap = |limits: &burrow_vmm::Limits| match vm.set_limits(limits) {
            Err(burrow_vmm::Error::CgroupUnavailable { .. }) => Ok(()),
            set => set,
        };
        let is_growing = want > sandbox.vcpus();
        if is_growing && let Err(err) = cap(&next) {
            return Err(format!("could not raise the host CPU cap: {err}"));
        }
        let online = match is_acpi {
            true => vm
                .resize_vcpus(want)
                .await
                .map(|()| want)
                .map_err(|err| format!("{} refused the change: {err}", sandbox.hypervisor)),
            false => match sandbox.reach_agent().await {
                Ok(mut agent) => agent
                    .set_cpus(burrow_proto::guest::v1::SetCpusRequest { online: want })
                    .await
                    .map(|response| response.into_inner().online)
                    .map_err(|err| format!("the guest refused the change: {}", err.message())),
                Err(err) => Err(err.message().to_string()),
            },
        };
        match online {
            Ok(online) if online == want => {
                if !is_growing && let Err(err) = cap(&next) {
                    tracing::warn!(sandbox = sandbox.id(), %err, "could not lower the host CPU cap");
                }
                sandbox.spec.lock().unwrap().limits = next;
                Ok(())
            }
            outcome => {
                let _ = cap(&limits);
                if !is_acpi && let Ok(mut agent) = sandbox.reach_agent().await {
                    let current = sandbox.vcpus();
                    let _ = agent
                        .set_cpus(burrow_proto::guest::v1::SetCpusRequest { online: current })
                        .await;
                }
                Err(match outcome {
                    Ok(online) => format!("the guest has {online} vCPUs online, not {want}"),
                    Err(reason) => reason,
                })
            }
        }
    }

    /// Plugs memory into a running guest or unplugs it, as far as the guest
    /// gets, between the memory it booted with and its growth limit. The
    /// memory cap is raised before a grow and lowered to what was reached
    /// after, so it never sits below what the guest holds.
    async fn replug(
        &self,
        sandbox: &RunningSandbox,
        vm: &Vm,
        want: u32,
    ) -> Result<ResourceOutcome, Status> {
        let id = sandbox.id();
        let current = sandbox.mem_mib();
        let boot = sandbox.boot_mem_mib();
        let max = sandbox.max_mem_mib();
        let region = sandbox.spec.lock().unwrap().memory.hotplug_mib;
        let refuse = |reason: String| ResourceOutcome {
            change: ResourceChange::Refused as i32,
            previous: current,
            value: current,
            reason,
        };
        let guest_os = sandbox.guest_os();
        if !can_plug_memory(sandbox.hypervisor, guest_os) {
            return Ok(refuse(format!(
                "{} cannot change a running guest's memory; stop {id}, update it, and \
                 start it",
                sandbox.hypervisor
            )));
        }
        if region == 0 {
            return Ok(refuse(format!(
                "sandbox {id} booted with no room to plug memory into: its max_mem_mib is its \
                 memory; stop it, update it, and start it"
            )));
        }
        if want < boot {
            return Ok(refuse(format!(
                "sandbox {id} booted with {boot} MiB, and a running guest cannot go below the \
                 memory it booted with; stop it, update it, and start it"
            )));
        }
        if want > max {
            return Ok(refuse(format!(
                "sandbox {id} can grow to {max} MiB while it runs (its max_mem_mib); stop it, update it, and start it for more"
            )));
        }
        if want > current
            && guest_os.profile().memory_hotplug == Some(MemoryHotplug::VirtioMem)
            && let Some(why) = no_virtio_mem(&sandbox.workdir).await
        {
            return Ok(refuse(why));
        }
        let step = memory_step_mib(guest_os);
        if !(want - boot).is_multiple_of(step) {
            return Ok(refuse(format!(
                "a running {guest_os} guest's memory moves in steps of {step} MiB above the \
                 {boot} MiB it booted with"
            )));
        }
        let cap = |mib: u32| self.config.memory_ceiling_mib(sandbox.hypervisor, mib);
        if let Err(err) = self.admit_memory(cap(current), cap(want)) {
            return refused(err, current);
        }
        if want > current
            && let Err(err) = vm.set_memory_limit(cap(want))
        {
            return Ok(refuse(format!("could not raise the memory cap: {err}")));
        }
        let reached = match vm.resize_memory(want - boot).await {
            Ok(plugged) => boot + plugged,
            Err(err) => {
                let _ = vm.set_memory_limit(cap(current));
                return Ok(refuse(format!(
                    "{} refused the change: {err}",
                    sandbox.hypervisor
                )));
            }
        };
        if let Err(err) = vm.set_memory_limit(cap(reached)) {
            tracing::warn!(sandbox = id, %err, "could not move the memory cap");
        }
        tracing::info!(
            sandbox = id,
            from = current,
            want,
            reached,
            "replugged memory"
        );
        let reason = match (reached == want, want > current) {
            (true, _) => String::new(),
            (false, true) if reached == current => "the guest plugged none of it: its kernel \
                                                    needs memhp_default_state=online_movable to \
                                                    take memory while it runs"
                .to_string(),
            (false, true) => format!(
                "the guest plugged {} of {} MiB and stopped, likely short of the boot memory \
                 that describes what it plugs",
                reached - current,
                want - current
            ),
            (false, false) => format!(
                "the guest unplugged {} of {} MiB: it had no room for what the rest holds, or \
                 could not move it, so the rest stays plugged",
                current - reached,
                current - want
            ),
        };
        Ok(ResourceOutcome {
            change: match reached {
                r if r == want => ResourceChange::Live,
                r if r == current => ResourceChange::Refused,
                _ => ResourceChange::Partial,
            } as i32,
            previous: current,
            value: reached,
            reason,
        })
    }

    /// Refuses giving `sandbox` `vcpus` where the node has no room for what
    /// that charges it under the cap and reservation it will have.
    async fn admit_vcpus(
        &self,
        sandbox: &RunningSandbox,
        vcpus: u32,
        cap_millis: u64,
        reserve_millis: u64,
    ) -> Result<(), Status> {
        let charge = burrow_common::cpu::charge_millis(vcpus, cap_millis, reserve_millis);
        self.admit_cpu(sandbox.cpu_charge_millis(), charge).await
    }

    /// Records what a Kit sandbox runs with, so execs and later boots see it.
    pub async fn set_kit(
        &self,
        id: &str,
        kit: common::KitSpec,
        env: HashMap<String, String>,
        credentials: HashMap<String, String>,
        selection: String,
    ) -> Result<(), Status> {
        let sandbox = self.get(id).await?;
        {
            let mut record = sandbox.base_record.lock().unwrap();
            record.kit = Some(kit);
            record.env = env;
            record.kit_credentials = credentials;
            record.kit_selection = selection;
        }
        self.persist(&sandbox).await;
        Ok(())
    }
}
