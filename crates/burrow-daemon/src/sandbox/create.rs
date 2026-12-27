//! Creating a sandbox: from a template, cold or from a warm snapshot or a
//! standby, and the boot that provisions it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Mutex;
use tonic::Status;

use burrow_net::tap;
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt, Vm};

use crate::guestconn;
use crate::opreport::{OpTrace, Operation};
use crate::rootdisk::IMAGE as TEMPLATE_ROOTFS;

use super::{
    Admitted, EVENT_CREATED, FIRST_GENERATION, Handshake, MAC_MEMORY_STAYS, NoAgent, Provisioning,
    Ruled, Rules, RunningSandbox, STARTED_BOOT, SandboxManager, Seed, ShapeKey, Usage, WarmOrigin,
    build_key, disk_wanted, error_chain, grow_root_disk, guest_cpu, no_agent_reason,
    pin_boot_memory, pin_boot_vcpus, record_working_set, require_min_machine,
    require_nested_kernel, settled, spawn_handshake, start_cpu_cap, storage, timed,
};

/// Whether a policy names a host CPU or IO limit, which a Mac node has no
/// cgroup to enforce.
fn has_host_limits(resources: &common::ResourcePolicy) -> bool {
    resources.cpus > 0.0
        || resources.reserved_cpus > 0.0
        || resources.cpu_shares > 0
        || !resources.cpuset_cpus.is_empty()
        || resources.blkio_weight > 0
}

/// What a macOS agent reports in Health when its Security framework trusts
/// the inspection root it was given.
const FEATURE_ROOT_TRUSTED: &str = "inspection-root-trusted";

impl SandboxManager {
    /// Creates a sandbox, on a task of its own: a caller that gives up does
    /// not stop it half way, holding a lease, a tap and a VMM nothing will
    /// release. The sandbox it makes is registered and reported like any
    /// other, which is how an orchestrator that stopped waiting finds it.
    // Identity, shape and policy all arrive together, which is more than seven
    // things; grouping them into a struct would only move the list.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        id: String,
        build: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        template: String,
        lessee: String,
    ) -> Result<common::Sandbox, Status> {
        self.detached(move |manager| async move {
            manager
                .create_now(
                    id, build, policy, tags, node_id, name, request_id, template, lessee,
                )
                .await
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(sandbox = %id, template = %template_ref, from_warm))]
    async fn create_now(
        &self,
        id: String,
        template: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        template_ref: String,
        lessee: String,
    ) -> Result<common::Sandbox, Status> {
        // A sandbox provisioned ahead of demand needs none of the work below:
        // its VM is already restored, its agent already handshaken, its
        // address already applied. What is left is stamping it with this
        // caller's policy.

        let mut policy = policy;
        let resources = policy.resources.clone().unwrap_or_default();
        let machine = self.image_environment(&template).await.machine();
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        if let Ok((hypervisor, _)) = machine {
            policy.disk_io = self
                .config
                .disk_io
                .resolve(policy.disk_io.as_ref(), hypervisor)?;
        }
        if let Ok((hypervisor, _)) = machine
            && !hypervisor.capabilities().is_cgroup_limited
            && has_host_limits(&resources)
        {
            return Err(Status::failed_precondition(
                "a Mac node has no cgroup to hold cpus, reserved_cpus, cpu_shares, cpuset_cpus or \
                 blkio_weight; leave them unset for a macOS sandbox",
            ));
        }
        // A create of a shape with no warm snapshot is exactly the signal that
        // one is worth building, so the next create of it restores. Not for a
        // backend whose restore loses to its boot.
        // Warm snapshots are taken without nested virtualization, which a
        // restore cannot add, so a nested sandbox always boots.
        let is_warmable = !resources.is_nested_virt_enabled
            && machine
                .is_ok_and(|(hypervisor, _)| hypervisor.capabilities().is_warm_pool_supported);
        if is_warmable {
            self.warm_for_demand(&ShapeKey::of(&template, &resources));
        }
        let record = self
            .create_seeded(
                id,
                template,
                policy,
                tags,
                node_id,
                None,
                name,
                request_id,
                template_ref,
                &lessee,
            )
            .await?;
        self.warn_if_root_untrusted(&record);
        Ok(record)
    }

    /// Warns when an inspected macOS guest's Security framework does not
    /// trust the inspection root: curl and OpenSSL tools there verify the
    /// proxy, while URLSession, Safari, Swift and Go reject it.
    fn warn_if_root_untrusted(&self, record: &common::Sandbox) {
        let is_machine = burrow_vmm::Guest::from_record(
            &record.guest_os,
            &record.template_kind,
            &record.template_boot,
        )
        .is_some_and(|guest| guest.os().is_machine());
        if !is_machine || record.inspection_root_digest.is_empty() {
            return;
        }
        let manager = self.clone();
        let (id, template) = (record.id.clone(), record.template.clone());
        tokio::spawn(async move {
            let Ok(sandbox) = manager.get(&id).await else {
                return;
            };
            if let Ok(false) = sandbox.agent_has(FEATURE_ROOT_TRUSTED).await {
                tracing::warn!(
                    sandbox = id,
                    template,
                    "this macOS guest's admin trust settings do not trust the TLS inspection \
                     root, so apps on Apple's TLS stack reject inspected connections; writing \
                     it onto the disk before boot failed (logged above)"
                );
            }
        });
    }

    /// Creates a sandbox whose root disk starts from an existing disk rather
    /// than its template's image.
    ///
    /// Only the template builder uses this: a build's disk after a step *is*
    /// the layer, so seeding it is how a rebuild resumes from a cached step
    /// instead of replaying the ones before it.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_seeded(
        &self,
        id: String,
        template: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        seed: Option<Seed<'_>>,
        name: String,
        request_id: String,
        template_ref: String,
        lessee: &str,
    ) -> Result<common::Sandbox, Status> {
        let began = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        let trace = OpTrace::start(Operation::Create, &id, self.config.slow_operation_threshold);
        // Claimed before provisioning, not merely checked: provisioning takes
        // seconds, so two creates of the same id (an orchestrator retry, say)
        // would otherwise both get past the check and then share one lease,
        // tap and workdir, with the second's `prepare_workdir` deleting the
        // first's rootfs out from under a running guest.
        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&id) || creating.contains_key(&id) {
                return Err(Status::already_exists(format!("sandbox {id} exists")));
            }
            creating.insert(id.clone(), FIRST_GENERATION);
        }
        // Held until the sandbox is registered, so a delete of its build
        // either refuses or happens before this create looks for it.
        let _build = match template.is_empty() {
            true => None,
            false => match self.use_build(&template).await {
                Ok(held) => Some(held),
                Err(err) => {
                    self.creating.lock().await.remove(&id);
                    return Err(err);
                }
            },
        };
        // Held until the sandbox is registered running, so a create racing
        // this one sees it either starting or running.
        let class = match self.seeded_environment(&template, seed).await.machine() {
            Ok((hypervisor, _)) => hypervisor.to_string(),
            Err(_) => String::new(),
        };
        let slot = self.hold_slot(&id, &class).await;
        let _slot = match slot {
            Ok(slot) => slot,
            Err(err) => {
                self.creating.lock().await.remove(&id);
                return Err(err);
            }
        };

        phases.mark("claim");
        let provisioned = self
            .provision_with(
                id.clone(),
                template,
                policy,
                seed,
                node_id,
                lessee,
                &mut phases,
                &trace,
            )
            .await;
        let (sandbox, disk, from_warm) = match provisioned {
            Ok(provisioned) => provisioned,
            Err(err) => {
                self.creating.lock().await.remove(&id);
                self.reports.end(&trace);
                if let Some(report) = trace.finish(Some(err.message())) {
                    crate::opreport::record_metrics(&report);
                }
                return Err(err);
            }
        };

        // Stamped before the record is taken, or the caller and the store are
        // handed a sandbox with none of the tags they asked for.
        {
            let mut stamped = sandbox.base_record.lock().unwrap();
            stamped.tags = tags;
            stamped.name = name;
            stamped.create_request_id = request_id;
            if !template_ref.is_empty() {
                stamped.template = template_ref;
            }
        }
        // Only now that the sandbox exists does its policy exist to render, so
        // its rules land here, before anything can reach it. The window a
        // recycled address inheriting the previous holder's rules would
        // open is closed at the source instead, by [`Self::delete`] returning
        // the lease only after the render that stopped naming it.
        phases.mark("stamp");
        let registered = self.register_or_discard(&sandbox, disk).await;
        self.creating.lock().await.remove(&id);
        registered?;
        phases.mark("register");
        // A create is a VM starting, whether it cold-booted or restored a warm
        // template snapshot: either way the guest begins at the image's state
        // rather than at one this sandbox left behind.
        self.emit_behind(&sandbox, EVENT_CREATED, "");
        self.open_session_behind(&sandbox, STARTED_BOOT, None);
        let record = sandbox.record();
        self.persist(&sandbox).await;
        phases.mark("persist");
        // The other half of the stop: a warm create's handshake may have
        // given up while this was still registering, when there was nothing in
        // the registry to stop. A no-op in every other case.
        self.stop_unconfirmed(&id).await;
        phases.mark("unconfirmed");
        tracing::info!(
            sandbox = id,
            warm = from_warm,
            total_ms = began.elapsed().as_millis() as u64,
            %phases,
            "create timing"
        );
        trace.import(&phases);
        // A create whose guest is still handshaking is reported once the
        // handshake settles, by the task waiting on it.
        if *sandbox.handshake.borrow() != Handshake::Pending {
            self.finish_trace(&sandbox, &trace, None);
        }
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    async fn provision_with(
        &self,
        id: String,
        template: String,
        mut policy: common::Policy,
        seed: Option<Seed<'_>>,
        node_id: String,
        lessee: &str,
        phases: &mut burrow_vmm::Phases,
        trace: &OpTrace,
    ) -> Result<(Arc<RunningSandbox>, Admitted, bool), Status> {
        let began = std::time::Instant::now();
        // The last place it can be checked before it is joined onto the
        // templates directory. The API checks it too, but every create on this
        // node funnels through here, including the ones a build starts for
        // itself, so this is the one that cannot be routed around.
        // A machine's directory carries everything, so a sandbox seeded from
        // one may name no build.
        if !(template.is_empty() && seed.is_some()) {
            crate::template::validate_name(&template)?;
        }
        let templates_dir = self.config.builds_dir();
        // The template decides the hypervisor, for this sandbox and every VM
        // it will ever run.
        let environment = self.seeded_environment(&template, seed).await;
        let (hypervisor, guest_os) = environment.machine()?;
        let seed_machine = seed.map(|Seed::Machine(dir)| dir);
        if seed_machine.is_some() && !guest_os.os().is_machine() {
            return Err(Status::failed_precondition(format!(
                "a {} guest is not created from a machine's directory",
                guest_os.as_str()
            )));
        }
        if guest_os.os().is_machine()
            && policy
                .lifetime
                .as_ref()
                .is_some_and(|lifetime| lifetime.is_memory_checkpointed)
        {
            return Err(Status::failed_precondition(MAC_MEMORY_STAYS));
        }
        let machine_dir =
            seed_machine.map_or_else(|| templates_dir.join(&template), Path::to_path_buf);
        self.require_hypervisor(hypervisor)?;
        self.require_nested_virt(
            hypervisor,
            policy.resources.as_ref().unwrap_or(&Default::default()),
        )?;
        let (guest_cpu, cpu_template) = guest_cpu(&environment, hypervisor)?;
        let kernel =
            crate::kernels::in_dir(&templates_dir.join(&template), &environment.kernel).await?;
        require_nested_kernel(
            &template,
            guest_os,
            kernel.as_ref(),
            policy.resources.as_ref().unwrap_or(&Default::default()),
        )?;
        let capabilities = self.config.capabilities(hypervisor);
        if !capabilities.runs(guest_os) {
            return Err(Status::failed_precondition(format!(
                "template {template} is a {} guest, which {hypervisor} cannot run",
                guest_os.as_str()
            )));
        }
        let layout = hypervisor.layout();
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        trace.set_hypervisor(&hypervisor.to_string());
        self.reports.begin(trace);
        crate::opreport::watch(trace, Some(burrow_vmm::GuestAddr::in_workdir(&workdir)));
        let mut resources = policy.resources.clone().unwrap_or_default();
        crate::macnode::default_shape(guest_os, &machine_dir, &mut resources)?;
        require_min_machine(&template, guest_os, crate::warm::Shape::wanted(&resources))?;
        // The disk this sandbox is provisioned: its root disk at the size
        // asked for and its data disks, or a macOS guest's clone of its
        // template's disk. Charged before anything is made, so a node that
        // cannot hold it refuses without a tap or a directory to give back.
        let disk_bytes = match crate::macnode::disk_file(guest_os) {
            Some(disk) => {
                let bytes = crate::rootdisk::provisioned_bytes(&machine_dir.join(disk));
                resources.disk_mib =
                    u32::try_from(bytes.div_ceil(burrow_common::disk::MIB)).unwrap_or(u32::MAX);
                bytes
            }
            None => {
                let image =
                    tokio::fs::metadata(templates_dir.join(&template).join(TEMPLATE_ROOTFS))
                        .await
                        .map_err(|err| {
                            Status::failed_precondition(format!("template {template:?}: {err}"))
                        })?;
                resources.disk_mib = crate::rootdisk::disk_mib(resources.disk_mib, image.len())?;
                u64::from(resources.disk_mib) * burrow_common::disk::MIB
                    + environment
                        .data_disks
                        .iter()
                        .map(|disk| disk.bytes)
                        .sum::<u64>()
            }
        };
        pin_boot_memory(&mut resources, hypervisor, guest_os)?;
        pin_boot_vcpus(&mut resources, hypervisor, guest_os)?;
        // The record says the size the disk is, not the size it defaulted to.
        policy.resources = Some(resources.clone());
        let disk = Admitted {
            _disk: self
                .admit_disk_evicting(&node_id, "create a sandbox", disk_bytes)
                .await?,
            _cpu: self.admit_new_cpu(&resources).await?,
        };
        phases.mark("checks");

        // A seeded disk has to survive into the guest untouched, and the warm
        // path stages its own disk, so it is not usable here. Nor is a warm
        // snapshot of the wrong shape: restoring it would give the caller
        // different cpu, memory or disk than they asked for, with no error to
        // say so.
        // Taken before any resource is, so a volume conflict fails the create
        // without a tap, an address or a directory to give back.
        crate::volume::validate_mounts(&policy.volumes)?;
        self.storage.require_volumes(&policy.volumes)?;
        self.claim_volumes(&id, &policy.volumes, guest_os).await?;
        // The claims above are the first thing this create holds, so the guard
        // starts here: everything taken from now on is given back by it, and
        // every failure below answers through [`Provisioning::fail`].
        let mut guard = Provisioning::new(self, &id, &workdir);
        let mut policy = policy;
        let sources = match self
            .storage
            .volume_sources(&mut policy.volumes, false)
            .await
        {
            Ok(sources) => sources,
            Err(err) => return Err(guard.fail(err).await),
        };
        phases.mark("volumes");

        // A warm snapshot was taken without volumes, so they can only reach a
        // sandbox restored from one by being hotplugged; where they cannot
        // be, it boots cold and takes them at boot.
        //
        // A snapshot with a smaller disk than asked for is restored and its
        // disk grown, where the guest's disk can grow live; one with a larger
        // disk cannot be shrunk under the guest, so that create boots.
        let wanted = crate::warm::Shape::wanted(&resources);
        let is_warmable = !policy.is_console_verbose
            && !resources.is_nested_virt_enabled
            && capabilities.is_warm_pool_supported
            && (capabilities.is_drive_hotplug_supported
                || crate::volume::block_mounts(&policy.volumes)
                    .next()
                    .is_none());
        let found = match is_warmable {
            true => crate::warm::find(&templates_dir, &template, hypervisor, wanted).await,
            false => None,
        };
        if is_warmable && found.is_none() {
            self.rebuild_in_background_if_broken(&template, hypervisor, wanted);
        }
        // Why a create that boots cold could not restore, for the create-path
        // metric.
        let mut cold_reason = if policy.is_console_verbose {
            "console_verbose"
        } else if resources.is_nested_virt_enabled {
            "nested_virt"
        } else if !capabilities.is_warm_pool_supported {
            "hypervisor"
        } else if !is_warmable {
            "volumes"
        } else if found.is_none() {
            "no_snapshot"
        } else {
            "shape"
        };
        let warm = found.filter(|warm| {
            (warm.shape.disk_mib == wanted.disk_mib
                || (warm.shape.disk_mib < wanted.disk_mib
                    && capabilities.is_live_disk_growth_supported))
                && warm.cpu == crate::cpuid::warm_tag(environment.host_cpu, guest_cpu.as_ref())
        });
        let from_warm = warm.is_some();
        phases.mark("warm_find");
        let is_standby_fit = capabilities.is_standby_supported
            && lessee.is_empty()
            && !guest_os.os().is_machine()
            && crate::volume::block_mounts(&policy.volumes)
                .next()
                .is_none();
        let standby = match warm
            .as_ref()
            .filter(|warm| is_standby_fit && warm.shape.disk_mib == wanted.disk_mib)
        {
            Some(snapshot) => self.take_standby(snapshot, &id, &workdir).await,
            None => None,
        };
        if standby.is_some() {
            phases.mark("standby");
        }
        // Before the lease, tap and disk, so a boot waiting its turn holds none.
        if !from_warm {
            match self.cold_boots.admit(&id).await {
                Ok(slot) => guard.cold_boot = Some(slot),
                Err(err) => return Err(guard.fail(err).await),
            }
            phases.mark("cold_boot_queue");
        }

        // Networking: one address on a dedicated tap. The guest configures
        // itself from the kernel command line, so no DHCP client is needed.
        // The address is taken first because the tap is named after it.
        let lease = match &standby {
            Some(standby) => standby.lease,
            None => match self.net.allocate_lease(&id).await {
                Ok(lease) => lease,
                Err(err) => return Err(guard.fail(err).await),
            },
        };
        phases.mark("ipam");

        // A backend without a tap gets no interface at all, and an empty name
        // that nothing tears down.
        let tap_timed = timed(async {
            match capabilities.is_tap_networked {
                true => {
                    self.net
                        .create_tap(
                            &lease,
                            hypervisor,
                            self.config.jail_owner(hypervisor, lease.index),
                        )
                        .await
                }
                false => Ok(String::new()),
            }
        });
        let tap_name = match capabilities.is_tap_networked {
            true => tap::tap_name(&lease),
            false => String::new(),
        };
        let is_machine = guest_os.os().is_machine();
        // A warm snapshot was captured with the sandbox's own disk alone, so a
        // restore must describe exactly that; the volumes are hotplugged once
        // it is running. A cold boot hotplugs them too, once its agent is up.
        let spec_for = |is_warm: bool| {
            let is_hotplugged = is_warm || (capabilities.is_drive_hotplug_supported && !is_machine);
            let boot_volumes: &[common::VolumeMount] =
                if is_hotplugged { &[] } else { &policy.volumes };
            let mut spec = crate::spec::sandbox(
                &self.config,
                &crate::spec::Guest {
                    id: &id,
                    workdir: &workdir,
                    hypervisor,
                    guest_os,
                    root: environment.root(),
                    lease: &lease,
                    tap: &tap_name,
                },
                &crate::spec::Sandbox {
                    resources: &resources,
                    volumes: boot_volumes,
                    systemd: environment.booted_systemd(),
                    is_console_verbose: policy.is_console_verbose,
                    is_tpm: environment.tpm,
                    display: environment.display,
                    bandwidth: crate::bandwidth::of(Some(&policy)),
                    disk_io: crate::diskio::of(Some(&policy)),
                },
            );
            spec.cpu.template = cpu_template.clone();
            spec
        };

        // May come back false: a snapshot swapped out or evicted since it was
        // found, or one with a file gone, which is rebuilt. A cold boot is
        // slower, not wrong, and is a far better answer than failing the
        // create.
        let mut is_warm = from_warm;
        if let Some(snapshot) = warm.as_ref().filter(|_| standby.is_none()) {
            let mut linked = burrow_vmm::Phases::start();
            match crate::warm::link_warm(
                &templates_dir,
                &template,
                snapshot,
                &workdir,
                lessee,
                &mut linked,
            )
            .await
            {
                // A TPM template's snapshot brings the TPM every sandbox
                // made from it starts with.
                Ok(()) => {
                    if let Err(err) = crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await {
                        return Err(guard.fail(err).await);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    tracing::warn!(
                        template = %template, %err,
                        "warm snapshot is not there to stage; booting cold"
                    );
                    self.rebuild_in_background_if_broken(&template, hypervisor, wanted);
                    is_warm = false;
                    cold_reason = "no_snapshot";
                    match self.cold_boots.admit(&id).await {
                        Ok(slot) => guard.cold_boot = Some(slot),
                        Err(err) => return Err(guard.fail(err).await),
                    }
                }
                Err(err) => {
                    return Err(guard
                        .fail(Status::internal(format!("staging warm snapshot: {err}")))
                        .await);
                }
            }
        }
        tracing::Span::current().record("from_warm", is_warm);
        match (standby.is_some(), is_warm) {
            (true, _) => crate::metrics::record_create("standby", ""),
            (false, true) => crate::metrics::record_create("warm", ""),
            (false, false) => crate::metrics::record_create("cold", cold_reason),
        }

        let mut is_learning = false;
        let started_vm = if let Some(standby) = standby {
            // Everything but this sandbox's own was made for the standby:
            // what is left is its key, its limits, its rules and running it.
            is_learning = standby.is_learning;
            let mut vm = standby.vm;
            let mut spec = spec_for(true);
            if tokio::fs::try_exists(workdir.join(crate::warm::PREFETCH_PLAN))
                .await
                .unwrap_or(false)
            {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
            let boot_spec = spec.clone();
            guard.tap = Some(tap_name.clone());
            let bound = async {
                self.secrets.keys().prepare(&id, &mut spec).await?;
                vm.move_to(workdir.clone(), id.clone(), spec.seal.clone())
                    .map_err(|err| Status::internal(format!("taking over a standby: {err}")))?;
                if spec.cgroup_root.is_some() {
                    vm.set_limits(&spec.limits.uncapped())
                        .map_err(|err| Status::internal(format!("limiting the vm: {err}")))?;
                }
                // The standby was restored with neither limited.
                if let Some(net) = spec
                    .devices
                    .net
                    .as_ref()
                    .filter(|net| net.bandwidth != crate::bandwidth::of(None))
                {
                    vm.set_bandwidth(&net.bandwidth)
                        .await
                        .map_err(|err| Status::internal(format!("limiting the nic: {err}")))?;
                }
                if spec.devices.disk_io != crate::diskio::of(None) {
                    vm.set_disk_io(&spec.devices.disk_io)
                        .await
                        .map_err(|err| Status::internal(format!("limiting the drives: {err}")))?;
                }
                vm.resume()
                    .await
                    .map_err(|err| Status::internal(format!("resuming the standby: {err}")))
            };
            let ruled = Ruled {
                id: id.clone(),
                tap: tap_name.clone(),
                lease,
                hypervisor,
                record: common::Sandbox {
                    id: id.clone(),
                    state: common::SandboxState::Running as i32,
                    policy: Some(policy.clone()),
                    guest_ip: lease.guest_ip.to_string(),
                    ..Default::default()
                },
                rules: Rules::TakenOver(standby.id.clone()),
            };
            let ((bound, bind_ms), (rules, rules_ms)) =
                tokio::join!(timed(bound), timed(self.rule_ahead(ruled)));
            phases.mark("stage");
            phases.add("bind", bind_ms);
            phases.add("rules", rules_ms);
            match bound.and(rules) {
                Ok(()) => Ok((vm, boot_spec, Default::default())),
                Err(err) => {
                    guard.vm = Some(vm);
                    return Err(guard.fail(err).await);
                }
            }
        } else if is_warm && !is_machine {
            // Everything but the disk is linked and handed to the jail first,
            // so the VMM starts while the disk is copied and the tap is made:
            // nothing reads the disk before the snapshot loads, and nothing is
            // chowned once the jailer is at work in the directory.
            if let Err(err) = self
                .storage
                .finish_workdir(
                    &workdir,
                    hypervisor,
                    lease.index,
                    true,
                    &policy.volumes,
                    &sources,
                )
                .await
            {
                return Err(guard.fail(err).await);
            }
            let mut spec = spec_for(true);
            spec.restore.memory.is_filled = guest_os.profile().is_restored_whole;
            // Only when the template was profiled.
            if capabilities.is_lazy_memory_supported
                && tokio::fs::try_exists(workdir.join(crate::warm::PREFETCH_PLAN))
                    .await
                    .unwrap_or(false)
            {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
            if let Err(err) = self.net.usernets.attach(&id, &lease, &mut spec) {
                return Err(guard.fail(err).await);
            }
            let boot_spec = spec.clone();
            record_working_set(&mut spec, self.config.object_store.is_some());
            let snapshot = warm.as_ref().expect("a warm create has its snapshot");
            is_learning = capabilities.is_lazy_memory_supported
                && crate::warm::is_learning(&snapshot.dir, lessee).await;
            if is_learning {
                spec.restore.memory.record_early = Some(crate::warm::EARLY_SET.to_string());
            }
            // A disk grown under the restored guest has the guest grow its
            // filesystem, which a low request rate would stretch past the
            // agent timeout, so the drives start unlimited as on a cold boot.
            let deferred = match snapshot.shape.disk_mib < wanted.disk_mib {
                true => crate::diskio::defer(&mut spec),
                false => Default::default(),
            };
            phases.mark("link");

            let owner = self.config.jail_owner(hypervisor, lease.index);
            let disk = async {
                let mut timed = burrow_vmm::Phases::start();
                crate::warm::clone_warm_disk(snapshot, &workdir, &mut timed).await?;
                if owner.is_some() {
                    for disk in crate::warm::disks(&workdir) {
                        burrow_vmm::beneath::own(&workdir.join(disk), owner, 0o600)?;
                    }
                }
                timed.mark("chown");
                Ok::<_, std::io::Error>(timed)
            };
            // The rules need only the lease, the tap's name and the policy, so
            // they are applied alongside too. A tap no rule names has every
            // packet dropped, so the guest has no network until they land,
            // and the create still waits for them.
            let ruled = Ruled {
                id: id.clone(),
                tap: tap_name.clone(),
                lease,
                hypervisor,
                record: common::Sandbox {
                    id: id.clone(),
                    state: common::SandboxState::Running as i32,
                    policy: Some(policy.clone()),
                    guest_ip: lease.guest_ip.to_string(),
                    ..Default::default()
                },
                rules: Rules::Own,
            };
            // Recorded before anything is awaited, so a create dropped part
            // way still has its tap taken down; removing one never made is a
            // no-op.
            guard.tap = Some(tap_name.clone()).filter(|name| !name.is_empty());
            // On a task of its own, as the rules are, so starting the VMM is
            // not held up by the work the others do on this one. Dropped, it
            // kills the VMM it made.
            let launch = async {
                let mut spec = spec;
                self.secrets
                    .keys()
                    .prepare(&id, &mut spec)
                    .await
                    .map_err(|err| std::io::Error::other(err.message().to_string()))?;
                tokio::spawn(Vm::launch(spec))
                    .await
                    .map_err(|err| burrow_vmm::Error::from(std::io::Error::other(err)))?
            };
            let (disk, (tap, tap_ms), (launched, launch_ms), (rules, rules_ms)) = tokio::join!(
                disk,
                tap_timed,
                timed(launch),
                timed(self.rule_ahead(ruled))
            );
            // Recorded before anything is inspected: the tap may well have
            // come up alongside a failure, and an interface belonging to a
            // sandbox that never existed must not be left behind.
            phases.mark("stage");
            phases.add("tap", tap_ms);
            phases.add("launch", launch_ms);
            phases.add("rules", rules_ms);
            let failed = match (&disk, &tap, rules) {
                (Err(err), _, _) => Some(Status::internal(format!("staging warm snapshot: {err}"))),
                (_, Err(err), _) => Some(Status::internal(format!("tap setup: {err}"))),
                (_, _, Err(err)) => Some(err),
                _ => None,
            };
            let launched = match (launched, failed) {
                (Ok(launched), None) => launched,
                (Ok(launched), Some(err)) => {
                    launched.abandon().await;
                    return Err(guard.fail(err).await);
                }
                (Err(err), failed) => {
                    let err = failed
                        .unwrap_or_else(|| Status::internal(format!("warm restore failed: {err}")));
                    return Err(guard.fail(err).await);
                }
            };
            if let Ok(disk) = &disk {
                phases.append(disk);
            }
            // The override points the snapshotted interface at this sandbox's
            // own tap; the address inside the guest is corrected on handshake.
            launched
                .load(true)
                .await
                .map(|vm| (vm, boot_spec, deferred))
                .map_err(|err| {
                    self.discard_unrestorable_warm(snapshot, &template, &workdir, hypervisor, &err);
                    Status::internal(format!("warm restore failed: {err}"))
                })
        } else {
            // Copying a root disk is disk work and programming a tap is
            // netlink, so they run together rather than one after the other.
            let stage = async {
                let mut staged = burrow_vmm::Phases::start();
                if is_machine {
                    if let Some(snapshot) = warm.as_ref().filter(|_| is_warm) {
                        crate::warm::clone_warm_disk(snapshot, &workdir, &mut staged)
                            .await
                            .map_err(|err| {
                                Status::internal(format!("staging warm snapshot: {err}"))
                            })?;
                    }
                    let root = self.inspection_ca_for(&policy);
                    crate::macnode::prepare(&machine_dir, &workdir, &root)
                        .await
                        .map_err(|err| {
                            Status::failed_precondition(format!("template {template:?}: {err}"))
                        })?;
                    if seed_machine.is_some() {
                        crate::oci::keep_environment(&workdir, &environment)
                            .await
                            .map_err(|err| {
                                Status::internal(format!("keeping the image environment: {err}"))
                            })?;
                    }
                    staged.mark("disk");
                } else {
                    storage::prepare_workdir(
                        &templates_dir.join(&template),
                        &workdir,
                        guest_os,
                        &self.config.cloud_hypervisor.firmware,
                    )
                    .await
                    .map_err(|err| {
                        Status::failed_precondition(format!("template {template:?}: {err}"))
                    })?;
                    let disk = workdir.join(crate::rootdisk::ROOT_DISK);
                    self.storage
                        .spares
                        .take(
                            &templates_dir,
                            &template,
                            &disk,
                            disk_wanted(&id, guest_os, resources.disk_mib),
                        )
                        .await?;
                    crate::datadisk::clone_images(&workdir)
                        .await
                        .map_err(|err| Status::internal(format!("making the data disks: {err}")))?;
                    staged.mark("disk");
                    // Windows takes a name only at boot: written in first,
                    // it boots under it.
                    match guest_os.os() {
                        burrow_vmm::GuestOs::Windows => {
                            crate::rootdisk::name_windows(&disk, &guestconn::hostname(&id)).await;
                            staged.mark("name");
                        }
                        burrow_vmm::GuestOs::Linux | burrow_vmm::GuestOs::MacOs => {}
                    }
                }
                self.storage
                    .finish_workdir(
                        &workdir,
                        hypervisor,
                        lease.index,
                        is_warm,
                        &policy.volumes,
                        &sources,
                    )
                    .await?;
                staged.mark("jail");
                Ok::<_, Status>(staged)
            };
            let (staged, (tap, tap_ms)) = tokio::join!(stage, tap_timed);
            guard.tap = tap.as_ref().ok().filter(|name| !name.is_empty()).cloned();
            let staged = match staged {
                Ok(staged) => staged,
                Err(err) => return Err(guard.fail(err).await),
            };
            if let Err(err) = tap {
                return Err(guard
                    .fail(Status::internal(format!("tap setup: {err}")))
                    .await);
            }
            phases.mark("stage");
            phases.add("tap", tap_ms);
            phases.append(&staged);
            let mut spec = spec_for(is_warm);
            if let Err(err) = self.net.usernets.attach(&id, &lease, &mut spec) {
                return Err(guard.fail(err).await);
            }
            let boot_spec = spec.clone();
            if let Err(err) = self.secrets.keys().prepare(&id, &mut spec).await {
                return Err(guard.fail(err).await);
            }
            record_working_set(&mut spec, self.config.object_store.is_some());
            if !is_warm
                && let Err(err) = crate::boot::take_initramfs(&spec, &self.config.initramfs).await
            {
                let err = Status::internal(format!("linking the initramfs: {err}"));
                return Err(guard.fail(err).await);
            }
            phases.mark("spec");
            let deferred = match is_warm {
                true => Default::default(),
                false => crate::diskio::defer(&mut spec),
            };
            match is_warm {
                true => Vm::restore(spec, true).await.map_err(|err| {
                    if let Some(snapshot) = &warm {
                        self.discard_unrestorable_warm(
                            snapshot, &template, &workdir, hypervisor, &err,
                        );
                    }
                    Status::internal(format!("warm restore failed: {err}"))
                }),
                false => Vm::boot(spec)
                    .await
                    .map_err(|err| Status::internal(format!("boot failed: {err}"))),
            }
            .map(|vm| (vm, boot_spec, deferred))
        };
        let from_warm = is_warm;
        let started = std::time::Instant::now();
        let (mut boot_spec, deferred_disk_io) = match started_vm {
            Ok((vm, boot_spec, deferred)) => {
                guard.vm = Some(vm);
                if from_warm {
                    self.restored_warm(&workdir, hypervisor);
                }
                if let Some(snapshot) = warm.as_ref().filter(|_| is_learning) {
                    learn_behind(
                        snapshot.dir.clone(),
                        workdir.clone(),
                        hypervisor,
                        lessee.to_string(),
                    );
                }
                if let Some(snapshot) = warm.as_ref().filter(|_| from_warm && is_standby_fit) {
                    self.standby_behind(&template, snapshot, &environment, guest_os);
                }
                (boot_spec, deferred)
            }
            Err(err) => return Err(guard.fail(err).await),
        };
        // A warm create waits for its guest only when limits go on once the
        // guest has grown its filesystem.
        let is_awaited = !from_warm || !deferred_disk_io.is_unlimited();
        trace.attach(guard.vm().probe());
        phases.mark("vmm");
        phases.append(&guard.vm().phases());
        // Dialled as soon as there is a guest to dial, so the wait for it to
        // wake runs alongside the rest of the create and its registration
        // rather than after them.
        if !is_awaited {
            guard.dialing = Some(tokio::spawn(guestconn::connect_when_ready(
                guard.vm().guest(),
                self.config.agent_timeout(guest_os),
            )));
        }

        let warm_origin = warm.as_ref().filter(|_| from_warm).map(|warm| WarmOrigin {
            template: template.clone(),
            dir: warm.dir.clone(),
            shape: warm.shape,
        });
        // A snapshot taken on a smaller disk than this sandbox asked for: the
        // disk grows under the running guest, as a live resize would, and the
        // guest grows its filesystem once it has handshaken.
        let grow_to = warm
            .filter(|warm| from_warm && warm.shape.disk_mib < wanted.disk_mib)
            .map(|_| u64::from(wanted.disk_mib) * burrow_common::disk::MIB);
        if let Some(bytes) = grow_to {
            let grown = async {
                crate::rootdisk::grow(&workdir.join(crate::rootdisk::ROOT_DISK), wanted.disk_mib)
                    .await?;
                guard
                    .vm()
                    .resize_disk("rootfs", bytes)
                    .await
                    .map_err(|err| Status::internal(format!("growing the warm disk: {err}")))
            }
            .await;
            if let Err(err) = grown {
                return Err(guard.fail(err).await);
            }
        }

        // Attached before the handshake, which is what tells the guest to rescan
        // its bus and mount them: firecracker cannot notify the guest itself.
        if from_warm
            && let Err(err) =
                storage::attach_volumes(guard.vm(), &policy.volumes, 0, guest_os).await
        {
            return Err(guard.fail(err).await);
        }

        phases.mark("attach");
        // What a guest still has to be told. Assembled before any clock starts,
        // because reading host entropy and the image's trust bundles is host
        // work and charging it to the guest would hide what the guest costs.
        let request = guestconn::handshake_full(
            from_warm,
            self.net.guest_network(
                &lease,
                &[],
                hypervisor.capabilities().is_tap_networked,
                from_warm || guest_os.profile().is_network_in_handshake,
            ),
            self.inspection_ca_for(&policy),
            self.trust_bundles_for(&template, &policy).await,
            crate::volume::agent_mounts(&policy.volumes, guest_os, environment.data_disks.len()),
            &id,
        );
        let request = guestconn::desktop(request, &environment);
        let inspected = !request.inspection_ca_pem.is_empty();
        let inspection_root = self.inspection_root_of(&request);
        phases.mark("request");

        // A warm create does not wait for the guest to answer. The round trip
        // is most of what it costs, and all of it benefits code running
        // *inside* the guest, which cannot run until someone execs; every exec
        // goes through [`RunningSandbox::agent`], which waits for the handshake
        // first.
        //
        // A cold boot still waits. It has already paid a kernel boot, so the
        // round trip is noise beside it, and its trust store is installed by
        // this handshake rather than baked into a snapshot, which makes waiting
        // the only way to know an inspected sandbox can verify the proxy. So
        // does a warm create whose disk grew and whose drives are unlimited
        // until the guest has grown its filesystem.
        let vmm_ready = std::time::Instant::now();
        let (handshake, agent_up, vsock_up, handshake_ms, guest_timing, handshook) = if !is_awaited
        {
            (
                Arc::new(tokio::sync::watch::channel(Handshake::Pending).0),
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                burrow_proto::guest::v1::GuestResumeTiming::default(),
                None,
            )
        } else {
            // A VM that never produces a reachable agent is useless; tear it
            // down rather than leaving an unusable sandbox in the registry. The
            // first connection that succeeds is kept, rather than probing with
            // one and then dialling another.
            let connected = guestconn::connect_unless_crashed(
                guard.vm().guest(),
                &workdir,
                self.config.agent_timeout(guest_os),
            )
            .await;
            guard.cold_boot = None;
            let (agent, accepted_at) = match connected {
                Ok(ready) => ready,
                Err(err) => {
                    let failure = NoAgent::Unreachable(
                        self.config.agent_timeout(guest_os),
                        error_chain(&*err),
                    );
                    let reason = no_agent_reason(guard.vm_mut(), failure).await;
                    return Err(guard.fail(Status::internal(reason)).await);
                }
            };
            let agent_up = vmm_ready.elapsed();
            if !from_warm
                && capabilities.is_drive_hotplug_supported
                && !is_machine
                && let Err(err) =
                    storage::attach_volumes(guard.vm(), &policy.volumes, 0, guest_os).await
            {
                return Err(guard.fail(err).await);
            }
            // Guest wake proper: the VM resuming far enough for the agent's
            // vsock listener to accept. What is left of `agent_up` is the
            // HTTP/2 handshake the guest's gRPC server does on top of it.
            let vsock_up = accepted_at.map_or(agent_up, |at| at.duration_since(vmm_ready));
            let handshake_began = std::time::Instant::now();
            // A failed handshake gets the same teardown as a failed connect. It
            // did not, and a template that reliably fails to handshake would
            // exhaust the node's taps and addresses one create at a time.
            let (mut agent, response) = match guestconn::handshake_upgrading(
                agent,
                guard.vm().guest(),
                request.clone(),
                self.config.upgrade_for(guest_os.os()),
                self.config.agent_timeout(guest_os),
                trace,
            )
            .await
            {
                Ok(answered) => answered,
                Err(err) => {
                    let failure = NoAgent::Handshake(err.message().to_string());
                    let reason = no_agent_reason(guard.vm_mut(), failure).await;
                    return Err(guard.fail(Status::internal(reason)).await);
                }
            };
            if let Some(size_bytes) = grow_to {
                let grow_began = std::time::Instant::now();
                let grown = tokio::time::timeout(
                    self.config.agent_timeout(guest_os),
                    grow_root_disk(&mut agent, &id, size_bytes),
                )
                .await;
                let failed = match grown {
                    Ok(Ok(_)) => None,
                    Ok(Err(status)) => Some(status.message().to_string()),
                    Err(_) => Some("timed out".to_string()),
                };
                if let Some(reason) = failed {
                    return Err(guard
                        .fail(Status::internal(format!(
                            "growing the guest's filesystem: {reason}"
                        )))
                        .await);
                }
                phases.add("grow", grow_began.elapsed());
            }
            let (guest_timing, features) = (
                response.timing.unwrap_or_default(),
                crate::guestconn::features(response.features),
            );
            if let Err(err) = crate::diskio::apply(guard.vm_mut(), &deferred_disk_io).await {
                return Err(guard.fail(err).await);
            }
            start_cpu_cap(guard.vm(), &boot_spec.limits, &id);
            (
                settled(),
                agent_up,
                vsock_up,
                handshake_began.elapsed(),
                guest_timing,
                Some((agent, features)),
            )
        };
        // The channel the handshake went over is the one the first exec
        // would otherwise dial for itself.
        let (agent_channel, features) = handshook.unzip();

        phases.mark("agent");
        // Nothing below this line can fail, so it is where the sandbox takes
        // over what the guard was holding on its behalf.
        let dialing = guard.dialing.take();
        let vm = guard.keep().expect("a create that reaches here has a vm");
        storage::describe_volumes(&mut boot_spec, &policy.volumes, guest_os);

        let record = common::Sandbox {
            id: id.clone(),
            node_id,
            build_digest: crate::template::record_digest(&template),
            template,
            state: common::SandboxState::Running as i32,
            policy: Some(policy),
            created_at_unix_ms: burrow_common::unix_now_ms(),
            guest_ip: lease.guest_ip.to_string(),
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            template_kind: guest_os.kind().as_str().to_string(),
            template_boot: guest_os.boot().as_str().to_string(),
            inspection_root_digest: inspection_root,
            kernel,
            is_tpm: environment.tpm,
            display: environment.display.map(crate::oci::Display::to_proto),
            guest_cpu,
            // Tags and name are stamped a moment later by the caller's
            // create; usage, reachability and the handshake are filled in
            // from the live sandbox on every read.
            ..Default::default()
        };

        // The one-line summary, unchanged in shape: VM, guest wake, handshake,
        // and the whole of the create including the host work before the VM.
        tracing::info!(
            sandbox = id,
            warm = from_warm,
            vmm_ms = vm.boot_latency().as_millis() as u64,
            agent_up_ms = agent_up.as_millis() as u64,
            handshake_ms = handshake_ms.as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            provision_ms = began.elapsed().as_millis() as u64,
            "sandbox running"
        );
        // The breakdown behind it. Every field is already-collected arithmetic,
        // so this costs nothing when the level is off.
        tracing::debug!(
            sandbox = id,
            warm = from_warm,
            inspected,
            // The VM, and the wait for a guest to answer on it.
            vmm_ms = vm.boot_latency().as_millis() as u64,
            agent_up_ms = agent_up.as_millis() as u64,
            vsock_up_ms = vsock_up.as_millis() as u64,
            h2_ms = (agent_up - vsock_up).as_millis() as u64,
            // Inside the guest, as the agent reported it.
            guest_parked_us = guest_timing.parked_us,
            guest_accept_to_call_us = guest_timing.accept_to_call_us,
            guest_reseed_us = guest_timing.reseed_us,
            guest_clock_us = guest_timing.clock_us,
            guest_trust_us = guest_timing.trust_us,
            guest_trust_read_us = guest_timing.trust_read_us,
            guest_trust_scan_us = guest_timing.trust_scan_us,
            guest_trust_write_us = guest_timing.trust_write_us,
            guest_network_us = guest_timing.network_us,
            guest_identity_us = guest_timing.identity_us,
            guest_handshake_us = guest_timing.total_us,
            handshake_ms = handshake_ms.as_millis() as u64,
            "create breakdown"
        );
        let sandbox = Arc::new(RunningSandbox {
            id: record.id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(record.clone()),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
            vm: Arc::new(Mutex::new(Some(vm))),
            retiring: Default::default(),
            spec: std::sync::Mutex::new(boot_spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            agent_channel: Mutex::new(agent_channel),
            agent_features: Mutex::new(features),
            agent_timeout: self.config.agent_timeout(guest_os),
            handshake,
            // A warm-created sandbox already restores from the template's
            // memory file, so its first suspend has a base to diff against.
            memory_chain: Mutex::new(if from_warm {
                layout.memory.map(String::from).into_iter().collect()
            } else {
                Vec::new()
            }),
            usage: std::sync::Mutex::new(Usage::default()),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&record.id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: tap_name,
        });
        // Started only once the sandbox exists, so the task can hand the
        // channel it handshook on to whoever needs the guest next.
        if !is_awaited {
            spawn_handshake(
                self,
                &sandbox,
                request,
                grow_to,
                dialing,
                self.config.agent_timeout(guest_os),
                warm_origin,
                trace.clone(),
            );
        }
        phases.mark("record");
        Ok((sandbox, disk, from_warm))
    }

    /// The environment a create runs with: a seeding machine's own where it
    /// carries one, and its template's otherwise.
    async fn seeded_environment(
        &self,
        template: &str,
        seed: Option<Seed<'_>>,
    ) -> crate::oci::ImageEnvironment {
        match seed {
            Some(Seed::Machine(dir)) => {
                crate::oci::sandbox_environment(&self.config.data_dir, dir, template).await
            }
            _ => self.image_environment(template).await,
        }
    }
}

/// Folds what a warm-created guest faults on in its first moments into its
/// snapshot's plan, once they are over.
fn learn_behind(dir: PathBuf, workdir: PathBuf, hypervisor: Hypervisor, lessee: String) {
    tokio::spawn(async move {
        tokio::time::sleep(burrow_vmm::EARLY_WINDOW + std::time::Duration::from_secs(1)).await;
        match crate::warm::learn(&dir, &workdir, hypervisor, &lessee).await {
            Ok(added) => tracing::debug!(dir = %dir.display(), added, "prefetch plan learned"),
            Err(err) => tracing::debug!(dir = %dir.display(), %err, "prefetch plan not learned"),
        }
    });
}
