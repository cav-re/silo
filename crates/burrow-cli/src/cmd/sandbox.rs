use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;

use crate::client::{Client, issuing_access};
use crate::cmd::access::AccessFlags;
use crate::cmd::config::{
    BandwidthFlags, DiskIoFlags, HostLimitFlags, bandwidth_text, disk_io_text, host_limits_text,
};
use crate::cmd::exec::connect_shell;
use crate::cmd::network::{
    NetworkFlags, describe_ingress_rule, describe_port_rule, describe_rule, network_policy,
    parse_memberships,
};
use crate::cmd::ports::publish_ports;
use crate::cmd::stats::usage_line;
use crate::cmd::templates::{BuildSource, DiskFlags};
use crate::cmd::volumes::parse_mounts;
use crate::exit::exit_status;
use crate::format::{
    age, bytes, format_tags, pairs_json, rfc3339_from_unix_ms, short_digest, short_reference,
    truncate,
};
use crate::parse::{parse_pairs, parse_resolution, parse_size_mib, parse_wait};
use crate::timing;

#[derive(ClapArgs)]
pub struct CreateArgs {
    #[command(flatten)]
    create: CreateFlags,
    /// A VM to migrate into the sandbox: libvirt:DOMAIN or
    /// kubevirt:NAMESPACE/VM. Its boot disk becomes a disk template, named
    /// after the VM, and the sandbox is created from it with the VM's name,
    /// vCPUs and memory unless --name, --vcpus or --mem-mib is given.
    #[arg(
        long,
        value_parser = crate::cmd::templates::parse_vm_source,
        conflicts_with_all = ["template", "snapshot"],
    )]
    from: Option<BuildSource>,
    #[command(flatten)]
    disk: DiskFlags,
    /// Open an interactive shell in the sandbox once it is running.
    #[arg(long = "connect")]
    is_connecting: bool,
}

#[derive(ClapArgs)]
pub struct PsArgs {
    /// Include sandboxes that are not running: stopped, suspended, failed
    /// and lost ones.
    #[arg(long = "all", short = 'a')]
    is_all_shown: bool,
    /// Show only sandboxes carrying this key=value tag.
    #[arg(long)]
    tag: Option<String>,
    /// Show only sandboxes of this lessee.
    #[arg(long)]
    lessee: Option<String>,
}

#[derive(ClapArgs)]
pub struct InspectArgs {
    id: String,
    /// Emit the record as JSON instead of the readable field list.
    #[arg(long = "json")]
    is_json_requested: bool,
    /// Show where the sandbox's latest create, boot, resume, suspend
    /// and exec start spent their time instead, with the latest slow one of each
    /// and the host and guest evidence its node gathered for it.
    #[arg(long = "operations")]
    is_operations_requested: bool,
    /// With --operations, also measure the host and ask the guest now, over
    /// about a second.
    #[arg(long = "probe", requires = "is_operations_requested")]
    is_probed: bool,
}

#[derive(ClapArgs)]
pub struct ForkArgs {
    /// Sandbox to fork. It keeps running.
    id: String,
    /// Name for the child, usable in place of its id from then on. A fork
    /// never inherits its source's name: names are unique.
    #[arg(long)]
    name: Option<String>,
    /// Egress policy for the child. Without any network flag it inherits
    /// the source's.
    #[command(flatten)]
    network: NetworkFlags,
    /// Exec and file access for the child. Without any of these flags it
    /// inherits the source's.
    #[command(flatten)]
    access: AccessFlags,
    /// Require the source's node to carry this key=value label. A fork is
    /// built where its source is, so a mismatch is refused rather than
    /// moved. Repeatable.
    #[arg(long = "node-label")]
    node_labels: Vec<String>,
    /// vCPUs for the child, brought online or taken offline once it
    /// restores, within the source's max vCPUs. Omitted keeps the
    /// source's.
    #[arg(long)]
    vcpus: Option<u32>,
    /// Memory for the child: MiB, or a number with m or g. Plugged or
    /// unplugged once it restores, within the source's max memory and
    /// not below what it booted with. Omitted keeps the source's.
    #[arg(long = "mem-mib", alias = "mem", value_parser = parse_size_mib)]
    mem_mib: Option<u32>,
    /// Root disk for the child: MiB, or a number with m or g. Grown once
    /// it restores; never smaller than the source's.
    #[arg(long = "disk-mib", alias = "disk", value_parser = parse_size_mib)]
    disk_mib: Option<u32>,
    /// Bandwidth for the child. A direction without a flag inherits the
    /// source's.
    #[command(flatten)]
    bandwidth: BandwidthFlags,
    /// Disk I/O for the child. A rate and burst pair without a flag
    /// inherits the source's.
    #[command(flatten)]
    disk_io: DiskIoFlags,
    /// Refuse when a suspended source's memory cannot be restored on its
    /// node, rather than booting the child cold on a copy of its disk.
    #[arg(long = "require-memory")]
    is_memory_required: bool,
}

#[derive(ClapArgs)]
pub struct MoveArgs {
    id: String,
    /// The node to move to; omitted places it like a create.
    #[arg(long)]
    node: Option<String>,
    /// Require the destination to carry this key=value label, when no
    /// node is named. Repeatable.
    #[arg(long = "node-label")]
    node_labels: Vec<String>,
    /// Clear the sandbox's --cpuset-cpus for the move. Without it, a
    /// destination missing a pinned CPU is passed over, and a named one
    /// is refused before anything is suspended.
    #[arg(long)]
    drop_cpuset: bool,
}

#[derive(ClapArgs)]
pub struct SessionsArgs {
    id: String,
}

pub async fn create(
    mut client: Client,
    CreateArgs {
        create,
        from,
        disk,
        is_connecting: connect,
    }: CreateArgs,
) -> anyhow::Result<()> {
    let publish = create.publish.clone();
    let mut request = create_request(create)?;
    if let Some(vm) = from {
        request.template = migrate_vm(&mut client, &mut request, vm, disk).await?;
    }
    let request = match connect {
        true => issuing_access(request),
        false => request,
    };
    let mut sandbox = client.create_sandbox(request).await?.into_inner();
    if sandbox.name.is_empty() {
        println!("{}", sandbox.id);
    } else {
        println!("{} ({})", sandbox.id, sandbox.name);
    }
    warn_memory_discarded(&sandbox);
    print_remote_desktop(&sandbox, true);
    // The sandbox is already there, so a port that could not be
    // published is a partial result, not a failed create: say which
    // one, keep the sandbox, and exit nonzero.
    if !publish_ports(&mut client, &sandbox.id, &publish).await? {
        std::process::exit(1);
    }
    if connect {
        let grant = sandbox.access.take();
        let code = connect_shell(&client, &sandbox.id, None, Vec::new(), grant).await?;
        if code != 0 {
            std::process::exit(exit_status(code));
        }
    }
    Ok(())
}

/// Builds a disk template of the VM `vm` names, after giving `request` the
/// VM's name and shape where it names none and checking the name is free,
/// and returns the template's name.
async fn migrate_vm(
    client: &mut Client,
    request: &mut api::CreateSandboxRequest,
    vm: BuildSource,
    disk: DiskFlags,
) -> anyhow::Result<String> {
    let (build, from) = disk.migration(vm, request)?;
    let migration = crate::migrate::read(&build, from)?;
    let shape = crate::migrate::take_vm_defaults(&migration.vm, request);
    print!(
        "{}",
        crate::migrate::summary(&migration.vm, &migration.decided, Some(shape))
    );
    if !request.name.is_empty() {
        match client
            .get_sandbox(api::SandboxRef {
                sandbox_id: request.name.clone(),
            })
            .await
        {
            Ok(_) => anyhow::bail!(
                "a sandbox named {} exists; name this one with --name",
                request.name
            ),
            Err(status) if status.code() == tonic::Code::NotFound => {}
            Err(status) => return Err(status.into()),
        }
    }
    let build = migration.send(client, build).await?;
    crate::cmd::templates::build_template(client, build).await
}

pub async fn ps(
    mut client: Client,
    PsArgs {
        is_all_shown: all,
        tag,
        lessee,
    }: PsArgs,
) -> anyhow::Result<()> {
    list_sandboxes(
        &mut client,
        tag.unwrap_or_default(),
        lessee.unwrap_or_default(),
        all,
    )
    .await?;
    Ok(())
}

pub async fn inspect(mut client: Client, args: InspectArgs) -> anyhow::Result<()> {
    match args {
        InspectArgs {
            id,
            is_json_requested: json,
            is_operations_requested: true,
            is_probed,
        } => {
            let response = client
                .get_operation_report(api::GetOperationReportRequest {
                    sandbox_id: id,
                    is_probed,
                })
                .await?
                .into_inner();
            match json {
                true => println!("{}", timing::json(&response)),
                false => print!("{}", crate::safe::out(&timing::text(&response))),
            }
        }
        InspectArgs {
            id,
            is_json_requested: json,
            ..
        } => {
            let sandbox = client
                .get_sandbox(api::SandboxRef { sandbox_id: id })
                .await?
                .into_inner();
            if json {
                println!("{}", sandbox_json(&sandbox));
            } else {
                print_config(&sandbox);
                if sandbox.state == common::SandboxState::Running as i32
                    && let Ok(stats) = client
                        .get_sandbox_stats(api::SandboxRef {
                            sandbox_id: sandbox.id.clone(),
                        })
                        .await
                {
                    println!("{:<16}{}", "usage", usage_line(&stats.into_inner()));
                }
            }
        }
    }
    Ok(())
}

pub async fn fork(
    mut client: Client,
    ForkArgs {
        id,
        name,
        network,
        access,
        node_labels,
        vcpus,
        mem_mib,
        disk_mib,
        bandwidth,
        disk_io,
        is_memory_required,
    }: ForkArgs,
) -> anyhow::Result<()> {
    // Only an override the caller actually asked for: an unset flag
    // group means "inherit", not "no egress" and not "no access".
    let egress = network
        .is_stated()
        .then(|| network_policy(network))
        .transpose()?;
    let is_reshaped = vcpus.is_some() || mem_mib.is_some() || disk_mib.is_some();
    let bandwidth = bandwidth.policy();
    let disk_io = disk_io.policy();
    let is_overridden = egress.is_some()
        || access.is_stated()
        || is_reshaped
        || bandwidth.is_some()
        || disk_io.is_some();
    let policy = is_overridden.then(|| common::Policy {
        network: egress,
        bandwidth,
        disk_io,
        exec: access.exec_policy(),
        fs: access.fs_policy(),
        resources: is_reshaped.then(|| common::ResourcePolicy {
            vcpus: vcpus.unwrap_or(0),
            mem_mib: mem_mib.unwrap_or(0),
            disk_mib: disk_mib.unwrap_or(0),
            ..Default::default()
        }),
        ..Default::default()
    });
    let started = std::time::Instant::now();
    let sandbox = client
        .fork_sandbox(api::ForkSandboxRequest {
            sandbox_id: id,
            name: name.unwrap_or_default(),
            policy,
            node_labels: parse_pairs("--node-label", &node_labels)?,
            is_memory_required,
        })
        .await?
        .into_inner();
    println!("{} in {}ms", sandbox.id, started.elapsed().as_millis());
    warn_memory_discarded(&sandbox);
    Ok(())
}

pub async fn move_sandbox(
    mut client: Client,
    MoveArgs {
        id,
        node,
        node_labels,
        drop_cpuset,
    }: MoveArgs,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let sandbox = client
        .move_sandbox(api::MoveSandboxRequest {
            sandbox_id: id,
            node_id: node.unwrap_or_default(),
            node_labels: parse_pairs("--node-label", &node_labels)?,
            is_cpuset_dropped: drop_cpuset,
        })
        .await?
        .into_inner();
    println!(
        "{} on {} in {}ms",
        sandbox.id,
        sandbox.node_id,
        started.elapsed().as_millis()
    );
    Ok(())
}

pub async fn sessions(mut client: Client, SessionsArgs { id }: SessionsArgs) -> anyhow::Result<()> {
    list_sessions(&mut client, id).await?;
    Ok(())
}

/// Everything `create` needs, shared with `run` so a sandbox made either way
/// is configured by the same flags.
#[derive(ClapArgs)]
pub struct CreateFlags {
    /// An allocated public IP to attach once the sandbox is up, from
    /// `burrow ip allocate`. A static address places the sandbox on its node.
    /// Repeatable.
    #[arg(long = "ip")]
    ips: Vec<String>,
    /// Name for the sandbox, usable anywhere its id is. 1-63 characters of
    /// lowercase letters, digits and '-'. Unique across the fleet, and fixed
    /// once the sandbox exists.
    #[arg(long)]
    pub name: Option<String>,
    /// Makes the create safe to retry: a create with the request id of one
    /// that already made a sandbox returns that sandbox instead of making
    /// another, and one still running is waited for. Up to 128 characters
    /// of [A-Za-z0-9._:-].
    #[arg(long)]
    request_id: Option<String>,
    /// Template to boot, as built by `burrow templates build`. Required unless
    /// `--snapshot` is given, which carries its own. A template pulled from
    /// Docker Sandbox Kits is provisioned the way their descriptors ask.
    #[arg(long)]
    template: Option<String>,
    /// Create-phase value for a kit template's arg, as name=value.
    /// Repeatable.
    #[arg(long = "arg")]
    kit_args: Vec<String>,
    /// Environment override for a kit template's processes, as NAME=value.
    /// Repeatable.
    #[arg(long = "kit-env")]
    kit_env: Vec<String>,
    /// Capability type to decline for this sandbox, by full name. A kit
    /// requiring it is refused; one asking optionally does without.
    /// Repeatable.
    #[arg(long = "reject-capability")]
    reject_capabilities: Vec<String>,
    /// Snapshot to start from. The sandbox restores that state instead of
    /// booting and takes its template from the snapshot, so --template may
    /// not disagree with it. It restores at the snapshot's shape; --vcpus,
    /// --mem-mib and --disk-mib are then reached live where the guest can
    /// take them, and refused up front where it cannot.
    #[arg(long)]
    snapshot: Option<String>,
    /// With --snapshot: refuse when the snapshot's memory cannot be restored
    /// (another hypervisor build wrote it, or no node's CPU can take it),
    /// rather than discarding the memory and booting its disk cold.
    #[arg(long = "require-memory", requires = "snapshot")]
    is_memory_required: bool,
    /// vCPUs. Defaults to 1.
    #[arg(long)]
    vcpus: Option<u32>,
    /// Guest memory in MiB. Defaults to 512.
    #[arg(long)]
    mem_mib: Option<u32>,
    /// How far `config resources --mem-mib` can grow the memory while the
    /// sandbox runs: MiB, or a number with m or g. Defaults to 16 times the
    /// memory, within the node's limit; the same as --mem-mib gives it no
    /// room to grow.
    #[arg(long = "max-mem-mib", alias = "max-mem", value_parser = parse_size_mib)]
    max_mem_mib: Option<u32>,
    /// How far `config resources --vcpus` can take the vCPUs while the
    /// sandbox runs. Defaults to twice the vCPUs, within the node's CPUs;
    /// the same as --vcpus gives it no room to grow.
    #[arg(long = "max-vcpus")]
    max_vcpus: Option<u32>,
    /// Root disk in MiB, as the guest sees it: at least the template's image.
    /// Defaults to the image plus 1024. Resized later with `burrow config
    /// resources --disk-mib`.
    #[arg(long = "disk-mib")]
    disk_mib: Option<u32>,
    /// Show the guest the host's virtualization extensions: a Linux guest gets
    /// a /dev/kvm of its own, to run QEMU, Firecracker or the Android emulator
    /// inside, and a Windows guest can run Hyper-V once its Hyper-V role is
    /// installed. x86_64 nodes with nested virtualization only; a Linux
    /// template's kernel must have KVM built in.
    /// The sandbox always boots cold.
    #[arg(long = "nested-virt")]
    is_nested_virt_enabled: bool,
    #[command(flatten)]
    limits: HostLimitFlags,
    #[command(flatten)]
    bandwidth: BandwidthFlags,
    #[command(flatten)]
    disk_io: DiskIoFlags,
    /// Delete the sandbox this many seconds after it is created.
    /// 0 (default) lets it live until something deletes it.
    #[arg(long, default_value_t = 0)]
    max_lifetime_secs: u64,
    /// Suspend the sandbox after this many seconds unused; `resume` brings it
    /// back where it left off. 0 (default) never suspends it.
    #[arg(long, default_value_t = 0)]
    idle_suspend_secs: u64,
    /// Delete the sandbox once it has been suspended this long, releasing
    /// its disk and address. 0 (default) keeps it suspended indefinitely.
    #[arg(long, default_value_t = 0)]
    suspended_ttl_secs: u64,
    /// Sweep snapshots of this sandbox this many seconds after they were last
    /// used, where a use is a sandbox created from one. 0 (default) keeps them
    /// until something deletes them.
    #[arg(long, default_value_t = 0)]
    snapshot_expiration_secs: u64,
    /// Keep only this many snapshots of the sandbox, evicting the oldest as a
    /// new one is taken. 1-10; 0 (default) is unlimited.
    #[arg(long, default_value_t = 0)]
    keep_last_snapshots: u32,
    /// Let a snapshot that --keep-last-snapshots evicts live out its
    /// expiration instead of being deleted at once. Needs both
    /// --keep-last-snapshots and --snapshot-expiration-secs.
    #[arg(long = "keep-evicted-snapshots")]
    is_evicted_snapshots_kept: bool,
    /// Checkpoint the running sandbox into the object store this often, so a
    /// node that dies takes only what changed since; `start` on another node
    /// boots it on the checkpointed disk. Raised to the node's
    /// `--checkpoint-min-secs`. 0 (default) never checkpoints.
    #[arg(long, default_value_t = 0)]
    checkpoint_secs: u64,
    /// Capture memory in each checkpoint as well, so a recovery resumes the
    /// guest's processes. Pauses the guest for the memory write.
    #[arg(long = "checkpoint-memory", requires = "checkpoint_secs")]
    is_memory_checkpointed: bool,
    /// Keep the sandbox's state on its node while it is suspended: a node
    /// evicting suspended sandboxes to free disk passes over it.
    #[arg(long = "keep-local")]
    is_kept_local: bool,
    /// Mount a volume, as `name:/path` or `name:/path:ro`, or a tmpfs as
    /// `tmpfs:/path[:size=512m][:mode=1777]`. Repeatable. A sandbox that
    /// mounts a volume is placed on the node holding it, or brings a durable
    /// volume whose node is gone to wherever it is placed. Volumes are
    /// hotplugged onto a warm restore, or the sandbox boots cold where the
    /// hypervisor cannot hotplug drives.
    #[arg(long = "mount")]
    mounts: Vec<String>,
    /// Tag as key=value. Repeatable; at most 16.
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Guest port to publish once the sandbox exists, as `expose` would.
    /// The host port is picked by the node. Repeatable.
    #[arg(long = "publish", short = 'p')]
    pub publish: Vec<u32>,
    /// Only place this sandbox on a node carrying this key=value label.
    /// Repeatable; every one must match. `burrow nodes ls` shows what each
    /// node carries.
    #[arg(long = "node-label")]
    node_labels: Vec<String>,
    /// The lessee the sandbox runs for: it is placed only on a node leased
    /// to this lessee, and never on the shared pool. Required for a macOS
    /// template. Fixed once the sandbox exists.
    #[arg(long)]
    lessee: Option<String>,
    /// Wait this long for a slot on one of the lessee's nodes when every one
    /// is full, as 90s, 15m or 1h, rather than failing at once.
    #[arg(long, value_parser = parse_wait)]
    wait_for_slot: Option<u32>,
    #[command(flatten)]
    network: NetworkFlags,
    #[command(flatten)]
    access: AccessFlags,
    /// Private network to join; members can address each other. Repeatable.
    /// NAME[:OPTION,...], where an option is alias=NAME, port=PORT
    /// (repeatable; only these ports accept peers' connections),
    /// ingress=false or egress=false.
    #[arg(long = "network")]
    networks: Vec<String>,
    /// Name this sandbox answers to on its networks, reachable from peers
    /// as `<alias>.<network>.internal`. Defaults to the sandbox id, which
    /// always works.
    #[arg(long)]
    alias: Option<String>,
    /// Boot with a verbose kernel console, for debugging a template that
    /// does not come up: read it with `burrow logs --console <ID>`. Boots
    /// cold, never from a warm snapshot.
    #[arg(long)]
    verbose_console: bool,
    /// Windows guests: turn Remote Desktop on and give Administrator a fresh
    /// password, printed once.
    #[arg(long = "rdp")]
    is_remote_desktop_enabled: bool,
    /// Windows guests: a stored secret holding your own product key, installed
    /// and activated at create. The status is on `burrow inspect`.
    #[arg(long)]
    product_key_secret: Option<String>,
    /// Windows guests: your KMS host, host or host:port, activated against at
    /// create and at every boot.
    #[arg(long)]
    kms_host: Option<String>,
    /// A resolution for the sandbox's display in place of its template's,
    /// as WIDTHxHEIGHT. Only for a template with a display.
    #[arg(long, value_parser = parse_resolution)]
    display_resolution: Option<common::Display>,
}

impl CreateFlags {
    /// Whether the caller configured a sandbox beyond naming it.
    ///
    /// `run --name` may land on an existing sandbox, where none of these flags
    /// can be applied, and a silently ignored `--mem-mib` is worse than an
    /// error. `--name` and `--publish` are excluded: one is what was matched
    /// on, the other still applies to a sandbox that already exists.
    pub fn is_stated(&self) -> bool {
        self.template.is_some()
            || self.snapshot.is_some()
            || self.is_memory_required
            || self.vcpus.is_some()
            || self.mem_mib.is_some()
            || self.max_mem_mib.is_some()
            || self.max_vcpus.is_some()
            || self.disk_mib.is_some()
            || self.is_nested_virt_enabled
            || self.limits.is_stated()
            || self.max_lifetime_secs != 0
            || self.idle_suspend_secs != 0
            || self.suspended_ttl_secs != 0
            || self.snapshot_expiration_secs != 0
            || self.keep_last_snapshots != 0
            || self.is_evicted_snapshots_kept
            || self.checkpoint_secs != 0
            || self.is_kept_local
            || !self.mounts.is_empty()
            || !self.tags.is_empty()
            || !self.node_labels.is_empty()
            || self.lessee.is_some()
            || self.wait_for_slot.is_some()
            || !self.networks.is_empty()
            || self.alias.is_some()
            || self.verbose_console
            || self.is_remote_desktop_enabled
            || self.product_key_secret.is_some()
            || self.kms_host.is_some()
            || self.display_resolution.is_some()
            || self.network.is_stated()
            || self.access.is_stated()
    }
}

/// Builds the create call from the shared flag group.
pub fn create_request(flags: CreateFlags) -> anyhow::Result<api::CreateSandboxRequest> {
    let CreateFlags {
        ips,
        name,
        request_id,
        template,
        kit_args,
        kit_env,
        reject_capabilities,
        snapshot,
        is_memory_required,
        vcpus,
        mem_mib,
        max_mem_mib,
        max_vcpus,
        disk_mib,
        is_nested_virt_enabled,
        limits,
        bandwidth,
        disk_io,
        max_lifetime_secs,
        idle_suspend_secs,
        suspended_ttl_secs,
        snapshot_expiration_secs,
        keep_last_snapshots,
        is_evicted_snapshots_kept: keep_evicted_snapshots,
        checkpoint_secs,
        is_memory_checkpointed,
        is_kept_local,
        mounts,
        tags,
        // Published after the sandbox exists, by its caller: the create RPC
        // has no port field, and a node picks the host port.
        publish: _,
        node_labels,
        lessee,
        wait_for_slot,
        network,
        access,
        networks,
        alias,
        verbose_console,
        is_remote_desktop_enabled,
        product_key_secret,
        kms_host,
        display_resolution,
    } = flags;
    let tags = parse_pairs("--tag", &tags)?;
    // A snapshot carries its own template, so nothing is sent unless the
    // caller named one, in which case disagreeing with the snapshot is an
    // error the server raises rather than a default silently overriding it.
    let template = template.unwrap_or_default();
    Ok(api::CreateSandboxRequest {
        public_ips: ips,
        name: name.unwrap_or_default(),
        request_id: request_id.unwrap_or_default(),
        template,
        snapshot: snapshot.unwrap_or_default(),
        is_memory_required,
        is_access_issued: false,
        policy: Some(common::Policy {
            resources: Some(common::ResourcePolicy {
                // 0 means "the server's default", which is what lets a create
                // from a snapshot inherit the shape it was taken with.
                vcpus: vcpus.unwrap_or(0),
                mem_mib: mem_mib.unwrap_or(0),
                disk_mib: disk_mib.unwrap_or(0),
                cpus: limits.cpus.unwrap_or(0.0),
                reserved_cpus: limits.reserved_cpus.unwrap_or(0.0),
                cpu_shares: limits.cpu_shares.unwrap_or(0),
                cpuset_cpus: limits.cpuset_cpus.unwrap_or_default(),
                blkio_weight: limits.blkio_weight.unwrap_or(0),
                max_mem_mib: max_mem_mib.unwrap_or(0),
                max_vcpus: max_vcpus.unwrap_or(0),
                is_nested_virt_enabled,
                ..Default::default()
            }),
            lifetime: Some(common::LifetimePolicy {
                max_lifetime_secs,
                idle_suspend_secs,
                suspended_ttl_secs,
                checkpoint_secs,
                is_memory_checkpointed,
                is_kept_local,
            }),
            snapshots: Some(common::SnapshotPolicy {
                expiration_secs: snapshot_expiration_secs,
                keep_last: keep_last_snapshots,
                is_evicted_kept: keep_evicted_snapshots,
            }),
            network: Some(network_policy(network)?),
            exec: access.exec_policy(),
            fs: access.fs_policy(),
            volumes: parse_mounts(&mounts)?,
            networks: parse_memberships(&networks, alias.as_deref())?,
            is_console_verbose: verbose_console,
            bandwidth: bandwidth.policy(),
            disk_io: disk_io.policy(),
        }),
        tags,
        node_labels: parse_pairs("--node-label", &node_labels)?,
        lessee: lessee.unwrap_or_default(),
        wait_for_slot_secs: wait_for_slot.unwrap_or(0),
        kit: if kit_args.is_empty() && kit_env.is_empty() && reject_capabilities.is_empty() {
            None
        } else {
            Some(kit_spec(&kit_args, &kit_env, reject_capabilities)?)
        },
        is_remote_desktop_enabled,
        activation: (product_key_secret.is_some() || kms_host.is_some()).then(|| {
            api::ActivationRequest {
                product_key_secret: product_key_secret.unwrap_or_default(),
                kms_host: kms_host.unwrap_or_default(),
            }
        }),
        display_resolution,
    })
}

/// The Remote Desktop logon a create made, which no later call shows again.
/// The password goes to stdout unless that carries a command's output.
pub fn print_remote_desktop(sandbox: &common::Sandbox, is_stdout_free: bool) {
    if let Some(rdp) = &sandbox.remote_desktop {
        eprintln!(
            "remote desktop on guest port {} as {}, password shown once:",
            rdp.port, rdp.username
        );
        match is_stdout_free {
            true => println!("{}", rdp.password),
            false => eprintln!("{}", rdp.password),
        }
    }
}

pub fn kit_spec(
    args: &[String],
    env: &[String],
    reject_types: Vec<String>,
) -> anyhow::Result<common::KitSpec> {
    Ok(common::KitSpec {
        args: parse_pairs("--arg", args)?,
        env: parse_pairs("--kit-env", env)?,
        reject_types,
    })
}

/// `ps`: the sandboxes there are, running ones unless --all.
///
/// The API returns every record, so the filtering is done here. Nothing is
/// hidden silently: an empty running listing says how to see the rest.
pub async fn list_sandboxes(
    client: &mut Client,
    tag: String,
    lessee: String,
    all: bool,
) -> anyhow::Result<()> {
    let filtered = !tag.is_empty() || !lessee.is_empty();
    let resp = client
        .list_sandboxes(api::ListSandboxesRequest { tag, lessee })
        .await?
        .into_inner();
    let total = resp.sandboxes.len();
    let sandboxes: Vec<_> = resp
        .sandboxes
        .into_iter()
        .filter(|sandbox| all || is_running(sandbox))
        .collect();
    if sandboxes.is_empty() {
        println!(
            "{}",
            match (filtered, all, total) {
                (true, _, _) => "no sandboxes match".to_string(),
                (false, true, _) => "no sandboxes".to_string(),
                (false, false, 0) => "no sandboxes".to_string(),
                (false, false, n) => format!(
                    "no running sandboxes; `burrow ps -a` shows the {n} that are not running"
                ),
            }
        );
        return Ok(());
    }
    println!(
        "{:<40} {:<20} {:<12} {:<38} {:<20} {:<24} CREATED",
        "SANDBOX", "NAME", "STATE", "NODE", "TEMPLATE", "TAGS"
    );
    let is_any_discarded = sandboxes.iter().any(|sandbox| sandbox.is_memory_discarded);
    for sandbox in sandboxes {
        println!(
            "{:<40} {:<20} {:<12} {:<38} {:<20} {:<24} {}",
            sandbox.id,
            // A dash rather than a blank: an unnamed sandbox is a fact worth
            // seeing in a column of names.
            if sandbox.name.is_empty() {
                "-"
            } else {
                &sandbox.name
            },
            match sandbox.is_memory_discarded {
                true => format!("{}*", sandbox.display_state()),
                false => sandbox.display_state().to_string(),
            },
            display_node(&sandbox),
            short_reference(&sandbox.template),
            truncate(&format_tags(&sandbox.tags), 24),
            rfc3339_from_unix_ms(sandbox.created_at_unix_ms),
        );
    }
    if is_any_discarded {
        println!(
            "* saved memory could not be restored, so it booted cold on its disk; `burrow inspect` \
             says why"
        );
    }
    Ok(())
}

/// Tells the caller, on stderr, that a sandbox started cold on its disk
/// because the saved memory it was to restore could not be.
pub fn warn_memory_discarded(sandbox: &common::Sandbox) {
    if sandbox.is_memory_discarded {
        eprintln!(
            "{}: saved memory discarded and its disk booted cold: {}",
            sandbox.id, sandbox.memory_discarded_reason
        );
    }
}

/// Whether a sandbox is one a bare `ps` shows.
///
/// A sandbox still being built is a live machine and belongs in the same
/// listing. Suspended, finished and lost records are what
/// --all is for.
pub fn is_running(sandbox: &common::Sandbox) -> bool {
    !sandbox.is_unreachable
        && matches!(
            common::SandboxState::try_from(sandbox.state),
            Ok(common::SandboxState::Creating) | Ok(common::SandboxState::Running)
        )
}

/// Every VM a sandbox has run, newest first.
async fn list_sessions(client: &mut Client, id: String) -> anyhow::Result<()> {
    let resp = client
        .list_sessions(api::SandboxRef { sandbox_id: id })
        .await?
        .into_inner();
    if resp.sessions.is_empty() {
        println!("no sessions");
        return Ok(());
    }
    println!(
        "{:<40} {:<9} {:<13} {:<22} ENDED AT",
        "SESSION", "START", "END", "STARTED AT"
    );
    for session in resp.sessions {
        println!(
            "{:<40} {:<9} {:<13} {:<22} {}",
            session.id,
            common::SessionStart::try_from(session.started_by)
                .unwrap_or_default()
                .label(),
            // An open session is the running VM, which is a state worth its
            // own word rather than a blank column.
            match common::SessionEnd::try_from(session.ended_by).unwrap_or_default() {
                common::SessionEnd::Unspecified => "open",
                ended => ended.label(),
            },
            rfc3339_from_unix_ms(session.started_at_unix_ms),
            // 0 for a session the node died during: nothing recorded when
            // that VM actually stopped, and a guess would read as a fact.
            match session.ended_at_unix_ms {
                0 => "-".to_string(),
                at => rfc3339_from_unix_ms(at),
            },
        );
    }
    Ok(())
}

/// One sandbox's whole record, as the orchestrator holds it.
///
/// Injected header values arrive redacted from the node and are printed as
/// they arrive: this is a read API, and the guest's credentials stay on the
/// host.
pub fn print_config(sandbox: &common::Sandbox) {
    let field = |name: &str, value: &str| println!("{name:<16}{}", crate::safe::out(value));
    field("sandbox", &sandbox.id);
    field("state", sandbox.display_state());
    if !sandbox.state_reason.is_empty() {
        field("reason", &sandbox.state_reason);
    }
    if sandbox.is_memory_discarded {
        field(
            "memory",
            &format!(
                "discarded and its disk booted cold: {}",
                sandbox.memory_discarded_reason
            ),
        );
    }
    field("node", &display_node(sandbox));
    if sandbox.is_unreachable {
        field(
            "unreachable",
            &format!(
                "yes; node {} has missed its heartbeats. The state above is the \
                 last one it reported",
                sandbox.node_id
            ),
        );
    }
    field("template", &sandbox.template);
    field("build", &sandbox.build_digest);
    if let Some(kernel) = &sandbox.kernel {
        field(
            "kernel",
            &format!(
                "{} {} ({})",
                kernel.name,
                kernel.version,
                short_digest(&kernel.digest)
            ),
        );
    }
    if !sandbox.chosen_kernel.is_empty() {
        field("chosen kernel", &sandbox.chosen_kernel);
    }
    if !sandbox.lessee.is_empty() {
        field("lessee", &sandbox.lessee);
    }
    if !sandbox.node_labels.is_empty() {
        let mut labels: Vec<String> = sandbox
            .node_labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        labels.sort();
        field("node labels", &labels.join(","));
    }
    field("created", &rfc3339_from_unix_ms(sandbox.created_at_unix_ms));
    if !sandbox.guest_ip.is_empty() {
        field("address", &sandbox.guest_ip);
    }
    for ip in &sandbox.public_ips {
        let address = match ip.family {
            6 => format!("{}/{}", ip.address, ip.prefix_len),
            _ => ip.address.clone(),
        };
        field("public ip", &format!("{address} ({})", ip.pool));
    }
    // Always shown, zeroes included: a sandbox that has spent nothing is a
    // fact, and a missing line reads as "not measured".
    field("cpu", &format!("{}ms", sandbox.cpu_usage_usec / 1000));
    field(
        "network",
        &format!(
            "{} in / {} out",
            bytes(sandbox.rx_bytes),
            bytes(sandbox.tx_bytes)
        ),
    );
    if let Some(display) = &sandbox.display {
        field("display", &format!("{}x{}", display.width, display.height));
    }
    if let Some(activation) = &sandbox.activation {
        let source = match (
            activation.is_product_key_installed,
            activation.kms_host.as_str(),
        ) {
            (true, "") => "product key".to_string(),
            (false, host) => format!("kms {host}"),
            (true, host) => format!("product key, kms {host}"),
        };
        let state = if activation.is_activated {
            "activated"
        } else {
            "not activated"
        };
        field(
            "activation",
            &format!(
                "{state} via {source}: {} (as the guest reported it)",
                activation.status
            ),
        );
    }
    let policy = sandbox.policy.clone().unwrap_or_default();
    if let Some(resources) = &policy.resources {
        // 0 is stored to mean "whatever the node gives out", so printing it
        // raw tells a reader nothing about the machine they actually have.
        field("vcpus", &shape_value(resources.vcpus as u64, 1));
        if resources.max_vcpus > resources.vcpus {
            field("max-vcpus", &resources.max_vcpus.to_string());
        }
        field("cpus", &host_limits_text(resources));
        field("mem-mib", &shape_value(resources.mem_mib as u64, 512));
        if resources.max_mem_mib > resources.mem_mib {
            field(
                "max-mem-mib",
                &format!(
                    "{} (booted with {})",
                    resources.max_mem_mib, resources.boot_mem_mib
                ),
            );
        }
        if resources.disk_mib > 0 {
            field("disk", &format!("{} MiB root disk", resources.disk_mib));
        }
    }
    if let Some(pending) = &sandbox.pending_resources {
        let parts: Vec<String> = [("vcpus", pending.vcpus), ("mem-mib", pending.mem_mib)]
            .into_iter()
            .filter(|(_, value)| *value > 0)
            .map(|(name, value)| format!("{name} {value}"))
            .collect();
        if !parts.is_empty() {
            field("next boot", &parts.join(", "));
        }
    }
    if let Some(bandwidth) = &policy.bandwidth {
        for (name, limit, throttled) in [
            (
                "egress",
                bandwidth.egress.as_ref(),
                sandbox.egress_throttled,
            ),
            (
                "ingress",
                bandwidth.ingress.as_ref(),
                sandbox.ingress_throttled,
            ),
        ] {
            let text = match throttled {
                0 => bandwidth_text(limit),
                n => format!("{}, held back {n} times", bandwidth_text(limit)),
            };
            field(name, &text);
        }
    }
    if let Some(disk_io) = &policy.disk_io {
        let text = match sandbox.disk_throttled {
            0 => disk_io_text(disk_io),
            n => format!("{}, held back {n} times", disk_io_text(disk_io)),
        };
        field("disk-io", &text);
    }
    if let Some(lifetime) = &policy.lifetime {
        if lifetime.max_lifetime_secs > 0 {
            field("max-lifetime", &format!("{}s", lifetime.max_lifetime_secs));
        }
        if lifetime.idle_suspend_secs > 0 {
            field("idle-suspend", &format!("{}s", lifetime.idle_suspend_secs));
        }
        if lifetime.suspended_ttl_secs > 0 {
            field(
                "suspended-ttl",
                &format!("{}s", lifetime.suspended_ttl_secs),
            );
        }
        if lifetime.checkpoint_secs > 0 {
            field(
                "checkpoints",
                &format!(
                    "every {}s, {}",
                    lifetime.checkpoint_secs,
                    if lifetime.is_memory_checkpointed {
                        "memory"
                    } else {
                        "disk"
                    }
                ),
            );
        }
    }
    if policy
        .lifetime
        .is_some_and(|lifetime| lifetime.is_kept_local)
    {
        field("keep-local", "yes, never evicted while suspended");
    }
    if let Some(checkpoint) = display_checkpoint(sandbox) {
        field("checkpoint", &checkpoint);
    }
    for mount in policy.volumes.iter().filter(|mount| !mount.is_tmpfs) {
        let mut line = format!("{}:{}", mount.volume, mount.path);
        if mount.is_read_only {
            line.push_str(":ro");
        }
        if mount.generation != 0 {
            line.push_str(&format!(
                ", a copy of the upload of {}",
                rfc3339_from_unix_ms(mount.generation as i64)
            ));
        }
        field("volume", &line);
    }
    // Only shown when set. An absent section is no restriction, and a line
    // saying "exec allowed" on every unrestricted sandbox would bury the one
    // sandbox where it is not.
    if let Some(exec) = &policy.exec {
        field(
            "exec",
            if exec.is_exec_allowed {
                "allowed"
            } else {
                "denied"
            },
        );
    }
    if let Some(fs) = &policy.fs {
        field(
            "upload",
            if fs.is_upload_allowed {
                "allowed"
            } else {
                "denied"
            },
        );
        field(
            "download",
            if fs.is_download_allowed {
                "allowed"
            } else {
                "denied"
            },
        );
        for scope in &fs.path_scopes {
            field("fs-scope", scope);
        }
        if fs.max_upload_bytes > 0 {
            field("max-upload", &bytes(fs.max_upload_bytes));
        }
    }
    let network = policy.network.unwrap_or_default();
    field(
        "net",
        match common::NetworkMode::try_from(network.mode) {
            Ok(common::NetworkMode::Open) => "open",
            Ok(common::NetworkMode::Allowlist) => "allowlist",
            Ok(common::NetworkMode::None) => "none",
            _ => "unspecified",
        },
    );
    for domain in &network.allow_domains {
        field("allow-domain", domain);
    }
    for cidr in &network.allow_cidrs {
        field("allow-cidr", cidr);
    }
    for port in &network.allow_ports {
        field("allow-port", &port.to_string());
    }
    for cidr in &network.deny_cidrs {
        field("deny-cidr", cidr);
    }
    for domain in &network.deny_domains {
        field("deny-domain", domain);
    }
    for rule in &network.deny_ports {
        field("deny-port", &describe_port_rule(rule));
    }
    if network.is_ipv6_denied {
        field("deny-ipv6", "yes");
    }
    for rule in &network.ingress {
        field("ingress", &describe_ingress_rule(rule));
    }
    if network.is_tls_inspected {
        field("inspect-tls", "yes");
    }
    for rule in &network.rules {
        let (label, text) = describe_rule(rule);
        field(label, &text);
    }
    for membership in &policy.networks {
        let alias = if membership.alias.is_empty() {
            sandbox.id.clone()
        } else {
            membership.alias.clone()
        };
        field(
            "network",
            &format!(
                "{} as {alias}.{}.internal",
                membership.network, membership.network
            ),
        );
    }
    let tags = format_tags(&sandbox.tags);
    if !tags.is_empty() {
        field("tags", &tags);
    }
}

/// A machine-shape figure, naming the node's default where 0 stands for it.
///
/// The policy stores 0 for "whatever the node gives out", which is the right
/// thing to send and the wrong thing to show: it reads as a sandbox with no
/// cpu rather than one that took the default.
fn shape_value(value: u64, default: u64) -> String {
    match value {
        0 => format!("{default} (default)"),
        set => set.to_string(),
    }
}

/// Where a sandbox is, in the same terms `snapshot ls` uses: `+store` once
/// its latest suspend is in the object store, and the store alone for one no
/// node holds, which the next start places.
///
/// One a node evicted names that node, which its next resume prefers.
///
/// A running sandbox with a checkpoint shows `+ckpt` and its age; one whose
/// node was lost shows the checkpoint it recovers from, which is how much of
/// it survived.
fn display_node(sandbox: &common::Sandbox) -> String {
    let age = || age(sandbox.checkpoint_at_unix_ms);
    match (
        sandbox.node_id.is_empty(),
        sandbox.is_durable,
        sandbox.checkpoint_at_unix_ms > 0,
    ) {
        (false, true, _) => format!("{} +store", sandbox.node_id),
        (false, false, true) => format!("{} +ckpt {}", sandbox.node_id, age()),
        (false, false, false) => sandbox.node_id.clone(),
        (true, _, true) => format!("{} ckpt, {} ago", checkpoint_kind(sandbox), age()),
        (true, _, false) if !sandbox.evicted_from_node_id.is_empty() => format!(
            "object store, evicted from {}",
            sandbox.evicted_from_node_id
        ),
        (true, _, false) => "object store".to_string(),
    }
}

fn checkpoint_kind(sandbox: &common::Sandbox) -> &'static str {
    match common::CheckpointKind::try_from(sandbox.checkpoint_kind) {
        Ok(common::CheckpointKind::Memory) => "memory",
        _ => "disk",
    }
}

/// The latest checkpoint, for `inspect`: its kind and time, and once the node
/// is gone, that everything after it was lost.
fn display_checkpoint(sandbox: &common::Sandbox) -> Option<String> {
    let at = sandbox.checkpoint_at_unix_ms;
    (at > 0).then(|| {
        let when = format!(
            "{}, {} ({} ago)",
            checkpoint_kind(sandbox),
            rfc3339_from_unix_ms(at),
            age(at)
        );
        match sandbox.node_id.is_empty() {
            true => format!("{when}; lost since"),
            false => when,
        }
    })
}

/// One sandbox's record as JSON, for `inspect --json`.
///
/// The same fields the readable form prints, including the zeroes it shows and
/// the redacted header values the node sent.
pub fn sandbox_json(sandbox: &common::Sandbox) -> String {
    let policy = sandbox.policy.clone().unwrap_or_default();
    let resources = policy.resources.unwrap_or_default();
    let lifetime = policy.lifetime.unwrap_or_default();
    let snapshots = policy.snapshots.unwrap_or_default();
    let network = policy.network.unwrap_or_default();

    let mut tags: Vec<_> = sandbox.tags.iter().collect();
    tags.sort();

    let mut doc = serde_json::json!({
        "id": sandbox.id,
        "name": sandbox.name,
        "state": sandbox.display_state(),
        "state_reason": sandbox.state_reason,
        "placement_pending": sandbox.is_placement_pending,
        "unreachable": sandbox.is_unreachable,
        "durable": sandbox.is_durable,
        "agent_unconfirmed": sandbox.is_agent_unconfirmed,
        "node": sandbox.node_id,
        "template": sandbox.template,
        "build_digest": sandbox.build_digest,
        "kernel": sandbox.kernel.as_ref().map(|kernel| serde_json::json!({
            "name": kernel.name,
            "version": kernel.version,
            "digest": kernel.digest,
        })),
        "chosen_kernel": sandbox.chosen_kernel,
        "node_labels": pairs_json(&sandbox.node_labels),
        "lessee": sandbox.lessee,
        "created_at": rfc3339_from_unix_ms(sandbox.created_at_unix_ms),
        "address": sandbox.guest_ip,
        "usage": {
            "cpu_usage_usec": sandbox.cpu_usage_usec,
            "rx_bytes": sandbox.rx_bytes,
            "tx_bytes": sandbox.tx_bytes,
        },
        "resources": {
            "vcpus": resources.vcpus,
            "mem_mib": resources.mem_mib,
            "max_mem_mib": resources.max_mem_mib,
            "max_vcpus": resources.max_vcpus,
            "boot_mem_mib": resources.boot_mem_mib,
            "disk_mib": resources.disk_mib,
            "cpus": resources.cpus,
            "reserved_cpus": resources.reserved_cpus,
            "cpu_shares": resources.cpu_shares,
            "cpuset_cpus": resources.cpuset_cpus,
            "blkio_weight": resources.blkio_weight,
            "nested_virt": resources.is_nested_virt_enabled,
        },
        "pending_resources": sandbox.pending_resources.as_ref().map(|pending| serde_json::json!({
            "vcpus": pending.vcpus,
            "mem_mib": pending.mem_mib,
        })),
        "lifetime": {
            "max_lifetime_secs": lifetime.max_lifetime_secs,
            "idle_suspend_secs": lifetime.idle_suspend_secs,
            "suspended_ttl_secs": lifetime.suspended_ttl_secs,
            "checkpoint_secs": lifetime.checkpoint_secs,
            "checkpoint_memory": lifetime.is_memory_checkpointed,
            "keep_local": lifetime.is_kept_local,
        },
        "checkpoint": match sandbox.checkpoint_at_unix_ms {
            0 => serde_json::Value::Null,
            at => serde_json::json!({
                "at": rfc3339_from_unix_ms(at),
                "kind": checkpoint_kind(sandbox),
            }),
        },
        "snapshots": {
            "expiration_secs": snapshots.expiration_secs,
            "keep_last": snapshots.keep_last,
            "is_evicted_kept": snapshots.is_evicted_kept,
        },
        "network": {
            "mode": match common::NetworkMode::try_from(network.mode) {
                Ok(common::NetworkMode::Open) => "open",
                Ok(common::NetworkMode::Allowlist) => "allowlist",
                Ok(common::NetworkMode::None) => "none",
                _ => "unspecified",
            },
            "allow_domains": network.allow_domains,
            "allow_cidrs": network.allow_cidrs,
            "allow_ports": network.allow_ports,
            "deny_cidrs": network.deny_cidrs,
            "deny_domains": network.deny_domains,
            "deny_ports": network.deny_ports.iter().map(describe_port_rule).collect::<Vec<_>>(),
            "deny_ipv6": network.is_ipv6_denied,
            "ingress": network.ingress.iter().map(describe_ingress_rule).collect::<Vec<_>>(),
            "inspect_tls": network.is_tls_inspected,
            "rules": network
                .rules
                .iter()
                .map(|rule| {
                    let (kind, text) = describe_rule(rule);
                    serde_json::json!({
                        "domain": rule.domain,
                        "kind": kind,
                        "rule": text,
                        "expires_at_unix_ms": rule.expires_at_unix_ms,
                        "bound_sandbox_id": rule.bound_sandbox_id,
                    })
                })
                .collect::<Vec<_>>(),
        },
        "networks": policy
            .networks
            .iter()
            .map(|membership| {
                serde_json::json!({
                    "network": membership.network,
                    "alias": if membership.alias.is_empty() {
                        &sandbox.id
                    } else {
                        &membership.alias
                    },
                })
            })
            .collect::<Vec<_>>(),
        "tags": tags
            .into_iter()
            .map(|(key, value)| serde_json::json!({ "key": key, "value": value }))
            .collect::<Vec<_>>(),
    });
    doc["evicted_from_node"] = sandbox.evicted_from_node_id.clone().into();
    let fields = doc.as_object_mut().expect("an object");
    fields.insert(
        "memory_discarded".into(),
        sandbox.is_memory_discarded.into(),
    );
    fields.insert(
        "memory_discarded_reason".into(),
        sandbox.memory_discarded_reason.clone().into(),
    );
    // Present only when the sandbox restricts something, exactly as the
    // readable form shows them: an absent section is no restriction, and
    // rendering a permissive one would make the two indistinguishable.
    if let Some(exec) = &policy.exec {
        fields.insert(
            "exec".into(),
            serde_json::json!({ "allow_exec": exec.is_exec_allowed }),
        );
    }
    if let Some(fs) = &policy.fs {
        fields.insert(
            "fs".into(),
            serde_json::json!({
                "allow_upload": fs.is_upload_allowed,
                "allow_download": fs.is_download_allowed,
                "path_scopes": fs.path_scopes,
                "max_upload_bytes": fs.max_upload_bytes,
            }),
        );
    }
    if !sandbox.env.is_empty() {
        fields.insert("env".into(), pairs_json(&sandbox.env));
    }
    if let Some(kit) = &sandbox.kit {
        fields.insert(
            "kit".into(),
            serde_json::json!({
                "args": pairs_json(&kit.args),
                "reject_types": kit.reject_types,
            }),
        );
    }
    if let Ok(selection) = serde_json::from_str::<serde_json::Value>(&sandbox.kit_selection) {
        fields.insert("selection".into(), selection);
    }
    serde_json::to_string_pretty(&doc).expect("a value renders")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::access::AccessFlags;
    use crate::cmd::exec::RunArgs;
    use crate::cmd::network::NetworkFlags;
    use crate::tests::parse;
    use crate::{Args, Command};
    use clap::Parser;

    #[test]
    fn operations_are_inspected_with_a_probe_only_when_asked() {
        let args = Args::try_parse_from(["burrow", "inspect", "sbx_1", "--operations", "--probe"])
            .unwrap();
        assert!(matches!(
            args.command,
            Command::Inspect(InspectArgs {
                is_operations_requested: true,
                is_probed: true,
                ..
            })
        ));
        assert!(Args::try_parse_from(["burrow", "inspect", "sbx_1", "--probe"]).is_err());
    }

    /// `ps` is the sandbox list, and the names it replaced still reach it.
    #[test]
    fn ps_lists_sandboxes_under_every_spelling() {
        for spelling in ["ps", "list", "ls"] {
            assert!(matches!(
                parse(&["burrow", spelling]).command,
                Command::Ps(PsArgs {
                    is_all_shown: false,
                    tag: None,
                    lessee: None,
                })
            ));
        }
        assert!(matches!(
            parse(&["burrow", "ps", "-a"]).command,
            Command::Ps(PsArgs {
                is_all_shown: true,
                ..
            })
        ));
        assert!(matches!(
            parse(&["burrow", "ps", "--all", "--tag", "env=ci"]).command,
            Command::Ps(PsArgs {
                is_all_shown: true,
                tag: Some(_),
                lessee: None,
            })
        ));
        // The command listing moved out of the way rather than staying as a
        // second meaning of `ps`.
        assert!(Args::try_parse_from(["burrow", "ps", "sbx_1"]).is_err());
        assert!(matches!(
            parse(&["burrow", "top", "sbx_1"]).command,
            Command::Top { .. }
        ));
    }

    /// The template build and sandbox create `create --from ARGS...` makes,
    /// and the VM it migrates, or why it is refused.
    fn migrated(
        args: &[&str],
    ) -> anyhow::Result<(
        api::BuildTemplateRequest,
        crate::migrate::From,
        api::CreateSandboxRequest,
    )> {
        let argv = ["burrow", "create"].iter().chain(args);
        let Command::Create(CreateArgs {
            create, from, disk, ..
        }) = Args::try_parse_from(argv)?.command
        else {
            panic!("expected create");
        };
        let request = create_request(create)?;
        let Some(vm) = from else {
            anyhow::bail!("no --from");
        };
        let (build, from) = disk.migration(vm, &request)?;
        Ok((build, from, request))
    }

    #[test]
    fn create_from_migrates_a_vm_with_the_build_flags() {
        use api::build_template_request::Source;
        let (build, from, request) = migrated(&[
            "--from",
            "kubevirt:apps/fedora",
            "--context",
            "prod",
            "--os",
            "linux",
            "--agent-installed",
            "--tpm",
            "--lessee",
            "acme",
            "--node-label",
            "pool=gpu",
            "--vcpus",
            "4",
            "--name",
            "fedora-1",
        ])
        .unwrap();
        assert_eq!(
            from,
            crate::migrate::From::Kubevirt {
                namespace: "apps".into(),
                name: "fedora".into(),
                kubeconfig: None,
                context: Some("prod".into()),
                is_data_skipped: false,
            }
        );
        assert!(build.name.is_empty());
        assert!(build.is_tpm);
        assert_eq!(build.lessee, "acme");
        assert_eq!(build.node_labels["pool"], "gpu");
        let Some(Source::Disk(disk)) = build.source else {
            panic!("not a disk");
        };
        assert_eq!(disk.guest_os, "linux");
        assert!(disk.is_agent_installed);
        assert_eq!(request.name, "fedora-1");
        assert!(request.template.is_empty());

        let (_, from, _) = migrated(&[
            "--from",
            "libvirt:web01",
            "--libvirt-uri",
            "qemu+ssh://kvm1/system",
        ])
        .unwrap();
        assert_eq!(
            from,
            crate::migrate::From::Libvirt {
                domain: "web01".into(),
                uri: "qemu+ssh://kvm1/system".into(),
                is_data_skipped: false,
            }
        );

        for args in [
            &["--from", "libvirt:web01", "--template", "python"][..],
            &["--from", "libvirt:web01", "--snapshot", "snap_1"],
            &["--from", "image:python:3.12"],
            &["--from", "disk:noble.raw", "--os", "linux"],
            &["--from", "kubevirt:fedora"],
            &["--from", "libvirt:web01", "--kubeconfig", "k"],
            &[
                "--from",
                "kubevirt:apps/fedora",
                "--libvirt-uri",
                "qemu:///system",
            ],
            &["--from", "libvirt:web01", "--registry-secret", "quay"],
            &["--template", "python", "--os", "linux"],
            &["--template", "python", "--agent-installed"],
        ] {
            assert!(migrated(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn publish_is_repeatable_on_create_and_run() {
        let Command::Create(CreateArgs { create, .. }) =
            parse(&["burrow", "create", "-p", "80", "-p", "8080"]).command
        else {
            panic!("expected create");
        };
        assert_eq!(create.publish, vec![80, 8080]);

        let Command::Run(RunArgs { create, .. }) =
            parse(&["burrow", "run", "--publish", "8000", "--", "sh"]).command
        else {
            panic!("expected run");
        };
        assert_eq!(create.publish, vec![8000]);
    }

    /// A bare `ps` shows live machines only, which is what -a exists to widen.
    #[test]
    fn a_bare_listing_holds_only_live_sandboxes() {
        let sandbox = |state: common::SandboxState, unreachable: bool| common::Sandbox {
            state: state as i32,
            is_unreachable: unreachable,
            ..Default::default()
        };
        for live in [
            common::SandboxState::Creating,
            common::SandboxState::Running,
        ] {
            assert!(is_running(&sandbox(live, false)), "{live:?}");
        }
        for gone in [
            common::SandboxState::Suspended,
            common::SandboxState::Deleted,
            common::SandboxState::Failed,
        ] {
            assert!(!is_running(&sandbox(gone, false)), "{gone:?}");
        }
        // A running record on a node nothing can reach is not a sandbox
        // anyone can use, so it waits for -a with the rest.
        assert!(!is_running(&sandbox(common::SandboxState::Running, true)));
    }

    #[test]
    fn a_record_renders_as_json() {
        let sandbox = common::Sandbox {
            id: "sbx_1".into(),
            name: "api".into(),
            state: common::SandboxState::Running as i32,
            cpu_usage_usec: 1500,
            tags: [("env".to_string(), "ci\"1".to_string())]
                .into_iter()
                .collect(),
            policy: Some(common::Policy {
                network: Some(common::NetworkPolicy {
                    mode: common::NetworkMode::Allowlist as i32,
                    allow_domains: vec!["pypi.org".into()],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = sandbox_json(&sandbox);
        assert!(json.starts_with("{\n"), "{json}");
        assert!(json.contains(r#""id": "sbx_1""#), "{json}");
        assert!(json.contains(r#""state": "running""#), "{json}");
        assert!(json.contains(r#""mode": "allowlist""#), "{json}");
        assert!(json.contains(r#""cpu_usage_usec": 1500"#), "{json}");
        // An empty list stays a list rather than becoming null or vanishing.
        assert!(json.contains(r#""deny_cidrs": []"#), "{json}");
        assert!(json.contains(r#""value": "ci\"1""#), "{json}");
    }

    /// `run --name` may land on a sandbox that already exists, where create
    /// flags cannot be applied, so it has to tell that the caller passed some.
    #[test]
    fn an_untouched_create_group_is_not_a_configuration() {
        fn base() -> CreateFlags {
            CreateFlags {
                name: None,
                request_id: None,
                verbose_console: false,
                is_remote_desktop_enabled: false,
                product_key_secret: None,
                kms_host: None,
                display_resolution: None,
                template: None,
                kit_args: Vec::new(),
                kit_env: Vec::new(),
                reject_capabilities: Vec::new(),
                snapshot: None,
                is_memory_required: false,
                vcpus: None,
                mem_mib: None,
                max_mem_mib: None,
                max_vcpus: None,
                disk_mib: None,
                is_nested_virt_enabled: false,
                limits: Default::default(),
                bandwidth: Default::default(),
                disk_io: Default::default(),
                snapshot_expiration_secs: 0,
                keep_last_snapshots: 0,
                is_evicted_snapshots_kept: false,
                checkpoint_secs: 0,
                is_memory_checkpointed: false,
                is_kept_local: false,
                mounts: vec![],
                ips: vec![],
                max_lifetime_secs: 0,
                idle_suspend_secs: 0,
                suspended_ttl_secs: 0,
                tags: vec![],
                publish: vec![],
                network: NetworkFlags {
                    net: "none".into(),
                    allow_domains: vec![],
                    allow_cidrs: vec![],
                    allow_ports: vec![],
                    deny_cidrs: vec![],
                    deny_domains: vec![],
                    deny_ports: vec![],
                    is_ipv6_denied: false,
                    ingress: vec![],
                    is_tls_inspected: false,
                    inject_headers: vec![],
                    rules: vec![],
                },
                access: AccessFlags {
                    is_exec_denied: false,
                    is_upload_denied: false,
                    is_download_denied: false,
                    fs_scopes: vec![],
                    max_upload_bytes: 0,
                },
                networks: vec![],
                alias: None,
                node_labels: vec![],
                lessee: None,
                wait_for_slot: None,
            }
        }
        assert!(!base().is_stated());

        // The name is what `run` matched on, not a configuration that went
        // unapplied, so naming a sandbox is not on its own a create.
        let mut named = base();
        named.name = Some("builder".into());
        assert!(!named.is_stated());

        // A publish is applied after the fact, so it is not a create flag that
        // went unapplied either.
        let mut published = base();
        published.publish.push(8080);
        assert!(!published.is_stated());

        let mut template = base();
        template.template = Some("python".into());
        assert!(template.is_stated());

        let mut tagged = base();
        tagged.tags.push("env=ci".into());
        assert!(tagged.is_stated());

        let mut networked = base();
        networked.network.net = "open".into();
        assert!(networked.is_stated());

        let mut confined = base();
        confined.access.fs_scopes.push("/work".into());
        assert!(confined.is_stated());

        // A placement constraint is a configuration: `run --name` landing on an
        // existing sandbox somewhere else cannot honour it.
        let mut placed = base();
        placed.node_labels.push("rack=b7".into());
        assert!(placed.is_stated());
    }
}
