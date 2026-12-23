use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Subcommand;

use crate::client::Client;
use crate::format::{
    cpus_text, format_tags, pairs_json, rfc3339_from_unix_ms, short_digest, truncate,
};

pub async fn run(mut client: Client, command: NodesCommand) -> anyhow::Result<()> {
    match command {
        NodesCommand::Ls { is_json_requested } => {
            list_nodes(&mut client, is_json_requested).await?
        }
        NodesCommand::Wait {
            node_ids, timeout, ..
        } => wait_for_nodes(&mut client, &node_ids, timeout).await?,
        NodesCommand::Kernels => list_kernels(&mut client).await?,
        NodesCommand::Drain {
            node_id,
            suspend,
            is_pinned_kept,
        } => {
            let resp = client
                .drain_node(api::DrainNodeRequest {
                    node_id: node_id.clone(),
                    is_draining: true,
                    is_suspending: suspend,
                    is_pinned_kept,
                })
                .await?
                .into_inner();
            println!("draining {node_id} ({} suspended)", resp.suspended);
            if !resp.pinned_sandbox_ids.is_empty() {
                println!(
                    "kept on {node_id} by their public ips: {}",
                    resp.pinned_sandbox_ids.join(", ")
                );
            }
        }
        NodesCommand::Undrain { node_id } => {
            client
                .drain_node(api::DrainNodeRequest {
                    node_id: node_id.clone(),
                    is_draining: false,
                    ..Default::default()
                })
                .await?;
            println!("{node_id} accepting sandboxes again");
        }
        NodesCommand::Baseline(BaselineCommand::Show { is_json_requested }) => {
            let resp = client
                .list_cpu_baselines(api::ListCpuBaselinesRequest {})
                .await?
                .into_inner();
            print_baselines(&resp, is_json_requested)?;
        }
        NodesCommand::Baseline(BaselineCommand::Set { pool, vendor }) => {
            let resp = client
                .set_cpu_baseline(api::SetCpuBaselineRequest {
                    pool,
                    vendor: vendor.unwrap_or_default(),
                })
                .await?
                .into_inner();
            print_baselines(&resp, false)?;
        }
        NodesCommand::Revoke { node_id } => {
            client
                .revoke_node(api::RevokeNodeRequest {
                    node_id: node_id.clone(),
                })
                .await?;
            println!("revoked {node_id}'s credential");
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum NodesCommand {
    /// List registered nodes.
    Ls {
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// List the guest kernels each node builds templates with, and what each
    /// has built in.
    Kernels,
    /// Stop placing new sandboxes on a node. Refused while sandboxes on it
    /// hold public IPs, unless they are kept there.
    Drain {
        node_id: String,
        /// Also snapshot the sandboxes it is running.
        #[arg(long = "suspend")]
        suspend: bool,
        /// Drain although sandboxes here hold public IPs. They stay on this
        /// node and come back only here.
        #[arg(long = "keep-pinned")]
        is_pinned_kept: bool,
    },
    /// Resume placing sandboxes on a node.
    Undrain { node_id: String },
    /// Wait until nodes are ready for new sandboxes: registered, recovered
    /// and passing every readiness check. Exits non-zero at the timeout,
    /// naming each node still not ready and why.
    Wait {
        #[arg(required = true)]
        node_ids: Vec<String>,
        /// Wait for readiness, the only condition there is.
        #[arg(long = "ready", required = true)]
        is_ready_wanted: bool,
        /// Seconds to wait before giving up.
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Revoke a node's own credential. It is refused until it joins again
    /// with the join token, which `burrow-orchestrator --no-node-join`
    /// refuses. Operators only.
    Revoke { node_id: String },
    /// Show or recompute the CPU baselines new guests boot under.
    #[command(subcommand)]
    Baseline(BaselineCommand),
}

#[derive(Subcommand)]
pub enum BaselineCommand {
    /// Show each pool's CPU baseline and how each of its nodes compares.
    Show {
        #[arg(long = "json")]
        is_json_requested: bool,
    },
    /// Recompute a pool's CPU baseline from the nodes reporting in it now.
    /// Guests already booted keep the CPU they were shown. Operators only.
    Set {
        /// The pool: the value of the orchestrator's --cpu-baseline-pool
        /// label, empty for nodes without it or when there is no such label.
        #[arg(long, default_value = "")]
        pool: String,
        /// Only this CPU vendor's baseline in the pool, e.g. GenuineIntel.
        #[arg(long)]
        vendor: Option<String>,
    },
}

async fn list_nodes(client: &mut Client, is_json_requested: bool) -> anyhow::Result<()> {
    let resp = client
        .list_nodes(api::ListNodesRequest {})
        .await?
        .into_inner();
    if is_json_requested {
        println!("{}", nodes_json(&resp.nodes));
        return Ok(());
    }
    if resp.nodes.is_empty() {
        println!("no nodes registered");
        return Ok(());
    }
    print!("{}", node_table(&resp.nodes));
    Ok(())
}

async fn list_kernels(client: &mut Client) -> anyhow::Result<()> {
    let resp = client
        .list_nodes(api::ListNodesRequest {})
        .await?
        .into_inner();
    print!("{}", kernel_table(&resp.nodes));
    Ok(())
}

/// `nodes kernels`'s table, one row per kernel on each node. CAPABILITIES
/// names what the kernel has built in, read from the image (FROM says how).
fn kernel_table(nodes: &[api::Node]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<24} {:<16} {:<14} {:<8} {:<30} {:<48} {:<8} DIGEST",
        "NODE", "KERNEL", "VERSION", "ARCH", "HYPERVISORS", "CAPABILITIES", "FROM"
    );
    for node in nodes {
        let info = node.info.clone().unwrap_or_default();
        for kernel in &info.kernels {
            let caps = kernel.capabilities.unwrap_or_default();
            let names: Vec<&str> = [
                (caps.is_kvm_built_in, "kvm"),
                (caps.is_virtio_mem_built_in, "virtio-mem"),
                (caps.is_vsock_built_in, "vsock"),
                (caps.is_virtio_blk_built_in, "virtio-blk"),
                (caps.is_ext4_built_in, "ext4"),
                (caps.is_display_built_in, "display"),
            ]
            .into_iter()
            .filter_map(|(has, name)| has.then_some(name))
            .collect();
            let hypervisors: Vec<String> = kernel
                .hypervisors
                .iter()
                .map(|h| match kernel.default_for.contains(h) {
                    true => format!("{h}*"),
                    false => h.clone(),
                })
                .collect();
            let _ = writeln!(
                out,
                "{:<24} {:<16} {:<14} {:<8} {:<30} {:<48} {:<8} {}",
                truncate(&info.id, 24),
                kernel.name,
                kernel.version,
                kernel.arch,
                hypervisors.join(","),
                names.join(","),
                kernel.detected_from,
                short_digest(&kernel.digest),
            );
        }
    }
    out
}

/// What `node ls` says a node is doing.
fn node_state(node: &api::Node) -> &'static str {
    let status = node.status.clone().unwrap_or_default();
    if !node.is_healthy {
        "stale"
    } else if !node.is_ready {
        "not-ready"
    } else if status.is_draining {
        "draining"
    } else if status.is_disk_low {
        "disk-low"
    } else if !status.gc_error.is_empty() {
        "gc-stalled"
    } else {
        "ready"
    }
}

/// Why a node is not ready, as one line: its failing checks, or that it
/// has stopped heartbeating.
fn not_ready_reason(node: &api::Node) -> String {
    if !node.is_healthy {
        return "not heartbeating".into();
    }
    readiness_failures(
        &node
            .status
            .as_ref()
            .map(|status| status.readiness.clone())
            .unwrap_or_default(),
    )
}

pub fn readiness_failures(checks: &[common::ReadinessCheck]) -> String {
    checks
        .iter()
        .filter(|check| !check.is_passing)
        .map(|check| format!("{}: {}", check.name, check.reason))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `nodes wait --ready`: polls until every named node is ready, or the
/// timeout passes.
async fn wait_for_nodes(
    client: &mut Client,
    node_ids: &[String],
    timeout_secs: u64,
) -> anyhow::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let nodes = client
            .list_nodes(api::ListNodesRequest {})
            .await?
            .into_inner()
            .nodes;
        let waiting = waiting_for(&nodes, node_ids);
        if waiting.is_empty() {
            println!("ready: {}", node_ids.join(", "));
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!(
                "not ready after {timeout_secs}s: {}",
                waiting
                    .iter()
                    .map(|(id, why)| format!("{id} ({why})"))
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// The named nodes that are not ready, each with why.
fn waiting_for(nodes: &[api::Node], node_ids: &[String]) -> Vec<(String, String)> {
    node_ids
        .iter()
        .filter_map(|id| {
            let node = nodes
                .iter()
                .find(|node| node.info.as_ref().is_some_and(|info| info.id == *id));
            match node {
                None => Some((id.clone(), "not registered".into())),
                Some(node) if node.is_ready => None,
                Some(node) => Some((id.clone(), not_ready_reason(node))),
            }
        })
        .collect()
}

/// `node ls`'s NESTED column: whether the node can give a sandbox its own
/// /dev/kvm, and if so which of its kernels have the KVM a guest needs to
/// use it.
fn nested_column(info: &common::NodeInfo) -> String {
    if !info.is_nested_virt_supported {
        return "no".into();
    }
    let kernels: Vec<&str> = info
        .kernels
        .iter()
        .filter(|kernel| kernel.capabilities.is_some_and(|caps| caps.is_kvm_built_in))
        .map(|kernel| kernel.name.as_str())
        .collect();
    match kernels.is_empty() {
        true => "yes (no kvm kernel)".into(),
        false => format!("yes ({})", kernels.join(",")),
    }
}

/// `node ls`'s table, one row per node.
///
/// DISK is free over total on the node's data directory. A node whose free
/// disk has fallen below its reserve while it runs sandboxes says `LOW` there
/// and `disk-low` in STATE: it refuses creates, resumes and adopts until disk
/// is freed, and its guests' writes may start failing.
///
/// ASLEEP is the CPU charged to suspended, stopped and failed sandboxes. CPUS
/// includes it unless the node runs with `--cpu-suspend-release`.
///
/// SMT and KSM are the host's SMT control and KSM state, `-` on a node that
/// does not report them. `--json` adds its CPU vulnerabilities and any
/// mitigations its kernel command line turns off.
fn node_table(nodes: &[api::Node]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<38} {:<22} {:>13} {:>6} {:>9} {:>9} {:>16} {:>5} {:<9} {:<24} {:<8} {:<9} {:<24} HOSTNAME",
        "NODE",
        "ADDRESS",
        "CPUS",
        "ASLEEP",
        "MEM_MIB",
        "FREE_MIB",
        "DISK",
        "SBX",
        "STATE",
        "NESTED",
        "SMT",
        "KSM",
        "LABELS"
    );
    for node in nodes {
        let info = node.info.clone().unwrap_or_default();
        let status = node.status.clone().unwrap_or_default();
        let _ = writeln!(
            out,
            "{:<38} {:<22} {:>13} {:>6} {:>9} {:>9} {:>16} {:>5} {:<9} {:<24} {:<8} {:<9} {:<24} {}",
            info.id,
            info.address,
            cpus_column(&info, &status),
            cpus_text(status.sleeping_cpu_millis),
            info.total_mem_mib,
            status.free_mem_mib,
            disk_column(&status),
            status.running_sandboxes,
            node_state(node),
            truncate(&nested_column(&info), 24),
            smt_column(&info),
            ksm_text(&info).unwrap_or("-"),
            truncate(&format_tags(&info.labels), 24),
            info.hostname,
        );
    }
    out
}

/// The node's SMT control, `n/a` on a CPU without SMT, `-` when unreported.
fn smt_column(info: &common::NodeInfo) -> &str {
    match info.hardening.as_ref().map(|h| h.smt_control.as_str()) {
        None | Some("") => "-",
        Some("notsupported" | "notimplemented") => "n/a",
        Some(control) => control,
    }
}

fn ksm_text(info: &common::NodeInfo) -> Option<&'static str> {
    match info.hardening.as_ref()?.ksm() {
        common::Ksm::Unspecified => None,
        common::Ksm::Off => Some("off"),
        common::Ksm::Running => Some("running"),
        common::Ksm::Unmerging => Some("unmerging"),
    }
}

/// Committed CPUs over the node's cores, with `xN` after a node that
/// overcommits them N times.
fn cpus_column(info: &common::NodeInfo, status: &common::NodeStatus) -> String {
    let column = format!(
        "{}/{}",
        cpus_text(status.committed_cpu_millis),
        info.total_vcpus
    );
    if info.cpu_overcommit > 0.0 && info.cpu_overcommit != 1.0 {
        format!("{column}x{}", info.cpu_overcommit)
    } else {
        column
    }
}

/// Free over total disk in GiB, `LOW` when under the reserve, `-` for a node
/// that does not report disk.
fn disk_column(status: &common::NodeStatus) -> String {
    let Some(disk) = status.disk.filter(|disk| disk.total_bytes != 0) else {
        return "-".into();
    };
    let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
    let column = format!("{:.1}/{:.0}G", gib(disk.free_bytes), gib(disk.total_bytes));
    if status.is_disk_low {
        format!("{column} LOW")
    } else {
        column
    }
}

/// Prints CPU baselines as `burrow nodes baseline show` does.
fn print_baselines(resp: &api::ListCpuBaselinesResponse, is_json: bool) -> anyhow::Result<()> {
    if is_json {
        let baselines: Vec<serde_json::Value> = resp
            .baselines
            .iter()
            .map(|baseline| {
                let cpu = baseline.cpu.clone().unwrap_or_default();
                serde_json::json!({
                    "vendor": baseline.vendor,
                    "pool": baseline.pool,
                    "id": cpu.baseline,
                    "features": cpu.features,
                    "physical_address_bits": cpu.physical_address_bits,
                    "arch_capabilities": cpu.arch_capabilities,
                    "pinned_at_unix_ms": baseline.pinned_at_unix_ms,
                    "missing_kernel_features": baseline.missing_kernel_features,
                    "nodes": baseline.nodes.iter().map(|node| serde_json::json!({
                        "node_id": node.node_id,
                        "lacking": node.lacking,
                        "hidden": node.hidden,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "enabled": resp.is_enabled,
                "pool_label": resp.pool_label,
                "baselines": baselines,
            }))?
        );
        return Ok(());
    }
    if !resp.is_enabled {
        println!("CPU baselines are off: every guest is shown its node's own CPU");
        return Ok(());
    }
    if resp.baselines.is_empty() {
        println!("no CPU baselines yet: no x86_64 node has reported");
        return Ok(());
    }
    for baseline in &resp.baselines {
        let cpu = baseline.cpu.clone().unwrap_or_default();
        let pool = match (resp.pool_label.as_str(), baseline.pool.as_str()) {
            ("", _) => "all nodes".to_string(),
            (label, "") => format!("nodes without {label}"),
            (label, value) => format!("{label}={value}"),
        };
        println!("{} ({}, {pool})", cpu.baseline, baseline.vendor);
        println!(
            "  {} features, {}-bit physical addresses{}",
            cpu.features.len(),
            cpu.physical_address_bits,
            match cpu.arch_capabilities {
                0 => String::new(),
                caps => format!(", IA32_ARCH_CAPABILITIES {caps:#x}"),
            }
        );
        println!("  features: {}", cpu.features.join(" "));
        if !baseline.missing_kernel_features.is_empty() {
            println!(
                "  lacks what guest kernels rely on for speed: {}",
                baseline.missing_kernel_features.join(" ")
            );
        }
        for node in &baseline.nodes {
            match node.lacking.is_empty() {
                true if node.hidden.is_empty() => println!("  {}: hides nothing", node.node_id),
                true => println!("  {}: hides {}", node.node_id, node.hidden.join(" ")),
                false => println!(
                    "  {}: cannot show it ({}); given no sandbox under it",
                    node.node_id,
                    node.lacking.join(", ")
                ),
            }
        }
    }
    Ok(())
}

/// `nodes ls --json`: the table's facts in full, each kernel with whether it
/// has KVM built in.
fn nodes_json(nodes: &[api::Node]) -> String {
    let items: Vec<_> = nodes
        .iter()
        .map(|node| {
            let info = node.info.clone().unwrap_or_default();
            let status = node.status.clone().unwrap_or_default();
            let disk = status.disk.unwrap_or_default();
            let kernels: Vec<_> = info
                .kernels
                .iter()
                .map(|kernel| {
                    serde_json::json!({
                        "name": kernel.name,
                        "version": kernel.version,
                        "hypervisors": kernel.hypervisors,
                        "kvm": kernel.capabilities.is_some_and(|caps| caps.is_kvm_built_in),
                    })
                })
                .collect();
            serde_json::json!({
                "id": info.id,
                "address": info.address,
                "hostname": info.hostname,
                "state": node_state(node),
                "version": info.version,
                "ready": node.is_ready,
                "not_ready_reason": match node.is_ready {
                    true => serde_json::Value::Null,
                    false => not_ready_reason(node).into(),
                },
                "arch": info.arch,
                "total_vcpus": info.total_vcpus,
                "cpu_overcommit": if info.cpu_overcommit > 0.0 { info.cpu_overcommit } else { 1.0 },
                "committed_cpus": status.committed_cpu_millis as f64 / 1000.0,
                "sleeping_cpus": status.sleeping_cpu_millis as f64 / 1000.0,
                "total_mem_mib": info.total_mem_mib,
                "free_mem_mib": status.free_mem_mib,
                "disk_free_bytes": disk.free_bytes,
                "disk_total_bytes": disk.total_bytes,
                "running_sandboxes": status.running_sandboxes,
                "gc_succeeded_at": match status.gc_succeeded_at_unix_ms {
                    0 => serde_json::Value::Null,
                    at => rfc3339_from_unix_ms(at).into(),
                },
                "gc_error": match status.gc_error.as_str() {
                    "" => serde_json::Value::Null,
                    err => err.into(),
                },
                "hypervisors": info.hypervisors,
                "hypervisor_versions": info
                    .hypervisor_versions
                    .iter()
                    .collect::<std::collections::BTreeMap<_, _>>(),
                "nested_virt_supported": info.is_nested_virt_supported,
                "kernels": kernels,
                "labels": pairs_json(&info.labels),
                "hardening": info.hardening.as_ref().map(|hardening| serde_json::json!({
                    "smt_control": match hardening.smt_control.as_str() {
                        "" => serde_json::Value::Null,
                        control => control.into(),
                    },
                    "smt_active": hardening.is_smt_active,
                    "ksm": ksm_text(&info),
                    "vulnerabilities": hardening
                        .vulnerabilities
                        .iter()
                        .collect::<std::collections::BTreeMap<_, _>>(),
                    "mitigations_off": hardening.is_mitigations_off,
                    "mitigations_disabled": hardening.mitigations_disabled,
                })),
            })
        })
        .collect();
    serde_json::to_string_pretty(&items).expect("a value renders")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node failing a readiness check is waited for, with why; one not
    /// listed at all is not registered.
    #[test]
    fn waiting_names_each_node_not_ready_and_why() {
        use burrow_proto::common::v1::{NodeStatus, ReadinessCheck};
        let recovering = api::Node {
            is_ready: false,
            ..node(
                "node-b",
                NodeStatus {
                    readiness: vec![ReadinessCheck {
                        name: "recovery".into(),
                        is_passing: false,
                        reason: "12 sandboxes left".into(),
                    }],
                    ..Default::default()
                },
            )
        };
        let nodes = [node("node-a", NodeStatus::default()), recovering];
        assert_eq!(node_state(&nodes[1]), "not-ready");
        let ids = ["node-a", "node-b", "node-c"].map(String::from);
        assert_eq!(
            waiting_for(&nodes, &ids),
            [
                ("node-b".into(), "recovery: 12 sandboxes left".into()),
                ("node-c".into(), "not registered".into()),
            ]
        );
        assert!(waiting_for(&nodes, &ids[..1]).is_empty());
    }

    fn node(id: &str, status: burrow_proto::common::v1::NodeStatus) -> api::Node {
        api::Node {
            info: Some(burrow_proto::common::v1::NodeInfo {
                id: id.into(),
                address: format!("{id}:7071"),
                hostname: id.into(),
                ..Default::default()
            }),
            status: Some(status),
            is_healthy: true,
            is_ready: true,
            last_heartbeat_at_unix_ms: 0,
        }
    }

    /// `node ls` shows each node's free and total disk, and a node under its
    /// reserve says so twice: LOW beside the figure and disk-low as its state.
    #[test]
    fn node_ls_shows_disk_and_a_node_short_of_it() {
        use burrow_proto::common::v1::NodeStatus;
        let table = node_table(&[
            node(
                "node-a",
                NodeStatus {
                    disk: Some(burrow_proto::common::v1::DiskCapacity {
                        free_bytes: 40 << 30,
                        total_bytes: 100 << 30,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            node(
                "node-b",
                NodeStatus {
                    disk: Some(burrow_proto::common::v1::DiskCapacity {
                        free_bytes: 3 << 29,
                        total_bytes: 100 << 30,
                        ..Default::default()
                    }),
                    is_disk_low: true,
                    running_sandboxes: 2,
                    committed_cpu_millis: 2500,
                    ..Default::default()
                },
            ),
            node("node-c", NodeStatus::default()),
        ]);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].contains(" DISK "), "{table}");
        assert!(lines[1].contains("40.0/100G"), "{table}");
        assert!(lines[1].contains(" ready "), "{table}");
        assert!(lines[2].contains("1.5/100G LOW"), "{table}");
        assert!(lines[2].contains(" disk-low "), "{table}");
        // CPU is what is committed over what the node has.
        assert!(lines[2].contains(" 2.5/0 "), "{table}");
        let mut dense = node("node-d", NodeStatus::default());
        let info = dense.info.as_mut().unwrap();
        info.total_vcpus = 4;
        info.cpu_overcommit = 4.0;
        dense.status.as_mut().unwrap().committed_cpu_millis = 16_000;
        assert!(node_table(&[dense]).contains(" 16/4x4 "));
        // A node that does not report disk shows a dash, not a full disk.
        let unreported: Vec<&str> = lines[3].split_whitespace().collect();
        assert_eq!(unreported[6], "-", "{table}");
        let mut sleepy = node("node-s", NodeStatus::default());
        sleepy.status.as_mut().unwrap().sleeping_cpu_millis = 3000;
        let sleepy_table = node_table(&[sleepy]);
        assert_eq!(
            sleepy_table
                .lines()
                .nth(1)
                .unwrap()
                .split_whitespace()
                .nth(3),
            Some("3")
        );
    }

    /// `node ls` says whether a node supports nested virtualization and which
    /// of its kernels have the KVM to give it, as a column and in `--json`.
    #[test]
    fn node_ls_shows_nested_virtualization() {
        use burrow_proto::common::v1::{Kernel, KernelCapabilities, NodeStatus};
        let mut nested = node("node-a", NodeStatus::default());
        let info = nested.info.as_mut().unwrap();
        info.is_nested_virt_supported = true;
        info.kernels = vec![
            Kernel {
                name: "ch-linux".into(),
                capabilities: Some(KernelCapabilities {
                    is_kvm_built_in: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            Kernel {
                name: "firecracker-ci".into(),
                ..Default::default()
            },
        ];
        let nodes = [nested, node("node-b", NodeStatus::default())];
        let table = node_table(&nodes);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].contains(" NESTED "), "{table}");
        assert!(lines[1].contains(" yes (ch-linux) "), "{table}");
        assert!(lines[2].contains(" ready     no "), "{table}");

        let json: serde_json::Value = serde_json::from_str(&super::nodes_json(&nodes)).unwrap();
        assert_eq!(json[0]["nested_virt_supported"], true);
        assert_eq!(json[0]["kernels"][0]["kvm"], true);
        assert_eq!(json[0]["kernels"][1]["kvm"], false);
        assert_eq!(json[1]["nested_virt_supported"], false);
    }

    #[test]
    fn node_ls_json_names_each_hypervisors_version() {
        use burrow_proto::common::v1::NodeStatus;
        let mut node = node("node-a", NodeStatus::default());
        node.info.as_mut().unwrap().hypervisor_versions = [(
            "firecracker".to_string(),
            "v1.16.2-burrow.1+8d6e0c16".to_string(),
        )]
        .into();
        let json: serde_json::Value = serde_json::from_str(&super::nodes_json(&[node])).unwrap();
        assert_eq!(
            json[0]["hypervisor_versions"]["firecracker"],
            "v1.16.2-burrow.1+8d6e0c16"
        );
    }

    /// A node whose object-store collector cannot finish a pass says so in
    /// STATE, and `--json` carries why and when one last finished.
    #[test]
    fn node_ls_shows_a_stalled_collector() {
        use burrow_proto::common::v1::NodeStatus;
        let nodes = [
            node(
                "node-a",
                NodeStatus {
                    gc_succeeded_at_unix_ms: 1_790_812_800_000,
                    gc_error: "sandboxes/sbx_1/manifest.json is unreadable".into(),
                    ..Default::default()
                },
            ),
            node(
                "node-b",
                NodeStatus {
                    gc_succeeded_at_unix_ms: 1_790_812_800_000,
                    ..Default::default()
                },
            ),
        ];
        let table = node_table(&nodes);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[1].contains(" gc-stalled "), "{table}");
        assert!(lines[2].contains(" ready "), "{table}");

        let json: serde_json::Value = serde_json::from_str(&super::nodes_json(&nodes)).unwrap();
        assert_eq!(json[0]["state"], "gc-stalled");
        assert_eq!(
            json[0]["gc_error"],
            "sandboxes/sbx_1/manifest.json is unreadable"
        );
        assert_eq!(json[0]["gc_succeeded_at"], "2026-10-01T00:00:00Z");
        assert!(json[1]["gc_error"].is_null());
    }

    /// `node ls` shows each node's SMT control and KSM state, and `--json`
    /// adds its CPU vulnerabilities and the mitigations turned off.
    #[test]
    fn node_ls_shows_host_hardening() {
        use burrow_proto::common::v1::{HostHardening, Ksm, NodeStatus};
        let mut hardened = node("node-a", NodeStatus::default());
        hardened.info.as_mut().unwrap().hardening = Some(HostHardening {
            smt_control: "forceoff".into(),
            is_smt_active: Some(false),
            ksm: Ksm::Running.into(),
            vulnerabilities: [("meltdown".to_string(), "Not affected".to_string())].into(),
            is_mitigations_off: true,
            mitigations_disabled: vec!["mitigations=off".into()],
        });
        let nodes = [hardened, node("node-b", NodeStatus::default())];
        let table = node_table(&nodes);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].contains(" SMT      KSM "), "{table}");
        assert!(lines[1].contains(" forceoff running "), "{table}");
        assert!(lines[2].contains(" -        -  "), "{table}");

        let json: serde_json::Value = serde_json::from_str(&super::nodes_json(&nodes)).unwrap();
        let hardening = &json[0]["hardening"];
        assert_eq!(hardening["smt_control"], "forceoff");
        assert_eq!(hardening["smt_active"], false);
        assert_eq!(hardening["ksm"], "running");
        assert_eq!(hardening["vulnerabilities"]["meltdown"], "Not affected");
        assert_eq!(hardening["mitigations_off"], true);
        assert_eq!(hardening["mitigations_disabled"][0], "mitigations=off");
        assert!(json[1]["hardening"].is_null());
    }
}
