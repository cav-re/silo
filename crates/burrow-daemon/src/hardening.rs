//! What the host does to keep guests from reading each other's memory through
//! shared CPU or memory state. Reported to the orchestrator for operators to
//! see; nothing on the node or in placement acts on it.

use std::path::Path;

use burrow_proto::common::v1::{HostHardening, Ksm};

/// Kernel parameters that turn a CPU vulnerability mitigation off.
const MITIGATIONS_OFF: &[&str] = &[
    "mitigations=off",
    "nopti",
    "pti=off",
    "kpti=0",
    "nospectre_v1",
    "nospectre_v2",
    "nospectre_bhb",
    "spectre_v2=off",
    "spectre_v2_user=off",
    "spectre_bhi=off",
    "nospec_store_bypass_disable",
    "spec_store_bypass_disable=off",
    "ssbd=force-off",
    "l1tf=off",
    "mds=off",
    "tsx_async_abort=off",
    "mmio_stale_data=off",
    "retbleed=off",
    "srbds=off",
    "gather_data_sampling=off",
    "reg_file_data_sampling=off",
    "spec_rstack_overflow=off",
];

/// Reads the host's hardening from `root`'s /sys and /proc. A file the kernel
/// does not have leaves its value unset.
pub fn read(root: &Path) -> HostHardening {
    let line = |path: &str| {
        std::fs::read_to_string(root.join(path))
            .ok()
            .map(|text| text.trim().to_string())
    };
    let vulnerabilities = std::fs::read_dir(root.join("sys/devices/system/cpu/vulnerabilities"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let status = std::fs::read_to_string(entry.path()).ok()?;
            Some((
                entry.file_name().into_string().ok()?,
                status.trim().to_string(),
            ))
        })
        .collect();
    let mitigations_disabled: Vec<String> = line("proc/cmdline")
        .unwrap_or_default()
        .split_whitespace()
        .filter(|param| MITIGATIONS_OFF.contains(param))
        .map(String::from)
        .collect();
    let ksm = match line("sys/kernel/mm/ksm/run").as_deref() {
        Some("0") => Ksm::Off,
        Some("1") => Ksm::Running,
        Some("2") => Ksm::Unmerging,
        _ => Ksm::Unspecified,
    };
    HostHardening {
        smt_control: line("sys/devices/system/cpu/smt/control").unwrap_or_default(),
        is_smt_active: match line("sys/devices/system/cpu/smt/active").as_deref() {
            Some("1") => Some(true),
            Some("0") => Some(false),
            _ => None,
        },
        ksm: ksm.into(),
        vulnerabilities,
        is_mitigations_off: mitigations_disabled.iter().any(|p| p == "mitigations=off"),
        mitigations_disabled,
    }
}

#[cfg(target_os = "linux")]
pub fn warn_if_ksm_running(hardening: &HostHardening) {
    if hardening.ksm() == Ksm::Running {
        tracing::warn!(
            "KSM is running: it lets guests on this node infer each other's memory contents \
             through page-merging timing, and should be off on a node that runs more than one \
             tenant (echo 2 > /sys/kernel/mm/ksm/run)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn reads_smt_ksm_vulnerabilities_and_mitigations() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        write(root, "sys/devices/system/cpu/smt/control", "on\n");
        write(root, "sys/devices/system/cpu/smt/active", "1\n");
        write(root, "sys/kernel/mm/ksm/run", "1\n");
        write(
            root,
            "sys/devices/system/cpu/vulnerabilities/meltdown",
            "Not affected\n",
        );
        write(
            root,
            "sys/devices/system/cpu/vulnerabilities/spectre_v2",
            "Mitigation: Enhanced / Automatic IBRS; IBPB: conditional\n",
        );
        write(
            root,
            "proc/cmdline",
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 nopti mitigations=off quiet\n",
        );
        let hardening = read(root);
        assert_eq!(hardening.smt_control, "on");
        assert_eq!(hardening.is_smt_active, Some(true));
        assert_eq!(hardening.ksm(), Ksm::Running);
        assert_eq!(hardening.vulnerabilities.len(), 2);
        assert_eq!(hardening.vulnerabilities["meltdown"], "Not affected");
        assert_eq!(
            hardening.vulnerabilities["spectre_v2"],
            "Mitigation: Enhanced / Automatic IBRS; IBPB: conditional"
        );
        assert!(hardening.is_mitigations_off);
        assert_eq!(hardening.mitigations_disabled, ["nopti", "mitigations=off"]);
    }

    #[test]
    fn missing_files_leave_values_unset() {
        let root = tempfile::tempdir().unwrap();
        let hardening = read(root.path());
        assert_eq!(hardening, HostHardening::default());
        assert_eq!(hardening.ksm(), Ksm::Unspecified);
        assert_eq!(hardening.is_smt_active, None);
    }

    #[test]
    fn a_mitigation_turned_off_alone_is_not_mitigations_off() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        write(root, "sys/devices/system/cpu/smt/control", "forceoff\n");
        write(root, "sys/devices/system/cpu/smt/active", "0\n");
        write(root, "sys/kernel/mm/ksm/run", "0\n");
        write(
            root,
            "proc/cmdline",
            "root=/dev/vda nospectre_v2 mitigations=auto\n",
        );
        let hardening = read(root);
        assert_eq!(hardening.smt_control, "forceoff");
        assert_eq!(hardening.is_smt_active, Some(false));
        assert_eq!(hardening.ksm(), Ksm::Off);
        assert!(!hardening.is_mitigations_off);
        assert_eq!(hardening.mitigations_disabled, ["nospectre_v2"]);
    }
}
