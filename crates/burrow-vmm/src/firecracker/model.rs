//! Request/response bodies for the Firecracker HTTP API.
//!
//! Every host path here is expressed **relative to the VM's working
//! directory**. Snapshot restore requires the resource paths to match what
//! they were at snapshot time, so keeping them relative and identical across
//! sandboxes (`vmlinux`, `rootfs.ext4`, `fc.sock`) makes restore work by
//! construction rather than by bookkeeping.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct MachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smt: Option<bool>,
    /// Required for diff snapshots; costs a little write performance.
    #[serde(rename = "track_dirty_pages")]
    pub is_dirty_pages_tracked: bool,
}

/// The virtio-mem device, configured before boot. Block and slot sizes are
/// Firecracker's defaults: 2 MiB blocks the guest can unplug one at a time,
/// in 128 MiB slots Firecracker removes from the guest once all of a slot's
/// blocks are out.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryHotplug {
    pub total_size_mib: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MemoryHotplugStatus {
    pub plugged_size_mib: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootSource {
    pub kernel_image_path: String,
    pub boot_args: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
}

/// The most request queues Firecracker gives a drive.
const MAX_DRIVE_QUEUES: u16 = 16;

#[derive(Debug, Clone, Serialize)]
pub struct Drive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    /// Firecracker appends `root=` for a root device to the command line:
    /// `PARTUUID=` this partition, else the whole drive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partuuid: Option<String>,
    pub is_read_only: bool,
    /// Always sent. Firecracker's default, `Unsafe`, tells the guest the disk
    /// has no write cache, so the guest never sends a flush and its `fsync`
    /// stops in the host page cache: a power cut loses writes the guest was
    /// told were durable.
    pub cache_type: CacheType,
    pub io_engine: super::IoEngine,
    /// A request queue per vCPU, each with an interrupt the guest routes to
    /// that vCPU, so a request completes on the vCPU that issued it.
    pub num_queues: u16,
    /// [`crate::DISK_POLL_US`]; the `Async` engine polls, `Sync` ignores it.
    pub poll_us: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limiter: Option<DriveRateLimiter>,
}

impl Drive {
    /// The drive Firecracker is given for `spec` in a guest of `vcpus`, the
    /// one place a drive is rendered, so a boot and a hotplug cannot disagree
    /// on its cache mode, engine or queues.
    pub fn from_spec(
        spec: &crate::DriveSpec,
        io_engine: super::IoEngine,
        vcpus: u32,
        disk_io: &burrow_common::diskio::DiskIo,
    ) -> Self {
        Self {
            drive_id: spec.id.clone(),
            path_on_host: spec.path.clone(),
            is_root_device: spec.is_root,
            partuuid: spec.is_root.then(|| spec.partuuid.clone()).flatten(),
            is_read_only: spec.is_read_only,
            cache_type: CacheType::Writeback,
            io_engine,
            num_queues: u16::try_from(vcpus.clamp(1, MAX_DRIVE_QUEUES.into())).unwrap(),
            poll_us: crate::DISK_POLL_US,
            rate_limiter: (!disk_io.is_unlimited()).then(|| DriveRateLimiter::new(disk_io)),
        }
    }
}

/// A drive's limiter: a bucket on the bytes it serves and one on its
/// requests. Both are always sent, a bucket of zeroes turning one off, so an
/// update replaces whatever a snapshot carried.
#[derive(Debug, Clone, Serialize)]
pub struct DriveRateLimiter {
    pub bandwidth: TokenBucket,
    pub ops: TokenBucket,
}

impl DriveRateLimiter {
    pub fn new(disk_io: &burrow_common::diskio::DiskIo) -> Self {
        use burrow_common::diskio::{Limit, Unit};
        let bucket = |limit: &Limit, unit| {
            limit
                .bucket(unit)
                .map_or(TokenBucket::OFF, |(size, refill_time)| TokenBucket {
                    size,
                    refill_time,
                })
        };
        Self {
            bandwidth: bucket(&disk_io.bytes, Unit::Bytes),
            ops: bucket(&disk_io.ops, Unit::Ops),
        }
    }
}

impl DriveRateLimiter {
    pub fn is_on(&self) -> bool {
        self.bandwidth != TokenBucket::OFF || self.ops != TokenBucket::OFF
    }
}

impl NetworkInterfaceUpdate {
    pub fn is_on(&self) -> bool {
        self.rx_rate_limiter.bandwidth != TokenBucket::OFF
            || self.tx_rate_limiter.bandwidth != TokenBucket::OFF
    }
}

/// What `GET /vm/config` says of the drives and interfaces, and the
/// limiters each has.
#[derive(Debug, Deserialize)]
pub struct VmConfig {
    #[serde(default)]
    pub drives: Vec<DriveId>,
    #[serde(default, rename = "network-interfaces")]
    pub network_interfaces: Vec<InterfaceLimits>,
}

#[derive(Debug, Deserialize)]
pub struct DriveId {
    pub drive_id: String,
    #[serde(default)]
    pub rate_limiter: Option<LimiterConfig>,
}

#[derive(Debug, Deserialize)]
pub struct InterfaceLimits {
    pub iface_id: String,
    #[serde(default)]
    pub rx_rate_limiter: Option<LimiterConfig>,
    #[serde(default)]
    pub tx_rate_limiter: Option<LimiterConfig>,
}

/// A limiter as Firecracker reports it: a bucket it does not have is null.
#[derive(Debug, Deserialize)]
pub struct LimiterConfig {
    #[serde(default)]
    pub bandwidth: Option<serde_json::Value>,
    #[serde(default)]
    pub ops: Option<serde_json::Value>,
}

impl LimiterConfig {
    pub fn is_on(limiter: &Option<Self>) -> bool {
        limiter
            .as_ref()
            .is_some_and(|limiter| limiter.bandwidth.is_some() || limiter.ops.is_some())
    }
}

/// How a drive's writes reach the host.
///
/// `Writeback` advertises a volatile write cache (`VIRTIO_BLK_F_FLUSH`): the
/// guest sends a flush when it needs durability, and Firecracker answers it by
/// `fsync`ing the backing file. Ordinary writes cost the same as under
/// Firecracker's default, `Unsafe`, which Burrow never asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CacheType {
    Writeback,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInterface {
    pub iface_id: String,
    pub host_dev_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limiter: Option<RateLimiter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limiter: Option<RateLimiter>,
}

/// New limiters for a running interface. Both are always sent, a bucket of
/// zeroes turning one off, so whatever a snapshot carried is replaced.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkInterfaceUpdate {
    pub iface_id: String,
    pub rx_rate_limiter: RateLimiter,
    pub tx_rate_limiter: RateLimiter,
}

impl NetworkInterfaceUpdate {
    pub fn new(iface_id: &str, bandwidth: &burrow_common::bandwidth::Bandwidth) -> Self {
        let bucket = |limit: &burrow_common::bandwidth::Limit| RateLimiter {
            bandwidth: TokenBucket::for_limit(limit).unwrap_or(TokenBucket::OFF),
        };
        Self {
            iface_id: iface_id.into(),
            rx_rate_limiter: bucket(&bandwidth.ingress),
            tx_rate_limiter: bucket(&bandwidth.egress),
        }
    }
}

/// A byte limiter. Firecracker's receive queue is what the guest is given
/// from the tap, its transmit queue what the guest sends.
#[derive(Debug, Clone, Serialize)]
pub struct RateLimiter {
    pub bandwidth: TokenBucket,
}

impl RateLimiter {
    pub fn for_limit(limit: &burrow_common::bandwidth::Limit) -> Option<Self> {
        TokenBucket::for_limit(limit).map(|bandwidth| Self { bandwidth })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TokenBucket {
    pub size: u64,
    /// Milliseconds from empty to full.
    pub refill_time: u64,
}

impl TokenBucket {
    /// No limit, as an update names one.
    pub const OFF: Self = Self {
        size: 0,
        refill_time: 0,
    };

    pub fn for_limit(limit: &burrow_common::bandwidth::Limit) -> Option<Self> {
        limit
            .bucket()
            .map(|(size, refill_time)| Self { size, refill_time })
    }
}

/// The serial port's token bucket, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SerialBucket {
    pub size: u64,
    pub one_time_burst: u64,
    pub refill_time: u64,
}

/// What a guest writes to its console: 128 KiB a second, after a first MiB
/// that a verbose boot log fits in.
pub const SERIAL_LIMIT: SerialBucket = SerialBucket {
    size: 128 << 10,
    one_time_burst: 1 << 20,
    refill_time: 1000,
};

/// Burrow's display device, which listens on `socket`.
#[derive(Debug, Clone, Serialize)]
pub struct Display {
    pub width: u32,
    pub height: u32,
    pub socket: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Vsock {
    /// Guest context id; 3 is the conventional first usable value.
    pub guest_cid: u32,
    pub uds_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Logger {
    pub log_path: String,
    pub level: String,
    #[serde(rename = "show_level")]
    pub is_level_shown: bool,
    #[serde(rename = "show_log_origin")]
    pub is_log_origin_shown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum SnapshotType {
    Full,
    Diff,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateSnapshot {
    pub snapshot_type: SnapshotType,
    pub snapshot_path: String,
    /// `None` writes the VM's state alone ([`super::STATE_ONLY_PATCHES`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_file_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemBackend {
    /// `File` maps the memory file directly; `Uffd` hands page faults to a
    /// userfaultfd handler (the lazy-paging path for fast restores).
    pub backend_type: String,
    pub backend_path: String,
}

/// Remaps a snapshotted network interface onto a different host device.
///
/// A snapshot records the tap it was taken with, and Firecracker refuses to
/// restore onto a different one. This is what lets many sandboxes restore from
/// a single warm snapshot: each gets its own tap, named whatever burrow
/// allocated, without the snapshot knowing.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkOverride {
    pub iface_id: String,
    pub host_dev_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadSnapshot {
    pub snapshot_path: String,
    pub mem_backend: MemBackend,
    #[serde(rename = "enable_diff_snapshots")]
    pub is_diff_snapshots_enabled: bool,
    #[serde(rename = "resume_vm")]
    pub is_vm_resumed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub network_overrides: Vec<NetworkOverride>,
    /// Map the memory present into KVM's page tables on the first resume:
    /// Cav's build from [`super::PREFAULT_PATCHES`] on.
    #[serde(rename = "prefault_memory", skip_serializing_if = "std::ops::Not::not")]
    pub is_memory_prefaulted: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InstanceInfo {
    pub id: String,
    /// One of `Not started`, `Running`, `Paused`.
    pub state: String,
    pub vmm_version: String,
    #[serde(default)]
    pub app_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    Paused,
    Resumed,
}

impl VmState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            VmState::Paused => "Paused",
            VmState::Resumed => "Resumed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device without a limiter reads as null, as does a bucket it lacks,
    /// so a restore with no limits to set and none to clear patches nothing.
    #[test]
    fn a_vm_configs_limiters_are_read() {
        let config: VmConfig = serde_json::from_str(
            r#"{"drives":[{"drive_id":"rootfs","rate_limiter":null},
                {"drive_id":"volume0","rate_limiter":{"bandwidth":null,"ops":{"size":10,"refill_time":1000}}}],
               "network-interfaces":[{"iface_id":"eth0","rx_rate_limiter":null,
                "tx_rate_limiter":{"bandwidth":null,"ops":null}}]}"#,
        )
        .unwrap();
        assert!(!LimiterConfig::is_on(&config.drives[0].rate_limiter));
        assert!(LimiterConfig::is_on(&config.drives[1].rate_limiter));
        let iface = &config.network_interfaces[0];
        assert!(!LimiterConfig::is_on(&iface.rx_rate_limiter));
        assert!(!LimiterConfig::is_on(&iface.tx_rate_limiter));
        let none = burrow_common::diskio::DiskIo::default();
        assert!(!DriveRateLimiter::new(&none).is_on());
        let unlimited = burrow_common::bandwidth::Bandwidth::default();
        assert!(!NetworkInterfaceUpdate::new("eth0", &unlimited).is_on());
    }

    /// Every drive, the read-only root and a volume as much as the scratch
    /// disk, goes to Firecracker with a write cache it flushes.
    #[test]
    fn every_drive_is_rendered_writeback() {
        let volume = crate::DriveSpec {
            id: "volume0".into(),
            path: "volume0.ext4".into(),
            is_root: false,
            is_read_only: false,
            partuuid: None,
        };
        let read_only_volume = crate::DriveSpec {
            is_read_only: true,
            ..volume.clone()
        };
        for spec in [
            crate::DriveSpec::root_ro("rootfs.ext4"),
            crate::DriveSpec::scratch_rw("scratch.ext4"),
            volume,
            read_only_volume,
        ] {
            let body = serde_json::to_value(Drive::from_spec(
                &spec,
                super::super::IoEngine::Sync,
                2,
                &Default::default(),
            ))
            .unwrap();
            assert_eq!(body["cache_type"], "Writeback", "{}", spec.id);
            assert_eq!(body["io_engine"], "Sync", "{}", spec.id);
            assert_eq!(body["num_queues"], 2, "{}", spec.id);
            assert_eq!(body["poll_us"], crate::DISK_POLL_US, "{}", spec.id);
            assert_eq!(body["drive_id"], spec.id.as_str());
            assert_eq!(body["path_on_host"], spec.path.as_str());
            assert_eq!(body["is_read_only"], spec.is_read_only);
            assert_eq!(body["is_root_device"], spec.is_root);
            assert_eq!(body.get("partuuid"), None);
        }
    }

    /// A root on a partition has Firecracker name that partition in the
    /// `root=` it appends, so it agrees with the command line's own.
    #[test]
    fn a_partition_root_names_its_partuuid() {
        let partuuid = "0b8b2f37-2b0f-4f43-9d51-6a4b0f1e2c3d";
        let root = crate::DriveSpec {
            partuuid: Some(partuuid.into()),
            ..crate::DriveSpec::root_rw("root.ext4")
        };
        let body = serde_json::to_value(Drive::from_spec(
            &root,
            super::super::IoEngine::Sync,
            2,
            &Default::default(),
        ))
        .unwrap();
        assert_eq!(body["partuuid"], partuuid);
        assert_eq!(body["is_root_device"], true);
    }

    fn limited() -> burrow_common::bandwidth::Bandwidth {
        burrow_common::bandwidth::Bandwidth {
            egress: burrow_common::bandwidth::Limit {
                bytes_per_sec: 12_500_000,
                burst_bytes: 1_250_000,
            },
            ingress: burrow_common::bandwidth::Limit::default(),
        }
    }

    /// Egress is what the guest transmits, so it limits Firecracker's tx
    /// queue; ingress its rx queue.
    #[test]
    fn egress_limits_the_transmit_queue() {
        let bandwidth = limited();
        let body = serde_json::to_value(NetworkInterface {
            iface_id: "eth0".into(),
            host_dev_name: "bt7".into(),
            guest_mac: None,
            rx_rate_limiter: RateLimiter::for_limit(&bandwidth.ingress),
            tx_rate_limiter: RateLimiter::for_limit(&bandwidth.egress),
        })
        .unwrap();
        assert_eq!(
            body["tx_rate_limiter"],
            serde_json::json!({"bandwidth": {"size": 1_250_000, "refill_time": 100}})
        );
        assert!(body.get("rx_rate_limiter").is_none());
    }

    /// An update names both queues, turning off the one with no limit, so a
    /// restore drops whatever buckets its snapshot carried.
    #[test]
    fn an_update_turns_off_what_is_unlimited() {
        let body = serde_json::to_value(NetworkInterfaceUpdate::new("eth0", &limited())).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "iface_id": "eth0",
                "rx_rate_limiter": {"bandwidth": {"size": 0, "refill_time": 0}},
                "tx_rate_limiter": {"bandwidth": {"size": 1_250_000, "refill_time": 100}},
            })
        );
    }

    /// A limited drive is created with both buckets, the one without a limit
    /// switched off, and an unlimited one with no limiter at all.
    #[test]
    fn a_drive_takes_both_buckets() {
        use burrow_common::diskio::{DiskIo, Limit};
        let disk_io = DiskIo {
            bytes: Limit::default(),
            ops: Limit {
                per_sec: 1000,
                burst: 500,
            },
        };
        let spec = crate::DriveSpec::root_rw("rootfs.ext4");
        let body = serde_json::to_value(Drive::from_spec(
            &spec,
            super::super::IoEngine::Sync,
            2,
            &disk_io,
        ))
        .unwrap();
        assert_eq!(
            body["rate_limiter"],
            serde_json::json!({
                "bandwidth": {"size": 0, "refill_time": 0},
                "ops": {"size": 500, "refill_time": 500},
            })
        );
        let body = serde_json::to_value(Drive::from_spec(
            &spec,
            super::super::IoEngine::Sync,
            2,
            &DiskIo::default(),
        ))
        .unwrap();
        assert!(body.get("rate_limiter").is_none());
    }
}
