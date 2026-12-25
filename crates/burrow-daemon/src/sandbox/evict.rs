//! Eviction: removing a suspended sandbox's local state, which the object
//! store already holds as it is, to free this node's disk.
//!
//! An evicted sandbox is unplaced. The orchestrator keeps its record and its
//! name, and its next resume places it like any sandbox no node holds,
//! preferring this node, which likely still has its template's image, and
//! restores it cold from the object store. The node asks the orchestrator to
//! let it go first, and removes its files only once it has.
//!
//! Victims are taken by the disk they hold times how long they have been
//! suspended, so one large sandbox nobody has touched for a day goes before
//! many small ones suspended an hour ago, and a sandbox just suspended goes
//! last. Only a sandbox whose stored state is current is evicted. One still
//! uploading is waited for, after every sandbox already current. One whose
//! upload failed, one fenced, one an operation is under way on, one kept
//! local by its policy, and one holding public addresses or volumes, which
//! only this node can serve, are passed over.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use burrow_proto::common::v1 as common;
use tonic::Status;

use super::{EVENT_EVICTED, Fact, RunningSandbox, SandboxManager};

/// How often free disk is checked against the low watermark.
const CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// Free disk, as a share of the filesystem or in bytes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Watermark {
    Percent(f64),
    Bytes(u64),
}

impl Watermark {
    fn bytes(self, total: u64) -> u64 {
        match self {
            Self::Percent(percent) => (total as f64 * percent / 100.0) as u64,
            Self::Bytes(bytes) => bytes,
        }
    }
}

/// `--evict-low-watermark` and `--evict-high-watermark`: a percentage of the
/// filesystem (`10%`), or a size (`20g`).
pub fn parse_watermark(text: &str) -> Result<Watermark, String> {
    match text.trim().strip_suffix('%') {
        Some(number) => match number.trim().parse::<f64>() {
            Ok(percent) if percent > 0.0 && percent < 100.0 => Ok(Watermark::Percent(percent)),
            _ => Err(format!("{text:?} is not a percentage between 0 and 100")),
        },
        None => burrow_common::cmdlog::parse_size(text).map(Watermark::Bytes),
    }
}

/// When this node evicts suspended sandboxes (`--evict-suspended`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EvictPolicy {
    /// Free disk below which eviction starts.
    pub low: Watermark,
    /// Free disk eviction stops at, once started.
    pub high: Watermark,
    /// Whether an admission refused for disk evicts first and tries again.
    pub is_on_demand: bool,
    /// How long a sandbox may stay suspended before it is evicted whatever
    /// the free disk; zero is never.
    pub idle: Duration,
}

/// A sandbox eviction could take, and what taking it would free.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Candidate {
    id: String,
    /// How long it has been suspended.
    idle_secs: u64,
    /// The disk its own files take.
    bytes: u64,
    /// Its disks at their provisioned sizes, which admission charges.
    provisioned_bytes: u64,
    /// Its upload is still running, so it is evicted only once that lands.
    pub(super) is_uploading: bool,
}

/// Sorts victims first to last: every current sandbox before any still
/// uploading, and within each, the most bytes times seconds suspended first.
fn order(candidates: &mut [Candidate]) {
    candidates.sort_by_key(|c| {
        let weight = u128::from(c.bytes) * u128::from(c.idle_secs.max(1));
        (c.is_uploading, std::cmp::Reverse(weight), c.id.clone())
    });
}

/// The victims, in order, that bring free disk from `free` back to
/// `high`, once it is below `low`; none while it is not.
fn below_watermark(free: u64, low: u64, high: u64, candidates: &[Candidate]) -> Vec<String> {
    if free >= low {
        return Vec::new();
    }
    let mut freed = free;
    candidates
        .iter()
        .take_while(|c| {
            let wanted = freed < high;
            freed = freed.saturating_add(c.bytes);
            wanted
        })
        .map(|c| c.id.clone())
        .collect()
}

/// The fewest victims, in order, that free `free_bytes` of disk and
/// `provisioned_bytes` of what admission charges; none when every
/// candidate together would not, since evicting them would not admit
/// anything.
fn for_admission(free_bytes: u64, provisioned_bytes: u64, candidates: &[Candidate]) -> Vec<String> {
    let (mut free, mut provisioned) = (0u64, 0u64);
    let mut taken = Vec::new();
    for c in candidates {
        if free >= free_bytes && provisioned >= provisioned_bytes {
            return taken;
        }
        free = free.saturating_add(c.bytes);
        provisioned = provisioned.saturating_add(c.provisioned_bytes);
        taken.push(c.id.clone());
    }
    match free >= free_bytes && provisioned >= provisioned_bytes {
        true => taken,
        false => Vec::new(),
    }
}

/// Bytes the files under `paths` take on disk that are theirs alone: a file
/// linked from elsewhere, a template's image among them, frees nothing.
fn held_bytes(paths: &[PathBuf]) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    fn walk(path: &Path, total: &mut u64) {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.is_dir() {
            for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
                walk(&entry.path(), total);
            }
        } else if meta.is_file() && meta.nlink() == 1 {
            *total += meta.blocks() * 512;
        }
    }
    let mut total = 0;
    for path in paths {
        walk(path, &mut total);
    }
    total
}

impl SandboxManager {
    /// Evicts, every [`CHECK_INTERVAL`], what free disk below the low
    /// watermark and the idle age call for.
    pub async fn keep_evicting(&self) {
        let Some(policy) = self.config.eviction else {
            return;
        };
        let mut ticker = tokio::time::interval(CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            self.evict_due(policy).await;
        }
    }

    async fn evict_due(&self, policy: EvictPolicy) {
        let _pass = self.eviction_pass.lock().await;
        let candidates = self.eviction_candidates().await;
        if !policy.idle.is_zero() {
            for c in candidates
                .iter()
                .filter(|c| !c.is_uploading && c.idle_secs >= policy.idle.as_secs())
            {
                self.evict_logged(&c.id, common::EvictReason::Idle).await;
            }
        }
        let dir = self.config.disk_dir();
        let Ok(Ok((free, total))) =
            tokio::task::spawn_blocking(move || crate::diskcap::filesystem_space(&dir)).await
        else {
            return;
        };
        let low = policy.low.bytes(total);
        let high = policy.high.bytes(total).max(low);
        let candidates = self.eviction_candidates().await;
        let victims = below_watermark(free, low, high, &candidates);
        if victims.is_empty() {
            return;
        }
        tracing::warn!(
            free_bytes = free,
            low_watermark_bytes = low,
            high_watermark_bytes = high,
            victims = victims.len(),
            "free disk is below the low watermark; evicting suspended sandboxes"
        );
        for id in victims {
            self.evict_logged(&id, common::EvictReason::Watermark).await;
        }
    }

    /// Evicts what an admission of `request_bytes` refused for disk is short
    /// of, returning whether it evicted anything, which is when the
    /// admission is worth trying again.
    pub(super) async fn evict_for_admission(&self, request_bytes: u64) -> bool {
        if !self.config.eviction.is_some_and(|p| p.is_on_demand) {
            return false;
        }
        let _pass = self.eviction_pass.lock().await;
        let Some(capacity) = self.storage.disk_capacity(self.disk_files().await).await else {
            return false;
        };
        if capacity.admit(request_bytes).is_ok() {
            // Another pass freed it while this one waited.
            return true;
        }
        let free_bytes = capacity.reserve_bytes.saturating_sub(capacity.free_bytes);
        // A request of nothing, a resume's, is held only to the reserve.
        let wanted = capacity.provisioned_bytes.saturating_add(request_bytes) as f64;
        let provisioned_bytes = match request_bytes {
            0 => 0,
            _ => (wanted - capacity.capacity_bytes()).max(0.0).ceil() as u64,
        };
        let candidates = self.eviction_candidates().await;
        let victims = for_admission(free_bytes, provisioned_bytes, &candidates);
        let mut evicted = false;
        for id in victims {
            evicted |= self.evict_logged(&id, common::EvictReason::OnDemand).await;
        }
        evicted
    }

    async fn evict_logged(&self, id: &str, reason: common::EvictReason) -> bool {
        match self.evict(id, reason).await {
            Ok(_) => true,
            Err(err) => {
                tracing::info!(
                    sandbox = id,
                    reason = reason.label(),
                    err = err.message(),
                    "did not evict a suspended sandbox"
                );
                false
            }
        }
    }

    /// The sandboxes eviction may take, first victim first.
    pub(super) async fn eviction_candidates(&self) -> Vec<Candidate> {
        let sandboxes: Vec<Arc<RunningSandbox>> =
            self.sandboxes.lock().await.values().cloned().collect();
        let mut candidates = Vec::new();
        for sandbox in sandboxes {
            if !self.is_evictable(&sandbox) {
                continue;
            }
            let is_uploading =
                !sandbox.durable.is_current() && sandbox.durable.upload.try_lock().is_err();
            if !sandbox.durable.is_current() && !is_uploading {
                continue;
            }
            let paths = self.local_paths(&sandbox);
            let disks = sandbox.disk_files();
            let (bytes, provisioned_bytes) = tokio::task::spawn_blocking(move || {
                let provisioned = disks.iter().map(|d| crate::rootdisk::provisioned_bytes(d));
                (held_bytes(&paths), provisioned.sum())
            })
            .await
            .unwrap_or_default();
            candidates.push(Candidate {
                id: sandbox.id().to_string(),
                idle_secs: sandbox.suspended_secs().max(0) as u64,
                bytes,
                provisioned_bytes,
                is_uploading,
            });
        }
        order(&mut candidates);
        candidates
    }

    /// The disk, and the provisioned disk, that evicting every sandbox
    /// whose stored state is current would free.
    pub(super) async fn evictable_bytes(&self) -> (u64, u64) {
        self.eviction_candidates()
            .await
            .iter()
            .filter(|c| !c.is_uploading)
            .fold((0, 0), |(free, provisioned), c| {
                (free + c.bytes, provisioned + c.provisioned_bytes)
            })
    }

    /// Whether `sandbox` is of a kind eviction may take, whatever its stored
    /// state.
    fn is_evictable(&self, sandbox: &RunningSandbox) -> bool {
        let record = sandbox.record();
        let policy = record.policy.clone().unwrap_or_default();
        sandbox.is_suspended()
            && !sandbox.durable.is_fenced()
            && !sandbox
                .id()
                .starts_with(crate::template::BUILD_SANDBOX_PREFIX)
            && !sandbox.guest_os().os().is_machine()
            && !policy.lifetime.is_some_and(|l| l.is_kept_local)
            && record.public_ips.is_empty()
            && crate::volume::block_mounts(&policy.volumes)
                .next()
                .is_none()
            && !self.is_pinned(sandbox.id())
    }

    /// What of this node a sandbox's files are: its working directory, its
    /// TPM's state and its command output.
    fn local_paths(&self, sandbox: &RunningSandbox) -> Vec<PathBuf> {
        vec![
            sandbox.workdir.clone(),
            self.config.tpm_dir(sandbox.id()),
            self.config.command_logs_dir(sandbox.id()),
        ]
    }

    /// Evicts sandbox `id`: once the orchestrator has taken it off this node,
    /// removes its local files. Returns the bytes they took.
    pub(super) async fn evict(&self, id: &str, reason: common::EvictReason) -> Result<u64, Status> {
        let sandbox = self.get(id).await?;
        if !self.is_evictable(&sandbox) {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is not a suspended sandbox eviction may take"
            )));
        }
        let _evicting = self.begin_eviction(id)?;
        let uploading = sandbox.durable.upload.lock().await;
        if !sandbox.is_suspended() || !sandbox.durable.is_current() {
            return Err(Status::failed_precondition(format!(
                "sandbox {id}'s stored state is not current"
            )));
        }
        let paths = self.local_paths(&sandbox);
        let bytes = tokio::task::spawn_blocking(move || held_bytes(&paths))
            .await
            .unwrap_or_default();
        let generation = sandbox.generation();
        // Out of the map before the orchestrator lets it go, so no heartbeat
        // lists it here once it has.
        {
            let mut sandboxes = self.sandboxes.lock().await;
            if !sandboxes
                .get(id)
                .is_some_and(|listed| Arc::ptr_eq(listed, &sandbox))
            {
                return Err(Status::aborted(format!(
                    "sandbox {id} changed while evicting"
                )));
            }
            sandboxes.remove(id);
        }
        let releasing = self.hold_releasing(id);
        if let Err(err) = self.config.data_keys.evict_sandbox(id, generation).await {
            self.sandboxes
                .lock()
                .await
                .insert(id.to_string(), Arc::clone(&sandbox));
            return Err(err);
        }
        sandbox.durable.invalidate();
        sandbox.durable.stored.lock().unwrap().take();
        drop(uploading);
        self.emit(&sandbox, EVENT_EVICTED, Fact::evicted(reason, bytes))
            .await;
        if let Err(err) = self.tear_down(sandbox).await {
            tracing::warn!(sandbox = id, %err, "could not fully remove an evicted sandbox");
        }
        drop(releasing);
        crate::metrics::record_eviction(reason.label(), bytes);
        tracing::info!(
            sandbox = id,
            generation,
            reason = reason.label(),
            freed_bytes = bytes,
            "evicted a suspended sandbox; its state is in the object store"
        );
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, idle_secs: u64, mib: u64) -> Candidate {
        Candidate {
            id: id.into(),
            idle_secs,
            bytes: mib << 20,
            provisioned_bytes: mib << 21,
            is_uploading: false,
        }
    }

    fn ids(candidates: &[Candidate]) -> Vec<&str> {
        candidates.iter().map(|c| c.id.as_str()).collect()
    }

    /// One large sandbox idle a day goes before smaller ones idle as long,
    /// and before a larger one suspended a moment ago.
    #[test]
    fn the_most_bytes_idle_longest_go_first() {
        let mut candidates = vec![
            candidate("small-old", 86_400, 100),
            candidate("large-old", 86_400, 4_000),
            candidate("huge-new", 10, 8_000),
            candidate("mid-old", 86_400, 1_000),
        ];
        order(&mut candidates);
        assert_eq!(
            ids(&candidates),
            ["large-old", "mid-old", "small-old", "huge-new"]
        );
    }

    /// A sandbox still uploading is waited for only once every current one
    /// is taken.
    #[test]
    fn an_upload_in_flight_goes_last() {
        let mut candidates = vec![
            Candidate {
                is_uploading: true,
                ..candidate("uploading", 86_400, 9_000)
            },
            candidate("current", 60, 10),
        ];
        order(&mut candidates);
        assert_eq!(ids(&candidates), ["current", "uploading"]);
    }

    #[test]
    fn the_watermark_evicts_until_free_disk_is_back_above_the_high_mark() {
        let candidates = vec![
            candidate("a", 100, 300),
            candidate("b", 100, 300),
            candidate("c", 100, 300),
        ];
        let mib = |n: u64| n << 20;
        assert!(below_watermark(mib(1_000), mib(1_000), mib(2_000), &candidates).is_empty());
        assert_eq!(
            below_watermark(mib(999), mib(1_000), mib(1_500), &candidates),
            ["a", "b"]
        );
        assert_eq!(
            below_watermark(mib(100), mib(1_000), mib(5_000), &candidates),
            ["a", "b", "c"]
        );
    }

    #[test]
    fn an_admission_takes_the_fewest_victims_or_none() {
        let candidates = vec![candidate("a", 100, 300), candidate("b", 100, 300)];
        let mib = |n: u64| n << 20;
        assert_eq!(for_admission(mib(200), 0, &candidates), ["a"]);
        assert_eq!(for_admission(0, mib(700), &candidates), ["a", "b"]);
        assert_eq!(for_admission(mib(500), mib(100), &candidates), ["a", "b"]);
        assert!(for_admission(mib(700), 0, &candidates).is_empty());
        assert!(for_admission(0, 0, &candidates).is_empty());
    }

    #[test]
    fn a_watermark_is_a_percentage_or_a_size() {
        assert_eq!(parse_watermark("10%"), Ok(Watermark::Percent(10.0)));
        assert_eq!(parse_watermark("20g"), Ok(Watermark::Bytes(20 << 30)));
        assert_eq!(parse_watermark("512m"), Ok(Watermark::Bytes(512 << 20)));
        assert!(parse_watermark("0%").is_err());
        assert!(parse_watermark("100%").is_err());
        assert!(parse_watermark("lots").is_err());
        assert_eq!(Watermark::Percent(10.0).bytes(1_000), 100);
        assert_eq!(Watermark::Bytes(7).bytes(1_000), 7);
    }

    #[test]
    fn only_a_files_own_blocks_count() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("own"), vec![1u8; 64 << 10]).unwrap();
        std::fs::write(dir.path().join("shared"), vec![1u8; 64 << 10]).unwrap();
        std::fs::hard_link(dir.path().join("shared"), dir.path().join("link")).unwrap();
        let held = held_bytes(&[dir.path().to_path_buf(), dir.path().join("missing")]);
        assert!((64 << 10..128 << 10).contains(&held), "{held}");
    }
}
