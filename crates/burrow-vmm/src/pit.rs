//! Moving a VM's `kvm-pit` kernel thread into its cgroup.
//!
//! On x86 KVM makes a `kvm-pit/<pid>` kernel thread for each VM's emulated
//! timer, in the root cgroup, where the timer interrupts a guest programs
//! cost the host CPU that no sandbox's limit counts. The thread is named for
//! the VMM's pid in its own PID namespace, which is 1 for every jailed VMM,
//! so it is told apart by when it appeared: a VM whose PIT was made while no
//! other was being made takes the one new thread. One made alongside
//! another's is left where it is, which costs only accounting.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

/// VMs making their PIT now, and how many have begun to, ever.
static OPEN: AtomicUsize = AtomicUsize::new(0);
static OPENED: AtomicU64 = AtomicU64::new(0);
/// The `kvm-pit` threads seen so far.
static SEEN: LazyLock<Mutex<HashSet<u32>>> = LazyLock::new(Default::default);

/// Held around what makes a VM's PIT, a boot's start or a restore's load,
/// and until its thread is looked for.
pub(crate) struct Window {
    opened: u64,
    was_alone: bool,
}

impl Window {
    pub(crate) fn open() -> Self {
        let was_alone = OPEN.fetch_add(1, Ordering::SeqCst) == 0;
        Self {
            opened: OPENED.fetch_add(1, Ordering::SeqCst) + 1,
            was_alone,
        }
    }

    /// Moves the one `kvm-pit` thread that appeared during this window into
    /// `cgroup`, when no other VM's window overlapped it.
    pub(crate) fn adopt(self, cgroup: &Path) {
        if !cfg!(target_arch = "x86_64") {
            return;
        }
        let current = threads();
        let new: Vec<u32> = {
            let mut seen = SEEN.lock().unwrap_or_else(|poison| poison.into_inner());
            let new = current.difference(&seen).copied().collect();
            *seen = current;
            new
        };
        let is_alone = self.was_alone
            && OPEN.load(Ordering::SeqCst) == 1
            && OPENED.load(Ordering::SeqCst) == self.opened;
        if let ([tid], true) = (new.as_slice(), is_alone)
            && let Err(err) = std::fs::write(cgroup.join("cgroup.procs"), tid.to_string())
        {
            tracing::debug!(tid, %err, "could not move a kvm-pit thread into its vm's cgroup");
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Every `kvm-pit` kernel thread, by id: kthreadd's children so named.
fn threads() -> HashSet<u32> {
    let Ok(children) = std::fs::read_to_string("/proc/2/task/2/children") else {
        return HashSet::new();
    };
    children
        .split_whitespace()
        .filter_map(|tid| tid.parse::<u32>().ok())
        .filter(|tid| {
            std::fs::read_to_string(format!("/proc/{tid}/comm"))
                .is_ok_and(|comm| comm.starts_with("kvm-pit/"))
        })
        .collect()
}
