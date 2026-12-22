//! The steps of the handshake in progress, for the host to follow.
//!
//! A handshake that never answers says nothing on its own, so each step is
//! recorded as it starts and ends, and the `Progress` stream the host opens
//! beside the handshake carries the list every time it changes. A guest whose
//! vCPUs stall mid-step leaves the host knowing which step it stalled in.

use std::sync::OnceLock;

use burrow_proto::guest::v1 as guestpb;
use tokio::sync::watch;

#[derive(Clone, Debug, Default, PartialEq)]
struct State {
    /// Counts handshakes, so a step of an earlier one that ends after a new
    /// one began does not touch the new one's list.
    generation: u64,
    handshake_id: u64,
    began_ns: u64,
    steps: Vec<guestpb::HandshakeStep>,
    is_done: bool,
}

fn state() -> &'static watch::Sender<State> {
    static STATE: OnceLock<watch::Sender<State>> = OnceLock::new();
    STATE.get_or_init(|| watch::channel(State::default()).0)
}

/// The guest's monotonic clock, in nanoseconds. On Linux it is
/// `CLOCK_MONOTONIC`, which the kernel log's timestamps follow closely enough
/// to line a stall report up with a step.
#[cfg(target_os = "linux")]
pub fn monotonic_ns() -> u64 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .map(|ts| ts.tv_sec() as u64 * 1_000_000_000 + ts.tv_nsec() as u64)
        .unwrap_or_default()
}

/// The time since the agent started, in nanoseconds: elsewhere only the
/// host's pairing of it with its own clock gives it a meaning.
#[cfg(not(target_os = "linux"))]
pub fn monotonic_ns() -> u64 {
    static ANCHOR: OnceLock<std::time::Instant> = OnceLock::new();
    ANCHOR
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_nanos() as u64
}

/// Starts recording a new handshake, named by the host's `handshake_id`.
pub fn begin(handshake_id: u64) {
    crate::watchdog::new_window();
    let began_ns = monotonic_ns();
    state().send_modify(|state| {
        *state = State {
            generation: state.generation + 1,
            handshake_id,
            began_ns,
            steps: Vec::new(),
            is_done: false,
        }
    });
}

/// Marks the handshake answered and returns its steps.
pub fn finish() -> Vec<guestpb::HandshakeStep> {
    let mut steps = Vec::new();
    state().send_modify(|state| {
        state.is_done = true;
        steps = state.steps.clone();
    });
    steps
}

/// A step under way, recorded as ended when dropped.
pub struct Step {
    generation: u64,
    index: usize,
    error: String,
}

/// Records `name` as started.
pub fn step(name: &str) -> Step {
    let at_ns = monotonic_ns();
    let mut step = Step {
        generation: 0,
        index: 0,
        error: String::new(),
    };
    state().send_modify(|state| {
        step.generation = state.generation;
        step.index = state.steps.len();
        state.steps.push(guestpb::HandshakeStep {
            name: name.to_string(),
            started_us: at_ns.saturating_sub(state.began_ns) / 1_000,
            ..Default::default()
        });
    });
    step
}

impl Step {
    /// Records why the step failed, for when it ends.
    pub fn fail(&mut self, err: impl std::fmt::Display) {
        self.error = err.to_string();
    }
}

impl Drop for Step {
    fn drop(&mut self) {
        let at_ns = monotonic_ns();
        let error = std::mem::take(&mut self.error);
        state().send_if_modified(|state| {
            if state.generation != self.generation {
                return false;
            }
            let Some(step) = state.steps.get_mut(self.index) else {
                return false;
            };
            let ended_us = at_ns.saturating_sub(state.began_ns) / 1_000;
            step.took_us = ended_us.saturating_sub(step.started_us);
            step.is_done = true;
            step.error = error;
            true
        });
    }
}

fn update(state: &State) -> guestpb::ProgressUpdate {
    guestpb::ProgressUpdate {
        steps: state.steps.clone(),
        monotonic_ns: monotonic_ns(),
        began_monotonic_ns: state.began_ns,
        is_done: state.is_done,
        handshake_id: state.handshake_id,
    }
}

pub type Updates = std::pin::Pin<
    Box<dyn tokio_stream::Stream<Item = Result<guestpb::ProgressUpdate, tonic::Status>> + Send>,
>;

/// The current state at once, then again on every change, until the
/// caller drops the stream.
pub fn updates() -> Updates {
    use tokio_stream::StreamExt as _;
    let changes = tokio_stream::wrappers::WatchStream::new(state().subscribe());
    Box::pin(changes.map(|state| Ok(update(&state))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test, since the state is the process's.
    #[test]
    fn steps_are_recorded_per_handshake() {
        begin(7);
        let mut network = step("network");
        let current = state().borrow().clone();
        assert_eq!(current.handshake_id, 7);
        assert_eq!(current.steps.len(), 1);
        assert!(!current.steps[0].is_done);
        network.fail("no such device");
        drop(network);
        drop(step("volumes"));
        let steps = finish();
        assert_eq!(
            steps.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["network", "volumes"]
        );
        assert!(steps.iter().all(|s| s.is_done));
        assert_eq!(steps[0].error, "no such device");
        assert!(steps[1].started_us >= steps[0].started_us);
        assert!(state().borrow().is_done);

        // A step of the last handshake ending after the next began leaves
        // the next one's list alone.
        let late = step("identity");
        begin(8);
        drop(late);
        let current = state().borrow().clone();
        assert_eq!((current.handshake_id, current.steps.len()), (8, 0));
        assert!(!current.is_done);
        assert_eq!(update(&current).handshake_id, 8);
    }
}
