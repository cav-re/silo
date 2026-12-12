//! Group commit: callers queue changes, and one task at a time applies
//! everything queued as a single batch.
//!
//! The first caller to find nothing applying starts the task. Whatever
//! arrives while a batch is being applied waits for the next one, so a burst
//! of N callers costs one apply for the first and one for the rest.

use std::future::Future;
use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

pub struct Coalescer<C, R> {
    state: Arc<Mutex<State<C, R>>>,
}

struct State<C, R> {
    queued: Vec<(C, oneshot::Sender<R>)>,
    is_applying: bool,
}

impl<C, R> Default for Coalescer<C, R> {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                queued: Vec::new(),
                is_applying: false,
            })),
        }
    }
}

impl<C: Send + 'static, R: Send + 'static> Coalescer<C, R> {
    /// Queues `change` and waits for the batch it lands in. `apply` takes a
    /// batch in the order it was queued and answers each change in that
    /// order; it is used only if this call starts the applying task.
    ///
    /// The batch is applied on a task of its own, so a caller that goes away
    /// does not cut an apply short. `None` if the task ended without an
    /// answer.
    pub async fn submit<F, Fut>(&self, change: C, apply: F) -> Option<R>
    where
        F: Fn(Vec<C>) -> Fut + Send + 'static,
        Fut: Future<Output = Vec<R>> + Send + 'static,
    {
        let (answer, answered) = oneshot::channel();
        let is_starting = {
            let mut state = self.state.lock().unwrap();
            state.queued.push((change, answer));
            !std::mem::replace(&mut state.is_applying, true)
        };
        if is_starting {
            tokio::spawn(drain(Arc::clone(&self.state), apply));
        }
        answered.await.ok()
    }

    /// How many changes wait for the next batch, and whether one is being
    /// applied.
    #[cfg(test)]
    pub fn queued(&self) -> (usize, bool) {
        let state = self.state.lock().unwrap();
        (state.queued.len(), state.is_applying)
    }
}

async fn drain<C, R, F, Fut>(state: Arc<Mutex<State<C, R>>>, apply: F)
where
    F: Fn(Vec<C>) -> Fut,
    Fut: Future<Output = Vec<R>>,
{
    let _unwound = Unwound(Arc::clone(&state));
    loop {
        let batch = {
            let mut state = state.lock().unwrap();
            if state.queued.is_empty() {
                state.is_applying = false;
                return;
            }
            std::mem::take(&mut state.queued)
        };
        let (changes, answers): (Vec<C>, Vec<oneshot::Sender<R>>) = batch.into_iter().unzip();
        for (answer, result) in answers.into_iter().zip(apply(changes).await) {
            let _ = answer.send(result);
        }
    }
}

/// Lets the next caller start a task when an apply panics, and answers
/// whoever was queued behind it with `None`.
struct Unwound<C, R>(Arc<Mutex<State<C, R>>>);

impl<C, R> Drop for Unwound<C, R> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.queued.clear();
            state.is_applying = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Callers that queue together are applied together, once, and every
    /// one of them hears its own answer.
    #[tokio::test]
    async fn concurrent_changes_are_applied_once() {
        let coalescer = Coalescer::<u32, u32>::default();
        let batches = Arc::new(Mutex::new(Vec::new()));
        let answers = futures::future::join_all((0..16).map(|n| {
            let batches = Arc::clone(&batches);
            coalescer.submit(n, move |batch: Vec<u32>| {
                let batches = Arc::clone(&batches);
                async move {
                    batches.lock().unwrap().push(batch.clone());
                    batch.into_iter().map(|n| n * 10).collect()
                }
            })
        }))
        .await;
        assert_eq!(answers, (0..16).map(|n| Some(n * 10)).collect::<Vec<_>>());
        assert_eq!(*batches.lock().unwrap(), vec![(0..16).collect::<Vec<_>>()]);
    }

    /// What arrives during an apply goes in the next batch, not a batch of
    /// its own each.
    #[tokio::test]
    async fn changes_queued_behind_an_apply_share_the_next() {
        let coalescer = Arc::new(Coalescer::<u32, ()>::default());
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let batches = Arc::new(Mutex::new(Vec::new()));
        let apply = {
            let (gate, batches) = (Arc::clone(&gate), Arc::clone(&batches));
            move |batch: Vec<u32>| {
                let (gate, batches) = (Arc::clone(&gate), Arc::clone(&batches));
                async move {
                    gate.acquire().await.unwrap().forget();
                    batches.lock().unwrap().push(batch.len());
                    vec![(); batch.len()]
                }
            }
        };
        let first = tokio::spawn({
            let (coalescer, apply) = (Arc::clone(&coalescer), apply.clone());
            async move { coalescer.submit(0, apply).await }
        });
        while coalescer.queued() != (0, true) {
            tokio::task::yield_now().await;
        }
        let rest: Vec<_> = (1..=8)
            .map(|n| {
                let (coalescer, apply) = (Arc::clone(&coalescer), apply.clone());
                tokio::spawn(async move { coalescer.submit(n, apply).await })
            })
            .collect();
        while coalescer.queued().0 < 8 {
            tokio::task::yield_now().await;
        }
        gate.add_permits(2);
        assert_eq!(first.await.unwrap(), Some(()));
        for answer in rest {
            assert_eq!(answer.await.unwrap(), Some(()));
        }
        assert_eq!(*batches.lock().unwrap(), vec![1, 8]);
    }

    /// An apply that panics answers its batch with nothing and does not keep
    /// the next caller from being applied.
    #[tokio::test]
    async fn a_panicked_apply_does_not_wedge_the_queue() {
        let coalescer = Coalescer::<u32, u32>::default();
        let answer = coalescer
            .submit(1, |_: Vec<u32>| async move { panic!("apply failed") })
            .await;
        assert_eq!(answer, None);
        let answer = coalescer
            .submit(2, |batch: Vec<u32>| async move { batch })
            .await;
        assert_eq!(answer, Some(2));
    }
}
