//! Changes to the node's ruleset, applied in batches.
//!
//! A create rules its sandbox ahead, a failed one withdraws it, and a delete
//! or a policy change asks for a full render. Each is queued, and one task
//! makes every change queued so far, renders once and applies once, then
//! answers every caller with the result. Renders never overlap, and each one
//! snapshots the sandboxes after its batch's changes are made, so the last to
//! start is the last to land, as when each took a lock of its own.
//!
//! Sandboxes ruled ahead together are added alone together, in one script
//! that is the scripts each would have had, one after another. Anything that
//! removes rules is a full render with a leading flush, as before: rules are
//! added to chains every sandbox shares, so taking one sandbox's back out
//! would mean deleting by handles this node would have to keep in step with
//! the kernel's across restarts, the drift a full render rules out.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use burrow_net::firewall;
use futures::future::BoxFuture;
use tonic::Status;

use super::{Ruled, Rules, RunningSandbox, SandboxManager};

/// Where rendered rules go: nftables, or a test's record of them.
pub(super) trait Nftables: Send + Sync {
    /// Applies a script in one `nft -f -` transaction.
    fn apply<'a>(&'a self, script: &'a str) -> BoxFuture<'a, burrow_net::Result<()>>;
    /// Adds set elements in one transaction.
    fn bind<'a>(
        &'a self,
        bindings: &'a [firewall::Binding],
    ) -> BoxFuture<'a, burrow_net::Result<()>>;
    /// Every sandbox's byte counters, in one read.
    fn counters(&self) -> BoxFuture<'_, burrow_net::Result<HashMap<Ipv4Addr, firewall::Traffic>>>;
}

pub(super) struct System;

impl Nftables for System {
    fn apply<'a>(&'a self, script: &'a str) -> BoxFuture<'a, burrow_net::Result<()>> {
        Box::pin(firewall::apply(script))
    }

    fn bind<'a>(
        &'a self,
        bindings: &'a [firewall::Binding],
    ) -> BoxFuture<'a, burrow_net::Result<()>> {
        Box::pin(firewall::bind(bindings))
    }

    fn counters(&self) -> BoxFuture<'_, burrow_net::Result<HashMap<Ipv4Addr, firewall::Traffic>>> {
        Box::pin(firewall::counters())
    }
}

pub(super) enum Change {
    /// A sandbox's rules, ahead of it; see [`SandboxManager::rule_ahead`].
    Rule(Box<Ruled>),
    /// A sandbox not ruled ahead, into the map once its rules are in force.
    Register(Arc<RunningSandbox>),
    /// A failed create's rules, withdrawn if they were ruled ahead.
    Unrule(String),
    /// A full render of whatever the sandboxes and their policies are now.
    Sync,
}

/// A change once made to what is ruled ahead: what it added there, and
/// whether it takes a full render.
struct Step {
    ruled: Option<Ruled>,
    registered: Option<Arc<RunningSandbox>>,
    is_full: bool,
}

impl SandboxManager {
    /// Queues `change` and waits for the render that carries it.
    pub(super) async fn update_firewall(&self, change: Change) -> Result<(), Status> {
        let manager = self.clone();
        self.net
            .firewall_queue
            .submit(change, move |changes| {
                let manager = manager.clone();
                async move { manager.apply_changes(changes).await }
            })
            .await
            .unwrap_or_else(|| Err(Status::internal("the firewall update did not run")))
    }

    /// Makes every change, then renders and applies them together. A batch
    /// that fails is applied again one change at a time, in the order they
    /// came, so one bad sandbox fails its own create and nobody else's.
    async fn apply_changes(&self, changes: Vec<Change>) -> Vec<Result<(), Status>> {
        let _ordered = self.net.firewall.lock().await;
        let steps: Vec<Step> = {
            let mut ahead = self.net.ruled_ahead.lock().unwrap();
            changes
                .into_iter()
                .map(|change| match change {
                    Change::Rule(ruled) => {
                        let ruled = *ruled;
                        if let Rules::TakenOver(standby) = &ruled.rules {
                            ahead.remove(standby);
                        }
                        ahead.insert(ruled.id.clone(), ruled.clone());
                        Step {
                            ruled: Some(ruled),
                            registered: None,
                            is_full: false,
                        }
                    }
                    Change::Register(sandbox) => {
                        let ruled = Ruled::of(&sandbox);
                        ahead.insert(ruled.id.clone(), ruled.clone());
                        Step {
                            ruled: Some(ruled),
                            registered: Some(sandbox),
                            is_full: false,
                        }
                    }
                    Change::Unrule(id) => Step {
                        ruled: None,
                        registered: None,
                        is_full: ahead.remove(&id).is_some(),
                    },
                    Change::Sync => Step {
                        ruled: None,
                        registered: None,
                        is_full: true,
                    },
                })
                .collect()
        };
        let applied = self.apply_steps(&steps).await;
        if applied.is_ok() || steps.len() == 1 {
            return vec![applied; steps.len()];
        }
        tracing::warn!(
            changes = steps.len(),
            "a batch of firewall changes did not apply; applying them one at a time"
        );
        let mut results = Vec::with_capacity(steps.len());
        for step in &steps {
            if let Some(ruled) = &step.ruled {
                self.net
                    .ruled_ahead
                    .lock()
                    .unwrap()
                    .insert(ruled.id.clone(), ruled.clone());
            }
            results.push(self.apply_steps(std::slice::from_ref(step)).await);
        }
        results
    }

    /// Renders and applies what `steps` made, then moves each sandbox they
    /// register into the map, or, if the apply failed, takes back out what
    /// they ruled ahead.
    async fn apply_steps(&self, steps: &[Step]) -> Result<(), Status> {
        let ruled: Vec<&Ruled> = steps
            .iter()
            .filter_map(|step| step.ruled.as_ref())
            .collect();
        // A standby taken over in the batch that ruled it has no rules in
        // force to bind to.
        let is_full = steps.iter().any(|step| step.is_full)
            || ruled.iter().any(|taker| {
                matches!(&taker.rules, Rules::TakenOver(standby)
                    if ruled.iter().any(|other| &other.id == standby))
            });
        let added: Vec<Ruled> = {
            let ahead = self.net.ruled_ahead.lock().unwrap();
            ruled
                .iter()
                .filter(|ruled| ahead.contains_key(&ruled.id))
                .map(|ruled| (*ruled).clone())
                .collect()
        };
        if added.is_empty() && !is_full {
            return Ok(());
        }
        let rendered = self.render_firewall(&added, is_full).await;
        if rendered.is_err() {
            let mut ahead = self.net.ruled_ahead.lock().unwrap();
            for ruled in &ruled {
                ahead.remove(&ruled.id);
            }
            return rendered;
        }
        for sandbox in steps.iter().filter_map(|step| step.registered.as_ref()) {
            let mut sandboxes = self.sandboxes.lock().await;
            if self
                .net
                .ruled_ahead
                .lock()
                .unwrap()
                .remove(sandbox.id())
                .is_some()
            {
                sandboxes.insert(sandbox.id().to_string(), Arc::clone(sandbox));
            }
        }
        rendered
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use burrow_net::Ipam;
    use burrow_net::ipam::AddressPool;
    use burrow_proto::common::v1 as common;

    use super::super::tests::{manager, running};
    use super::*;

    /// Records every script instead of applying it, refuses any naming
    /// `refused`, and applies only as `gate` lets it.
    struct Recorded {
        scripts: Mutex<Vec<String>>,
        counter_reads: AtomicUsize,
        refused: Option<String>,
        gate: tokio::sync::Semaphore,
    }

    impl Recorded {
        fn new(refused: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                scripts: Mutex::new(Vec::new()),
                counter_reads: AtomicUsize::new(0),
                refused: refused.map(str::to_string),
                gate: tokio::sync::Semaphore::new(u32::MAX as usize),
            })
        }

        fn scripts(&self) -> Vec<String> {
            self.scripts.lock().unwrap().clone()
        }
    }

    impl Nftables for Recorded {
        fn apply<'a>(&'a self, script: &'a str) -> BoxFuture<'a, burrow_net::Result<()>> {
            Box::pin(async move {
                self.gate.acquire().await.unwrap().forget();
                self.scripts.lock().unwrap().push(script.to_string());
                match &self.refused {
                    Some(refused) if script.contains(refused.as_str()) => {
                        Err(burrow_net::NetError::Command {
                            command: "nft -f -".into(),
                            status: "exit status: 1".into(),
                            stderr: format!("refused {refused}"),
                        })
                    }
                    _ => Ok(()),
                }
            })
        }

        fn bind<'a>(&'a self, _: &'a [firewall::Binding]) -> BoxFuture<'a, burrow_net::Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn counters(
            &self,
        ) -> BoxFuture<'_, burrow_net::Result<HashMap<Ipv4Addr, firewall::Traffic>>> {
            self.counter_reads.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(HashMap::new()) })
        }
    }

    async fn recorded(nftables: &Arc<Recorded>) -> SandboxManager {
        let mut manager = manager().await;
        Arc::get_mut(&mut manager.net).unwrap().nftables =
            Arc::clone(nftables) as Arc<dyn Nftables>;
        manager
    }

    /// A tapped sandbox on its own address, and its rules as a create rules
    /// them ahead.
    fn tapped(ipam: &Ipam, id: &str) -> (Arc<RunningSandbox>, Ruled) {
        let mut sandbox = Arc::try_unwrap(running(id)).ok().unwrap();
        sandbox.lease = ipam.allocate(id).unwrap();
        sandbox.tap = burrow_net::tap::tap_name(&sandbox.lease);
        sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
            network: Some(common::NetworkPolicy {
                mode: common::NetworkMode::Allowlist as i32,
                ..Default::default()
            }),
            ..Default::default()
        });
        let sandbox = Arc::new(sandbox);
        let ruled = Ruled::of(&sandbox);
        (sandbox, ruled)
    }

    fn ipam() -> Ipam {
        Ipam::for_node(AddressPool::default(), 0).unwrap()
    }

    fn ruled(ipam: &Ipam, prefix: &str, n: usize) -> Vec<Ruled> {
        (0..n)
            .map(|i| tapped(ipam, &format!("sbx_{prefix}{i:02}")).1)
            .collect()
    }

    fn names(script: &str, ruled: &Ruled) -> bool {
        script.contains(&format!("\"{}\"", ruled.tap))
    }

    /// Creates that rule ahead together are rendered and applied once, and
    /// every one of them hears that its rules are in force.
    #[tokio::test]
    async fn concurrent_creates_share_one_render_and_apply() {
        let nftables = Recorded::new(None);
        let manager = recorded(&nftables).await;
        let ruled = ruled(&ipam(), "a", 16);

        let answers =
            futures::future::join_all(ruled.iter().map(|r| manager.rule_ahead(r.clone()))).await;
        assert!(answers.iter().all(Result::is_ok));
        let scripts = nftables.scripts();
        assert_eq!(scripts.len(), 1);
        assert!(ruled.iter().all(|r| names(&scripts[0], r)));
        assert_eq!(manager.net.ruled_ahead.lock().unwrap().len(), 16);
    }

    /// A batch adds what the same creates one after another would have, and
    /// leaves the node with the same ruleset.
    #[tokio::test]
    async fn a_batch_lands_as_the_same_changes_one_by_one() {
        let ipam = ipam();
        let (_, seed) = tapped(&ipam, "sbx_seed");
        let ruled = ruled(&ipam, "b", 8);

        let batched = Recorded::new(None);
        let manager = recorded(&batched).await;
        manager.rule_ahead(seed.clone()).await.unwrap();
        let answers =
            futures::future::join_all(ruled.iter().map(|r| manager.rule_ahead(r.clone()))).await;
        assert!(answers.iter().all(Result::is_ok));
        manager.sync_firewall().await.unwrap();

        let sequential = Recorded::new(None);
        let one_by_one = recorded(&sequential).await;
        one_by_one.rule_ahead(seed).await.unwrap();
        for ruled in &ruled {
            one_by_one.rule_ahead(ruled.clone()).await.unwrap();
        }
        one_by_one.sync_firewall().await.unwrap();

        let batched = batched.scripts();
        let sequential = sequential.scripts();
        assert_eq!(batched.len(), 3);
        assert_eq!(sequential.len(), 10);
        assert_eq!(batched[0], sequential[0]);
        assert_eq!(batched[1], sequential[1..9].concat());
        assert!(!batched[1].contains("flush"));
        assert_eq!(batched[2], sequential[9]);
    }

    /// Every caller in a batch that will not apply hears the failure, and
    /// none of their rules is left carried as ruled ahead.
    #[tokio::test]
    async fn a_failed_batch_fails_every_caller_in_it() {
        let nftables = Recorded::new(Some("add"));
        let manager = recorded(&nftables).await;
        let ruled = ruled(&ipam(), "c", 4);

        let answers =
            futures::future::join_all(ruled.iter().map(|r| manager.rule_ahead(r.clone()))).await;
        for answer in answers {
            assert!(answer.unwrap_err().message().contains("refused"));
        }
        assert_eq!(nftables.scripts().len(), 1 + 4);
        assert!(manager.net.ruled_ahead.lock().unwrap().is_empty());
    }

    /// One sandbox whose rules will not apply fails its own create, and the
    /// others in its batch go on to have theirs in force.
    #[tokio::test]
    async fn one_bad_sandbox_fails_only_its_own_create() {
        let ruled = ruled(&ipam(), "d", 4);
        let nftables = Recorded::new(Some(&format!("\"{}\"", ruled[1].tap)));
        let manager = recorded(&nftables).await;

        let answers =
            futures::future::join_all(ruled.iter().map(|r| manager.rule_ahead(r.clone()))).await;
        assert!(answers[0].is_ok());
        assert!(answers[1].is_err());
        assert!(answers[2].is_ok());
        assert!(answers[3].is_ok());
        let ahead = manager.net.ruled_ahead.lock().unwrap();
        assert_eq!(ahead.len(), 3);
        assert!(!ahead.contains_key(&ruled[1].id));
        assert!(!names(&nftables.scripts().pop().unwrap(), &ruled[1]));
    }

    /// A sandbox ruled ahead moves into the map without another apply.
    #[tokio::test]
    async fn registering_a_sandbox_ruled_ahead_applies_nothing() {
        let nftables = Recorded::new(None);
        let manager = recorded(&nftables).await;
        let (sandbox, ruled) = tapped(&ipam(), "sbx_registered");
        manager.rule_ahead(ruled).await.unwrap();
        manager.register(&sandbox).await.unwrap();
        assert_eq!(nftables.scripts().len(), 1);
        assert!(manager.net.ruled_ahead.lock().unwrap().is_empty());
        assert!(manager.sandboxes.lock().await.contains_key(sandbox.id()));
    }

    /// Deletes queued behind an apply are removed together: one counter read
    /// and one full render for all of them.
    #[tokio::test]
    async fn concurrent_deletes_share_one_counter_read_and_render() {
        let nftables = Recorded::new(None);
        let manager = recorded(&nftables).await;
        let ipam = ipam();
        let mut sandboxes = Vec::new();
        for i in 0..8 {
            let (sandbox, _) = tapped(&ipam, &format!("sbx_e{i:02}"));
            tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
            manager.register(&sandbox).await.unwrap();
            sandboxes.push(sandbox);
        }
        assert_eq!(nftables.scripts().len(), 8);

        // Holds the applier on a render of its own while the deletes queue.
        nftables
            .gate
            .acquire_many(nftables.gate.available_permits() as u32)
            .await
            .unwrap()
            .forget();
        let held = tokio::spawn({
            let manager = manager.clone();
            async move { manager.sync_firewall().await }
        });
        while manager.net.firewall_queue.queued() != (0, true) {
            tokio::task::yield_now().await;
        }
        // One stays, so the ruleset is still needed where only taps need one.
        let (kept, deleted) = sandboxes.split_last().unwrap();
        let mut deletes = Vec::new();
        for sandbox in deleted {
            manager.sandboxes.lock().await.remove(sandbox.id());
            let (manager, sandbox) = (manager.clone(), Arc::clone(sandbox));
            deletes.push(tokio::spawn(
                async move { manager.tear_down(sandbox).await },
            ));
        }
        while manager.net.firewall_queue.queued().0 < deleted.len() {
            tokio::task::yield_now().await;
        }
        nftables.gate.add_permits(2);
        held.await.unwrap().unwrap();
        for delete in deletes {
            delete.await.unwrap().unwrap();
        }
        let scripts = nftables.scripts();
        assert_eq!(scripts.len(), 8 + 2);
        assert_eq!(nftables.counter_reads.load(Ordering::SeqCst), 2);
        assert!(deleted.iter().all(|s| !names(&scripts[9], &Ruled::of(s))));
        assert!(names(&scripts[9], &Ruled::of(kept)));
    }
}
