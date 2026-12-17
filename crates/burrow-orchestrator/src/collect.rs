//! Collects what the object store holds that no row references: the stored
//! state of deleted sandboxes, snapshots and volumes whose node was not
//! there to delete it, or was not told in time, the copies a node keeps of
//! a sandbox or volume that moved on and was uploaded elsewhere, and the
//! builds retention dropped.
//!
//! Each node's key reaches only its own prefix, so each node removes what
//! it is told to from its own, and a node that is away keeps its copies
//! until it is back. Builds are in `shared/`, which the orchestrator alone
//! writes, and it collects them itself: a build's manifest once no row
//! keeps it, and its files once no build there names them.
//!
//! A delete removes the row and succeeds at once. Whatever a reachable node
//! was holding it deletes then, and an absent node at its next heartbeat;
//! what is in the object store is left to this. Nothing is ever kept for a
//! row that is gone, so nothing can come back. Rows are written before any
//! node makes what they name, so nothing in flight is taken.
//!
//! A node written off is not there to collect its own prefix, so once it
//! has been silent for [`WRITTEN_OFF_GRACE`] the orchestrator collects it
//! ([`written_off`]). What a row still keeps there stays: a sandbox kept
//! unplaced or adopted elsewhere and not yet uploaded again, a snapshot, a
//! volume. Another node reads those through signed reads until it stores
//! them under its own prefix, after which they go too. A node that comes
//! back clears its tombstone, and the sweep stops before its next batch.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use burrow_common::datakey::Kind;
use burrow_proto::node::v1 as nodepb;
use tonic::Status;

use crate::OrchestratorState;
use crate::objstore::{FleetStore, StoredObject, Swept};

/// How long a written-off node is silent before its prefix is collected.
pub const WRITTEN_OFF_GRACE: Duration = Duration::from_secs(24 * 3600);

/// How often the leader collects.
pub const INTERVAL: Duration = Duration::from_secs(600);

/// What one pass removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub sandboxes: usize,
    pub snapshots: usize,
    pub volumes: usize,
    pub builds: usize,
}

/// One pass: every healthy node with the object store is asked what its own
/// prefix holds and told to remove what no row keeps there, and the
/// orchestrator collects `shared/` itself. `None` when no node could be
/// asked.
pub async fn once(state: &OrchestratorState) -> Option<Collected> {
    let store = state.sandboxes.store();
    let mut collected = Collected::default();
    let mut is_asked = false;
    for node_id in state.nodes.healthy_ids() {
        let Some(endpoint) = state.nodes.endpoint(&node_id) else {
            continue;
        };
        let Ok(mut client) = crate::api::connect_node(endpoint, &node_id, &state.node_keys).await
        else {
            continue;
        };
        let stored = match client
            .list_stored_sandboxes(nodepb::NodeListStoredRequest {})
            .await
        {
            Ok(stored) => stored.into_inner().sandbox_ids,
            Err(err) if err.code() == tonic::Code::FailedPrecondition => continue,
            Err(err) => {
                tracing::warn!(node_id, %err, "could not list stored sandboxes to collect");
                continue;
            }
        };
        let Ok(snapshots) = client
            .list_durable_snapshots(nodepb::NodeListSnapshotsRequest {
                sandbox_id: String::new(),
            })
            .await
        else {
            continue;
        };
        let Ok(volumes) = client
            .list_durable_volumes(burrow_proto::api::v1::ListVolumesRequest {
                node_id: String::new(),
            })
            .await
        else {
            continue;
        };
        let (snapshots, volumes) = (
            snapshots.into_inner().snapshots,
            volumes.into_inner().volumes,
        );

        // Read after the listings: a row written since is for something a
        // node has not made yet, and one deleted since is collected next time.
        let placed: HashMap<String, String> = store
            .list_placements()
            .await
            .ok()?
            .into_iter()
            .map(|row| (row.id, row.node_id))
            .collect();
        let named_snapshots = store.snapshot_ids().await.ok()?;
        let named_volumes = store.volume_names().await.ok()?;
        is_asked = true;

        // A copy is stale once the row records another node as holding the
        // latest stored state and this node does not hold the sandbox or
        // volume either: it moved on, and the node it moved to has uploaded.
        let mut is_stale = Vec::new();
        for id in &stored {
            let elsewhere = match store.stored_on("sandbox", id).await.ok()? {
                Some(on) => !on.is_empty() && on != node_id,
                None => false,
            };
            is_stale.push(match placed.get(id) {
                None => true,
                Some(holder) => elsewhere && *holder != node_id,
            });
        }
        for (id, _) in stored
            .iter()
            .zip(is_stale)
            .filter(|(_, is_stale)| *is_stale)
        {
            match client
                .purge_sandbox(nodepb::NodeSandboxRef {
                    sandbox_id: id.clone(),
                })
                .await
            {
                Ok(_) => collected.sandboxes += 1,
                Err(err) => tracing::warn!(sandbox = id, %err, "could not collect stored state"),
            }
        }
        for snapshot in snapshots
            .iter()
            .filter(|snapshot| !named_snapshots.contains(&snapshot.id))
        {
            match client
                .delete_snapshot(burrow_proto::api::v1::SnapshotRef {
                    id: snapshot.id.clone(),
                })
                .await
            {
                Ok(_) => collected.snapshots += 1,
                Err(err) if err.code() == tonic::Code::NotFound => {}
                Err(err) => {
                    tracing::warn!(snapshot = snapshot.id, %err, "could not collect a stored snapshot")
                }
            }
        }
        let mut gone = Vec::new();
        for volume in &volumes {
            // A Kit's volume belongs to its sandbox, and goes with it.
            let is_kept = match volume.labels.get(burrow_common::kit::VOLUME_OWNER_LABEL) {
                Some(sandbox) => placed.contains_key(sandbox),
                None => named_volumes.contains(&volume.name),
            };
            let elsewhere = match store.stored_on("volume", &volume.name).await.ok()? {
                Some(on) => !on.is_empty() && on != node_id,
                None => false,
            };
            let is_held = store
                .volume_node(&volume.name)
                .await
                .ok()?
                .is_some_and(|holder| holder == node_id);
            if !is_kept || (elsewhere && !is_held) {
                gone.push(volume.name.clone());
            }
        }
        for name in gone {
            match client
                .purge_volume(burrow_proto::api::v1::VolumeRef { name: name.clone() })
                .await
            {
                Ok(_) => collected.volumes += 1,
                Err(err) => {
                    tracing::warn!(volume = name, %err, "could not collect a stored volume")
                }
            }
        }
    }
    if !is_asked {
        return None;
    }
    collected.builds = collect_builds(state).await;
    if let Err(err) = store.prune_stored().await {
        tracing::warn!(%err, "could not drop records of stored state no row keeps");
    }
    if collected != Collected::default() {
        tracing::info!(
            sandboxes = collected.sandboxes,
            snapshots = collected.snapshots,
            volumes = collected.volumes,
            builds = collected.builds,
            "collected stored state no row references"
        );
    }
    Some(collected)
}

/// How long a build is in `shared/` before it may be collected: longer than
/// any publish takes to be recorded.
const BUILD_GRACE: Duration = Duration::from_secs(3600);

/// Removes the builds in `shared/` no row keeps, then the files no build
/// there names. Returns how many builds went.
async fn collect_builds(state: &OrchestratorState) -> usize {
    let (Some(fleet), Some(rows)) = (&state.object_store, &state.store) else {
        return 0;
    };
    // A build is kept while its row is; retention drops a row rather than
    // deleting it.
    let stored = match fleet.stored_builds(BUILD_GRACE).await {
        Ok(stored) => stored,
        Err(err) => {
            tracing::warn!(%err, "could not list the builds in the object store");
            return 0;
        }
    };
    let Ok(kept) = rows.list_builds(None).await.map(|builds| {
        builds
            .into_iter()
            .filter(|build| build.status != burrow_store::DROPPED)
            .map(|build| build.digest)
            .collect::<HashSet<String>>()
    }) else {
        return 0;
    };
    let mut removed = 0;
    for digest in stored.iter().filter(|digest| !kept.contains(*digest)) {
        match fleet.purge_build(digest, BUILD_GRACE).await {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(err) => tracing::warn!(build = digest, %err, "could not collect a stored build"),
        }
    }
    match fleet.collect_shared().await {
        Ok((images, chunks)) if images > 0 || chunks > 0 => {
            tracing::info!(images, chunks, "collected build files no build names")
        }
        Ok(_) => {}
        Err(err) => tracing::warn!(%err, "could not collect build files"),
    }
    removed
}

/// What the rows say about the objects in one written-off node's prefix.
#[derive(Default)]
struct Rows {
    /// Each sandbox's node, empty when it is kept unplaced.
    placed: HashMap<String, String>,
    /// For each object in the prefix, the node whose prefix holds its latest
    /// stored state and the nodes it was handed to for an adopt since.
    stored: HashMap<(Kind, String), (String, Vec<String>)>,
    snapshots: HashSet<String>,
    volumes: HashSet<String>,
    volume_nodes: HashMap<String, String>,
}

impl Rows {
    async fn read(store: &burrow_store::Store, objects: &[StoredObject]) -> Result<Self, Status> {
        let unavailable = |err: burrow_store::StoreError| Status::unavailable(err.to_string());
        let mut rows = Self {
            placed: store
                .list_placements()
                .await
                .map_err(unavailable)?
                .into_iter()
                .map(|row| (row.id, row.node_id))
                .collect(),
            snapshots: store.snapshot_ids().await.map_err(unavailable)?,
            volumes: store.volume_names().await.map_err(unavailable)?,
            ..Default::default()
        };
        for object in objects {
            let stored = store
                .stored_and_claims(object.kind.as_str(), &object.id)
                .await
                .map_err(unavailable)?;
            rows.stored.insert((object.kind, object.id.clone()), stored);
            if object.kind == Kind::Volume
                && let Some(holder) = store.volume_node(&object.id).await.map_err(unavailable)?
            {
                rows.volume_nodes.insert(object.id.clone(), holder);
            }
        }
        Ok(rows)
    }

    /// Whether a row keeps `object` in `node`'s prefix: it still exists, and
    /// its latest stored state is there, or `node` holds it or was handed it
    /// for an adopt.
    fn keeps(&self, node: &str, object: &StoredObject) -> bool {
        let id = object.id.as_str();
        let (stored_on, claims) = self
            .stored
            .get(&(object.kind, object.id.clone()))
            .cloned()
            .unwrap_or_default();
        let is_here =
            stored_on.is_empty() || stored_on == node || claims.iter().any(|claim| claim == node);
        match object.kind {
            Kind::Sandbox => self
                .placed
                .get(id)
                .is_some_and(|holder| is_here || holder == node),
            Kind::Snapshot => self.snapshots.contains(id),
            Kind::Volume => {
                // A Kit's volume belongs to its sandbox, and goes with it.
                let is_named = match object.manifest["labels"]
                    [burrow_common::kit::VOLUME_OWNER_LABEL]
                    .as_str()
                {
                    Some(sandbox) => self.placed.contains_key(sandbox),
                    None => self.volumes.contains(id),
                };
                is_named && (is_here || self.volume_nodes.get(id).is_some_and(|on| on == node))
            }
        }
    }
}

/// Collects the prefix of every node written off longer than
/// [`WRITTEN_OFF_GRACE`] ago, returning what each sweep removed and left.
pub async fn written_off(state: &OrchestratorState) -> Vec<(String, Swept)> {
    let Some(fleet) = &state.object_store else {
        return Vec::new();
    };
    let store = state.sandboxes.store();
    let tombstones = match store.node_tombstones().await {
        Ok(tombstones) => tombstones,
        Err(err) => {
            tracing::warn!(%err, "could not read the written-off nodes to collect");
            return Vec::new();
        }
    };
    let silent_since = burrow_common::unix_now_ms() - WRITTEN_OFF_GRACE.as_millis() as i64;
    let mut out = Vec::new();
    for (node, _) in tombstones
        .into_iter()
        .filter(|(_, last_heartbeat_ms)| *last_heartbeat_ms <= silent_since)
    {
        match sweep(state, fleet, &node).await {
            Ok(swept) => {
                if swept.removed > 0 {
                    tracing::info!(
                        node_id = node,
                        removed = swept.removed,
                        removed_bytes = swept.removed_bytes,
                        held = swept.held,
                        held_bytes = swept.held_bytes,
                        "collected the prefix of a written-off node"
                    );
                } else {
                    tracing::debug!(
                        node_id = node,
                        held = swept.held,
                        held_bytes = swept.held_bytes,
                        "nothing to collect in the prefix of a written-off node"
                    );
                }
                out.push((node, swept));
            }
            Err(err) if err.code() == tonic::Code::Aborted => {
                tracing::info!(node_id = node, %err, "stopped collecting a node's prefix")
            }
            Err(err) => {
                tracing::warn!(node_id = node, %err, "could not collect a written-off node's prefix")
            }
        }
    }
    out
}

async fn sweep(state: &OrchestratorState, fleet: &FleetStore, node: &str) -> Result<Swept, Status> {
    let store = state.sandboxes.store();
    let prefix = fleet.list_node(node).await?;
    // Read after the listing: a row written since is for something not yet
    // stored, and one deleted since is collected next time.
    let rows = Rows::read(store, &prefix.objects).await?;
    let kept: HashSet<(Kind, String)> = prefix
        .objects
        .iter()
        .filter(|object| rows.keeps(node, object))
        .map(|object| (object.kind, object.id.clone()))
        .collect();
    let is_written_off = move || -> futures::future::BoxFuture<'_, bool> {
        Box::pin(async move {
            state.leader.is_leader() && store.is_node_tombstoned(node).await.unwrap_or(false)
        })
    };
    fleet.sweep_node(prefix, &kept, &is_written_off).await
}

/// Collects every [`INTERVAL`], on the leader only.
pub async fn run(state: std::sync::Arc<OrchestratorState>) {
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if state.leader.is_leader() {
            once(&state).await;
            written_off(&state).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use burrow_proto::api::v1 as api;
    use burrow_proto::common::v1 as common;
    use tonic::codegen::{BoxFuture, Service, http};
    use tonic::{Request, Response, Status};

    use super::*;

    /// A node with the object store, holding what it is built with, and
    /// recording what it is asked to remove.
    #[derive(Clone, Default)]
    struct Stored {
        sandboxes: Vec<String>,
        snapshots: Vec<String>,
        volumes: Vec<(String, Option<String>)>,
        removed: Arc<Mutex<Vec<String>>>,
    }

    impl tonic::server::NamedService for Stored {
        const NAME: &'static str = "burrow.node.v1.NodeService";
    }

    macro_rules! unary {
        ($name:ident, $req:ty, $resp:ty, |$node:ident, $request:ident| $body:expr) => {
            struct $name(Stored);
            impl tonic::server::UnaryService<$req> for $name {
                type Response = $resp;
                type Future = BoxFuture<Response<$resp>, Status>;
                fn call(&mut self, $request: Request<$req>) -> Self::Future {
                    let $node = self.0.clone();
                    Box::pin(async move { Ok(Response::new($body)) })
                }
            }
        };
    }

    unary!(
        ListStored,
        nodepb::NodeListStoredRequest,
        nodepb::NodeListStoredResponse,
        |node, _r| {
            nodepb::NodeListStoredResponse {
                sandbox_ids: node.sandboxes,
            }
        }
    );
    unary!(
        ListSnapshots,
        nodepb::NodeListSnapshotsRequest,
        api::ListSnapshotsResponse,
        |node, _r| {
            api::ListSnapshotsResponse {
                snapshots: node
                    .snapshots
                    .iter()
                    .map(|id| common::Snapshot {
                        id: id.clone(),
                        is_durable: true,
                        ..Default::default()
                    })
                    .collect(),
            }
        }
    );
    unary!(
        ListVolumes,
        api::ListVolumesRequest,
        api::ListVolumesResponse,
        |node, _r| {
            api::ListVolumesResponse {
                volumes: node
                    .volumes
                    .iter()
                    .map(|(name, owner)| common::Volume {
                        name: name.clone(),
                        is_durable: true,
                        labels: owner
                            .iter()
                            .map(|owner| {
                                (
                                    burrow_common::kit::VOLUME_OWNER_LABEL.to_string(),
                                    owner.clone(),
                                )
                            })
                            .collect(),
                        ..Default::default()
                    })
                    .collect(),
            }
        }
    );
    unary!(
        PurgeSandbox,
        nodepb::NodeSandboxRef,
        nodepb::NodeDeleteResponse,
        |node, request| {
            node.removed
                .lock()
                .unwrap()
                .push(request.into_inner().sandbox_id);
            nodepb::NodeDeleteResponse {}
        }
    );
    unary!(
        DeleteSnapshot,
        api::SnapshotRef,
        api::DeleteSnapshotResponse,
        |node, request| {
            node.removed.lock().unwrap().push(request.into_inner().id);
            api::DeleteSnapshotResponse {}
        }
    );
    unary!(
        PurgeVolume,
        api::VolumeRef,
        api::DeleteVolumeResponse,
        |node, request| {
            node.removed.lock().unwrap().push(request.into_inner().name);
            api::DeleteVolumeResponse {}
        }
    );

    impl Service<http::Request<tonic::body::Body>> for Stored {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
            let node = self.clone();
            Box::pin(async move {
                macro_rules! serve {
                    ($service:expr) => {
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .unary($service, req)
                            .await
                    };
                }
                let method = req.uri().path().rsplit('/').next().unwrap_or_default();
                Ok(match method {
                    "ListStoredSandboxes" => serve!(ListStored(node)),
                    "ListDurableSnapshots" => serve!(ListSnapshots(node)),
                    "ListDurableVolumes" => serve!(ListVolumes(node)),
                    "PurgeSandbox" => serve!(PurgeSandbox(node)),
                    "DeleteSnapshot" => serve!(DeleteSnapshot(node)),
                    _ => serve!(PurgeVolume(node)),
                })
            })
        }
    }

    /// Deleted while their nodes were away, a sandbox, a snapshot and a
    /// volume left state in the object store, and a sandbox and a volume
    /// moved to another node that has uploaded them since. The collector
    /// removes exactly that from the node's prefix.
    #[tokio::test]
    async fn stored_state_no_row_references_is_collected() {
        let node = Stored {
            sandboxes: vec![
                "sbx_kept".into(),
                "sbx_deleted".into(),
                "sbx_moved".into(),
                "sbx_moving".into(),
            ],
            snapshots: vec!["snap_kept".into(), "snap_deleted".into()],
            volumes: vec![
                ("vol_kept".into(), None),
                ("vol_deleted".into(), None),
                ("vol_moved".into(), None),
                ("kit-kept".into(), Some("sbx_kept".into())),
                ("kit-deleted".into(), Some("sbx_deleted".into())),
            ],
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(node.clone())
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        let rows = Arc::new(burrow_store::Store::open_in_memory().await.unwrap());
        let mut api = crate::api::tests::replica(
            crate::sandboxes::SandboxRegistry::open(Arc::clone(&rows))
                .await
                .unwrap(),
        );
        Arc::get_mut(&mut api.0).unwrap().store = Some(Arc::clone(&rows));
        api.0
            .nodes
            .register(
                common::NodeInfo {
                    id: "n1".into(),
                    address: address.to_string(),
                    ..Default::default()
                },
                String::new(),
                String::new(),
                None,
            )
            .unwrap();
        api.0
            .nodes
            .heartbeat("n1", common::NodeStatus::default(), None);
        let store = api.0.sandboxes.store();
        for (id, node) in [
            ("sbx_kept", "n1"),
            ("sbx_moved", "n2"),
            ("sbx_moving", "n2"),
        ] {
            api.0
                .sandboxes
                .put(common::Sandbox {
                    id: id.into(),
                    node_id: node.into(),
                    ..Default::default()
                })
                .await;
        }
        store
            .record_stored("sandbox", "sbx_moved", "n2", &[])
            .await
            .unwrap();
        store
            .record_stored("sandbox", "sbx_moving", "n1", &[])
            .await
            .unwrap();
        store.insert_snapshot("snap_kept", "n1", 1).await.unwrap();
        store.insert_volume("vol_kept", "n1", 1).await.unwrap();
        store.insert_volume("vol_moved", "n2", 1).await.unwrap();
        store
            .record_stored("volume", "vol_moved", "n2", &[])
            .await
            .unwrap();

        let collected = once(&api.0).await.unwrap();
        assert_eq!(
            collected,
            Collected {
                sandboxes: 2,
                snapshots: 1,
                volumes: 3,
                builds: 0,
            }
        );
        let mut removed = node.removed.lock().unwrap().clone();
        removed.sort();
        assert_eq!(
            removed,
            [
                "kit-deleted",
                "sbx_deleted",
                "sbx_moved",
                "snap_deleted",
                "vol_deleted",
                "vol_moved"
            ]
        );
    }

    /// A row keeps an object in a written-off node's prefix while its state
    /// is there, or the node holds it or was handed it for an adopt.
    #[test]
    fn rows_keep_what_is_stored_in_the_prefix() {
        let mut rows = Rows::default();
        for (id, holder) in [
            ("sbx_unplaced", ""),
            ("sbx_adopted", "n2"),
            ("sbx_moved", "n2"),
            ("sbx_claimed", "n3"),
            ("sbx_held", "n1"),
        ] {
            rows.placed.insert(id.into(), holder.into());
        }
        for (id, on, claims) in [
            ("sbx_unplaced", "n1", vec![]),
            ("sbx_adopted", "n1", vec!["n2".to_string()]),
            ("sbx_moved", "n2", vec![]),
            ("sbx_claimed", "n2", vec!["n1".to_string()]),
            ("sbx_held", "n2", vec![]),
        ] {
            rows.stored
                .insert((Kind::Sandbox, id.into()), (on.into(), claims));
        }
        rows.snapshots.insert("snap_kept".into());
        rows.volumes
            .extend(["vol_kept".to_string(), "vol_moved".to_string()]);
        rows.stored
            .insert((Kind::Volume, "vol_kept".into()), ("n1".into(), vec![]));
        rows.stored
            .insert((Kind::Volume, "vol_moved".into()), ("n2".into(), vec![]));
        let keeps =
            |kind, id: &str, manifest| rows.keeps("n1", &StoredObject::new(kind, id, manifest));
        let none = serde_json::Value::Null;
        for id in ["sbx_unplaced", "sbx_adopted", "sbx_claimed", "sbx_held"] {
            assert!(keeps(Kind::Sandbox, id, none.clone()), "{id}");
        }
        assert!(!keeps(Kind::Sandbox, "sbx_moved", none.clone()));
        assert!(!keeps(Kind::Sandbox, "sbx_deleted", none.clone()));
        assert!(keeps(Kind::Snapshot, "snap_kept", none.clone()));
        assert!(!keeps(Kind::Snapshot, "snap_deleted", none.clone()));
        assert!(keeps(Kind::Volume, "vol_kept", none.clone()));
        assert!(!keeps(Kind::Volume, "vol_moved", none.clone()));
        let kit = |owner: &str| serde_json::json!({ "labels": { burrow_common::kit::VOLUME_OWNER_LABEL: owner } });
        assert!(keeps(Kind::Volume, "kit-a", kit("sbx_unplaced")));
        assert!(!keeps(Kind::Volume, "kit-b", kit("sbx_deleted")));
    }

    /// A node written off a day ago has its prefix collected but for what a
    /// row keeps there, and once it is back nothing more is taken.
    #[tokio::test]
    async fn a_written_off_nodes_prefix_is_collected_until_it_returns() {
        let rows = Arc::new(burrow_store::Store::open_in_memory().await.unwrap());
        let mut api = crate::api::tests::replica(
            crate::sandboxes::SandboxRegistry::open(Arc::clone(&rows))
                .await
                .unwrap(),
        );
        let fleet = FleetStore::in_memory();
        {
            let state = Arc::get_mut(&mut api.0).unwrap();
            state.store = Some(Arc::clone(&rows));
            state.object_store = Some(fleet.clone());
        }
        let old = Duration::from_secs(2 * 24 * 3600);
        for id in ["sbx_adopted", "sbx_moved", "sbx_deleted"] {
            fleet
                .put_aged(
                    &format!("nodes/n1/sandboxes/{id}/manifest.json"),
                    br#"{"generation": 1}"#.to_vec(),
                    old,
                )
                .await;
            fleet
                .put_aged(
                    &format!("nodes/n1/sandboxes/{id}/1/vmstate"),
                    vec![0; 8],
                    old,
                )
                .await;
        }
        fleet
            .put_aged(
                "nodes/n2/sandboxes/sbx_moved/manifest.json",
                b"{}".to_vec(),
                old,
            )
            .await;
        for id in ["sbx_adopted", "sbx_moved"] {
            api.0
                .sandboxes
                .put(common::Sandbox {
                    id: id.into(),
                    node_id: "n2".into(),
                    ..Default::default()
                })
                .await;
        }
        rows.record_stored("sandbox", "sbx_adopted", "n1", &[])
            .await
            .unwrap();
        rows.record_stored("sandbox", "sbx_moved", "n2", &[])
            .await
            .unwrap();
        for id in ["n1", "n2"] {
            let row = burrow_store::NodeRow {
                id: id.into(),
                ..Default::default()
            };
            rows.register_node(&row, None, 8).await.unwrap();
        }
        assert!(written_off(&api.0).await.is_empty());

        let epoch = rows.next_leader_epoch().await.unwrap();
        rows.write_off_node("n1", i64::MAX, epoch, |_| None)
            .await
            .unwrap()
            .unwrap();
        let swept = written_off(&api.0).await;
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].0, "n1");
        assert_eq!((swept[0].1.removed, swept[0].1.held), (4, 2));
        assert!(fleet.has("nodes/n1/sandboxes/sbx_adopted/1/vmstate").await);
        assert!(!fleet.has("nodes/n1/sandboxes/sbx_moved/1/vmstate").await);
        assert!(
            !fleet
                .has("nodes/n1/sandboxes/sbx_deleted/manifest.json")
                .await
        );
        assert!(
            fleet
                .has("nodes/n2/sandboxes/sbx_moved/manifest.json")
                .await
        );

        // Back with its own credential, the node collects its own prefix.
        rows.clear_node_tombstone("n1").await.unwrap();
        rows.record_stored("sandbox", "sbx_adopted", "n2", &[])
            .await
            .unwrap();
        assert!(written_off(&api.0).await.is_empty());
        assert!(fleet.has("nodes/n1/sandboxes/sbx_adopted/1/vmstate").await);
    }
}
