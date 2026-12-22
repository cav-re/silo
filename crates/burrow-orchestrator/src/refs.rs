//! What callers name sandboxes and snapshots by, turned into the ids nodes
//! are told. Every RPC taking a reference resolves it here, so the CLI and
//! the SDKs behave alike.
//!
//! A sandbox is named by its id, a short id (`sbx_` and at least eight of
//! its hex digits) or its name; a snapshot by its id or a short id. A short
//! id more than one object starts with is refused with the candidates. A
//! reference that names nothing is passed on unchanged, for the caller's
//! usual "no sandbox X". Templates resolve in [`crate::builds::resolve`].

#![allow(clippy::result_large_err)]

use tonic::Status;

use burrow_common::ids;

use crate::OrchestratorState;

/// Candidates read for a short id: enough to list in the error.
const CANDIDATES: usize = 100;

fn one_of(noun: &str, reference: &str, mut found: Vec<String>) -> Result<String, Status> {
    found.sort();
    found.dedup();
    match found.len() {
        0 => Ok(reference.to_string()),
        1 => Ok(found.remove(0)),
        _ => Err(Status::invalid_argument(ids::ambiguous(
            noun, reference, &found,
        ))),
    }
}

/// The id of the sandbox `reference` names.
pub async fn sandbox(state: &OrchestratorState, reference: &str) -> Result<String, Status> {
    let sandboxes = &state.sandboxes;
    if sandboxes.get(reference).is_some() {
        return Ok(reference.to_string());
    }
    if let Some(id) = sandboxes.id_by_name(reference) {
        return Ok(id);
    }
    if ids::is_short(ids::SANDBOX, reference) {
        let held = sandboxes.ids_starting(reference, CANDIDATES);
        let found = match held.is_empty() {
            // Possibly created through another replica since the last reload.
            true => sandboxes.load_starting(reference, CANDIDATES).await?,
            false => held,
        };
        return one_of("sandbox", reference, found);
    }
    // Not in this replica's cache: possibly created through another one in
    // the last second.
    Ok(match sandboxes.load(reference).await {
        Some(sandbox) => sandbox.id,
        None => reference.to_string(),
    })
}

/// The id of the snapshot `reference` names.
pub async fn snapshot(state: &OrchestratorState, reference: &str) -> Result<String, Status> {
    if !ids::is_short(ids::SNAPSHOT, reference) || state.snapshots.get(reference).is_some() {
        return Ok(reference.to_string());
    }
    let mut found = state.snapshots.ids_starting(reference);
    // A snapshot's row is written before its node takes it, and through
    // whichever replica was asked.
    found.extend(
        state
            .sandboxes
            .store()
            .snapshot_ids_starting(reference, CANDIDATES)
            .await
            .map_err(|err| Status::unavailable(format!("reading snapshots: {err}")))?,
    );
    one_of("snapshot", reference, found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_proto::common::v1 as common;

    fn id(prefix: &str, hex: &str) -> String {
        format!("{prefix}_{hex:0<32}")
    }

    #[tokio::test]
    async fn a_sandbox_is_found_by_id_short_id_or_name() {
        let state = crate::api::tests::state(crate::sandboxes::SandboxRegistry::in_memory().await);
        let web = id("sbx", "2f0c1a9b11");
        let db = id("sbx", "2f0c1a9b22");
        for (id, name) in [(&web, "web"), (&db, "")] {
            state
                .sandboxes
                .put(common::Sandbox {
                    id: id.clone(),
                    name: name.into(),
                    node_id: "n1".into(),
                    ..Default::default()
                })
                .await;
        }
        assert_eq!(sandbox(&state, &web).await.unwrap(), web);
        assert_eq!(sandbox(&state, "web").await.unwrap(), web);
        assert_eq!(sandbox(&state, "sbx_2f0c1a9b1").await.unwrap(), web);
        assert_eq!(sandbox(&state, "sbx_2f0c1a9b2").await.unwrap(), db);

        let err = sandbox(&state, "sbx_2f0c1a9b").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains(&web) && err.message().contains(&db));

        assert_eq!(
            sandbox(&state, "sbx_ffffffff").await.unwrap(),
            "sbx_ffffffff"
        );
        assert_eq!(sandbox(&state, "sbx_2f0c").await.unwrap(), "sbx_2f0c");
    }

    #[tokio::test]
    async fn a_sandbox_another_replica_created_is_found_by_short_id() {
        let state = crate::api::tests::state(crate::sandboxes::SandboxRegistry::in_memory().await);
        let other = crate::sandboxes::SandboxRegistry::open(state.sandboxes.store().clone())
            .await
            .unwrap();
        let made = id("sbx", "77aa88bb");
        other
            .put(common::Sandbox {
                id: made.clone(),
                node_id: "n1".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(sandbox(&state, "sbx_77aa88bb").await.unwrap(), made);
    }

    #[tokio::test]
    async fn a_snapshot_is_found_by_short_id() {
        let state = crate::api::tests::state(crate::sandboxes::SandboxRegistry::in_memory().await);
        let store = state.sandboxes.store();
        let first = id("snap", "5e5e5e5e01");
        let second = id("snap", "5e5e5e5e02");
        store.insert_snapshot(&first, "n1", 0).await.unwrap();
        store.insert_snapshot(&second, "n1", 0).await.unwrap();
        assert_eq!(snapshot(&state, "snap_5e5e5e5e01").await.unwrap(), first);
        assert_eq!(snapshot(&state, &second).await.unwrap(), second);
        let err = snapshot(&state, "snap_5e5e5e5e").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }
}
