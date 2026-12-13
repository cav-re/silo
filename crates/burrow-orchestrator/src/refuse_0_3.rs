//! Refuses stored state that 0.4 never moved out of the layout from before
//! node prefixes, at the root of the store's prefix.
//!
//! 0.4 recorded each object it moved under its node and then deleted the
//! root, so the check lists three directories there, which are empty unless
//! the orchestrator's key could not delete them, and reads the store only
//! for what it finds.

use anyhow::Context as _;
use burrow_common::datakey::Kind;
use burrow_store::Store;
use futures::TryStreamExt as _;

use crate::objstore::{self, FleetStore};

pub const UNMIGRATED: &str = "the object store holds state from Burrow 0.3 that was never \
     migrated; upgrade to 0.4.0, start it until `burrow upgrade check` reports ready, then \
     upgrade to 0.5";

pub async fn refuse_old_layout(store: &Store, fleet: &FleetStore) -> anyhow::Result<()> {
    for (kind, dir) in [
        (Kind::Sandbox, "sandboxes/"),
        (Kind::Snapshot, "snapshots/"),
        (Kind::Volume, "volumes/"),
    ] {
        let listing = || format!("listing {dir} in the object store");
        let mut lister = fleet.operator().lister(dir).await.with_context(listing)?;
        while let Some(entry) = lister.try_next().await.with_context(listing)? {
            let Some(id) = entry
                .path()
                .strip_prefix(dir)
                .and_then(|id| id.strip_suffix('/'))
                .filter(|id| !id.is_empty() && !id.contains('/'))
            else {
                continue;
            };
            if is_left(store, fleet, kind, id).await? {
                anyhow::bail!("{UNMIGRATED} ({dir}{id}/)");
            }
        }
    }
    Ok(())
}

/// Whether `kind` `id` at the root is one 0.4 would have moved: recorded
/// under no node, with a manifest, and kept by a row.
async fn is_left(store: &Store, fleet: &FleetStore, kind: Kind, id: &str) -> anyhow::Result<bool> {
    if store
        .stored_on(kind.as_str(), id)
        .await?
        .is_some_and(|node| !node.is_empty())
    {
        return Ok(false);
    }
    let manifest = match fleet
        .operator()
        .read(&format!("{}manifest.json", objstore::object_dir(kind, id)))
        .await
    {
        Ok(bytes) => bytes.to_vec(),
        Err(err) if err.kind() == opendal::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    Ok(match kind {
        Kind::Sandbox => store.get_placement(id).await?.is_some(),
        Kind::Snapshot => store.snapshot_node(id).await?.is_some(),
        Kind::Volume => {
            let owner = serde_json::from_slice::<serde_json::Value>(&manifest)
                .ok()
                .and_then(|fields| {
                    fields
                        .get("labels")?
                        .get(burrow_common::kit::VOLUME_OWNER_LABEL)?
                        .as_str()
                        .map(str::to_string)
                });
            store.volume_node(id).await?.is_some()
                || match owner {
                    Some(sandbox) => store.get_placement(&sandbox).await?.is_some(),
                    None => false,
                }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn put(fleet: &FleetStore, path: &str) {
        fleet.operator().write(path, b"{}".to_vec()).await.unwrap();
    }

    fn is_refused(result: anyhow::Result<()>) -> bool {
        result.is_err_and(|err| err.to_string().starts_with(UNMIGRATED))
    }

    #[tokio::test]
    async fn a_snapshot_left_at_the_root_is_refused_until_its_node_is_recorded() {
        let store = Store::open_in_memory().await.unwrap();
        let fleet = FleetStore::in_memory();
        assert!(refuse_old_layout(&store, &fleet).await.is_ok());

        put(&fleet, "snapshots/snap_gone/manifest.json").await;
        put(
            &fleet,
            &format!(
                "{}snapshots/snap_1/manifest.json",
                objstore::node_root("n1")
            ),
        )
        .await;
        assert!(refuse_old_layout(&store, &fleet).await.is_ok());

        store.insert_snapshot("snap_old", "n1", 1).await.unwrap();
        put(&fleet, "snapshots/snap_old/manifest.json").await;
        put(&fleet, "snapshots/snap_old/memory").await;
        assert!(is_refused(refuse_old_layout(&store, &fleet).await));

        store
            .record_stored("snapshot", "snap_old", "n1", &[])
            .await
            .unwrap();
        assert!(refuse_old_layout(&store, &fleet).await.is_ok());
    }
}
