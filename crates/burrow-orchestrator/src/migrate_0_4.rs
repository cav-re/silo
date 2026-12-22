//! The upgrade bridge from 0.4's addressing, deleted in 0.6.0.
//!
//! 0.4 recorded a pool of /30 blocks, and an orchestrator refuses another
//! pool while sandboxes are placed. Each node gives the sandboxes it holds
//! from 0.4 an address of its slice of the pool it is given at registration,
//! so the pool 0.4 recorded gives way to the configured one once, with them
//! placed.
//!
//! 0.4 also recorded kernel and inspection-root digests as bare hex, which
//! placement compares with what 0.5 nodes report as `sha256:<hex>`.

use anyhow::Context as _;

/// Gives the digests 0.4 recorded on `sandbox` their `sha256:` prefix.
pub fn prefix_digests(sandbox: &mut burrow_proto::common::v1::Sandbox) {
    if let Some(kernel) = sandbox.kernel.as_mut() {
        kernel.digest = burrow_common::build::prefixed(&kernel.digest);
    }
    sandbox.inspection_root_digest =
        burrow_common::build::prefixed(&sandbox.inspection_root_digest);
}

/// Makes `pool` the fleet's pool in a store 0.4 last migrated, whatever is
/// placed on the pool it records.
pub async fn adopt_address_pool(
    store: &burrow_store::Store,
    pool: burrow_net::ipam::AddressPool,
) -> anyhow::Result<()> {
    let (v4, v6, addresses) = store
        .address_pool()
        .await
        .context("reading the sandbox address pool")?;
    if v4 == pool.cidr() && v6 == pool.cidr6() && addresses == pool.addresses_per_node() {
        return Ok(());
    }
    store
        .readdress_pool_from_0_4(&pool.cidr(), &pool.cidr6(), pool.addresses_per_node())
        .await
        .context("changing the sandbox address pool")?;
    tracing::warn!(
        from = format!("{v4} {v6} {addresses}"),
        to = %pool,
        "replaced the sandbox address pool 0.4 recorded; each node re-addresses the sandboxes it \
         holds from 0.4"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pool 0.4 recorded gives way with a sandbox placed on it, and the
    /// orchestrator's own adoption then finds the configured pool.
    #[tokio::test]
    async fn the_pool_0_4_recorded_is_replaced_with_sandboxes_placed() {
        let store = burrow_store::Store::open_in_memory().await.unwrap();
        let placed = burrow_store::PlacementRow {
            id: "sbx_a".into(),
            node_id: "n1".into(),
            generation: 1,
            ..Default::default()
        };
        store.insert_placement(&placed).await.unwrap();
        let pool = burrow_net::ipam::AddressPool::default();
        assert!(crate::adopt_address_pool(&store, pool).await.is_err());

        adopt_address_pool(&store, pool).await.unwrap();
        crate::adopt_address_pool(&store, pool).await.unwrap();
        assert_eq!(
            store.address_pool().await.unwrap(),
            ("10.64.0.0/10".into(), "fd99:b070::/42".into(), 4096)
        );
        assert!(store.get_placement("sbx_a").await.unwrap().is_some());
    }
}
