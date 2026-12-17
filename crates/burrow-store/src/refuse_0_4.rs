//! Refuses a node database that holds sandboxes leased under 0.4.
//!
//! 0.4 gave each sandbox a /30 and recorded the block's index; 0.5 gives it
//! one address and records that address's index. A row from 0.4 names an
//! address its guest never held, so it is refused before migration 40
//! renames the column, which leaves the database as 0.4 can still open it.

use super::{Db, Result, Store, StoreError};

/// The migration that makes a lease an address's index.
const SINGLE_ADDRESSES: i64 = 40;

pub const LEASED_UNDER_0_4: &str = "this node holds sandboxes whose addresses Burrow 0.4 \
     leased, which 0.5 addresses differently; start 0.4.0 again, delete every sandbox on this \
     node, then upgrade to 0.5";

impl Store {
    pub(super) async fn refuse_0_4_leases(&self) -> Result<()> {
        let Some(applied) = self.applied().await else {
            return Ok(());
        };
        if applied == 0 || applied >= SINGLE_ADDRESSES {
            return Ok(());
        }
        let leased: sqlx::Result<(i64,)> = on_pool!(self, pool => sqlx::query_as(
            "SELECT COUNT(*) FROM sandboxes",
        )
        .fetch_one(pool)
        .await);
        match leased {
            Ok((0,)) => Ok(()),
            Ok(_) => Err(StoreError::Unmigrated(LEASED_UNDER_0_4)),
            // Another replica migrated past the check since.
            Err(_) if self.applied().await >= Some(SINGLE_ADDRESSES) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    #[tokio::test]
    async fn a_sandbox_leased_under_0_4_is_refused_and_an_empty_node_migrates() {
        let path = std::env::temp_dir().join(format!("burrow-leased-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        crate::SQLITE_MIGRATIONS
            .run_to(SINGLE_ADDRESSES - 1, &pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO sandboxes (id, template, record, state, lease_block, tap, ports_json)
             VALUES ('sbx_old', 't', x'', 1, 3, 'bt3', '[]')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let refused = Store::open(&path).await;
        assert!(
            matches!(&refused, Err(StoreError::Unmigrated(message)) if *message == LEASED_UNDER_0_4)
        );

        sqlx::query("DELETE FROM sandboxes")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE address_pool SET blocks_per_node = 256")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let store = Store::open(&path).await.unwrap();
        assert_eq!(
            store.address_pool().await.unwrap(),
            ("10.99.0.0/16".into(), "fd99:b070::/48".into(), 1024)
        );
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
