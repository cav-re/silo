//! The upgrade bridge from 0.4's addressing, deleted in 0.6.0.
//!
//! 0.4 gave each sandbox a /30 and recorded the block's index; 0.5 gives it
//! one address and records that address's index. Before migration 40 renames
//! the column, each row 0.4 leased is marked, so the node gives it an address
//! of its own slice once it has one and the row says the old block meanwhile.

use super::{Db, Result, SandboxRow, Store};

/// The migration that makes a lease an address's index.
const SINGLE_ADDRESSES: i64 = 40;

/// Set on the index of a lease 0.4 recorded, above any index a pool has.
const MARK: u32 = 1 << 31;

/// The /30 block 0.4 leased `row`, when 0.5 has not addressed it yet.
pub fn leased_block(row: &SandboxRow) -> Option<u32> {
    (row.lease_index & MARK != 0).then_some(row.lease_index & !MARK)
}

impl Store {
    /// Whether 0.4 last migrated this database, so its pool and leases count
    /// /30 blocks. Asked before [`Store::migrate`].
    pub async fn is_addressed_by_0_4(&self) -> bool {
        self.applied()
            .await
            .is_some_and(|applied| (1..SINGLE_ADDRESSES).contains(&applied))
    }

    pub(super) async fn mark_0_4_leases(&self) -> Result<()> {
        if !self.is_addressed_by_0_4().await {
            return Ok(());
        }
        let marked = on_pool!(self, pool => sqlx::query(
            "UPDATE sandboxes SET lease_block = lease_block + $1 WHERE lease_block < $1",
        )
        .bind(i64::from(MARK))
        .execute(pool)
        .await.map(|_| ()));
        match marked {
            Ok(_) => Ok(()),
            // Another replica migrated past the rename since.
            Err(_) if !self.is_addressed_by_0_4().await => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Replaces the pool 0.4 recorded although sandboxes are placed on it:
    /// every node gives the sandboxes it holds from 0.4 an address of its
    /// slice of the new one.
    pub async fn readdress_pool_from_0_4(&self, v4: &str, v6: &str, addresses: u32) -> Result<()> {
        on_pool!(self, pool => sqlx::query(
            "UPDATE address_pool SET v4=$1, v6=$2, addresses_per_node=$3 WHERE id=1",
        )
        .bind(v4)
        .bind(v6)
        .bind(i64::from(addresses))
        .execute(pool)
        .await.map(|_| ()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    #[tokio::test]
    async fn a_sandbox_leased_under_0_4_keeps_its_block_marked_and_its_pool_is_replaceable() {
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
        pool.close().await;

        let store = Store::open_unmigrated(&path).await.unwrap();
        assert!(store.is_addressed_by_0_4().await);
        store.migrate().await.unwrap();
        assert!(!store.is_addressed_by_0_4().await);
        let rows = store.list_sandboxes().await.unwrap();
        assert_eq!(leased_block(&rows[0]), Some(3));
        assert_eq!(rows[0].tap, "bt3");
        assert_eq!(
            store.address_pool().await.unwrap(),
            ("10.99.0.0/16".into(), "fd99:b070::/48".into(), 1024)
        );

        let mut readdressed = rows[0].clone();
        readdressed.lease_index = 9;
        store.put_sandbox(&readdressed).await.unwrap();
        assert_eq!(
            leased_block(&store.list_sandboxes().await.unwrap()[0]),
            None
        );
        store
            .readdress_pool_from_0_4("10.64.0.0/10", "fd99:b070::/42", 4096)
            .await
            .unwrap();
        assert_eq!(
            store.address_pool().await.unwrap(),
            ("10.64.0.0/10".into(), "fd99:b070::/42".into(), 4096)
        );
        drop(store);

        let reopened = Store::open(&path).await.unwrap();
        assert_eq!(
            leased_block(&reopened.list_sandboxes().await.unwrap()[0]),
            None
        );
        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn only_a_marked_index_names_a_block() {
        let row = |lease_index| SandboxRow {
            id: "sbx".into(),
            template: "t".into(),
            record: Vec::new(),
            state: 1,
            lease_index,
            tap: String::new(),
            ports: Vec::new(),
            share: None,
            suspended_at: 0,
            generation: 0,
        };
        assert_eq!(leased_block(&row(MARK + 255)), Some(255));
        assert_eq!(leased_block(&row(255)), None);
    }
}
