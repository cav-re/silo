//! Refuses a database whose state from 0.3 was never migrated by 0.4.
//!
//! Checked before this build applies its own migrations, which 0.4 could
//! not read past. A database 0.4 never opened lacks 0.4's migrations, and
//! one it opened lists in `snapshots_from_0_3` each snapshot it has yet to
//! reseal. Migration 39 drops that table, so a database past it was checked.

use super::{Db, Result, Store, StoreError};

/// The first migration only 0.4 applied.
const FIRST_OF_0_4: i64 = 36;
/// The migration that drops `snapshots_from_0_3`.
const CHECKED: i64 = 39;

pub const UNMIGRATED: &str = "this database holds state from Burrow 0.3 that was never \
     migrated; upgrade to 0.4.0, start it until `burrow upgrade check` reports ready, then \
     upgrade to 0.5";

impl Store {
    /// Whether 0.4 last migrated this database, so state from 0.3 may still
    /// be left beside it.
    pub async fn is_from_0_4(&self) -> bool {
        self.applied()
            .await
            .is_some_and(|applied| (FIRST_OF_0_4..CHECKED).contains(&applied))
    }

    pub(super) async fn refuse_unmigrated_0_3(&self) -> Result<()> {
        let Some(applied) = self.applied().await else {
            return Ok(());
        };
        if applied == 0 || applied >= CHECKED {
            return Ok(());
        }
        if applied < FIRST_OF_0_4 {
            return Err(StoreError::Unmigrated(UNMIGRATED));
        }
        let unresealed: sqlx::Result<(i64,)> = on_pool!(self, pool => sqlx::query_as(
            "SELECT COUNT(*) FROM snapshots_from_0_3 m JOIN snapshots s ON s.id = m.id
             WHERE m.is_resealed = 0",
        )
        .fetch_one(pool)
        .await);
        match unresealed {
            Ok((0,)) => Ok(()),
            Ok(_) => Err(StoreError::Unmigrated(UNMIGRATED)),
            // Another replica migrated past the check since.
            Err(_) if self.applied().await >= Some(CHECKED) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// The newest migration applied, `None` before the first.
    pub(super) async fn applied(&self) -> Option<i64> {
        let applied: sqlx::Result<(Option<i64>,)> = on_pool!(self, pool => sqlx::query_as(
            "SELECT MAX(version) FROM _sqlx_migrations WHERE success",
        )
        .fetch_one(pool)
        .await);
        applied.ok().map(|(version,)| version.unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    /// A database file migrated as far as `version`, and a pool on it.
    async fn migrated_to(version: i64, name: &str) -> (std::path::PathBuf, sqlx::SqlitePool) {
        let path = std::env::temp_dir().join(format!("burrow-{name}-{}.db", std::process::id()));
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
            .run_to(version, &pool)
            .await
            .unwrap();
        (path, pool)
    }

    fn is_refused(opened: Result<Store>) -> bool {
        matches!(opened, Err(StoreError::Unmigrated(message)) if message == UNMIGRATED)
    }

    #[tokio::test]
    async fn a_database_0_4_never_opened_is_refused() {
        let (path, pool) = migrated_to(34, "from-0-3").await;
        pool.close().await;
        assert!(is_refused(Store::open(&path).await));
        let _ = std::fs::remove_file(&path);
    }

    /// A snapshot 0.3 took is refused while 0.4 has not resealed it, and
    /// one whose row is gone is not.
    #[tokio::test]
    async fn a_snapshot_left_to_reseal_is_refused_until_it_is_resealed() {
        let (path, pool) = migrated_to(38, "unresealed").await;
        sqlx::query("INSERT INTO snapshots (id, at_ms) VALUES ('snap_old', 1)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO snapshots_from_0_3 (id) VALUES ('snap_old'), ('snap_gone')")
            .execute(&pool)
            .await
            .unwrap();
        let unmigrated = Store::open_unmigrated(&path).await.unwrap();
        assert!(unmigrated.is_from_0_4().await);
        assert!(is_refused(unmigrated.migrate().await.map(|()| unmigrated)));

        sqlx::query("UPDATE snapshots_from_0_3 SET is_resealed=1 WHERE id='snap_old'")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let store = Store::open(&path).await.unwrap();
        let (applied, latest) = store.schema_versions().await.unwrap();
        assert_eq!(applied, latest);
        assert!(!store.is_from_0_4().await);
        drop(store);
        assert!(Store::open(&path).await.is_ok());
        let _ = std::fs::remove_file(&path);
    }
}
