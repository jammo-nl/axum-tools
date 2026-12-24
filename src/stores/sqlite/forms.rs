use crate::forms::{GuardError, ReplayStore};
use sqlx::SqlitePool;

/// Shared storage of used form challenges that survives a restart.
#[derive(Clone)]
pub struct SqliteReplayStore {
    pool: SqlitePool,
}

impl SqliteReplayStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), sqlx::Error> {
        sqlx::query("CREATE TABLE IF NOT EXISTS form_replay (key TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)")
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl ReplayStore for SqliteReplayStore {
    async fn insert_once(&self, key: &str, expires_at: u64) -> Result<bool, GuardError> {
        let err = |e: sqlx::Error| GuardError::Store(e.to_string());
        sqlx::query("DELETE FROM form_replay WHERE expires_at < unixepoch()").execute(&self.pool).await.map_err(err)?;
        let done = sqlx::query("INSERT INTO form_replay (key, expires_at) VALUES (?, ?) ON CONFLICT DO NOTHING")
            .bind(key)
            .bind(expires_at as i64)
            .execute(&self.pool)
            .await
            .map_err(err)?;
        Ok(done.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inserts_only_once() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        let store = SqliteReplayStore::new(pool);
        store.migrate().await.unwrap();
        assert!(store.insert_once("a", u32::MAX.into()).await.unwrap());
        assert!(!store.insert_once("a", u32::MAX.into()).await.unwrap());
    }
}
