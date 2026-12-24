use crate::forms::{GuardError, ReplayStore};
use sqlx::PgPool;

/// Shared storage of used form challenges that survives a restart.
#[derive(Clone)]
pub struct PgReplayStore {
    pool: PgPool,
}

impl PgReplayStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), sqlx::Error> {
        super::run_migration(&self.pool, "CREATE TABLE IF NOT EXISTS form_replay (key TEXT PRIMARY KEY, expires_at BIGINT NOT NULL)").await
    }
}

#[async_trait::async_trait]
impl ReplayStore for PgReplayStore {
    async fn insert_once(&self, key: &str, expires_at: u64) -> Result<bool, GuardError> {
        let err = |e: sqlx::Error| GuardError::Store(e.to_string());
        sqlx::query("DELETE FROM form_replay WHERE expires_at < EXTRACT(EPOCH FROM now())::bigint")
            .execute(&self.pool)
            .await
            .map_err(err)?;
        let done = sqlx::query("INSERT INTO form_replay (key, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(key)
            .bind(expires_at as i64)
            .execute(&self.pool)
            .await
            .map_err(err)?;
        Ok(done.rows_affected() == 1)
    }
}
