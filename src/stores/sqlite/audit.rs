//! SQLite implementation of `crate::audit::AuditStore`. Triggers enforce append-only.

use async_trait::async_trait;
use sqlx::{sqlite::SqliteRow, QueryBuilder, Row, Sqlite, SqlitePool, AssertSqlSafe};

use crate::audit::{Actor, AuditQuery, AuditStore, Outcome, StoreError, StoredRecord, Target};

const SCHEMA: &str =
    concat!(include_str!("../migrations/sqlite/audit.sql"), include_str!("../migrations/sqlite/audit_triggers.sql"));

const COLUMNS: &str =
    "seq, prev_hash, hash, payload, payload_hash, at_ms, action, outcome, scope, actor_kind, actor_id, target_kind, target_id";

#[derive(Clone)]
pub struct SqliteAuditStore {
    pool: SqlitePool,
}

impl SqliteAuditStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Creates the table, indexes and append-only triggers (idempotent).
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::raw_sql(SCHEMA).execute(&self.pool).await.map_err(StoreError::backend)?;
        Ok(())
    }
}

fn be(e: sqlx::Error) -> StoreError {
    if e.as_database_error().is_some_and(|d| d.is_unique_violation()) {
        return StoreError::Conflict;
    }
    StoreError::backend(e)
}

fn pair(kind: Option<String>, id: Option<String>) -> Option<(String, String)> {
    kind.zip(id)
}

fn row(r: &SqliteRow) -> Result<StoredRecord, StoreError> {
    let seq: i64 = r.try_get("seq").map_err(be)?;
    let outcome: String = r.try_get("outcome").map_err(be)?;
    Ok(StoredRecord {
        seq: seq as u64,
        prev_hash: r.try_get("prev_hash").map_err(be)?,
        hash: r.try_get("hash").map_err(be)?,
        payload: r.try_get("payload").map_err(be)?,
        payload_hash: r.try_get("payload_hash").map_err(be)?,
        at_ms: r.try_get("at_ms").map_err(be)?,
        action: r.try_get("action").map_err(be)?,
        outcome: Outcome::parse(&outcome).ok_or_else(|| StoreError::backend("invalid outcome"))?,
        scope: r.try_get("scope").map_err(be)?,
        actor: pair(r.try_get("actor_kind").map_err(be)?, r.try_get("actor_id").map_err(be)?)
            .map(|(kind, id)| Actor { kind, id }),
        target: pair(r.try_get("target_kind").map_err(be)?, r.try_get("target_id").map_err(be)?)
            .map(|(kind, id)| Target { kind, id }),
    })
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

#[async_trait]
impl AuditStore for SqliteAuditStore {
    async fn head(&self) -> Result<Option<(u64, String)>, StoreError> {
        let r = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        r.map(|r| {
            let seq: i64 = r.try_get("seq").map_err(be)?;
            Ok((seq as u64, r.try_get("hash").map_err(be)?))
        })
        .transpose()
    }

    async fn append(&self, rec: &StoredRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (seq, prev_hash, hash, payload, payload_hash, at_ms, action, outcome, scope, \
             actor_kind, actor_id, target_kind, target_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(rec.seq as i64)
        .bind(&rec.prev_hash)
        .bind(&rec.hash)
        .bind(rec.payload.as_deref())
        .bind(&rec.payload_hash)
        .bind(rec.at_ms)
        .bind(&rec.action)
        .bind(rec.outcome.as_str())
        .bind(rec.scope.as_deref())
        .bind(rec.actor.as_ref().map(|a| a.kind.as_str()))
        .bind(rec.actor.as_ref().map(|a| a.id.as_str()))
        .bind(rec.target.as_ref().map(|t| t.kind.as_str()))
        .bind(rec.target.as_ref().map(|t| t.id.as_str()))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn get(&self, seq: u64) -> Result<Option<StoredRecord>, StoreError> {
        let r = sqlx::query(AssertSqlSafe(format!("SELECT {COLUMNS} FROM audit_log WHERE seq = ?")))
            .bind(seq as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        r.as_ref().map(row).transpose()
    }

    async fn range(&self, from_seq: u64, limit: u64) -> Result<Vec<StoredRecord>, StoreError> {
        let rows = sqlx::query(AssertSqlSafe(format!("SELECT {COLUMNS} FROM audit_log WHERE seq >= ? ORDER BY seq ASC LIMIT ?")))
            .bind(from_seq as i64)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(row).collect()
    }

    async fn query(&self, q: &AuditQuery) -> Result<Vec<StoredRecord>, StoreError> {
        let mut qb = QueryBuilder::<Sqlite>::new(format!("SELECT {COLUMNS} FROM audit_log WHERE 1 = 1"));
        if let Some(s) = &q.scope {
            qb.push(" AND scope = ").push_bind(s.clone());
        }
        if let Some(a) = &q.actor {
            qb.push(" AND actor_kind = ").push_bind(a.kind.clone());
            qb.push(" AND actor_id = ").push_bind(a.id.clone());
        }
        if let Some(t) = &q.target {
            qb.push(" AND target_kind = ").push_bind(t.kind.clone());
            qb.push(" AND target_id = ").push_bind(t.id.clone());
        }
        if let Some(p) = &q.action_prefix {
            qb.push(" AND action LIKE ").push_bind(format!("{}%", escape_like(p))).push(" ESCAPE '\\'");
        }
        if let Some(o) = q.outcome {
            qb.push(" AND outcome = ").push_bind(o.as_str());
        }
        if let Some(s) = q.since {
            qb.push(" AND at_ms >= ").push_bind((s.unix_timestamp_nanos() / 1_000_000) as i64);
        }
        if let Some(u) = q.until {
            qb.push(" AND at_ms <= ").push_bind((u.unix_timestamp_nanos() / 1_000_000) as i64);
        }
        if let Some(s) = q.after_seq {
            qb.push(" AND seq > ").push_bind(s as i64);
        }
        if let Some(s) = q.before_seq {
            qb.push(" AND seq < ").push_bind(s as i64);
        }
        qb.push(if q.newest_first { " ORDER BY seq DESC" } else { " ORDER BY seq ASC" });
        qb.push(" LIMIT ").push_bind(q.limit as i64);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(be)?;
        rows.iter().map(row).collect()
    }

    async fn erase_scope(&self, scope: &str) -> Result<u64, StoreError> {
        let r = sqlx::query("UPDATE audit_log SET payload = NULL WHERE scope = ? AND payload IS NOT NULL")
            .bind(scope)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected())
    }
}
