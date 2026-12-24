//! Implementation of `crate::audit::AuditStore` on `sqlx::AnyPool` (SQLite or Postgres, chosen at startup).
//! Triggers enforce append-only.

use async_trait::async_trait;
use sqlx::{any::AnyRow, AnyPool, Row, AssertSqlSafe};

use crate::audit::{Actor, AuditQuery, AuditStore, Outcome, StoreError, StoredRecord, Target};

const SCHEMA: &str = include_str!("../migrations/any/audit.sql");
const SQLITE: &str = include_str!("../migrations/sqlite/audit_triggers.sql");
const POSTGRES: &str = include_str!("../migrations/postgres/audit_triggers.sql");

const COLUMNS: &str =
    "seq, prev_hash, hash, payload, payload_hash, at_ms, action, outcome, scope, actor_kind, actor_id, target_kind, target_id";

#[derive(Clone)]
pub struct AnyAuditStore {
    pool: AnyPool,
}

impl AnyAuditStore {
    pub fn new(pool: AnyPool) -> Self {
        Self { pool }
    }

    /// Creates the table, indexes and append-only triggers (idempotent).
    pub async fn migrate(&self) -> Result<(), StoreError> {
        super::run_migration(&self.pool, SCHEMA, SQLITE, POSTGRES).await.map_err(StoreError::backend)
    }
}

fn be(e: sqlx::Error) -> StoreError {
    if e.as_database_error().is_some_and(|d| d.is_unique_violation()) {
        return StoreError::Conflict;
    }
    StoreError::backend(e)
}

fn row(r: &AnyRow) -> Result<StoredRecord, StoreError> {
    let seq: i64 = r.try_get("seq").map_err(be)?;
    let outcome: String = r.try_get("outcome").map_err(be)?;
    let actor: Option<(String, String)> =
        r.try_get::<Option<String>, _>("actor_kind").map_err(be)?.zip(r.try_get("actor_id").map_err(be)?);
    let target: Option<(String, String)> =
        r.try_get::<Option<String>, _>("target_kind").map_err(be)?.zip(r.try_get("target_id").map_err(be)?);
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
        actor: actor.map(|(kind, id)| Actor { kind, id }),
        target: target.map(|(kind, id)| Target { kind, id }),
    })
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

enum Value {
    Text(String),
    Number(i64),
}

/// A query with numbered parameters.
struct Filter {
    sql: String,
    values: Vec<Value>,
}

impl Filter {
    fn text(&mut self, sql: &str, v: &str) {
        self.push(sql, Value::Text(v.to_owned()));
    }
    fn number(&mut self, sql: &str, v: i64) {
        self.push(sql, Value::Number(v));
    }
    fn push(&mut self, sql: &str, v: Value) {
        self.values.push(v);
        self.sql.push_str(&format!("{sql} ${}", self.values.len()));
    }
}

#[async_trait]
impl AuditStore for AnyAuditStore {
    async fn head(&self) -> Result<Option<(u64, String)>, StoreError> {
        let r = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetch_optional(&self.pool).await.map_err(be)?;
        r.map(|r| {
            let seq: i64 = r.try_get("seq").map_err(be)?;
            Ok((seq as u64, r.try_get("hash").map_err(be)?))
        })
        .transpose()
    }

    async fn append(&self, rec: &StoredRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (seq, prev_hash, hash, payload, payload_hash, at_ms, action, outcome, scope, \
             actor_kind, actor_id, target_kind, target_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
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
        let r = sqlx::query(AssertSqlSafe(format!("SELECT {COLUMNS} FROM audit_log WHERE seq = $1")))
            .bind(seq as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        r.as_ref().map(row).transpose()
    }

    async fn range(&self, from_seq: u64, limit: u64) -> Result<Vec<StoredRecord>, StoreError> {
        let rows = sqlx::query(AssertSqlSafe(format!("SELECT {COLUMNS} FROM audit_log WHERE seq >= $1 ORDER BY seq ASC LIMIT $2")))
            .bind(from_seq as i64)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(row).collect()
    }

    async fn query(&self, q: &AuditQuery) -> Result<Vec<StoredRecord>, StoreError> {
        // (`QueryBuilder<Any>` always writes `?`, which Postgres does not know)
        let ms = |t: time::OffsetDateTime| (t.unix_timestamp_nanos() / 1_000_000) as i64;
        let mut w = Filter { sql: format!("SELECT {COLUMNS} FROM audit_log WHERE 1 = 1"), values: Vec::new() };
        if let Some(s) = &q.scope {
            w.text(" AND scope =", s);
        }
        if let Some(a) = &q.actor {
            w.text(" AND actor_kind =", &a.kind);
            w.text(" AND actor_id =", &a.id);
        }
        if let Some(t) = &q.target {
            w.text(" AND target_kind =", &t.kind);
            w.text(" AND target_id =", &t.id);
        }
        if let Some(p) = &q.action_prefix {
            w.text(" AND action LIKE", &format!("{}%", escape_like(p)));
            w.sql.push_str(" ESCAPE '\\'");
        }
        if let Some(o) = q.outcome {
            w.text(" AND outcome =", o.as_str());
        }
        if let Some(t) = q.since {
            w.number(" AND at_ms >=", ms(t));
        }
        if let Some(t) = q.until {
            w.number(" AND at_ms <=", ms(t));
        }
        if let Some(s) = q.after_seq {
            w.number(" AND seq >", s as i64);
        }
        if let Some(s) = q.before_seq {
            w.number(" AND seq <", s as i64);
        }
        w.sql.push_str(if q.newest_first { " ORDER BY seq DESC" } else { " ORDER BY seq ASC" });
        w.number(" LIMIT", q.limit as i64);

        let mut query = sqlx::query(AssertSqlSafe(w.sql));
        for v in &w.values {
            query = match v {
                Value::Text(t) => query.bind(t),
                Value::Number(n) => query.bind(n),
            };
        }
        let rows = query.fetch_all(&self.pool).await.map_err(be)?;
        rows.iter().map(row).collect()
    }

    async fn erase_scope(&self, scope: &str) -> Result<u64, StoreError> {
        let r = sqlx::query("UPDATE audit_log SET payload = NULL WHERE scope = $1 AND payload IS NOT NULL")
            .bind(scope)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected())
    }
}
