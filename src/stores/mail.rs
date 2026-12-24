//! `crate::mail::queue::QueueStore` for every pool: the table only uses text and numbers, so the SQL is the same everywhere.

macro_rules! queue_store {
    ($(#[$doc:meta])* $name:ident, $pool:ty, $row:ty, $migrate:expr) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name {
            pool: $pool,
        }

        const _: () = {
            use crate::mail::queue::{Filter, QueueError, QueueStore, QueuedMail, Status};
            // `AssertSqlSafe`: that SQL is put together from constants and placeholders only, values are always bound.
            use sqlx::{AssertSqlSafe, Row};
            use time::OffsetDateTime;

            const COLUMNS: &str = "id, kind, scope, about, recipient, subject, status, tries, error, created_at, next_at, sent_at";
            const TROUBLED: &str = "(status = 'failed' OR (status = 'queued' AND error <> ''))";

            fn be(e: sqlx::Error) -> QueueError {
                QueueError::store(e)
            }

            fn at(seconds: i64) -> Result<OffsetDateTime, QueueError> {
                OffsetDateTime::from_unix_timestamp(seconds).map_err(QueueError::store)
            }

            fn mail(r: &$row) -> Result<QueuedMail, QueueError> {
                let status: String = r.try_get("status").map_err(be)?;
                let sent_at: Option<i64> = r.try_get("sent_at").map_err(be)?;
                Ok(QueuedMail {
                    id: r.try_get("id").map_err(be)?,
                    kind: r.try_get("kind").map_err(be)?,
                    scope: r.try_get("scope").map_err(be)?,
                    about: r.try_get("about").map_err(be)?,
                    recipient: r.try_get("recipient").map_err(be)?,
                    subject: r.try_get("subject").map_err(be)?,
                    status: Status::parse(&status).ok_or_else(|| QueueError::store("invalid status"))?,
                    tries: r.try_get::<i64, _>("tries").map_err(be)?.try_into().unwrap_or(u32::MAX),
                    error: r.try_get("error").map_err(be)?,
                    created_at: at(r.try_get("created_at").map_err(be)?)?,
                    next_at: at(r.try_get("next_at").map_err(be)?)?,
                    sent_at: sent_at.map(at).transpose()?,
                })
            }

            impl $name {
                pub fn new(pool: $pool) -> Self {
                    Self { pool }
                }

                /// Creates the table and indexes (idempotent).
                pub async fn migrate(&self) -> Result<(), sqlx::Error> {
                    $migrate(&self.pool).await
                }
            }

            #[async_trait::async_trait]
            impl QueueStore for $name {
                async fn insert(&self, m: &QueuedMail, message: &str) -> Result<i64, QueueError> {
                    sqlx::query_scalar(
                        "INSERT INTO mail_queue (kind, scope, about, recipient, subject, message, status, tries, error, created_at, next_at, sent_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id",
                    )
                    .bind(m.kind.clone())
                    .bind(m.scope.clone())
                    .bind(m.about.clone())
                    .bind(m.recipient.clone())
                    .bind(m.subject.clone())
                    .bind(message.to_owned())
                    .bind(m.status.as_str())
                    .bind(i64::from(m.tries))
                    .bind(m.error.clone())
                    .bind(m.created_at.unix_timestamp())
                    .bind(m.next_at.unix_timestamp())
                    .bind(m.sent_at.map(|t| t.unix_timestamp()))
                    .fetch_one(&self.pool)
                    .await
                    .map_err(be)
                }

                async fn claim(&self, now: OffsetDateTime, until: OffsetDateTime) -> Result<Option<(QueuedMail, String)>, QueueError> {
                    loop {
                        let next: Option<(i64, i64, i64)> =
                            sqlx::query_as("SELECT id, next_at, tries FROM mail_queue WHERE status = 'queued' AND next_at <= $1 ORDER BY next_at, id LIMIT 1")
                                .bind(now.unix_timestamp())
                                .fetch_optional(&self.pool)
                                .await
                                .map_err(be)?;
                        let Some((id, next_at, tries)) = next else { return Ok(None) };
                        // Only if nobody else took it in the meantime. The error is cleared: what is being sent now is not part of what
                        // `requeue` puts back in the queue.
                        let row = sqlx::query(AssertSqlSafe(format!(
                            "UPDATE mail_queue SET tries = tries + 1, next_at = $1, error = '' \
                             WHERE id = $2 AND status = 'queued' AND next_at = $3 AND tries = $4 RETURNING {COLUMNS}, message"
                        )))
                        .bind(until.unix_timestamp())
                        .bind(id)
                        .bind(next_at)
                        .bind(tries)
                        .fetch_optional(&self.pool)
                        .await
                        .map_err(be)?;
                        if let Some(r) = row {
                            return Ok(Some((mail(&r)?, r.try_get("message").map_err(be)?)));
                        }
                    }
                }

                async fn set_sent(&self, id: i64, at: OffsetDateTime) -> Result<(), QueueError> {
                    sqlx::query("UPDATE mail_queue SET status = 'sent', sent_at = $1, message = '', error = '' WHERE id = $2")
                        .bind(at.unix_timestamp())
                        .bind(id)
                        .execute(&self.pool)
                        .await
                        .map_err(be)?;
                    Ok(())
                }

                async fn set_error(&self, id: i64, error: &str, again: Option<OffsetDateTime>) -> Result<(), QueueError> {
                    let status = if again.is_some() { Status::Queued } else { Status::Failed };
                    sqlx::query("UPDATE mail_queue SET status = $1, error = $2, next_at = COALESCE($3, next_at) WHERE id = $4")
                        .bind(status.as_str())
                        .bind(error.to_owned())
                        .bind(again.map(|t| t.unix_timestamp()))
                        .bind(id)
                        .execute(&self.pool)
                        .await
                        .map_err(be)?;
                    Ok(())
                }

                async fn list(&self, f: &Filter, limit: u32) -> Result<Vec<QueuedMail>, QueueError> {
                    let (mut sql, mut values) = (format!("SELECT {COLUMNS} FROM mail_queue WHERE 1 = 1"), Vec::new());
                    for (column, v) in [("kind", &f.kind), ("scope", &f.scope), ("about", &f.about)] {
                        if let Some(v) = v {
                            values.push(v.clone());
                            sql.push_str(&format!(" AND {column} = ${}", values.len()));
                        }
                    }
                    if f.troubled {
                        sql.push_str(&format!(" AND {TROUBLED}"));
                    }
                    sql.push_str(&format!(" ORDER BY id DESC LIMIT {limit}"));
                    let mut q = sqlx::query(AssertSqlSafe(sql));
                    for v in values {
                        q = q.bind(v);
                    }
                    q.fetch_all(&self.pool).await.map_err(be)?.iter().map(mail).collect()
                }

                async fn count(&self, status: Status) -> Result<u64, QueueError> {
                    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_queue WHERE status = $1").bind(status.as_str()).fetch_one(&self.pool).await.map_err(be)?;
                    Ok(n.unsigned_abs())
                }

                async fn requeue(&self, id: Option<i64>, now: OffsetDateTime) -> Result<u64, QueueError> {
                    let one = if id.is_some() { " AND id = $2" } else { "" };
                    let sql = format!("UPDATE mail_queue SET status = 'queued', tries = 0, next_at = $1 WHERE {TROUBLED}{one}");
                    let mut q = sqlx::query(AssertSqlSafe(sql)).bind(now.unix_timestamp());
                    if let Some(id) = id {
                        q = q.bind(id);
                    }
                    Ok(q.execute(&self.pool).await.map_err(be)?.rows_affected())
                }

                async fn delete_unsent(&self, id: i64) -> Result<bool, QueueError> {
                    let done = sqlx::query("DELETE FROM mail_queue WHERE id = $1 AND status <> 'sent'").bind(id).execute(&self.pool).await.map_err(be)?;
                    Ok(done.rows_affected() > 0)
                }

                async fn delete_scope(&self, scope: &str) -> Result<u64, QueueError> {
                    let done = sqlx::query("DELETE FROM mail_queue WHERE scope = $1").bind(scope.to_owned()).execute(&self.pool).await.map_err(be)?;
                    Ok(done.rows_affected())
                }

                async fn delete_sent_before(&self, before: OffsetDateTime) -> Result<u64, QueueError> {
                    let done = sqlx::query("DELETE FROM mail_queue WHERE status = 'sent' AND sent_at < $1").bind(before.unix_timestamp()).execute(&self.pool).await.map_err(be)?;
                    Ok(done.rows_affected())
                }
            }
        };
    };
}

pub(crate) use queue_store;
