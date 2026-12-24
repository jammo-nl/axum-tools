//! Postgres implementations of the store traits. Times are `TIMESTAMPTZ`, uuids `UUID`, binary fields `BYTEA`.
//!
//! The tables go into the schema in the `search_path` of your pool. `migrate()` is idempotent and safe to run on
//! several instances at once (advisory lock). All stores can share one `PgPool`.

#[cfg(feature = "audit")]
mod audit;
#[cfg(feature = "_auth")]
mod auth;
#[cfg(feature = "authz")]
mod authz;
#[cfg(feature = "forms")]
mod forms;

#[cfg(feature = "audit")]
pub use audit::PgAuditStore;
#[cfg(feature = "_auth")]
pub use auth::PgAuthStore;
#[cfg(feature = "authz")]
pub use authz::PgAuthzStore;
#[cfg(feature = "forms")]
pub use forms::PgReplayStore;

#[allow(dead_code)]
const MIGRATION_LOCK: i64 = 0x6178_756d_7465_6c73; // arbitrary fixed key

/// Runs a schema script in one transaction, behind an advisory lock: a concurrent `CREATE ... IF NOT EXISTS` on
/// several instances can otherwise still fail with a unique violation in Postgres.
///
/// Deliberately a boxed, explicitly `Send` future: that way `migrate()` can also be used in `tokio::spawn`
/// (otherwise the `Send` inference over `&mut PgConnection` fails at the caller).
#[allow(dead_code)]
fn run_migration<'a>(
    pool: &'a sqlx::PgPool,
    sql: &'static str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), sqlx::Error>> + Send + 'a>> {
    Box::pin(async move {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(MIGRATION_LOCK).execute(&mut *tx).await?;
        // A bare &str without arguments uses the simple query protocol, which allows several statements.
        sqlx::Executor::execute(&mut *tx, sql).await?;
        tx.commit().await
    })
}

#[cfg(feature = "mail-queue")]
crate::stores::mail::queue_store!(
    /// Mail queue (`crate::mail::queue::MailQueue`).
    PgQueueStore, sqlx::PgPool, sqlx::postgres::PgRow, |p| run_migration(p, include_str!("../migrations/postgres/mail.sql"))
);
