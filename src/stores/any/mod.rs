//! Implementations of the store traits on `sqlx::AnyPool`: SQLite or Postgres, depending on the url the app starts with.
//!
//! For apps that already work with `AnyPool`. If you choose the database at compile time, take `sqlite` or `postgres`: those
//! use the native types of the database. The table names are the same, the column types are not.
//!
//! Enable the sqlx drivers you want to use in your own `Cargo.toml`, and call `sqlx::any::install_default_drivers()` before
//! creating the pool.

#[cfg(feature = "audit")]
mod audit;
#[cfg(feature = "_auth")]
mod auth;

#[cfg(feature = "audit")]
pub use audit::AnyAuditStore;
#[cfg(feature = "_auth")]
pub use auth::AnyAuthStore;

#[allow(dead_code)]
const MIGRATION_LOCK: i64 = 0x6178_756d_7465_6c73; // the same as that of `postgres`

/// Runs `sql`, followed by the part for this database. In one transaction; on Postgres behind an advisory lock, so several
/// instances can start at the same time. (Boxed and `Send`, see `postgres::run_migration`.)
#[allow(dead_code)]
fn run_migration<'a>(
    pool: &'a sqlx::AnyPool,
    sql: &'static str,
    sqlite: &'static str,
    postgres: &'static str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), sqlx::Error>> + Send + 'a>> {
    Box::pin(async move {
        let mut tx = pool.begin().await?;
        let is_postgres = tx.backend_name() == "PostgreSQL";
        if is_postgres {
            // (as text: `Any` does not know the type `void`)
            sqlx::query("SELECT CAST(pg_advisory_xact_lock($1) AS TEXT)").bind(MIGRATION_LOCK).execute(&mut *tx).await?;
        }
        if !sql.is_empty() {
            sqlx::Executor::execute(&mut *tx, sql).await?;
        }
        let more = if is_postgres { postgres } else { sqlite };
        if !more.is_empty() {
            sqlx::Executor::execute(&mut *tx, more).await?;
        }
        tx.commit().await
    })
}

#[cfg(feature = "mail-queue")]
crate::stores::mail::queue_store!(
    /// Mail queue (`crate::mail::queue::MailQueue`).
    AnyQueueStore, sqlx::AnyPool, sqlx::any::AnyRow, |p| run_migration(p, "", include_str!("../migrations/sqlite/mail.sql"), include_str!("../migrations/postgres/mail.sql"))
);
