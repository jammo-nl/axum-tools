//! SQLite implementations of the store traits.
//!
//! Every store has `new(pool)` (your own pool), `migrate()` (idempotent `CREATE ... IF NOT EXISTS`, with its own
//! table prefix) and, for the auth store, `connect(url)`. The stores can share one
//! `SqlitePool`.

#[cfg(feature = "audit")]
mod audit;
#[cfg(feature = "auth")]
mod auth;
#[cfg(feature = "authz")]
mod authz;
#[cfg(feature = "forms")]
mod forms;

#[cfg(feature = "audit")]
pub use audit::SqliteAuditStore;
#[cfg(feature = "auth")]
pub use auth::SqliteAuthStore;
#[cfg(feature = "authz")]
pub use authz::SqliteAuthzStore;
#[cfg(feature = "forms")]
pub use forms::SqliteReplayStore;


#[cfg(feature = "mail")]
crate::mail::queue_store!(
    /// Mail queue (`mail_kit::queue::MailQueue`).
    SqliteQueueStore, sqlx::SqlitePool, sqlx::sqlite::SqliteRow, migrate_mail
);

#[cfg(feature = "mail")]
async fn migrate_mail(pool: &sqlx::SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(include_str!("../../migrations/sqlite/mail.sql")).execute(pool).await.map(|_| ())
}
