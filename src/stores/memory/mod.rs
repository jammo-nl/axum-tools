//! In-memory stores for tests and prototypes. Everything is gone after a restart; not for production.

#[cfg(feature = "audit")]
mod audit;
#[cfg(feature = "_auth")]
mod auth;
#[cfg(feature = "authz")]
mod authz;
#[cfg(feature = "mail-queue")]
mod mail;

#[cfg(feature = "audit")]
pub use audit::MemoryAuditStore;
#[cfg(feature = "_auth")]
pub use auth::MemoryAuthStore;
#[cfg(feature = "authz")]
pub use authz::MemoryAuthzStore;
#[cfg(feature = "mail-queue")]
pub use mail::MemoryQueueStore;
