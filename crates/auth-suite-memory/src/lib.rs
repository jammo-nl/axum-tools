//! In-memory stores for tests and prototypes. Everything is gone after a restart; not for production.
#![forbid(unsafe_code)]

#[cfg(feature = "audit")]
mod audit;
#[cfg(feature = "auth")]
mod auth;
#[cfg(feature = "authz")]
mod authz;
#[cfg(feature = "mail")]
mod mail;

#[cfg(feature = "audit")]
pub use audit::MemoryAuditStore;
#[cfg(feature = "auth")]
pub use auth::MemoryAuthStore;
#[cfg(feature = "authz")]
pub use authz::MemoryAuthzStore;
#[cfg(feature = "mail")]
pub use mail::MemoryQueueStore;
