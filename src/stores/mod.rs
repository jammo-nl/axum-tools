//! Ready-made storage for the modules you enable.
//!
//! The modules themselves know no database, only store traits. Choose a backend with a feature: `sqlite`, `postgres`, `any`
//! (if the app only knows at startup which of the two it will be; auth, `audit` and `mail-queue` only) or `memory` (tests and
//! prototypes). There is a store for every module that is on.
//!
//! Every sqlx store takes your pool through `new(pool)` and has a `migrate()` (idempotent, tables prefixed with `auth_`,
//! `audit_`, `authz_`, `form_`, `mail_`). No store opens a connection itself, except the convenience function `connect` on the
//! auth stores. Choose the TLS of sqlx and so on in your own `Cargo.toml`; this crate only asks for `runtime-tokio`.

#[cfg(all(feature = "mail-queue", feature = "_sqlx"))]
mod mail;

#[cfg(feature = "any")]
pub mod any;
#[cfg(feature = "memory")]
pub mod memory;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

/// The sqlx version the stores use, for your own pool.
#[cfg(feature = "_sqlx")]
pub use sqlx;
