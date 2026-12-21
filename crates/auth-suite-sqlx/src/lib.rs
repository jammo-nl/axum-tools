//! Database implementations (sqlx) of the store traits of `axum-auth`, `audit-trail`, `authz`, `form-guard` and `mail-kit`.
//!
//! The core crates know no database. Choose a backend here with a feature (`sqlite`, `postgres`, or `any` if the app only
//! knows at startup which of the two it will be; `auth`, `audit` and `mail` only) and the parts you need (`auth`, `audit`,
//! `authz`, `forms`, `mail`). Every store takes your sqlx pool through `new(pool)` and has a `migrate()` (idempotent, tables
//! prefixed with `auth_`, `audit_`, `authz_`, `form_`, `mail_`).
//! No store opens a connection itself, except the convenience function `connect` on the auth stores.
//!
//! sqlx: choose the runtime TLS and so on in your own `Cargo.toml`; this crate only asks for `runtime-tokio`.
#![forbid(unsafe_code)]

#[cfg(all(feature = "mail", any(feature = "any", feature = "postgres", feature = "sqlite")))]
mod mail;

#[cfg(feature = "any")]
pub mod any;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

/// The sqlx version the stores use, for your own pool.
pub use sqlx;
