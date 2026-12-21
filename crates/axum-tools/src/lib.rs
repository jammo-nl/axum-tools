//! Umbrella crate: turn on only what you need. Every module can also be used as a separate crate.
#![forbid(unsafe_code)]

#[cfg(feature = "audit")]
pub use audit_trail as audit;
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "any"))]
pub use auth_suite_sqlx as stores;
#[cfg(feature = "auth")]
pub use axum_auth as auth;
#[cfg(feature = "authz")]
pub use authz;
#[cfg(feature = "forms")]
pub use form_guard as forms;
#[cfg(feature = "limit")]
pub use rate_limit as limit;
#[cfg(feature = "mail")]
pub use mail_kit as mail;
#[cfg(feature = "pdf")]
pub use pdf_templates as pdf;
#[cfg(feature = "fetch")]
pub use safe_fetch as fetch;
#[cfg(feature = "web")]
pub use web_guard as web;
