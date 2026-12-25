//! Building blocks for web apps on [axum](https://docs.rs/axum). Nothing is on by default: every module is behind a feature
//! and only pulls in the dependencies it needs.
//!
//! | module | feature | purpose |
//! |---|---|---|
//! | `auth` | `auth`, or only the methods you want: `password`, `totp`, `refresh`, `webauthn`, `password-reset`, `magic-link`, `passkey-enrollment` | authentication |
//! | `audit` | `audit` | tamper-evident audit trail |
//! | `authz` | `authz` | roles and permissions |
//! | `forms` | `forms` | anti-spam for web forms |
//! | `web` | `web` | origin of forms (CSRF), the client address behind a proxy, security headers, cookies |
//! | `settings` | `settings` | the settings of an app from the environment, declared once |
//! | `server` | `server` | starting an app: standard settings, `/healthz`, stopping without breaking off requests |
//! | `fetch` | `fetch` | fetch a URL a user filled in |
//! | `limit` | `limit` | rate limiting in memory |
//! | `pdf` | `pdf`, `pdf-default-fonts`, `pdf-system-fonts` | Typst templates to PDF |
//! | `mail` | `mail`, `mail-smtp`, `mail-queue`, `mail-native-certs` | e-mails from templates, over SMTP, with a queue |
//! | `templates` | `templates`, `embed`, `watch` | template directories, shared by `pdf` and `mail` |
//! | `stores` | `sqlite`, `postgres`, `any`, `memory` | storage for the modules you enable |
//!
//! Modules that work together find each other: with `auth` and `audit` both on, for example, there is an `auth::AuditObserver`.
#![forbid(unsafe_code)]

#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "_auth")]
pub mod auth;
#[cfg(feature = "authz")]
pub mod authz;
#[cfg(feature = "fetch")]
pub mod fetch;
#[cfg(feature = "forms")]
pub mod forms;
#[cfg(feature = "limit")]
pub mod limit;
#[cfg(feature = "mail")]
pub mod mail;
#[cfg(feature = "pdf")]
pub mod pdf;
#[cfg(any(feature = "_auth", feature = "forms"))]
mod random;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "settings")]
pub mod settings;
#[cfg(any(feature = "memory", feature = "_sqlx"))]
pub mod stores;
#[cfg(feature = "templates")]
pub mod templates;
#[cfg(feature = "web")]
pub mod web;
