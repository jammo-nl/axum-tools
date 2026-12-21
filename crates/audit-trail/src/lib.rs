//! Generic audit trail, usable on its own for any part of your project (auth, permissions, documents, ...).
//!
//! - **One event model**: who (`Actor`), what (`action`, dotted: `docs.delete`), on what (`Target`), outcome, details.
//! - **Tamper-evident**: every record contains the hash of the previous one (hash chain); [`Auditor::verify`] finds
//!   changed, removed or inserted records. Store [`Auditor::head`] externally now and then to also detect that the
//!   tail was cut off.
//! - **Scopes**: an event can belong to a tenant or project (`scope`), so each can see its own log. The content of one
//!   scope can be erased (GDPR) while the chain stays verifiable: [`Auditor::erase_scope`].
//! - **Automatic request context**: with the `axum` feature every event within a request carries the ip, user agent,
//!   request id and (once known) the signed-in actor, without callers passing them along.
//! - **Pluggable storage** ([`AuditStore`]; implementations in separate crates) and best-effort **sinks** (stdout/JSON lines, SIEM, ...).
//!
//! Never put secrets (passwords, tokens, full e-mails) in `details`.
#![forbid(unsafe_code)]

mod auditor;
pub mod context;
mod event;
#[cfg(feature = "axum")]
pub mod http;
mod store;

pub use auditor::{AuditError, AuditSink, Auditor, AuditorBuilder, StdoutSink, VerifyError, VerifyReport, GENESIS_HASH};
pub use context::{set_current_actor, AuditContext};
pub use event::{Actor, AuditEvent, AuditRecord, EventContext, Outcome, Target};
pub use store::{AuditQuery, AuditStore, StoreError, StoredRecord};
