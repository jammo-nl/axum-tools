use async_trait::async_trait;
use time::OffsetDateTime;

use crate::audit::event::{Actor, Outcome, Target};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// `seq` already exists: another writer was first. The `Auditor` reloads the head and tries again.
    #[error("sequence conflict")]
    Conflict,
    #[error("backend: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl StoreError {
    pub fn backend(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Backend(e.into())
    }
}

/// How a record is stored: `payload` is the recorded JSON text, `payload_hash` its SHA-256 (hex); `hash` covers `prev_hash`
/// and `payload_hash`. The other fields are index columns to search on.
#[derive(Clone, Debug)]
pub struct StoredRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub hash: String,
    /// `None` = erased (see [`AuditStore::erase_scope`]); thanks to `payload_hash` the chain stays verifiable.
    pub payload: Option<String>,
    pub payload_hash: String,
    pub at_ms: i64,
    pub action: String,
    pub outcome: Outcome,
    pub scope: Option<String>,
    pub actor: Option<Actor>,
    pub target: Option<Target>,
}

#[derive(Clone, Debug)]
pub struct AuditQuery {
    /// Only records of this scope (exact match). `None` = everything, including records without a scope.
    pub scope: Option<String>,
    pub actor: Option<Actor>,
    pub target: Option<Target>,
    /// For example `auth.` or `docs.delete`.
    pub action_prefix: Option<String>,
    pub outcome: Option<Outcome>,
    pub since: Option<OffsetDateTime>,
    pub until: Option<OffsetDateTime>,
    /// Only records with `seq > after_seq` (for pagination).
    pub after_seq: Option<u64>,
    /// Only records with `seq < before_seq`.
    pub before_seq: Option<u64>,
    pub limit: usize,
    pub newest_first: bool,
}

impl Default for AuditQuery {
    fn default() -> Self {
        Self {
            scope: None,
            actor: None,
            target: None,
            action_prefix: None,
            outcome: None,
            since: None,
            until: None,
            after_seq: None,
            before_seq: None,
            limit: 100,
            newest_first: false,
        }
    }
}

/// Append-only storage. An implementation must never change or remove records, with one exception:
/// [`erase_scope`](Self::erase_scope) empties the `payload`.
#[async_trait]
pub trait AuditStore: Send + Sync + 'static {
    /// `(seq, hash)` of the last record.
    async fn head(&self) -> Result<Option<(u64, String)>, StoreError>;
    /// Appends; `StoreError::Conflict` if `rec.seq` already exists.
    async fn append(&self, rec: &StoredRecord) -> Result<(), StoreError>;
    async fn get(&self, seq: u64) -> Result<Option<StoredRecord>, StoreError>;
    /// At most `limit` records with `seq >= from_seq`, ascending.
    async fn range(&self, from_seq: u64, limit: u64) -> Result<Vec<StoredRecord>, StoreError>;
    async fn query(&self, q: &AuditQuery) -> Result<Vec<StoredRecord>, StoreError>;
    /// Sets `payload` to `None` on all records of `scope` and leaves everything else as it is. Returns how many
    /// were not erased yet.
    async fn erase_scope(&self, scope: &str) -> Result<u64, StoreError>;
}
