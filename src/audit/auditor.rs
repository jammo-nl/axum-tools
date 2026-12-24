use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::audit::{
    context,
    event::{AuditEvent, AuditRecord, Payload},
    store::{AuditQuery, AuditStore, StoreError, StoredRecord},
};

/// `prev_hash` of the very first record.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_ATTEMPTS: usize = 5;
const VERIFY_PAGE: u64 = 500;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("too many concurrent writers, record not stored")]
    Contention,
    #[error("corrupt record: {0}")]
    Corrupt(String),
}

/// Best-effort forwarding after a record is stored (stdout, syslog, SIEM, ...). Errors are ignored:
/// the source of truth is the [`AuditStore`].
#[async_trait]
pub trait AuditSink: Send + Sync + 'static {
    async fn emit(&self, rec: &AuditRecord) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}

/// JSON lines to stdout.
pub struct StdoutSink;

#[async_trait]
impl AuditSink for StdoutSink {
    async fn emit(&self, rec: &AuditRecord) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let line = serde_json::json!({
            "seq": rec.seq,
            "id": rec.id,
            "at_ms": rec.at.unix_timestamp_nanos() / 1_000_000,
            "action": rec.event.action,
            "outcome": rec.event.outcome,
            "scope": rec.event.scope,
            "actor": rec.event.actor,
            "target": rec.event.target,
            "context": rec.event.context,
            "details": rec.event.details,
            "hash": rec.hash,
        });
        println!("{line}");
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct VerifyError {
    pub seq: u64,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub checked: u64,
    pub last_seq: Option<u64>,
    /// How many of the checked records were erased: their place in the chain is right, their content is gone.
    pub erased: u64,
    /// `None` = the chain is intact over the checked range.
    pub first_error: Option<VerifyError>,
}

struct Head {
    seq: u64,
    hash: String,
}

struct Inner {
    store: Arc<dyn AuditStore>,
    sinks: Vec<Arc<dyn AuditSink>>,
    head: Mutex<Option<Head>>,
}

/// Cheap to clone. Writes are serialized within one process; with several processes the unique `seq` settles
/// conflicts (the loser reloads the head and tries again).
#[derive(Clone)]
pub struct Auditor {
    inner: Arc<Inner>,
}

pub struct AuditorBuilder {
    store: Arc<dyn AuditStore>,
    sinks: Vec<Arc<dyn AuditSink>>,
}

impl AuditorBuilder {
    pub fn sink(mut self, sink: impl AuditSink) -> Self {
        self.sinks.push(Arc::new(sink));
        self
    }

    pub fn build(self) -> Auditor {
        Auditor { inner: Arc::new(Inner { store: self.store, sinks: self.sinks, head: Mutex::new(None) }) }
    }
}

/// The chain covers the hash of the content, not the content itself: that way the content can be erased without
/// breaking the chain. (The content includes a random id, so it cannot be guessed from the hash.)
pub(crate) fn chain_hash(prev: &str, payload_hash: &str) -> String {
    sha256_hex(&[prev, "\n", payload_hash])
}

fn sha256_hex(parts: &[&str]) -> String {
    use std::fmt::Write;
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
    }
    let mut s = String::with_capacity(64);
    for b in h.finalize() {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn time_of(at_ms: i64) -> Result<OffsetDateTime, AuditError> {
    OffsetDateTime::from_unix_timestamp_nanos(at_ms as i128 * 1_000_000).map_err(|e| AuditError::Corrupt(e.to_string()))
}

/// Do the index columns say the same as the (hashed) content? If not, somebody tampered with the columns, and a
/// search could miss a record.
fn same_index(rec: &StoredRecord, p: &Payload) -> bool {
    rec.at_ms == p.at_ms
        && rec.action == p.action
        && rec.outcome == p.outcome
        && rec.scope == p.scope
        && rec.actor == p.actor
        && rec.target == p.target
}

fn decode(rec: &StoredRecord) -> Result<AuditRecord, AuditError> {
    let Some(payload) = &rec.payload else {
        return Ok(AuditRecord {
            seq: rec.seq,
            id: Uuid::nil(),
            at: time_of(rec.at_ms)?,
            event: AuditEvent {
                action: rec.action.clone(),
                outcome: rec.outcome,
                scope: rec.scope.clone(),
                actor: rec.actor.clone(),
                target: rec.target.clone(),
                context: Default::default(),
                details: serde_json::Value::Null,
            },
            erased: true,
            prev_hash: rec.prev_hash.clone(),
            hash: rec.hash.clone(),
        });
    };
    let p: Payload = serde_json::from_str(payload)?;
    let at = time_of(p.at_ms)?;
    Ok(AuditRecord {
        seq: rec.seq,
        id: p.id,
        at,
        event: AuditEvent {
            action: p.action,
            outcome: p.outcome,
            scope: p.scope,
            actor: p.actor,
            target: p.target,
            context: p.context,
            details: p.details,
        },
        erased: false,
        prev_hash: rec.prev_hash.clone(),
        hash: rec.hash.clone(),
    })
}

impl Auditor {
    pub fn builder(store: impl AuditStore) -> AuditorBuilder {
        AuditorBuilder { store: Arc::new(store), sinks: Vec::new() }
    }

    /// Stores the event (awaited, so durable on `Ok`). A missing context and actor are filled in from the current
    /// request.
    ///
    /// Must an action fail when logging fails (fail-closed)? Then call `record` *before* the action and abort on
    /// `Err`.
    pub async fn record(&self, mut event: AuditEvent) -> Result<AuditRecord, AuditError> {
        context::fill(&mut event);
        self.append(event, OffsetDateTime::now_utc()).await
    }

    /// Takes over an older event, for example from the log you had before. Nothing is filled in from the current
    /// request. It goes at the end of the chain: the order is the order of storing, `at` says when it happened.
    pub async fn import(&self, event: AuditEvent, at: OffsetDateTime) -> Result<AuditRecord, AuditError> {
        self.append(event, at).await
    }

    /// Erases the content (details, context, id) of all records of a scope, for example because that customer left
    /// and asks for removal (GDPR). Sequence number, time, action, outcome, scope, actor and target remain, as does the
    /// chain: so use ids in actor and target, not names or e-mail addresses. The erasure itself is recorded as
    /// `audit.scope.erased`, without a scope. Returns the number of erased records.
    pub async fn erase_scope(&self, scope: &str) -> Result<u64, AuditError> {
        let n = self.inner.store.erase_scope(scope).await?;
        let event = AuditEvent::new("audit.scope.erased").target("scope", scope);
        self.record(event.details(serde_json::json!({ "records": n }))).await?;
        Ok(n)
    }

    async fn append(&self, event: AuditEvent, at: OffsetDateTime) -> Result<AuditRecord, AuditError> {
        let id = Uuid::new_v4();
        let at_ms = (at.unix_timestamp_nanos() / 1_000_000) as i64;
        let payload = serde_json::to_string(&Payload {
            id,
            at_ms,
            action: event.action.clone(),
            outcome: event.outcome,
            scope: event.scope.clone(),
            actor: event.actor.clone(),
            target: event.target.clone(),
            context: event.context.clone(),
            details: event.details.clone(),
        })?;
        let payload_hash = sha256_hex(&[&payload]);

        let mut head = self.inner.head.lock().await;
        for _ in 0..MAX_ATTEMPTS {
            let (seq, prev) = match head.as_ref() {
                Some(h) => (h.seq + 1, h.hash.clone()),
                None => match self.inner.store.head().await? {
                    Some((seq, hash)) => (seq + 1, hash),
                    None => (1, GENESIS_HASH.to_string()),
                },
            };
            let hash = chain_hash(&prev, &payload_hash);
            let stored = StoredRecord {
                seq,
                prev_hash: prev.clone(),
                hash: hash.clone(),
                payload: Some(payload.clone()),
                payload_hash: payload_hash.clone(),
                at_ms,
                action: event.action.clone(),
                outcome: event.outcome,
                scope: event.scope.clone(),
                actor: event.actor.clone(),
                target: event.target.clone(),
            };
            match self.inner.store.append(&stored).await {
                Ok(()) => {
                    *head = Some(Head { seq, hash });
                    drop(head);
                    let rec = decode(&stored)?;
                    for sink in &self.inner.sinks {
                        let _ = sink.emit(&rec).await;
                    }
                    return Ok(rec);
                }
                Err(StoreError::Conflict) => *head = None, // another writer: reload the head
                Err(e) => return Err(e.into()),
            }
        }
        Err(AuditError::Contention)
    }

    pub async fn query(&self, q: &AuditQuery) -> Result<Vec<AuditRecord>, AuditError> {
        self.inner.store.query(q).await?.iter().map(decode).collect()
    }

    /// `(seq, hash)` of the last record. Store this outside the database regularly (another system, paper, ...):
    /// it is the only way to detect that the tail of the chain was cut off.
    pub async fn head(&self) -> Result<Option<(u64, String)>, AuditError> {
        Ok(self.inner.store.head().await?)
    }

    /// Checks the hash chain from `from_seq` (1 = the start), for at most `max` records.
    pub async fn verify(&self, from_seq: u64, max: u64) -> Result<VerifyReport, AuditError> {
        let from = from_seq.max(1);
        let store = &self.inner.store;

        let mut prev = if from == 1 {
            GENESIS_HASH.to_string()
        } else {
            match store.get(from - 1).await? {
                Some(r) => r.hash,
                None => {
                    return Ok(VerifyReport {
                        checked: 0,
                        last_seq: None,
                        erased: 0,
                        first_error: Some(VerifyError { seq: from - 1, reason: "previous record is missing".into() }),
                    })
                }
            }
        };

        let (mut expected, mut checked, mut erased, mut last) = (from, 0u64, 0u64, None);
        while checked < max {
            let page = store.range(expected, VERIFY_PAGE.min(max - checked)).await?;
            if page.is_empty() {
                break;
            }
            for rec in page {
                let reason = if rec.seq != expected {
                    Some(format!("expected sequence number {}, found {} (record is missing)", expected, rec.seq))
                } else if rec.prev_hash != prev {
                    Some("prev_hash does not match the previous record".to_string())
                } else if chain_hash(&prev, &rec.payload_hash) != rec.hash
                    || rec.payload.as_ref().is_some_and(|p| sha256_hex(&[p]) != rec.payload_hash)
                {
                    Some("hash does not match the content (record was changed)".to_string())
                } else if rec.payload.as_ref().is_some_and(|p| !serde_json::from_str(p).is_ok_and(|p| same_index(&rec, &p))) {
                    Some("the index columns do not match the content (record was changed)".to_string())
                } else {
                    None
                };
                if let Some(reason) = reason {
                    return Ok(VerifyReport {
                        checked,
                        last_seq: last,
                        erased,
                        first_error: Some(VerifyError { seq: rec.seq, reason }),
                    });
                }
                erased += rec.payload.is_none() as u64;
                prev = rec.hash;
                last = Some(rec.seq);
                expected += 1;
                checked += 1;
            }
        }
        Ok(VerifyReport { checked, last_seq: last, erased, first_error: None })
    }
}
