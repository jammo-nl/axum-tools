//! In-memory store for tests. Not for production.

use std::sync::Mutex;

use async_trait::async_trait;

use crate::audit::{AuditQuery, AuditStore, StoreError, StoredRecord};

#[derive(Default)]
pub struct MemoryAuditStore {
    records: Mutex<Vec<StoredRecord>>,
}

impl MemoryAuditStore {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Vec<StoredRecord>>, StoreError> {
        self.records.lock().map_err(|_| StoreError::backend("mutex poisoned"))
    }
}

#[async_trait]
impl AuditStore for MemoryAuditStore {
    async fn head(&self) -> Result<Option<(u64, String)>, StoreError> {
        Ok(self.lock()?.last().map(|r| (r.seq, r.hash.clone())))
    }

    async fn append(&self, rec: &StoredRecord) -> Result<(), StoreError> {
        let mut v = self.lock()?;
        if rec.seq != v.len() as u64 + 1 {
            return Err(StoreError::Conflict);
        }
        v.push(rec.clone());
        Ok(())
    }

    async fn get(&self, seq: u64) -> Result<Option<StoredRecord>, StoreError> {
        Ok(self.lock()?.iter().find(|r| r.seq == seq).cloned())
    }

    async fn range(&self, from_seq: u64, limit: u64) -> Result<Vec<StoredRecord>, StoreError> {
        Ok(self.lock()?.iter().filter(|r| r.seq >= from_seq).take(limit as usize).cloned().collect())
    }

    async fn query(&self, q: &AuditQuery) -> Result<Vec<StoredRecord>, StoreError> {
        let v = self.lock()?;
        let since = q.since.map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64);
        let until = q.until.map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64);
        let mut out: Vec<StoredRecord> = v
            .iter()
            .filter(|r| q.scope.is_none() || r.scope == q.scope)
            .filter(|r| q.actor.as_ref().map_or(true, |a| r.actor.as_ref() == Some(a)))
            .filter(|r| q.target.as_ref().map_or(true, |t| r.target.as_ref() == Some(t)))
            .filter(|r| q.action_prefix.as_ref().map_or(true, |p| r.action.starts_with(p.as_str())))
            .filter(|r| q.outcome.map_or(true, |o| r.outcome == o))
            .filter(|r| since.map_or(true, |s| r.at_ms >= s) && until.map_or(true, |u| r.at_ms <= u))
            .filter(|r| q.after_seq.map_or(true, |s| r.seq > s) && q.before_seq.map_or(true, |s| r.seq < s))
            .cloned()
            .collect();
        if q.newest_first {
            out.reverse();
        }
        out.truncate(q.limit);
        Ok(out)
    }

    async fn erase_scope(&self, scope: &str) -> Result<u64, StoreError> {
        let mut v = self.lock()?;
        Ok(v.iter_mut().filter(|r| r.scope.as_deref() == Some(scope)).filter_map(|r| r.payload.take()).count() as u64)
    }
}
