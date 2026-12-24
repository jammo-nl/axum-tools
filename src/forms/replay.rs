use std::{collections::HashMap, sync::Mutex};

use crate::forms::{unix_now, GuardError};

/// Remembers used challenges. `insert_once` MUST be atomic (SQL: `INSERT ... ON CONFLICT DO NOTHING`,
/// Redis: `SET NX EXAT`). `Ok(false)` = the key already existed. After `expires_at` (unix seconds) it may be removed.
#[async_trait::async_trait]
pub trait ReplayStore: Send + Sync {
    async fn insert_once(&self, key: &str, expires_at: u64) -> Result<bool, GuardError>;
}

/// In memory, for a single instance. After a restart the list is empty.
pub struct MemoryReplayStore {
    capacity: usize,
    used: Mutex<HashMap<String, u64>>,
}

impl MemoryReplayStore {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, used: Mutex::default() }
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

#[async_trait::async_trait]
impl ReplayStore for MemoryReplayStore {
    async fn insert_once(&self, key: &str, expires_at: u64) -> Result<bool, GuardError> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        if used.contains_key(key) {
            return Ok(false);
        }
        if used.len() >= self.capacity {
            let now = unix_now();
            used.retain(|_, exp| *exp > now);
            // Full: rather refuse than allow a replay.
            if used.len() >= self.capacity {
                return Err(GuardError::Store("replay store full".into()));
            }
        }
        used.insert(key.to_owned(), expires_at);
        Ok(true)
    }
}
