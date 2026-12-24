//! In-memory queue for tests. Not for production: after a restart the mail is gone.

use std::sync::Mutex;

use async_trait::async_trait;
use crate::mail::queue::{Filter, QueueError, QueueStore, QueuedMail, Status};
use time::OffsetDateTime;

#[derive(Default)]
pub struct MemoryQueueStore {
    /// With the last id.
    mails: Mutex<(i64, Vec<(QueuedMail, String)>)>,
}

fn troubled(m: &QueuedMail) -> bool {
    m.status == Status::Failed || (m.status == Status::Queued && !m.error.is_empty())
}

impl MemoryQueueStore {
    fn with<T>(&self, f: impl FnOnce(&mut i64, &mut Vec<(QueuedMail, String)>) -> T) -> T {
        let mut m = self.mails.lock().unwrap_or_else(|e| e.into_inner());
        let (last, list) = &mut *m;
        f(last, list)
    }

    fn change(&self, id: i64, f: impl FnOnce(&mut QueuedMail, &mut String)) {
        self.with(|_, l| {
            if let Some((m, text)) = l.iter_mut().find(|x| x.0.id == id) {
                f(m, text);
            }
        });
    }

    fn delete(&self, gone: impl Fn(&QueuedMail) -> bool) -> u64 {
        self.with(|_, l| {
            let n = l.len();
            l.retain(|x| !gone(&x.0));
            (n - l.len()) as u64
        })
    }
}

#[async_trait]
impl QueueStore for MemoryQueueStore {
    async fn insert(&self, mail: &QueuedMail, message: &str) -> Result<i64, QueueError> {
        Ok(self.with(|last, l| {
            *last += 1;
            l.push((QueuedMail { id: *last, ..mail.clone() }, message.to_owned()));
            *last
        }))
    }

    async fn claim(&self, now: OffsetDateTime, until: OffsetDateTime) -> Result<Option<(QueuedMail, String)>, QueueError> {
        Ok(self.with(|_, l| {
            let next = l.iter_mut().filter(|(m, _)| m.status == Status::Queued && m.next_at <= now).min_by_key(|(m, _)| (m.next_at, m.id))?;
            next.0.tries += 1;
            next.0.next_at = until;
            next.0.error.clear();
            Some(next.clone())
        }))
    }

    async fn set_sent(&self, id: i64, at: OffsetDateTime) -> Result<(), QueueError> {
        self.change(id, |m, text| {
            (m.status, m.sent_at) = (Status::Sent, Some(at));
            m.error.clear();
            text.clear();
        });
        Ok(())
    }

    async fn set_error(&self, id: i64, error: &str, again: Option<OffsetDateTime>) -> Result<(), QueueError> {
        self.change(id, |m, _| {
            m.error = error.to_owned();
            match again {
                Some(at) => (m.status, m.next_at) = (Status::Queued, at),
                None => m.status = Status::Failed,
            }
        });
        Ok(())
    }

    async fn list(&self, f: &Filter, limit: u32) -> Result<Vec<QueuedMail>, QueueError> {
        let same = |want: &Option<String>, is: Option<&String>| want.is_none() || want.as_ref() == is;
        Ok(self.with(|_, l| {
            let fits = |m: &&QueuedMail| same(&f.kind, Some(&m.kind)) && same(&f.scope, m.scope.as_ref()) && same(&f.about, m.about.as_ref()) && (!f.troubled || troubled(m));
            l.iter().rev().map(|x| &x.0).filter(fits).take(limit as usize).cloned().collect()
        }))
    }

    async fn count(&self, status: Status) -> Result<u64, QueueError> {
        Ok(self.with(|_, l| l.iter().filter(|x| x.0.status == status).count() as u64))
    }

    async fn requeue(&self, id: Option<i64>, now: OffsetDateTime) -> Result<u64, QueueError> {
        Ok(self.with(|_, l| {
            let mut n = 0;
            for (m, _) in l.iter_mut().filter(|(m, _)| troubled(m) && id.is_none_or(|i| i == m.id)) {
                (m.status, m.tries, m.next_at) = (Status::Queued, 0, now);
                n += 1;
            }
            n
        }))
    }

    async fn delete_unsent(&self, id: i64) -> Result<bool, QueueError> {
        Ok(self.delete(|m| m.id == id && m.status != Status::Sent) > 0)
    }

    async fn delete_scope(&self, scope: &str) -> Result<u64, QueueError> {
        Ok(self.delete(|m| m.scope.as_deref() == Some(scope)))
    }

    async fn delete_sent_before(&self, before: OffsetDateTime) -> Result<u64, QueueError> {
        Ok(self.delete(|m| m.sent_at.is_some_and(|t| t < before)))
    }
}
