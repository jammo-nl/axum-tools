//! Mail queue (feature `mail-queue`): a mail waits in the storage until the mail server has accepted it.
//!
//! ```no_run
//! # async fn f(store: impl axum_tools::mail::queue::QueueStore, mailer: axum_tools::mail::smtp::Mailer, letter: axum_tools::mail::smtp::Letter) -> Result<(), Box<dyn std::error::Error>> {
//! use axum_tools::mail::queue::{MailQueue, NewMail};
//!
//! let queue = MailQueue::new(store);
//! tokio::spawn({ let (q, m) = (queue.clone(), mailer.clone()); async move { q.run(&m).await } });
//!
//! // in a handler: goes out right away, and otherwise later
//! queue.add(NewMail::new("invoice", &mailer, &letter)?.scope("tenant:42").about("invoice:7")).await?;
//! # Ok(()) }
//! ```
//!
//! - If the server is down or says "not now", the mail is tried again (by default eight times in just over two days).
//!   What it refuses stays as [`Status::Failed`], with the reason, until you call [`MailQueue::again`] or [`MailQueue::delete`].
//! - Several processes may use the same storage: a mail is claimed first. If a process stops exactly between sending and
//!   ticking off, a mail can arrive twice (with the same `Message-ID`).
//! - The text of a mail is in the storage until it is sent, and is then erased. So do not put secret links in it: send a
//!   password link directly, with [`Mailer::deliver_patiently`].

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::sync::Notify;

use crate::mail::smtp::{Letter, Mailer, Prepared, SendError};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    #[error("mail queue: {0}")]
    Store(BoxError),
}

impl QueueError {
    pub fn store(e: impl Into<BoxError>) -> Self {
        Self::Store(e.into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Waiting to be sent, or for another attempt.
    Queued,
    Sent,
    /// Refused, or tried too often.
    Failed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Queued, Self::Sent, Self::Failed].into_iter().find(|x| x.as_str() == s)
    }
}

/// A mail in the queue, without its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedMail {
    /// Set by the storage; not used when adding.
    pub id: i64,
    /// What kind of mail, such as `invoice`.
    pub kind: String,
    /// Whose it is, such as `tenant:42` (see [`MailQueue::forget`]).
    pub scope: Option<String>,
    /// What it is about, such as `invoice:7`.
    pub about: Option<String>,
    pub recipient: String,
    pub subject: String,
    pub status: Status,
    /// How often it was tried.
    pub tries: u32,
    /// Why it failed the last time.
    pub error: String,
    pub created_at: OffsetDateTime,
    pub next_at: OffsetDateTime,
    pub sent_at: Option<OffsetDateTime>,
}

/// Which mails. Empty: all.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub kind: Option<String>,
    pub scope: Option<String>,
    pub about: Option<String>,
    /// Only what failed: refused, or waiting after a failed attempt.
    pub troubled: bool,
}

/// A mail to add.
#[derive(Clone, Debug)]
pub struct NewMail {
    kind: String,
    scope: Option<String>,
    about: Option<String>,
    recipient: String,
    subject: String,
    message: Prepared,
}

impl NewMail {
    /// Composes the mail right away: a wrong address shows up now, and a later change of the template no longer affects it.
    pub fn new(kind: impl Into<String>, mailer: &Mailer, letter: &Letter) -> Result<Self, SendError> {
        let message = mailer.prepare(letter)?;
        Ok(Self { kind: kind.into(), scope: None, about: None, recipient: message.to.join(", "), subject: letter.subject().to_owned(), message })
    }
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }
    pub fn about(mut self, about: impl Into<String>) -> Self {
        self.about = Some(about.into());
        self
    }
}

/// The storage of the queue. Ready-made in `axum_tools::stores`.
/// Times only need to be accurate to the second.
#[async_trait]
pub trait QueueStore: Send + Sync + 'static {
    /// Adds a mail and returns its id. `message` is empty for a mail that was already sent.
    async fn insert(&self, mail: &QueuedMail, message: &str) -> Result<i64, QueueError>;
    /// Takes the mail that has been due the longest (`Queued`, `next_at <= now`), with its message. In one step (or conditionally):
    /// `tries` goes up by one and `next_at` becomes `until`, so nobody else takes it too. `tries` in the answer is the new number.
    async fn claim(&self, now: OffsetDateTime, until: OffsetDateTime) -> Result<Option<(QueuedMail, String)>, QueueError>;
    /// Sent: also erase the message and the error.
    async fn set_sent(&self, id: i64, at: OffsetDateTime) -> Result<(), QueueError>;
    /// Failed. `again`: when to try again; `None`: never (`Failed`).
    async fn set_error(&self, id: i64, error: &str, again: Option<OffsetDateTime>) -> Result<(), QueueError>;
    /// Newest first.
    async fn list(&self, filter: &Filter, limit: u32) -> Result<Vec<QueuedMail>, QueueError>;
    async fn count(&self, status: Status) -> Result<u64, QueueError>;
    /// Puts what failed (see [`Filter::troubled`]) back in the queue, with `tries` at 0. `None`: everything.
    async fn requeue(&self, id: Option<i64>, now: OffsetDateTime) -> Result<u64, QueueError>;
    /// Removes a mail that was not sent. `false`: there is no such mail.
    async fn delete_unsent(&self, id: i64) -> Result<bool, QueueError>;
    async fn delete_scope(&self, scope: &str) -> Result<u64, QueueError>;
    async fn delete_sent_before(&self, before: OffsetDateTime) -> Result<u64, QueueError>;
}

type Wanted = dyn Fn(QueuedMail) -> Pin<Box<dyn Future<Output = Result<bool, BoxError>> + Send>> + Send + Sync;

struct Inner {
    store: Box<dyn QueueStore>,
    wake: Notify,
}

/// Cheap to clone; put it in your app state. Also works without a mail server, for an overview.
#[derive(Clone)]
pub struct MailQueue {
    inner: Arc<Inner>,
    waits: Arc<[Duration]>,
    keep: Duration,
    wanted: Option<Arc<Wanted>>,
}

/// The time a sender has; after that (the process stopped halfway) another one may try.
const CLAIM: Duration = Duration::from_secs(15 * 60);

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

impl MailQueue {
    pub fn new(store: impl QueueStore) -> Self {
        let waits: Vec<_> = [1, 5, 15, 60, 240, 720, 720, 1440].map(|m| Duration::from_secs(m * 60)).into();
        Self { inner: Arc::new(Inner { store: Box::new(store), wake: Notify::new() }), waits: waits.into(), keep: Duration::from_secs(365 * 24 * 3600), wanted: None }
    }

    /// How long to wait after each failed attempt. After the last one it is over.
    pub fn waits(mut self, waits: impl Into<Vec<Duration>>) -> Self {
        self.waits = waits.into().into();
        self
    }

    /// How long sent mails stay visible (default one year).
    pub fn keep(mut self, keep: Duration) -> Self {
        self.keep = keep;
        self
    }

    /// Right before sending: does this mail still need to go? On `false` it disappears from the queue. For a reminder about
    /// something that was paid in the meantime, for example. On an error it stays and the question is asked again later.
    pub fn wanted<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(QueuedMail) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<bool, BoxError>> + Send + 'static,
    {
        self.wanted = Some(Arc::new(move |m| Box::pin(f(m))));
        self
    }

    pub async fn add(&self, n: NewMail) -> Result<i64, QueueError> {
        let at = now();
        let message = serde_json::to_string(&n.message).map_err(QueueError::store)?;
        let mail = QueuedMail { id: 0, kind: n.kind, scope: n.scope, about: n.about, recipient: n.recipient, subject: n.subject, status: Status::Queued, tries: 0, error: String::new(), created_at: at, next_at: at, sent_at: None };
        let id = self.inner.store.insert(&mail, &message).await?;
        self.inner.wake.notify_one();
        Ok(id)
    }

    /// Sends what is due and returns how many there were. [`Self::run`] does this by itself.
    pub async fn send_due(&self, mailer: &Mailer) -> Result<usize, QueueError> {
        let (store, mut sent) = (&self.inner.store, 0);
        while let Some((mail, message)) = store.claim(now(), now() + CLAIM).await? {
            if let Some(wanted) = &self.wanted {
                if !wanted(mail.clone()).await.map_err(QueueError::Store)? {
                    store.delete_unsent(mail.id).await?;
                    continue;
                }
            }
            let message: Prepared = match serde_json::from_str(&message) {
                Ok(m) => m,
                Err(e) => {
                    store.set_error(mail.id, &e.to_string(), None).await?;
                    continue;
                }
            };
            match mailer.deliver(&message).await {
                Ok(()) => {
                    store.set_sent(mail.id, now()).await?;
                    sent += 1;
                }
                Err(e) => {
                    let wait = self.waits.get(mail.tries.saturating_sub(1) as usize).filter(|_| e.is_temporary());
                    tracing::warn!("mail {} ({}) not sent{}: {e}", mail.id, mail.kind, if wait.is_some() { ", later again" } else { "" });
                    let error: String = e.to_string().chars().take(500).collect();
                    store.set_error(mail.id, &error, wait.map(|w| now() + *w)).await?;
                }
            }
        }
        Ok(sent)
    }

    /// Keeps sending: at once when something is added, and every minute what has to be retried. Never stops; run it in its own task.
    pub async fn run(&self, mailer: &Mailer) {
        loop {
            if let Err(e) = self.send_due(mailer).await {
                tracing::error!("{e}");
            }
            if let Err(e) = self.inner.store.delete_sent_before(now() - self.keep).await {
                tracing::error!("{e}");
            }
            let _ = tokio::time::timeout(Duration::from_secs(60), self.inner.wake.notified()).await;
        }
    }

    /// Newest first.
    pub async fn list(&self, filter: &Filter, limit: u32) -> Result<Vec<QueuedMail>, QueueError> {
        self.inner.store.list(filter, limit).await
    }

    pub async fn count(&self, status: Status) -> Result<u64, QueueError> {
        self.inner.store.count(status).await
    }

    /// Tries again now: this mail, or (`None`) everything that failed. Returns how many there are.
    pub async fn again(&self, id: Option<i64>) -> Result<u64, QueueError> {
        let n = self.inner.store.requeue(id, now()).await?;
        self.inner.wake.notify_one();
        Ok(n)
    }

    /// Does not send this mail any more. `false`: it does not exist (any more), or was already sent.
    pub async fn delete(&self, id: i64) -> Result<bool, QueueError> {
        self.inner.store.delete_unsent(id).await
    }

    /// Erases all mails of a scope, including what is still waiting (the customer was removed).
    pub async fn forget(&self, scope: &str) -> Result<u64, QueueError> {
        self.inner.store.delete_scope(scope).await
    }

    /// Adds a mail from another queue as it was. `message`: empty if it was already sent.
    pub async fn import(&self, mail: &QueuedMail, message: &str) -> Result<i64, QueueError> {
        self.inner.store.insert(mail, message).await
    }
}
