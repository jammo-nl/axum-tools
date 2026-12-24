//! Link with the `audit` module (feature `audit`).

use async_trait::async_trait;
use crate::audit::{Actor, AuditContext, AuditEvent, Auditor, Outcome};

use crate::auth::observer::{AuthEvent, AuthObserver};

/// Writes all [`AuthEvent`]s to an [`Auditor`].
///
/// - `target` is the account involved (`user:<id>`).
/// - The `actor` preferably comes from the request context (the signed-in user who does something, such as an
///   admin issuing a recovery link). For a successful action without a known actor (a login) it is the account
///   itself. For failed attempts the actor stays empty: an attacker is not the account.
pub struct AuditObserver {
    auditor: Auditor,
}

impl AuditObserver {
    pub fn new(auditor: Auditor) -> Self {
        Self { auditor }
    }
}

#[async_trait]
impl AuthObserver for AuditObserver {
    async fn on_event(&self, ev: AuthEvent) {
        let mut e = AuditEvent::new(ev.action)
            .outcome(if ev.success { Outcome::Success } else { Outcome::Failure })
            .details(ev.details);
        if let Some(user) = ev.user {
            e = e.target("user", user);
            let has_actor = AuditContext::current().and_then(|c| c.actor()).is_some();
            if ev.success && !has_actor {
                e = e.actor(Actor::user(user));
            }
        }
        let _ = self.auditor.record(e).await;
    }
}
