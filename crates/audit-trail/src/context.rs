//! Request context in a task-local: everything recorded within one request automatically carries the ip,
//! user agent, request id and (once known) the actor.

use std::future::Future;
use std::sync::{Arc, Mutex};

use crate::event::{Actor, AuditEvent, EventContext};

tokio::task_local! {
    static CURRENT: AuditContext;
}

#[derive(Clone, Default)]
pub struct AuditContext {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    actor: Arc<Mutex<Option<Actor>>>,
}

impl AuditContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_actor(self, actor: Actor) -> Self {
        *self.actor.lock().unwrap_or_else(|e| e.into_inner()) = Some(actor);
        self
    }

    pub fn with_ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = Some(ip.into());
        self
    }

    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = Some(id.into());
        self
    }

    /// Who is the signed-in actor of this request (set by your auth layer)?
    pub fn actor(&self) -> Option<Actor> {
        self.actor.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_actor(&self, actor: Actor) {
        *self.actor.lock().unwrap_or_else(|e| e.into_inner()) = Some(actor);
    }

    /// The context of the current task, if there is one.
    pub fn current() -> Option<AuditContext> {
        CURRENT.try_with(|c| c.clone()).ok()
    }

    pub(crate) fn event_context(&self) -> EventContext {
        EventContext { ip: self.ip.clone(), user_agent: self.user_agent.clone(), request_id: self.request_id.clone() }
    }

    /// Runs `fut` with this context as the current one. Also useful outside HTTP (CLI, background tasks).
    pub async fn scope<F: Future>(self, fut: F) -> F::Output {
        CURRENT.scope(self, fut).await
    }
}

/// Sets the actor of the current request (called by your auth extractor, for example). Does nothing outside a context.
pub fn set_current_actor(actor: Actor) {
    let _ = CURRENT.try_with(|c| c.set_actor(actor));
}

pub(crate) fn fill(event: &mut AuditEvent) {
    let Some(ctx) = AuditContext::current() else { return };
    if event.context.is_empty() {
        event.context = ctx.event_context();
    }
    if event.actor.is_none() {
        event.actor = ctx.actor();
    }
}

#[cfg(feature = "axum")]
impl AuditContext {
    pub(crate) fn with_user_agent(mut self, ua: Option<String>) -> Self {
        self.user_agent = ua;
        self
    }
}
