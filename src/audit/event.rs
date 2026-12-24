use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

/// Who performs the action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: String,
    pub id: String,
}

impl Actor {
    pub fn new(kind: impl Into<String>, id: impl ToString) -> Self {
        Self { kind: kind.into(), id: id.to_string() }
    }
    pub fn user(id: impl ToString) -> Self {
        Self::new("user", id)
    }
    /// Background task, CLI, migration, ...
    pub fn system(name: impl ToString) -> Self {
        Self::new("system", name)
    }
}

/// What the action is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub kind: String,
    pub id: String,
}

impl Target {
    pub fn new(kind: impl Into<String>, id: impl ToString) -> Self {
        Self { kind: kind.into(), id: id.to_string() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Success,
    /// The action was attempted but failed (wrong password, validation error, ...).
    Failure,
    /// The action was refused for lack of permission.
    Denied,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "success" => Some(Self::Success),
            "failure" => Some(Self::Failure),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }
}

/// Where the request came from; filled in automatically within a request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl EventContext {
    pub fn is_empty(&self) -> bool {
        self.ip.is_none() && self.user_agent.is_none() && self.request_id.is_none()
    }
}

/// What you record. The `action` is dotted and starts with the area: `auth.login`, `docs.delete`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub action: String,
    pub outcome: Outcome,
    /// The separate part this belongs to: a tenant, project, environment, ... (`tenant:12`). Filter with
    /// [`AuditQuery::scope`](crate::audit::AuditQuery), erase with [`Auditor::erase_scope`](crate::audit::Auditor::erase_scope).
    pub scope: Option<String>,
    pub actor: Option<Actor>,
    pub target: Option<Target>,
    pub context: EventContext,
    pub details: Value,
}

impl AuditEvent {
    pub fn new(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            outcome: Outcome::Success,
            scope: None,
            actor: None,
            target: None,
            context: EventContext::default(),
            details: Value::Null,
        }
    }

    pub fn outcome(mut self, outcome: Outcome) -> Self {
        self.outcome = outcome;
        self
    }
    pub fn failure(self) -> Self {
        self.outcome(Outcome::Failure)
    }
    pub fn denied(self) -> Self {
        self.outcome(Outcome::Denied)
    }
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }
    /// Without an actor, the one from the request context is used (if there is one).
    pub fn actor(mut self, actor: Actor) -> Self {
        self.actor = Some(actor);
        self
    }
    pub fn target(mut self, kind: impl Into<String>, id: impl ToString) -> Self {
        self.target = Some(Target::new(kind, id));
        self
    }
    pub fn context(mut self, context: EventContext) -> Self {
        self.context = context;
        self
    }
    pub fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

/// A stored event, including its position and hash in the chain.
#[derive(Clone, Debug)]
pub struct AuditRecord {
    pub seq: u64,
    pub id: Uuid,
    pub at: OffsetDateTime,
    /// Of an erased record (see [`Auditor::erase_scope`](crate::audit::Auditor::erase_scope)) only action, outcome,
    /// scope, actor and target are left; `id` is nil, context and details are empty.
    pub event: AuditEvent,
    pub erased: bool,
    pub prev_hash: String,
    pub hash: String,
}

/// Exactly what is hashed (stored as JSON text, so verifying needs no re-serialization).
#[derive(Serialize, Deserialize)]
pub(crate) struct Payload {
    pub id: Uuid,
    pub at_ms: i64,
    pub action: String,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub actor: Option<Actor>,
    pub target: Option<Target>,
    pub context: EventContext,
    pub details: Value,
}
