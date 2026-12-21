use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::{
    model::{validate_permission, Assignment, Role, UserPermissions},
    store::{AuthzStore, StoreError},
};

#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("unknown role: {0}")]
    UnknownRole(String),
    #[error("invalid permission: {0}")]
    InvalidPermission(String),
    #[error("permission not in the catalog: {0}")]
    UnknownPermission(String),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[cfg(feature = "audit")]
    #[error("audit: {0}")]
    Audit(#[from] audit_trail::AuditError),
}

/// Result of a refused check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forbidden {
    pub permission: String,
    pub scope: Option<String>,
}

impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "forbidden: {}", self.permission)
    }
}

impl std::error::Error for Forbidden {}

#[cfg(feature = "axum")]
impl axum::response::IntoResponse for Forbidden {
    fn into_response(self) -> axum::response::Response {
        // No details for the client: an attacker does not need to know which permission is missing.
        (axum::http::StatusCode::FORBIDDEN, axum::Json(serde_json::json!({ "error": "forbidden" }))).into_response()
    }
}

#[derive(Debug, Default)]
pub struct SyncReport {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub unchanged: Vec<String>,
    /// Roles in the store that are not in the code (they are NOT removed).
    pub extra_in_store: Vec<String>,
}

struct Cache {
    at: Instant,
    roles: Arc<HashMap<String, Role>>,
}

struct Inner {
    store: Arc<dyn AuthzStore>,
    catalog: BTreeMap<String, String>,
    ttl: Duration,
    cache: RwLock<Option<Cache>>,
    #[cfg(feature = "audit")]
    auditor: Option<audit_trail::Auditor>,
    #[cfg(feature = "audit")]
    audit_fail_closed: bool,
}

#[derive(Clone)]
pub struct Authz {
    inner: Arc<Inner>,
}

pub struct AuthzBuilder {
    store: Arc<dyn AuthzStore>,
    catalog: BTreeMap<String, String>,
    ttl: Duration,
    #[cfg(feature = "audit")]
    auditor: Option<audit_trail::Auditor>,
    #[cfg(feature = "audit")]
    audit_fail_closed: bool,
}

impl AuthzBuilder {
    /// Declares a permission in the catalog. Once at least one is declared, every permission in a role is checked
    /// against it (catches typos such as `users.inivte`). Wildcards must cover an existing permission.
    pub fn permission(mut self, name: &str, description: &str) -> Self {
        self.catalog.insert(name.to_owned(), description.to_owned());
        self
    }

    /// How long role definitions stay in memory (default 30 s). Changes through this instance apply at once;
    /// other instances see them after the TTL.
    pub fn role_cache_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    #[cfg(feature = "audit")]
    pub fn auditor(mut self, auditor: audit_trail::Auditor) -> Self {
        self.auditor = Some(auditor);
        self
    }

    /// Role changes are logged first and only then carried out; if logging fails, nothing happens.
    #[cfg(feature = "audit")]
    pub fn audit_fail_closed(mut self, yes: bool) -> Self {
        self.audit_fail_closed = yes;
        self
    }

    pub fn build(self) -> Authz {
        Authz {
            inner: Arc::new(Inner {
                store: self.store,
                catalog: self.catalog,
                ttl: self.ttl,
                cache: RwLock::new(None),
                #[cfg(feature = "audit")]
                auditor: self.auditor,
                #[cfg(feature = "audit")]
                audit_fail_closed: self.audit_fail_closed,
            }),
        }
    }
}

impl Authz {
    pub fn builder(store: impl AuthzStore) -> AuthzBuilder {
        AuthzBuilder {
            store: Arc::new(store),
            catalog: BTreeMap::new(),
            ttl: Duration::from_secs(30),
            #[cfg(feature = "audit")]
            auditor: None,
            #[cfg(feature = "audit")]
            audit_fail_closed: false,
        }
    }

    pub fn store(&self) -> &dyn AuthzStore {
        &*self.inner.store
    }

    /// The declared permissions (for an admin page).
    pub fn catalog(&self) -> &BTreeMap<String, String> {
        &self.inner.catalog
    }

    // ------------------------------------------------------------------
    // Roles
    // ------------------------------------------------------------------

    fn validate_role(&self, role: &Role) -> Result<(), AuthzError> {
        for p in &role.permissions {
            if !validate_permission(p) {
                return Err(AuthzError::InvalidPermission(p.clone()));
            }
            if !self.inner.catalog.is_empty() && !self.catalog_covers(p) {
                return Err(AuthzError::UnknownPermission(p.clone()));
            }
        }
        Ok(())
    }

    fn catalog_covers(&self, p: &str) -> bool {
        self.inner.catalog.keys().any(|known| crate::model::permission_matches(p, known) || known == p)
    }

    pub async fn define_role(&self, role: Role) -> Result<(), AuthzError> {
        self.validate_role(&role)?;
        let ev = self
            .event("authz.role.defined")
            .map(|e| e.target("role", &role.name).details(serde_json::json!({ "permissions": role.permissions })));
        self.audited(ev, async {
            self.inner.store.role_put(&role).await?;
            self.invalidate();
            Ok(())
        })
        .await
    }

    pub async fn delete_role(&self, name: &str) -> Result<bool, AuthzError> {
        let ev = self.event("authz.role.deleted").map(|e| e.target("role", name));
        self.audited(ev, async {
            let existed = self.inner.store.role_delete(name).await?;
            self.invalidate();
            Ok(existed)
        })
        .await
    }

    /// Roles from code as the source of truth: creates or updates what is in `defs`. Removes nothing.
    /// Call this at startup.
    pub async fn sync_roles(&self, defs: &[Role]) -> Result<SyncReport, AuthzError> {
        let existing: HashMap<String, Role> =
            self.inner.store.role_list().await?.into_iter().map(|r| (r.name.clone(), r)).collect();
        let mut report = SyncReport::default();
        for def in defs {
            match existing.get(&def.name) {
                None => {
                    self.define_role(def.clone()).await?;
                    report.created.push(def.name.clone());
                }
                Some(cur) if cur != def => {
                    self.define_role(def.clone()).await?;
                    report.updated.push(def.name.clone());
                }
                Some(_) => report.unchanged.push(def.name.clone()),
            }
        }
        report.extra_in_store =
            existing.keys().filter(|n| !defs.iter().any(|d| &d.name == *n)).cloned().collect();
        report.extra_in_store.sort();
        Ok(report)
    }

    pub async fn roles(&self) -> Result<Arc<HashMap<String, Role>>, AuthzError> {
        if let Some(c) = self.inner.cache.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if c.at.elapsed() < self.inner.ttl {
                return Ok(c.roles.clone());
            }
        }
        let roles: Arc<HashMap<String, Role>> =
            Arc::new(self.inner.store.role_list().await?.into_iter().map(|r| (r.name.clone(), r)).collect());
        *self.inner.cache.write().unwrap_or_else(|e| e.into_inner()) = Some(Cache { at: Instant::now(), roles: roles.clone() });
        Ok(roles)
    }

    fn invalidate(&self) {
        *self.inner.cache.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    // ------------------------------------------------------------------
    // Assignments
    // ------------------------------------------------------------------

    /// Assigns a role. `Ok(false)` if the assignment already existed. The crate does NOT decide who may do this
    /// (check that yourself) and does not stop you from removing the last admin: use
    /// [`Authz::subjects_with_role`] to enforce that in your own code.
    pub async fn assign(
        &self,
        subject: &str,
        role: &str,
        scope: Option<&str>,
        granted_by: Option<&str>,
    ) -> Result<bool, AuthzError> {
        if !self.roles().await?.contains_key(role) {
            return Err(AuthzError::UnknownRole(role.to_owned()));
        }
        let ev = self.event("authz.role.assigned").map(|e| {
            e.target("user", subject).details(serde_json::json!({ "role": role, "scope": scope }))
        });
        let a = Assignment {
            subject: subject.to_owned(),
            role: role.to_owned(),
            scope: scope.map(str::to_owned),
            granted_by: granted_by.map(str::to_owned),
            granted_at: OffsetDateTime::now_utc(),
        };
        self.audited(ev, async { Ok(self.inner.store.assign(&a).await?) }).await
    }

    pub async fn unassign(&self, subject: &str, role: &str, scope: Option<&str>) -> Result<bool, AuthzError> {
        let ev = self.event("authz.role.unassigned").map(|e| {
            e.target("user", subject).details(serde_json::json!({ "role": role, "scope": scope }))
        });
        self.audited(ev, async { Ok(self.inner.store.unassign(subject, role, scope).await?) }).await
    }

    pub async fn subjects_with_role(&self, role: &str, scope: Option<&str>) -> Result<Vec<String>, AuthzError> {
        Ok(self.inner.store.subjects_with_role(role, scope).await?)
    }

    /// When an account is removed: clean up all its assignments.
    pub async fn delete_subject(&self, subject: &str) -> Result<(), AuthzError> {
        let ev = self.event("authz.subject.deleted").map(|e| e.target("user", subject));
        self.audited(ev, async { Ok(self.inner.store.delete_subject(subject).await?) }).await
    }

    // ------------------------------------------------------------------
    // Working out and checking permissions
    // ------------------------------------------------------------------

    pub async fn permissions_for(&self, subject: &str) -> Result<UserPermissions, AuthzError> {
        let assignments = self.inner.store.assignments_for(subject).await?;
        if assignments.is_empty() {
            return Ok(UserPermissions::new(subject.to_owned(), Vec::new()));
        }
        let roles = self.roles().await?;
        let grants = assignments
            .into_iter()
            .filter_map(|a| roles.get(&a.role).map(|r| (a.role, a.scope, r.permissions.clone())))
            .collect();
        Ok(UserPermissions::new(subject.to_owned(), grants))
    }

    /// Convenience: `Ok` if the global permission is there, otherwise `Forbidden` (and the refusal is logged).
    /// If you do not want that, just use `perms.can(..)`.
    pub async fn require(&self, perms: &UserPermissions, permission: &str) -> Result<(), Forbidden> {
        if perms.can(permission) {
            return Ok(());
        }
        self.denied(perms, permission, None).await;
        Err(Forbidden { permission: permission.to_owned(), scope: None })
    }

    pub async fn require_in(&self, perms: &UserPermissions, permission: &str, scope: &str) -> Result<(), Forbidden> {
        if perms.can_in(permission, scope) {
            return Ok(());
        }
        self.denied(perms, permission, Some(scope)).await;
        Err(Forbidden { permission: permission.to_owned(), scope: Some(scope.to_owned()) })
    }

    #[allow(unused_variables)]
    async fn denied(&self, perms: &UserPermissions, permission: &str, scope: Option<&str>) {
        #[cfg(feature = "audit")]
        if let Some(a) = &self.inner.auditor {
            let ev = audit_trail::AuditEvent::new("authz.denied")
                .denied()
                .actor(audit_trail::Actor::user(perms.subject()))
                .details(serde_json::json!({ "permission": permission, "scope": scope }));
            let _ = a.record(ev).await;
        }
    }

    // ------------------------------------------------------------------
    // Audit helpers
    // ------------------------------------------------------------------

    #[cfg(feature = "audit")]
    fn event(&self, action: &str) -> Option<audit_trail::AuditEvent> {
        self.inner.auditor.as_ref().map(|_| audit_trail::AuditEvent::new(action))
    }

    #[cfg(not(feature = "audit"))]
    fn event(&self, _action: &str) -> Option<NoEvent> {
        None
    }

    #[cfg(feature = "audit")]
    async fn audited<T, F: Future<Output = Result<T, AuthzError>>>(
        &self,
        ev: Option<audit_trail::AuditEvent>,
        f: F,
    ) -> Result<T, AuthzError> {
        let (Some(ev), Some(auditor)) = (ev, &self.inner.auditor) else { return f.await };
        if self.inner.audit_fail_closed {
            auditor.record(ev).await?; // log first; if that fails, nothing happens
            return f.await;
        }
        let r = f.await;
        let ev = if r.is_ok() { ev } else { ev.failure() };
        let _ = auditor.record(ev).await;
        r
    }

    #[cfg(not(feature = "audit"))]
    async fn audited<T, F: Future<Output = Result<T, AuthzError>>>(&self, _ev: Option<NoEvent>, f: F) -> Result<T, AuthzError> {
        f.await
    }
}

/// Placeholder so the helper signatures also compile without the `audit` feature.
#[cfg(not(feature = "audit"))]
pub(crate) struct NoEvent;

#[cfg(not(feature = "audit"))]
impl NoEvent {
    fn target(self, _kind: &str, _id: &str) -> Self {
        self
    }
    fn details(self, _v: serde_json::Value) -> Self {
        self
    }
}
