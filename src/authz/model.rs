use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Permissions are lowercase letters, digits and `_ . : -`; wildcards end in `.*` or are equal to `*`.
pub fn validate_permission(p: &str) -> bool {
    if p == "*" {
        return true;
    }
    let base = p.strip_suffix(".*").unwrap_or(p);
    !base.is_empty()
        && p.len() <= 128
        && !base.starts_with('.')
        && !base.ends_with('.')
        && !base.contains("..")
        && base.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Does the granted permission `granted` (may be a wildcard) give access to `wanted` (not a wildcard)?
pub fn permission_matches(granted: &str, wanted: &str) -> bool {
    if wanted.contains('*') {
        return false;
    }
    if granted == "*" {
        return true;
    }
    if let Some(prefix) = granted.strip_suffix(".*") {
        return wanted.len() > prefix.len() && wanted.starts_with(prefix) && wanted.as_bytes()[prefix.len()] == b'.';
    }
    granted == wanted
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub name: String,
    pub description: String,
    pub permissions: BTreeSet<String>,
}

impl Role {
    pub fn new<P: Into<String>>(
        name: impl Into<String>,
        description: impl Into<String>,
        permissions: impl IntoIterator<Item = P>,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            permissions: permissions.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub subject: String,
    pub role: String,
    /// `None` = global.
    pub scope: Option<String>,
    pub granted_by: Option<String>,
    pub granted_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
struct RoleGrant {
    role: String,
    scope: Option<String>,
    permissions: BTreeSet<String>,
}

impl RoleGrant {
    fn permits(&self, wanted: &str) -> bool {
        self.permissions.iter().any(|g| permission_matches(g, wanted))
    }
}

/// The permissions of one subject at one moment. Cheap to query repeatedly; fetch it once per request
/// ([`crate::authz::Authz::permissions_for`]).
#[derive(Clone, Debug, Default)]
pub struct UserPermissions {
    subject: String,
    grants: Vec<RoleGrant>,
}

impl UserPermissions {
    pub(crate) fn new(subject: String, grants: Vec<(String, Option<String>, BTreeSet<String>)>) -> Self {
        Self {
            subject,
            grants: grants.into_iter().map(|(role, scope, permissions)| RoleGrant { role, scope, permissions }).collect(),
        }
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Global permission (through a role without a scope).
    pub fn can(&self, permission: &str) -> bool {
        self.grants.iter().any(|g| g.scope.is_none() && g.permits(permission))
    }

    /// Permission within `scope`: through a role for exactly that scope, or through a global role.
    pub fn can_in(&self, permission: &str, scope: &str) -> bool {
        self.grants
            .iter()
            .any(|g| (g.scope.is_none() || g.scope.as_deref() == Some(scope)) && g.permits(permission))
    }

    /// Does the user have this permission in at least one scope (or globally)? Useful for showing a menu item.
    pub fn can_anywhere(&self, permission: &str) -> bool {
        self.grants.iter().any(|g| g.permits(permission))
    }

    /// In which scopes does this permission apply explicitly? (Global permission: see [`Self::can`].) For list filters such
    /// as "show the projects where I may read documents".
    pub fn scopes_where_can(&self, permission: &str) -> BTreeSet<String> {
        self.grants
            .iter()
            .filter(|g| g.permits(permission))
            .filter_map(|g| g.scope.clone())
            .collect()
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.grants.iter().any(|g| g.role == role)
    }

    pub fn has_role_in(&self, role: &str, scope: &str) -> bool {
        self.grants.iter().any(|g| g.role == role && (g.scope.is_none() || g.scope.as_deref() == Some(scope)))
    }

    /// `(role, scope)` of all assignments.
    pub fn roles(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.grants.iter().map(|g| (g.role.as_str(), g.scope.as_deref()))
    }

    /// All permissions per scope (global = key `None`), for display and debugging.
    pub fn effective(&self) -> BTreeMap<Option<String>, BTreeSet<String>> {
        let mut m: BTreeMap<Option<String>, BTreeSet<String>> = BTreeMap::new();
        for g in &self.grants {
            m.entry(g.scope.clone()).or_default().extend(g.permissions.iter().cloned());
        }
        m
    }
}
