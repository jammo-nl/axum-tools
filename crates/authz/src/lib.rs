//! Roles and permissions (RBAC) with optional scopes.
//!
//! What this crate DOES: store roles and assignments, work out the permissions of a user ([`UserPermissions`]),
//! and have changes and refused checks logged (feature `audit`).
//!
//! What this crate does NOT do: decide what a permission means. You call `perms.can("users.invite")` yourself where it
//! matters; [`Authz::require`] is only a convenience that also records the refusal.
//!
//! - **Permission** = text such as `users.invite`; `users.*` and `*` are wildcards (only in roles, not in checks).
//! - **Role** = a name and a set of permissions. Define roles in code ([`Authz::sync_roles`]) or through the store.
//! - **Assignment** = (subject, role, scope). Scope `None` = global; `Some("project:42")` = only within that project.
//! - **Subject** is a string (user id, service account, ...): the crate knows no user type.
#![forbid(unsafe_code)]

mod model;
mod service;
mod store;

pub use model::{permission_matches, validate_permission, Assignment, Role, UserPermissions};
pub use service::{Authz, AuthzBuilder, AuthzError, Forbidden, SyncReport};
pub use store::{AuthzStore, StoreError};
