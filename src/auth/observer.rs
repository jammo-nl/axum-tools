//! Security-relevant events of the auth crate, for audit logging or metrics.
//!
//! This module itself has no audit storage: you attach an [`AuthObserver`] to the builder. With feature `audit`
//! there is a ready-made link to the `audit` module ([`crate::auth::AuditObserver`]).
//!
//! An event is reported after the action. A failing observer does not block the action. Must an action NOT
//! go through without an audit record? Then record it yourself before the call and abort on an error.

use async_trait::async_trait;

use crate::auth::UserId;

/// Names of the events (`details` is free-form JSON; never secrets).
pub mod events {
    pub const USER_REGISTERED: &str = "auth.user.registered";
    /// details: `method` (password|passkey|magic_link), `mfa_required`, on failure `reason`, and for an unknown
    /// name `username` (masked: people sometimes type their password there).
    pub const LOGIN: &str = "auth.login";
    /// Second factor at login. details: `method` (totp|recovery_code|passkey).
    pub const MFA: &str = "auth.mfa";
    /// Re-auth within a session. details: `method`.
    pub const REAUTH: &str = "auth.reauth";
    pub const LOGOUT: &str = "auth.logout";
    pub const SESSIONS_REVOKED: &str = "auth.sessions.revoked";
    /// Too many attempts: session revoked, or password login closed for a while (then with `method`, once per window).
    pub const LOCKOUT: &str = "auth.lockout";
    pub const PASSWORD_CHANGED: &str = "auth.password.changed";
    /// Set without the old password (admin/reset).
    pub const PASSWORD_SET: &str = "auth.password.set";
    pub const PASSWORD_RESET_REQUESTED: &str = "auth.password_reset.requested";
    pub const PASSWORD_RESET: &str = "auth.password_reset.completed";
    pub const MAGIC_LINK_REQUESTED: &str = "auth.magic_link.requested";
    pub const TOTP_ENABLED: &str = "auth.totp.enabled";
    pub const TOTP_DISABLED: &str = "auth.totp.disabled";
    /// Removed by an admin (phone and recovery codes lost).
    pub const TOTP_RESET: &str = "auth.totp.reset";
    pub const RECOVERY_CODES_REGENERATED: &str = "auth.recovery_codes.regenerated";
    pub const PASSKEY_ADDED: &str = "auth.passkey.added";
    pub const PASSKEY_REMOVED: &str = "auth.passkey.removed";
    /// Invite/recovery/add-device link issued. details: `kind`.
    pub const ENROLLMENT_ISSUED: &str = "auth.enrollment.issued";
    pub const ENROLLMENT_COMPLETED: &str = "auth.enrollment.completed";
    pub const REFRESH_ROTATED: &str = "auth.refresh.rotated";
    /// A used refresh token was presented again: family revoked (token possibly stolen).
    pub const REFRESH_REUSE_DETECTED: &str = "auth.refresh.reuse_detected";
    pub const ACCOUNT_DISABLED: &str = "auth.account.disabled";
    pub const ACCOUNT_ENABLED: &str = "auth.account.enabled";
    pub const ACCOUNT_DELETED: &str = "auth.account.deleted";
}

#[derive(Debug, Clone)]
pub struct AuthEvent {
    pub action: &'static str,
    /// The account involved (can be missing, for example for an unknown username).
    pub user: Option<UserId>,
    pub success: bool,
    pub details: serde_json::Value,
}

#[async_trait]
pub trait AuthObserver: Send + Sync + 'static {
    async fn on_event(&self, event: AuthEvent);
}
