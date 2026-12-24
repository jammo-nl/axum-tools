use std::sync::Arc;

use serde::{de::DeserializeOwned, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::auth::{
    crypto::Keyring,
    error::AuthError,
    observer::{events, AuthEvent, AuthObserver},
    session::{AuthLevel, SessionToken},
    store::{AuthStore, Ceremony, SessionRecord, UserId},
};
#[cfg(feature = "_links")]
use crate::auth::store::LinkPurpose;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// The session expires after this much inactivity (sliding).
    pub session_idle_ttl: Duration,
    /// Hard limit counted from the creation of the session.
    pub session_absolute_ttl: Duration,
    /// `last_seen_at`/`expires_at` are written to the store at most this often.
    pub session_touch_interval: Duration,
    /// How long a login or re-auth counts as "recent" for sensitive actions.
    pub reauth_window: Duration,
    /// How long you have to give the second factor after a correct password.
    pub mfa_pending_ttl: Duration,
    pub ceremony_ttl: Duration,
    /// Failed attempts (MFA or re-auth) per session; after that the session is revoked.
    pub max_failed_attempts: u32,
    /// How often somebody may try a password, before anything is checked.
    #[cfg(feature = "password")]
    pub login_limits: crate::auth::password::LoginLimits,
    /// Wrong TOTP codes per account within `totp_failure_window`, across all sessions; after that no code is accepted
    /// until the window has passed. A recovery code still works then. Counted per process.
    pub max_totp_failures: u32,
    pub totp_failure_window: Duration,
    pub totp_issuer: String,
    pub recovery_code_count: usize,
    /// A refresh token expires if it is not used for this long.
    pub refresh_idle_ttl: Duration,
    /// After this time since the login the user really has to sign in again.
    pub refresh_absolute_ttl: Duration,
    /// Reuse within this period counts as a parallel request, not as theft.
    pub refresh_reuse_grace: Duration,
    /// Lifetime of an invitation for a new account (passkey enrollment).
    pub invite_link_ttl: Duration,
    /// Lifetime of a recovery link (all devices lost).
    pub recovery_link_ttl: Duration,
    /// Lifetime of an "add a device" link (QR code on the current device).
    pub add_device_link_ttl: Duration,
    /// On recovery the new passkey replaces all existing ones (lost or stolen device).
    pub recovery_replaces_passkeys: bool,
    /// Lifetime of a password reset link.
    pub reset_link_ttl: Duration,
    /// Lifetime of a magic link.
    pub magic_link_ttl: Duration,
    /// Minimum time between two links of the same kind for the same user (the request is silently ignored).
    pub link_resend_cooldown: Duration,
    /// Maximum number of links of the same kind per user per hour.
    pub link_max_per_hour: usize,
    pub magic_link_policy: MagicLinkPolicy,
    /// A magic link only works in the browser that requested it (cookie). Prevents login CSRF,
    /// but then the link cannot be opened on another device.
    pub magic_link_bind_browser: bool,
    pub session_cookie: String,
    pub pending_cookie: String,
    pub refresh_cookie: String,
    pub magic_link_cookie: String,
    /// Set to `false` for local development over http (and then use names without `__Host-`).
    pub secure_cookies: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_idle_ttl: Duration::hours(2),
            session_absolute_ttl: Duration::hours(12),
            session_touch_interval: Duration::minutes(1),
            reauth_window: Duration::minutes(10),
            mfa_pending_ttl: Duration::minutes(5),
            ceremony_ttl: Duration::minutes(5),
            max_failed_attempts: 5,
            #[cfg(feature = "password")]
            login_limits: Default::default(),
            max_totp_failures: 10,
            totp_failure_window: Duration::minutes(30),
            totp_issuer: "MyApp".into(),
            recovery_code_count: 10,
            refresh_idle_ttl: Duration::days(14),
            refresh_absolute_ttl: Duration::days(90),
            refresh_reuse_grace: Duration::seconds(30),
            invite_link_ttl: Duration::days(7),
            recovery_link_ttl: Duration::hours(1),
            add_device_link_ttl: Duration::minutes(10),
            recovery_replaces_passkeys: true,
            reset_link_ttl: Duration::minutes(30),
            magic_link_ttl: Duration::minutes(10),
            link_resend_cooldown: Duration::seconds(60),
            link_max_per_hour: 5,
            magic_link_policy: MagicLinkPolicy::MfaIfEnrolled,
            magic_link_bind_browser: true,
            session_cookie: "__Host-sid".into(),
            pending_cookie: "__Host-mfa".into(),
            refresh_cookie: "__Host-rt".into(),
            magic_link_cookie: "__Host-ml".into(),
            secure_cookies: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    Totp,
    RecoveryCode,
    Passkey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReauthMethod {
    Password,
    Totp,
    Passkey,
}

/// How strong is a magic link as a login method?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MagicLinkPolicy {
    /// The link is a full login (the mailbox is the only factor). Bypasses the TOTP/passkey MFA of the user:
    /// only choose this if you deliberately consider the mailbox enough.
    LinkOnly,
    /// The link counts as the first factor, just like a password: if the user has TOTP or a passkey,
    /// an MFA step follows. Without MFA the link is a full login. (Default.)
    MfaIfEnrolled,
    /// Magic link only for users with TOTP; always followed by an MFA step (`NotConfigured` without TOTP).
    /// Requires feature `totp`.
    RequireTotp,
}

#[derive(Debug)]
pub enum LoginOutcome {
    Authenticated(SessionToken),
    MfaRequired { pending: SessionToken, methods: Vec<MfaMethod> },
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub user_id: UserId,
    pub level: AuthLevel,
    pub refresh_family: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub authenticated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// Proof that the user has authenticated (again) within `reauth_window`.
/// Only this crate can create it; sensitive methods require it as an argument,
/// so the check cannot be forgotten by accident.
#[derive(Debug, Clone)]
pub struct RecentAuth {
    user_id: UserId,
    authenticated_at: OffsetDateTime,
    token: SessionToken,
}

impl RecentAuth {
    pub fn user_id(&self) -> UserId {
        self.user_id
    }
    pub fn authenticated_at(&self) -> OffsetDateTime {
        self.authenticated_at
    }
    pub fn token(&self) -> &SessionToken {
        &self.token
    }
}

pub(crate) struct Inner {
    pub(crate) store: Arc<dyn AuthStore>,
    pub(crate) keyring: Option<Keyring>,
    pub(crate) cfg: AuthConfig,
    pub(crate) observer: Option<Arc<dyn AuthObserver>>,
    #[cfg(feature = "_links")]
    pub(crate) link_sender: Option<Arc<dyn crate::auth::links::LinkSender>>,
    #[cfg(feature = "password")]
    pub(crate) passwords: crate::auth::password::Passwords,
    #[cfg(feature = "webauthn")]
    pub(crate) passkeys: Option<crate::auth::webauthn::PasskeyManager>,
    #[cfg(feature = "totp")]
    pub(crate) totp_attempts: crate::limit::RateLimiter,
    /// (separate from the other counter, so a stream of made-up names cannot push out the TOTP counters)
    #[cfg(feature = "password")]
    pub(crate) login_attempts: crate::limit::RateLimiter,
}

/// Cheap to clone; use it directly as Axum state or through `FromRef`.
#[derive(Clone)]
pub struct Auth {
    pub(crate) inner: Arc<Inner>,
}

pub struct AuthBuilder {
    store: Arc<dyn AuthStore>,
    keyring: Option<Keyring>,
    cfg: AuthConfig,
    observer: Option<Arc<dyn AuthObserver>>,
    #[cfg(feature = "_links")]
    link_sender: Option<Arc<dyn crate::auth::links::LinkSender>>,
    #[cfg(feature = "password")]
    password_cfg: crate::auth::password::PasswordConfig,
    #[cfg(feature = "webauthn")]
    passkeys: Option<crate::auth::webauthn::PasskeyManager>,
}

impl AuthBuilder {
    pub fn config(mut self, cfg: AuthConfig) -> Self {
        self.cfg = cfg;
        self
    }

    /// Required with feature `totp` (encryption of TOTP secrets).
    pub fn keyring(mut self, keyring: Keyring) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Required with `password-reset`/`magic-link`: how a link reaches the user (usually e-mail).
    /// Enrollment links (`passkey-enrollment`) do not need this: you give those to the user yourself.
    #[cfg(feature = "_links")]
    pub fn link_sender(mut self, sender: impl crate::auth::links::LinkSender) -> Self {
        self.link_sender = Some(Arc::new(sender));
        self
    }

    /// Receive security events (see [`crate::auth::observer`]); with feature `audit`: `AuditObserver`.
    pub fn observer(mut self, observer: impl AuthObserver) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    #[cfg(feature = "password")]
    pub fn password_config(mut self, cfg: crate::auth::password::PasswordConfig) -> Self {
        self.password_cfg = cfg;
        self
    }

    #[cfg(feature = "webauthn")]
    pub fn passkeys(mut self, mgr: crate::auth::webauthn::PasskeyManager) -> Self {
        self.passkeys = Some(mgr);
        self
    }

    #[allow(unreachable_code, unused_variables)]
    pub fn build(self) -> Result<Auth, AuthError> {
        #[cfg(not(any(feature = "password", feature = "webauthn", feature = "magic-link")))]
        return Err(AuthError::Internal(
            "no login method enabled: turn on at least one of the features `password`, `webauthn` or `magic-link`".into(),
        ));
        #[cfg(any(feature = "password-reset", feature = "magic-link"))]
        if self.link_sender.is_none() {
            return Err(AuthError::Internal("features `password-reset`/`magic-link` require a LinkSender (AuthBuilder::link_sender)".into()));
        }
        #[cfg(not(feature = "totp"))]
        if self.cfg.magic_link_policy == MagicLinkPolicy::RequireTotp {
            return Err(AuthError::Internal("MagicLinkPolicy::RequireTotp requires feature `totp`".into()));
        }
        #[cfg(feature = "totp")]
        if self.keyring.is_none() {
            return Err(AuthError::Internal("feature `totp` requires a Keyring (AuthBuilder::keyring)".into()));
        }
        Ok(Auth {
            inner: Arc::new(Inner {
                store: self.store,
                keyring: self.keyring,
                cfg: self.cfg,
                observer: self.observer,
                #[cfg(feature = "_links")]
                link_sender: self.link_sender,
                #[cfg(feature = "password")]
                passwords: crate::auth::password::Passwords::new(self.password_cfg)?,
                #[cfg(feature = "webauthn")]
                passkeys: self.passkeys,
                #[cfg(feature = "totp")]
                totp_attempts: Default::default(),
                #[cfg(feature = "password")]
                login_attempts: Default::default(),
            }),
        })
    }
}

pub(crate) fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn info(rec: &SessionRecord) -> SessionInfo {
    SessionInfo {
        user_id: rec.user_id,
        level: rec.level,
        refresh_family: rec.refresh_family,
        created_at: rec.created_at,
        last_seen_at: rec.last_seen_at,
        authenticated_at: rec.authenticated_at,
        expires_at: rec.expires_at,
    }
}

/// Trim + lowercase. (For full Unicode normalization: add NFKC.)
pub fn normalize_username(s: &str) -> Result<String, AuthError> {
    let n = s.trim().to_lowercase();
    if n.is_empty() || n.chars().count() > 254 || n.chars().any(char::is_control) {
        return Err(AuthError::InvalidUsername);
    }
    Ok(n)
}

impl Auth {
    pub fn builder(store: impl AuthStore) -> AuthBuilder {
        Self::builder_arc(Arc::new(store))
    }

    pub fn builder_arc(store: Arc<dyn AuthStore>) -> AuthBuilder {
        AuthBuilder {
            store,
            keyring: None,
            cfg: AuthConfig::default(),
            observer: None,
            #[cfg(feature = "_links")]
            link_sender: None,
            #[cfg(feature = "password")]
            password_cfg: Default::default(),
            #[cfg(feature = "webauthn")]
            passkeys: None,
        }
    }

    pub fn store(&self) -> &dyn AuthStore {
        &*self.inner.store
    }

    pub fn config(&self) -> &AuthConfig {
        &self.inner.cfg
    }

    #[allow(dead_code)]
    pub(crate) fn keyring(&self) -> Result<&Keyring, AuthError> {
        self.inner.keyring.as_ref().ok_or(AuthError::NotConfigured)
    }

    /// Reports an event to the observer (if there is one). Errors of the observer block nothing.
    pub(crate) async fn emit(&self, action: &'static str, user: Option<UserId>, success: bool, details: serde_json::Value) {
        if let Some(o) = &self.inner.observer {
            o.on_event(AuthEvent { action, user, success, details }).await;
        }
    }

    /// Cleans up expired sessions, ceremonies and refresh tokens. Run this periodically.
    pub async fn purge_expired(&self) -> Result<(), AuthError> {
        self.inner.store.purge_expired(now()).await?;
        Ok(())
    }

    /// After a password change, outstanding reset links must no longer work.
    #[allow(unused_variables, dead_code)]
    pub(crate) async fn drop_reset_links(&self, user: UserId) -> Result<(), AuthError> {
        #[cfg(feature = "_links")]
        self.inner.store.link_delete_for_user(user, LinkPurpose::PasswordReset).await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Account
    // ------------------------------------------------------------------

    pub async fn delete_account(&self, fresh: &RecentAuth) -> Result<(), AuthError> {
        self.inner.store.delete_user(fresh.user_id).await?;
        self.emit(events::ACCOUNT_DELETED, Some(fresh.user_id), true, json!({})).await;
        Ok(())
    }

    /// Blocks an account or releases it again (admin). Blocking revokes all sessions and refresh tokens at once, so a
    /// current session of a blocked account does not live on.
    pub async fn set_disabled(&self, user: UserId, disabled: bool) -> Result<(), AuthError> {
        self.inner.store.set_disabled(user, disabled).await?;
        if disabled {
            self.revoke_all_sessions(user).await?;
        }
        self.emit(if disabled { events::ACCOUNT_DISABLED } else { events::ACCOUNT_ENABLED }, Some(user), true, json!({})).await;
        Ok(())
    }

    /// "Sign out everywhere": all sessions and refresh tokens of the user.
    pub async fn revoke_all_sessions(&self, user: UserId) -> Result<(), AuthError> {
        self.inner.store.sessions_delete_for_user(user, None).await?;
        #[cfg(feature = "refresh")]
        self.inner.store.refresh_revoke_for_user(user).await?;
        self.emit(events::SESSIONS_REVOKED, Some(user), true, json!({})).await;
        Ok(())
    }

    // ------------------------------------------------------------------
    // MFA and re-auth methods
    // ------------------------------------------------------------------

    #[allow(unused_variables, unused_mut)]
    pub async fn mfa_methods(&self, user: UserId) -> Result<Vec<MfaMethod>, AuthError> {
        let mut m = Vec::new();
        #[cfg(feature = "totp")]
        if self.totp_active(user).await? {
            m.push(MfaMethod::Totp);
            if self.inner.store.recovery_codes_remaining(user).await? > 0 {
                m.push(MfaMethod::RecoveryCode);
            }
        }
        if self.has_passkeys(user).await? {
            m.push(MfaMethod::Passkey);
        }
        Ok(m)
    }

    /// Which methods this user can use to authenticate again.
    #[allow(unused_mut)]
    pub async fn reauth_methods(&self, user: UserId) -> Result<Vec<ReauthMethod>, AuthError> {
        let mut m = Vec::new();
        #[cfg(feature = "password")]
        if self.inner.store.user_by_id(user).await?.is_some_and(|u| u.password_hash.is_some()) {
            m.push(ReauthMethod::Password);
        }
        #[cfg(feature = "totp")]
        if self.totp_active(user).await? {
            m.push(ReauthMethod::Totp);
        }
        if self.has_passkeys(user).await? {
            m.push(ReauthMethod::Passkey);
        }
        Ok(m)
    }

    #[allow(unused_variables)]
    pub(crate) async fn has_passkeys(&self, user: UserId) -> Result<bool, AuthError> {
        #[cfg(feature = "webauthn")]
        if self.inner.passkeys.is_some() {
            return Ok(!self.inner.store.passkeys_for_user(user).await?.is_empty());
        }
        Ok(false)
    }

    /// `Err(ReauthRequired)` if the last login or re-auth is longer ago than `reauth_window`.
    pub async fn require_recent(&self, token: &SessionToken) -> Result<RecentAuth, AuthError> {
        let info = self.session(token).await?.ok_or(AuthError::Unauthenticated)?;
        self.recent_from(token.clone(), &info)
    }

    pub(crate) fn recent_from(&self, token: SessionToken, info: &SessionInfo) -> Result<RecentAuth, AuthError> {
        if info.level != AuthLevel::Full {
            return Err(AuthError::Unauthenticated);
        }
        if info.authenticated_at + self.inner.cfg.reauth_window <= now() {
            return Err(AuthError::ReauthRequired);
        }
        Ok(RecentAuth { user_id: info.user_id, authenticated_at: info.authenticated_at, token })
    }

    #[allow(dead_code)]
    pub(crate) async fn mark_authenticated(&self, rec: &SessionRecord) -> Result<(), AuthError> {
        self.inner.store.session_mark_authenticated(&rec.token_hash, now()).await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Sessions
    // ------------------------------------------------------------------

    /// Validates the session and extends its (sliding) expiry.
    pub async fn session(&self, token: &SessionToken) -> Result<Option<SessionInfo>, AuthError> {
        let hash = token.hash();
        let Some(mut rec) = self.inner.store.session_get(&hash).await? else { return Ok(None) };
        let now = now();
        if rec.expires_at <= now {
            self.inner.store.session_delete(&hash).await?;
            return Ok(None);
        }
        if rec.level == AuthLevel::Full && now - rec.last_seen_at >= self.inner.cfg.session_touch_interval {
            let expires_at = self.full_expiry(rec.created_at, now);
            self.inner.store.session_touch(&hash, now, expires_at).await?;
            rec.last_seen_at = now;
            rec.expires_at = expires_at;
        }
        Ok(Some(info(&rec)))
    }

    /// Removes the session; if it came from a refresh token, that whole family too.
    pub async fn logout(&self, token: &SessionToken) -> Result<(), AuthError> {
        let hash = token.hash();
        let rec = self.inner.store.session_get(&hash).await?;
        #[cfg(feature = "refresh")]
        if let Some(family) = rec.as_ref().and_then(|r| r.refresh_family) {
            self.inner.store.refresh_revoke_family(family).await?;
        }
        self.inner.store.session_delete(&hash).await?;
        if let Some(r) = rec {
            self.emit(events::LOGOUT, Some(r.user_id), true, json!({})).await;
        }
        Ok(())
    }

    fn full_expiry(&self, created_at: OffsetDateTime, now: OffsetDateTime) -> OffsetDateTime {
        (now + self.inner.cfg.session_idle_ttl).min(created_at + self.inner.cfg.session_absolute_ttl)
    }

    pub(crate) async fn create_session(&self, user: UserId, level: AuthLevel) -> Result<SessionToken, AuthError> {
        self.create_session_ext(user, level, None, now()).await
    }

    pub(crate) async fn create_session_ext(
        &self,
        user: UserId,
        level: AuthLevel,
        refresh_family: Option<Uuid>,
        authenticated_at: OffsetDateTime,
    ) -> Result<SessionToken, AuthError> {
        let token = SessionToken::generate();
        let now = now();
        let expires_at = match level {
            AuthLevel::Full => self.full_expiry(now, now),
            AuthLevel::PendingMfa => now + self.inner.cfg.mfa_pending_ttl,
        };
        self.inner
            .store
            .session_insert(&SessionRecord {
                token_hash: token.hash(),
                user_id: user,
                level,
                refresh_family,
                created_at: now,
                last_seen_at: now,
                authenticated_at,
                expires_at,
                failed_attempts: 0,
            })
            .await?;
        Ok(token)
    }

    /// Loads a session of the requested level that has not expired, with an attempt limit.
    #[allow(dead_code)]
    pub(crate) async fn load_session(&self, token: &SessionToken, level: AuthLevel) -> Result<SessionRecord, AuthError> {
        let hash = token.hash();
        let missing = match level {
            AuthLevel::PendingMfa => AuthError::InvalidChallenge,
            AuthLevel::Full => AuthError::Unauthenticated,
        };
        let rec = self
            .inner
            .store
            .session_get(&hash)
            .await?
            .filter(|r| r.level == level && r.expires_at > now())
            .ok_or(missing)?;
        if rec.failed_attempts >= self.inner.cfg.max_failed_attempts {
            self.inner.store.session_delete(&hash).await?;
            return Err(AuthError::TooManyAttempts);
        }
        Ok(rec)
    }

    /// Counts a failed attempt; at the maximum the session is revoked
    /// (for a full session that means: signed out).
    #[allow(dead_code)]
    pub(crate) async fn attempt_failed(&self, rec: &SessionRecord) -> AuthError {
        match self.inner.store.session_register_failure(&rec.token_hash).await {
            Ok(n) if n < self.inner.cfg.max_failed_attempts => AuthError::InvalidCredentials,
            Ok(_) => {
                let _ = self.inner.store.session_delete(&rec.token_hash).await;
                self.emit(events::LOCKOUT, Some(rec.user_id), false, json!({ "level": rec.level.as_str() })).await;
                AuthError::TooManyAttempts
            }
            Err(e) => e.into(),
        }
    }

    /// Pending -> full session with a NEW token (no session fixation).
    #[allow(dead_code)]
    pub(crate) async fn promote(&self, rec: &SessionRecord) -> Result<SessionToken, AuthError> {
        if !self.inner.store.session_delete(&rec.token_hash).await? {
            return Err(AuthError::InvalidChallenge); // already used (race)
        }
        self.create_session(rec.user_id, AuthLevel::Full).await
    }

    // ------------------------------------------------------------------
    // Ceremonies (shared helper for multi-step flows)
    // ------------------------------------------------------------------

    #[allow(dead_code)]
    pub(crate) async fn put_ceremony<T: Serialize>(&self, user: Option<UserId>, kind: &str, state: &T) -> Result<Uuid, AuthError> {
        let c = Ceremony {
            id: Uuid::new_v4(),
            user_id: user,
            kind: kind.to_owned(),
            state: serde_json::to_vec(state)?,
            expires_at: now() + self.inner.cfg.ceremony_ttl,
        };
        self.inner.store.ceremony_insert(&c).await?;
        Ok(c.id)
    }

    /// Single use: the ceremony is always gone after this call, also on an error.
    #[allow(dead_code)]
    pub(crate) async fn take_ceremony<T: DeserializeOwned>(
        &self,
        id: Uuid,
        kind: &str,
        expected_user: Option<UserId>,
    ) -> Result<(Option<UserId>, T), AuthError> {
        let c = self.inner.store.ceremony_take(id).await?.ok_or(AuthError::InvalidChallenge)?;
        if c.kind != kind || c.expires_at <= now() || expected_user.is_some_and(|u| c.user_id != Some(u)) {
            return Err(AuthError::InvalidChallenge);
        }
        Ok((c.user_id, serde_json::from_slice(&c.state)?))
    }
}
