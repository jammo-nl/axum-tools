//! Password login (feature `password`). Argon2id runs in `spawn_blocking`
//! so it does not block the async runtime.

use std::sync::Arc;

use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Algorithm, Argon2, Params, Version,
};
use crate::limit::{Limit, Verdict};
use zeroize::Zeroizing;

use serde_json::json;

use crate::auth::{
    error::StoreError,
    observer::events,
    service::{normalize_username, now, LoginOutcome, RecentAuth},
    session::{AuthLevel, SessionToken},
    store::{User, UserId},
    Auth, AuthError,
};

#[derive(Clone, Debug)]
pub struct PasswordPolicy {
    pub min_chars: usize,
    /// Upper limit against DoS with huge passwords.
    pub max_chars: usize,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { min_chars: 12, max_chars: 256 }
    }
}

/// Limits on signing in with a password, counted per process. Each can be turned off with [`Limit::NONE`].
#[derive(Clone, Copy, Debug)]
pub struct LoginLimits {
    /// All attempts of one visitor (trying many names).
    pub per_client: Limit,
    /// One name from one visitor. Starts over after a successful login.
    pub per_client_and_name: Limit,
    /// One name, from anywhere (guessing from many addresses). Generous: whoever fills this locks the owner out for a while.
    pub per_name: Limit,
}

impl Default for LoginLimits {
    fn default() -> Self {
        Self { per_client: Limit::per_minutes(60, 15), per_client_and_name: Limit::per_minutes(8, 15), per_name: Limit::per_minutes(40, 15) }
    }
}

#[derive(Clone)]
pub struct PasswordConfig {
    /// Memory in KiB. Default 19 MiB, t=2, p=1 (OWASP recommendation for argon2id).
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    /// Optional pepper (server-side secret, not in the DB). Note: changing
    /// the pepper makes existing hashes unusable.
    pub pepper: Option<Zeroizing<Vec<u8>>>,
    pub policy: PasswordPolicy,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self { memory_kib: 19 * 1024, iterations: 2, parallelism: 1, pepper: None, policy: PasswordPolicy::default() }
    }
}

#[derive(Clone)]
pub(crate) struct Passwords {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: PasswordConfig,
    params: Params,
    /// Hash to verify against if the user does not exist (equal timing).
    dummy_hash: String,
}

impl Inner {
    fn argon2(&self) -> Result<Argon2<'_>, AuthError> {
        match &self.cfg.pepper {
            Some(p) => Argon2::new_with_secret(p.as_slice(), Algorithm::Argon2id, Version::V0x13, self.params.clone())
                .map_err(|e| AuthError::Internal(format!("argon2: {e}"))),
            None => Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())),
        }
    }

    fn hash(&self, pw: &[u8]) -> Result<String, AuthError> {
        let mut salt = [0u8; 16];
        crate::random::fill(&mut salt);
        Ok(self
            .argon2()?
            .hash_password_with_salt(pw, &salt)
            .map_err(|e| AuthError::Internal(format!("argon2: {e}")))?
            .to_string())
    }

    fn verify(&self, pw: &[u8], stored: &str) -> Result<bool, AuthError> {
        let parsed = PasswordHash::new(stored).map_err(|e| AuthError::Internal(format!("hash parse: {e}")))?;
        match self.argon2()?.verify_password(pw, &parsed) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
            Err(e) => Err(AuthError::Internal(format!("argon2: {e}"))),
        }
    }

    fn needs_rehash(&self, stored: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(stored) else { return true };
        if parsed.algorithm != Algorithm::Argon2id.ident() {
            return true;
        }
        match Params::try_from(&parsed) {
            Ok(p) => {
                p.m_cost() != self.params.m_cost()
                    || p.t_cost() != self.params.t_cost()
                    || p.p_cost() != self.params.p_cost()
            }
            Err(_) => true,
        }
    }
}

impl Passwords {
    pub(crate) fn new(cfg: PasswordConfig) -> Result<Self, AuthError> {
        let params = Params::new(cfg.memory_kib, cfg.iterations, cfg.parallelism, None)
            .map_err(|e| AuthError::Internal(format!("argon2 params: {e}")))?;
        let mut inner = Inner { cfg, params, dummy_hash: String::new() };
        inner.dummy_hash = inner.hash(b"timing-equalizer-not-a-real-password")?;
        Ok(Self { inner: Arc::new(inner) })
    }

    pub(crate) fn check_policy(&self, pw: &str) -> Result<(), AuthError> {
        let n = pw.chars().count();
        let p = &self.inner.cfg.policy;
        if n < p.min_chars {
            return Err(AuthError::WeakPassword("too short"));
        }
        if n > p.max_chars {
            return Err(AuthError::WeakPassword("too long"));
        }
        Ok(())
    }

    pub(crate) async fn hash(&self, pw: Zeroizing<String>) -> Result<String, AuthError> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || inner.hash(pw.as_bytes()))
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?
    }

    /// With `stored == None` (unknown user / no password) the check runs against a
    /// dummy hash, so the response time does not give users away.
    pub(crate) async fn verify(&self, pw: Zeroizing<String>, stored: Option<String>) -> Result<bool, AuthError> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || match stored {
            Some(h) => inner.verify(pw.as_bytes(), &h),
            None => {
                let _ = inner.verify(pw.as_bytes(), &inner.dummy_hash);
                Ok(false)
            }
        })
        .await
        .map_err(|e| AuthError::Internal(e.to_string()))?
    }

    pub(crate) fn needs_rehash(&self, stored: &str) -> bool {
        self.inner.needs_rehash(stored)
    }
}

/// `anna@example.com` -> `a***@example.com`; without an `@` only the first letter is left.
fn mask(username: &str) -> String {
    let first: String = username.chars().take(1).collect();
    match username.rsplit_once('@') {
        Some((_, domain)) => format!("{first}***@{domain}"),
        None => format!("{first}***"),
    }
}

impl Auth {
    pub async fn register(&self, username: &str, password: Zeroizing<String>) -> Result<UserId, AuthError> {
        let username = normalize_username(username)?;
        self.inner.passwords.check_policy(&password)?;
        let hash = self.inner.passwords.hash(password).await?;
        let user = User { id: uuid::Uuid::new_v4(), username, password_hash: Some(hash), disabled: false, created_at: now() };
        match self.inner.store.create_user(&user).await {
            Ok(()) => {
                self.emit(events::USER_REGISTERED, Some(user.id), true, json!({ "method": "password" })).await;
                Ok(user.id)
            }
            Err(StoreError::Conflict(_)) => Err(AuthError::UsernameTaken),
            Err(e) => Err(e.into()),
        }
    }

    /// [`Self::login_password_from`] without knowing who is trying: only the limit per name applies.
    pub async fn login_password(&self, username: &str, password: Zeroizing<String>) -> Result<LoginOutcome, AuthError> {
        self.login_password_from("", username, password).await
    }

    /// Signs in with a name and password. `client` is who is trying, usually the IP address (for IPv6 the /64 network counts);
    /// empty = unknown. Above any of the [`LoginLimits`] it returns [`AuthError::TooManyAttempts`], even with the right password.
    pub async fn login_password_from(&self, client: &str, username: &str, password: Zeroizing<String>) -> Result<LoginOutcome, AuthError> {
        let Ok(username) = normalize_username(username) else {
            self.emit(events::LOGIN, None, false, json!({ "method": "password", "reason": "invalid_username" })).await;
            return Err(AuthError::InvalidCredentials);
        };
        let client = crate::limit::client_key(client);
        let both = format!("both:{client} {username}");
        self.allow_login(&client, &both, &username).await?;
        let user = self.inner.store.user_by_username(&username).await?;
        let found = user.as_ref().map(|u| u.id);
        let stored = user.as_ref().filter(|u| !u.disabled).and_then(|u| u.password_hash.clone());

        // Always verify (against a dummy if needed) -> no timing difference.
        let ok = self.inner.passwords.verify(password.clone(), stored.clone()).await?;
        let user = match (ok, user) {
            (true, Some(u)) => u,
            _ => {
                // A known account is already in `user`; of an unknown name the full text is not kept.
                let details = match found {
                    Some(_) => json!({ "method": "password" }),
                    None => json!({ "method": "password", "username": mask(&username) }),
                };
                self.emit(events::LOGIN, found, false, details).await;
                return Err(AuthError::InvalidCredentials);
            }
        };
        self.inner.login_attempts.reset(&both);
        self.maybe_rehash(user.id, stored.as_deref(), password).await?;

        let methods = self.mfa_methods(user.id).await?;
        let mfa_required = !methods.is_empty();
        self.emit(events::LOGIN, Some(user.id), true, json!({ "method": "password", "mfa_required": mfa_required })).await;
        if mfa_required {
            let pending = self.create_session(user.id, AuthLevel::PendingMfa).await?;
            Ok(LoginOutcome::MfaRequired { pending, methods })
        } else {
            Ok(LoginOutcome::Authenticated(self.create_session(user.id, AuthLevel::Full).await?))
        }
    }

    /// Per visitor first: whoever is refused there does not use up the count of an account.
    async fn allow_login(&self, client: &str, both: &str, username: &str) -> Result<(), AuthError> {
        let (limits, name) = (self.inner.cfg.login_limits, format!("name:{username}"));
        let known = if client.is_empty() { Limit::NONE } else { limits.per_client };
        let known_both = if client.is_empty() { Limit::NONE } else { limits.per_client_and_name };
        match self.inner.login_attempts.check_all([(format!("client:{client}").as_str(), known), (both, known_both), (name.as_str(), limits.per_name)]) {
            Verdict::Allowed => return Ok(()),
            // one report per window: an attack must not flood the log
            Verdict::JustBlocked => {
                let user = self.inner.store.user_by_username(username).await?.map(|u| u.id);
                let details = match user {
                    Some(_) => json!({ "method": "password" }),
                    None => json!({ "method": "password", "username": mask(username) }),
                };
                self.emit(events::LOCKOUT, user, false, details).await;
            }
            Verdict::Blocked => {}
        }
        Err(AuthError::TooManyAttempts)
    }

    async fn maybe_rehash(&self, user: UserId, stored: Option<&str>, password: Zeroizing<String>) -> Result<(), AuthError> {
        if let Some(h) = stored {
            if self.inner.passwords.needs_rehash(h) {
                let new_hash = self.inner.passwords.hash(password).await?;
                self.inner.store.set_password_hash(user, Some(&new_hash)).await?;
            }
        }
        Ok(())
    }

    /// Changes your own password or (passkey-only account) sets a first one.
    /// Revokes all other sessions and all refresh tokens of the user.
    pub async fn change_password(&self, fresh: &RecentAuth, new: Zeroizing<String>) -> Result<(), AuthError> {
        self.inner.passwords.check_policy(&new)?;
        let hash = self.inner.passwords.hash(new).await?;
        let user = fresh.user_id();
        self.inner.store.set_password_hash(user, Some(&hash)).await?;
        self.inner.store.sessions_delete_for_user(user, Some(&fresh.token().hash())).await?;
        #[cfg(feature = "refresh")]
        self.inner.store.refresh_revoke_for_user(user).await?;
        self.drop_reset_links(user).await?;
        self.emit(events::PASSWORD_CHANGED, Some(user), true, json!({})).await;
        Ok(())
    }

    /// Sets a password without re-auth (reset by mail, admin). Revokes everything.
    pub async fn set_password(&self, user: UserId, new: Zeroizing<String>) -> Result<(), AuthError> {
        self.inner.passwords.check_policy(&new)?;
        let hash = self.inner.passwords.hash(new).await?;
        self.inner.store.set_password_hash(user, Some(&hash)).await?;
        self.drop_reset_links(user).await?;
        self.revoke_all_sessions(user).await?;
        self.emit(events::PASSWORD_SET, Some(user), true, json!({})).await;
        Ok(())
    }

    /// Re-auth (sudo mode) with the password within an existing session.
    pub async fn reauth_password(&self, token: &SessionToken, password: Zeroizing<String>) -> Result<(), AuthError> {
        let rec = self.load_session(token, AuthLevel::Full).await?;
        let user = self.inner.store.user_by_id(rec.user_id).await?.ok_or(AuthError::Unauthenticated)?;
        let stored = user.password_hash.clone();
        if self.inner.passwords.verify(password.clone(), stored.clone()).await? {
            self.maybe_rehash(user.id, stored.as_deref(), password).await?;
            self.mark_authenticated(&rec).await?;
            self.emit(events::REAUTH, Some(rec.user_id), true, json!({ "method": "password" })).await;
            Ok(())
        } else {
            let e = self.attempt_failed(&rec).await;
            self.emit(events::REAUTH, Some(rec.user_id), false, json!({ "method": "password" })).await;
            Err(e)
        }
    }
}
