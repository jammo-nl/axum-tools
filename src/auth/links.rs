//! Single-use e-mail links: forgotten password (`password-reset`) and magic link (`magic-link`).
//!
//! Both share the same building block:
//! - 256-bit token, only its SHA-256 hash is in the store; single-use, short-lived, bound to one purpose.
//! - Requesting one never reveals whether an account exists (always `Ok`, delivery in the background).
//! - Throttling per user: a cooldown and a maximum per hour; requests above that are silently ignored.
//! - Delivery through your [`LinkSender`] (e-mail, SMS, ...). The crate knows no mail server.
//!
//! NOTE: make the link in the e-mail point to a *page* of your frontend that sends the token to the API with a
//! POST. A GET that consumes the token will certainly be eaten by virus scanners and link previews of mail
//! providers.
#![allow(unused_imports, dead_code)]

use std::error::Error;

use async_trait::async_trait;
use serde_json::json;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::auth::{
    crypto::sha256_hex,
    observer::events,
    service::{normalize_username, now},
    session::{random_secret, LinkToken},
    store::{CoreStore, LinkPurpose, LinkRecord, LinkStore, UserId},
    Auth, AuthError,
};
#[cfg(feature = "magic-link")]
use crate::auth::{
    service::{LoginOutcome, MagicLinkPolicy, MfaMethod},
    session::AuthLevel,
};

/// What the [`LinkSender`] needs to compose a message.
#[derive(Debug, Clone)]
pub struct LinkMessage {
    pub user_id: UserId,
    /// The (normalized) username; with e-mail as username this is the address.
    pub username: String,
    pub purpose: LinkPurpose,
    /// Put this in the URL, for example `https://app.example/reset?token=<token.as_str()>`.
    pub token: LinkToken,
    pub expires_at: OffsetDateTime,
}

/// Delivers a link to the user. Called in a background task, so the response time does not reveal whether
/// the account exists. Errors therefore cannot go back to the requester: log them yourself.
#[async_trait]
pub trait LinkSender: Send + Sync + 'static {
    async fn send(&self, msg: LinkMessage) -> Result<(), Box<dyn Error + Send + Sync>>;
}

impl Auth {
    /// Creates a link (if applicable) and delivers it. Returns the browser binding secret if `bind` is on,
    /// also for unknown users, so the response does not differ.
    async fn issue_link(
        &self,
        username: &str,
        purpose: LinkPurpose,
        ttl: Duration,
        bind: bool,
    ) -> Result<Option<String>, AuthError> {
        let binding = bind.then(random_secret);
        let action = match purpose {
            LinkPurpose::PasswordReset => events::PASSWORD_RESET_REQUESTED,
            _ => events::MAGIC_LINK_REQUESTED,
        };

        // Every path records exactly one event, so the response time does not reveal whether the account exists.
        let Ok(username) = normalize_username(username) else {
            self.emit(action, None, false, json!({ "reason": "invalid_username" })).await;
            return Ok(binding);
        };
        let Some(user) = self.inner.store.user_by_username(&username).await?.filter(|u| !u.disabled) else {
            self.emit(action, None, false, json!({ "reason": "unknown_user", "username": username })).await;
            return Ok(binding);
        };

        let cfg = &self.inner.cfg;
        let now = now();
        let too_soon = self.inner.store.link_recent_count(user.id, purpose, now - cfg.link_resend_cooldown).await? > 0;
        let too_many =
            self.inner.store.link_recent_count(user.id, purpose, now - Duration::hours(1)).await? >= cfg.link_max_per_hour;
        if too_soon || too_many {
            self.emit(action, Some(user.id), false, json!({ "reason": "throttled" })).await;
            return Ok(binding);
        }

        let token = LinkToken::generate();
        let expires_at = now + ttl;
        self.inner
            .store
            .link_insert(&LinkRecord {
                token_hash: token.hash(),
                user_id: user.id,
                purpose,
                binding_hash: binding.as_deref().map(|b| sha256_hex(b.as_bytes())),
                created_at: now,
                expires_at,
            })
            .await?;

        if let Some(sender) = self.inner.link_sender.clone() {
            let msg = LinkMessage { user_id: user.id, username: user.username, purpose, token, expires_at };
            tokio::spawn(async move {
                let _ = sender.send(msg).await;
            });
        }
        self.emit(action, Some(user.id), true, json!({})).await;
        Ok(binding)
    }

    /// Checks a link without consuming it (purpose, expiry, browser binding).
    async fn peek_link(&self, token: &LinkToken, purpose: LinkPurpose, binding: Option<&str>) -> Result<LinkRecord, AuthError> {
        let hash = token.hash();
        let rec = self.inner.store.link_get(&hash).await?.ok_or(AuthError::InvalidChallenge)?;
        if rec.purpose != purpose {
            return Err(AuthError::InvalidChallenge);
        }
        if rec.expires_at <= now() {
            self.inner.store.link_consume(&hash).await?;
            return Err(AuthError::InvalidChallenge);
        }
        match (&rec.binding_hash, binding) {
            (None, _) => {}
            (Some(expected), Some(b)) if bool::from(sha256_hex(b.as_bytes()).as_bytes().ct_eq(expected.as_bytes())) => {}
            _ => return Err(AuthError::InvalidChallenge),
        }
        Ok(rec)
    }

    /// Checks and consumes a link (atomically).
    async fn take_link(&self, token: &LinkToken, purpose: LinkPurpose, binding: Option<&str>) -> Result<LinkRecord, AuthError> {
        self.peek_link(token, purpose, binding).await?;
        self.inner.store.link_consume(&token.hash()).await?.ok_or(AuthError::InvalidChallenge)
    }
}

// ----------------------------------------------------------------------
// Forgotten password
// ----------------------------------------------------------------------

#[cfg(feature = "password-reset")]
impl Auth {
    /// "Forgotten password": sends a reset link if the account exists. Always returns `Ok`
    /// (always answer the user with "if we know this address, we have sent an e-mail").
    pub async fn request_password_reset(&self, username: &str) -> Result<(), AuthError> {
        self.issue_link(username, LinkPurpose::PasswordReset, self.inner.cfg.reset_link_ttl, false).await?;
        Ok(())
    }

    /// For the UI: is this reset link still valid? Does not consume it.
    pub async fn check_reset_token(&self, token: &LinkToken) -> Result<(), AuthError> {
        self.peek_link(token, LinkPurpose::PasswordReset, None).await?;
        Ok(())
    }

    /// Sets a new password with a reset link. Revokes all sessions and refresh tokens of the user.
    ///
    /// Deliberately does NOT sign in: the user signs in afterwards as usual (so also with TOTP if it is set up).
    /// That way a compromised mailbox gives no access past MFA. A bad password does not consume the link.
    pub async fn reset_password(&self, token: &LinkToken, new: Zeroizing<String>) -> Result<(), AuthError> {
        match self.reset_password_inner(token, new).await {
            Ok(user) => {
                self.emit(events::PASSWORD_RESET, Some(user), true, json!({})).await;
                Ok(())
            }
            Err(e) => {
                self.emit(events::PASSWORD_RESET, None, false, json!({ "reason": e.code() })).await;
                Err(e)
            }
        }
    }

    async fn reset_password_inner(&self, token: &LinkToken, new: Zeroizing<String>) -> Result<UserId, AuthError> {
        self.inner.passwords.check_policy(&new)?;
        let hash = self.inner.passwords.hash(new).await?;

        let rec = self.take_link(token, LinkPurpose::PasswordReset, None).await?;
        let user = self
            .inner
            .store
            .user_by_id(rec.user_id)
            .await?
            .filter(|u| !u.disabled)
            .ok_or(AuthError::InvalidChallenge)?;

        self.inner.store.set_password_hash(user.id, Some(&hash)).await?;
        self.drop_reset_links(user.id).await?;
        self.revoke_all_sessions(user.id).await?;
        Ok(user.id)
    }
}

// ----------------------------------------------------------------------
// Magic link
// ----------------------------------------------------------------------

#[cfg(feature = "magic-link")]
impl Auth {
    /// Requests a magic link. Always returns `Ok`. With `magic_link_bind_browser` you get a secret back that
    /// you must set as a cookie (`magic_binding_cookie`); without that cookie the link does not work.
    pub async fn request_magic_link(&self, username: &str) -> Result<Option<String>, AuthError> {
        let cfg = &self.inner.cfg;
        self.issue_link(username, LinkPurpose::MagicLogin, cfg.magic_link_ttl, cfg.magic_link_bind_browser).await
    }

    /// Redeems a magic link. The result is the same as for `login_password`: a full session, or
    /// `MfaRequired` (finish with `complete_mfa_totp` / passkey), depending on `magic_link_policy`.
    pub async fn login_magic_link(&self, token: &LinkToken, binding: Option<&str>) -> Result<LoginOutcome, AuthError> {
        match self.login_magic_link_inner(token, binding).await {
            Ok((user, outcome)) => {
                let mfa = matches!(outcome, LoginOutcome::MfaRequired { .. });
                self.emit(events::LOGIN, Some(user), true, json!({ "method": "magic_link", "mfa_required": mfa })).await;
                Ok(outcome)
            }
            Err(e) => {
                self.emit(events::LOGIN, None, false, json!({ "method": "magic_link", "reason": e.code() })).await;
                Err(e)
            }
        }
    }

    async fn login_magic_link_inner(
        &self,
        token: &LinkToken,
        binding: Option<&str>,
    ) -> Result<(UserId, LoginOutcome), AuthError> {
        let rec = self.take_link(token, LinkPurpose::MagicLogin, binding).await?;
        let user = self
            .inner
            .store
            .user_by_id(rec.user_id)
            .await?
            .filter(|u| !u.disabled)
            .ok_or(AuthError::InvalidChallenge)?;

        let methods = self.mfa_methods(user.id).await?;
        let needs_mfa = match self.inner.cfg.magic_link_policy {
            MagicLinkPolicy::LinkOnly => false,
            MagicLinkPolicy::MfaIfEnrolled => !methods.is_empty(),
            MagicLinkPolicy::RequireTotp => {
                if !methods.contains(&MfaMethod::Totp) {
                    return Err(AuthError::NotConfigured);
                }
                true
            }
        };

        if needs_mfa {
            let pending = self.create_session(user.id, AuthLevel::PendingMfa).await?;
            Ok((user.id, LoginOutcome::MfaRequired { pending, methods }))
        } else {
            Ok((user.id, LoginOutcome::Authenticated(self.create_session(user.id, AuthLevel::Full).await?)))
        }
    }
}
