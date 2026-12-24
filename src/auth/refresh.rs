//! "Remember me": rotating refresh tokens (feature `refresh`).
//!
//! - A refresh token is created after a full login (including MFA) through
//!   [`Auth::issue_refresh_token`] and can be used once.
//! - Using it gives a new refresh token (same family) and a new session.
//! - If a token that was already used is presented again (after `refresh_reuse_grace`),
//!   it was probably stolen: the whole family and the sessions that came from it
//!   are revoked.
//! - A session from a refresh token does NOT count as recent authentication:
//!   sensitive actions still require re-auth.
//! - No MFA prompt on refresh: the MFA was done at the original login.

use serde_json::json;
use uuid::Uuid;

use crate::auth::{
    observer::events,
    service::now,
    session::{AuthLevel, RefreshToken, SessionToken},
    store::{RefreshConsume, RefreshRecord},
    Auth, AuthError,
};

pub struct RefreshedSession {
    pub session: SessionToken,
    pub refresh: RefreshToken,
}

impl Auth {
    /// Creates a refresh token for a session that just (recently) signed in.
    pub async fn issue_refresh_token(&self, session: &SessionToken) -> Result<RefreshToken, AuthError> {
        let fresh = self.require_recent(session).await?;
        let now = now();
        let cfg = &self.inner.cfg;
        let family_expires_at = now + cfg.refresh_absolute_ttl;
        let token = RefreshToken::generate();
        self.inner
            .store
            .refresh_insert(&RefreshRecord {
                token_hash: token.hash(),
                family_id: Uuid::new_v4(),
                user_id: fresh.user_id(),
                authenticated_at: fresh.authenticated_at(),
                created_at: now,
                expires_at: (now + cfg.refresh_idle_ttl).min(family_expires_at),
                family_expires_at,
                used_at: None,
            })
            .await?;
        Ok(token)
    }

    /// Exchanges a refresh token for a new session and a new (rotated) refresh token.
    ///
    /// Errors: `Unauthenticated` (unknown/expired/revoked),
    /// `RefreshConflict` (a parallel request was first; do not throw the cookie away).
    pub async fn refresh(&self, token: &RefreshToken) -> Result<RefreshedSession, AuthError> {
        let now = now();
        let cfg = &self.inner.cfg;

        let old = match self.inner.store.refresh_consume(&token.hash(), now).await? {
            RefreshConsume::NotFound => return Err(AuthError::Unauthenticated),
            RefreshConsume::AlreadyUsed(rec) => {
                let parallel = rec.used_at.is_some_and(|u| now - u < cfg.refresh_reuse_grace);
                if parallel {
                    return Err(AuthError::RefreshConflict);
                }
                // Reuse after the grace period: treat as stolen.
                self.inner.store.refresh_revoke_family(rec.family_id).await?;
                self.emit(
                    events::REFRESH_REUSE_DETECTED,
                    Some(rec.user_id),
                    false,
                    json!({ "family": rec.family_id }),
                )
                .await;
                return Err(AuthError::Unauthenticated);
            }
            RefreshConsume::Fresh(rec) => rec,
        };

        if old.expires_at <= now || old.family_expires_at <= now {
            return Err(AuthError::Unauthenticated);
        }
        let active = self.inner.store.user_by_id(old.user_id).await?.is_some_and(|u| !u.disabled);
        if !active {
            self.inner.store.refresh_revoke_family(old.family_id).await?;
            return Err(AuthError::Unauthenticated);
        }

        let next = RefreshToken::generate();
        self.inner
            .store
            .refresh_insert(&RefreshRecord {
                token_hash: next.hash(),
                family_id: old.family_id,
                user_id: old.user_id,
                authenticated_at: old.authenticated_at,
                created_at: now,
                expires_at: (now + cfg.refresh_idle_ttl).min(old.family_expires_at),
                family_expires_at: old.family_expires_at,
                used_at: None,
            })
            .await?;

        let session = self
            .create_session_ext(old.user_id, AuthLevel::Full, Some(old.family_id), old.authenticated_at)
            .await?;
        self.emit(events::REFRESH_ROTATED, Some(old.user_id), true, json!({ "family": old.family_id })).await;
        Ok(RefreshedSession { session, refresh: next })
    }

    /// Revokes the family of this refresh token (at logout, for example).
    pub async fn revoke_refresh_token(&self, token: &RefreshToken) -> Result<(), AuthError> {
        if let Some(rec) = self.inner.store.refresh_get(&token.hash()).await? {
            self.inner.store.refresh_revoke_family(rec.family_id).await?;
        }
        Ok(())
    }
}
