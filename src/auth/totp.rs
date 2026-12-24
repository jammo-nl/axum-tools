//! TOTP (RFC 6238) as a second factor, with recovery codes (feature `totp`).

use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

use serde::Serialize;
use serde_json::json;

use crate::auth::{
    crypto::sha256_hex,
    observer::events,
    service::{now, RecentAuth},
    session::{AuthLevel, SessionToken},
    store::{TotpRecord, UserId},
    Auth, AuthError,
};

pub const STEP_SECONDS: u64 = 30;
pub const DIGITS: u8 = 6;
const SECRET_LEN: usize = 20; // 160 bits, as RFC 4226 recommends

/// Crockford base32: no i, l, o, u -> fewer typos.
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const RECOVERY_LEN: usize = 16; // 80 bits

pub(crate) fn generate_secret() -> Zeroizing<Vec<u8>> {
    let mut s = Zeroizing::new(vec![0u8; SECRET_LEN]);
    crate::random::fill(&mut s[..]);
    s
}

/// SHA1/6 digits/30s: what every authenticator app supports.
pub(crate) fn build(secret: &[u8], issuer: &str, account: &str) -> Result<Totp, AuthError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(DIGITS)
        .with_step_duration(STEP_SECONDS)
        .with_secret(secret)
        .with_issuer(Some(issuer.replace(':', "")))
        .with_account_name(account.replace(':', ""))
        .build()
        .map_err(|e| AuthError::Internal(format!("totp: {e}")))
}

/// Returns the time step that matches the code (±1 step of tolerance),
/// so the caller can block a replay.
pub(crate) fn match_step(totp: &Totp, code: &str, unix_now: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != usize::from(DIGITS) || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let cur = unix_now / STEP_SECONDS;
    let mut found = None;
    for step in [cur.saturating_sub(1), cur, cur + 1] {
        let expected = totp.generate(step * STEP_SECONDS).to_string();
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            found = Some(step);
        }
    }
    found
}

pub(crate) fn generate_recovery_codes(n: usize) -> Vec<String> {
    (0..n)
        .map(|_| {
            let mut raw = [0u8; RECOVERY_LEN];
            crate::random::fill(&mut raw);
            let chars: Vec<char> = raw.iter().map(|b| RECOVERY_ALPHABET[(b & 31) as usize] as char).collect();
            chars.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
        })
        .collect()
}

/// Normalizes input (removes dashes and spaces, Crockford look-alikes) and hashes it.
pub(crate) fn hash_recovery_code(input: &str) -> Option<String> {
    let n: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_lowercase() {
            'o' => '0',
            'i' | 'l' => '1',
            c => c,
        })
        .collect();
    if n.len() != RECOVERY_LEN || n.contains('u') {
        return None;
    }
    Some(sha256_hex(n.as_bytes()))
}

/// Contains the secret: show it to the user once, do not log it.
#[derive(Clone, Serialize)]
pub struct TotpEnrollment {
    pub otpauth_url: String,
    pub secret_base32: String,
}

fn enrollment(t: &Totp) -> Result<TotpEnrollment, AuthError> {
    let otpauth_url = t.to_url().map_err(|e| AuthError::Internal(format!("totp: {e}")))?;
    Ok(TotpEnrollment { otpauth_url, secret_base32: t.secret().to_base32() })
}

fn totp_aad(user: UserId) -> Vec<u8> {
    [b"totp-secret:".as_slice(), user.as_bytes()].concat()
}

impl Auth {
    // --- second factor at login ---

    pub async fn complete_mfa_totp(&self, pending: &SessionToken, code: &str) -> Result<SessionToken, AuthError> {
        let rec = self.load_session(pending, AuthLevel::PendingMfa).await?;
        self.allow_totp(rec.user_id, events::MFA).await?;
        if self.check_totp(rec.user_id, code, true).await? {
            let token = self.promote(&rec).await?;
            self.emit(events::MFA, Some(rec.user_id), true, json!({ "method": "totp" })).await;
            Ok(token)
        } else {
            let e = self.attempt_failed(&rec).await;
            self.emit(events::MFA, Some(rec.user_id), false, json!({ "method": "totp" })).await;
            Err(e)
        }
    }

    pub async fn complete_mfa_recovery(&self, pending: &SessionToken, code: &str) -> Result<SessionToken, AuthError> {
        let rec = self.load_session(pending, AuthLevel::PendingMfa).await?;
        let consumed = match hash_recovery_code(code) {
            Some(h) => self.inner.store.recovery_code_consume(rec.user_id, &h).await?,
            None => false,
        };
        if consumed {
            let token = self.promote(&rec).await?;
            self.emit(events::MFA, Some(rec.user_id), true, json!({ "method": "recovery_code" })).await;
            Ok(token)
        } else {
            let e = self.attempt_failed(&rec).await;
            self.emit(events::MFA, Some(rec.user_id), false, json!({ "method": "recovery_code" })).await;
            Err(e)
        }
    }

    /// Re-auth (sudo mode) with a TOTP code.
    pub async fn reauth_totp(&self, token: &SessionToken, code: &str) -> Result<(), AuthError> {
        let rec = self.load_session(token, AuthLevel::Full).await?;
        self.allow_totp(rec.user_id, events::REAUTH).await?;
        if self.check_totp(rec.user_id, code, true).await? {
            self.mark_authenticated(&rec).await?;
            self.emit(events::REAUTH, Some(rec.user_id), true, json!({ "method": "totp" })).await;
            Ok(())
        } else {
            let e = self.attempt_failed(&rec).await;
            self.emit(events::REAUTH, Some(rec.user_id), false, json!({ "method": "totp" })).await;
            Err(e)
        }
    }

    // --- management ---

    pub async fn totp_begin(&self, fresh: &RecentAuth) -> Result<TotpEnrollment, AuthError> {
        let user = fresh.user_id();
        let u = self.inner.store.user_by_id(user).await?.ok_or(AuthError::Unauthenticated)?;
        if self.totp_active(user).await? {
            return Err(AuthError::AlreadyConfigured);
        }
        let secret = generate_secret();
        let t = build(&secret, &self.inner.cfg.totp_issuer, &u.username)?;
        let blob = self.keyring()?.encrypt(&secret, &totp_aad(user))?;
        self.inner
            .store
            .totp_upsert(&TotpRecord { user_id: user, secret: blob, confirmed: false, last_used_step: None })
            .await?;
        Ok(enrollment(&t)?)
    }

    /// The setup that [`totp_begin`](Self::totp_begin) created and that is not confirmed yet, again: to show the page with
    /// the QR code once more, for example after a mistyped code. `None` = nothing is pending.
    pub async fn totp_pending(&self, fresh: &RecentAuth) -> Result<Option<TotpEnrollment>, AuthError> {
        let user = fresh.user_id();
        let Some(rec) = self.inner.store.totp_get(user).await?.filter(|t| !t.confirmed) else { return Ok(None) };
        let u = self.inner.store.user_by_id(user).await?.ok_or(AuthError::Unauthenticated)?;
        let secret = self.keyring()?.decrypt(&rec.secret, &totp_aad(user))?;
        let t = build(&secret, &self.inner.cfg.totp_issuer, &u.username)?;
        Ok(Some(enrollment(&t)?))
    }

    /// How many recovery codes this user has left; `None` = TOTP is not on.
    pub async fn recovery_codes_left(&self, user: UserId) -> Result<Option<usize>, AuthError> {
        if !self.totp_active(user).await? {
            return Ok(None);
        }
        Ok(Some(self.inner.store.recovery_codes_remaining(user).await?))
    }

    /// Confirms the enrollment with a valid code and returns recovery codes (show them once).
    pub async fn totp_confirm(&self, user: UserId, code: &str) -> Result<Vec<String>, AuthError> {
        let t = self.inner.store.totp_get(user).await?.ok_or(AuthError::NotConfigured)?;
        if t.confirmed {
            return Err(AuthError::AlreadyConfigured);
        }
        self.allow_totp(user, events::TOTP_ENABLED).await?;
        if !self.check_totp(user, code, false).await? {
            self.emit(events::TOTP_ENABLED, Some(user), false, json!({})).await;
            return Err(AuthError::InvalidCredentials);
        }
        self.inner.store.totp_confirm(user).await?;
        let codes = self.issue_recovery_codes(user).await?;
        self.emit(events::TOTP_ENABLED, Some(user), true, json!({})).await;
        Ok(codes)
    }

    pub async fn totp_disable(&self, fresh: &RecentAuth) -> Result<(), AuthError> {
        self.inner.store.totp_delete(fresh.user_id()).await?;
        self.inner.store.recovery_codes_replace(fresh.user_id(), &[]).await?;
        self.emit(events::TOTP_DISABLED, Some(fresh.user_id()), true, json!({})).await;
        Ok(())
    }

    /// By an admin, for somebody who lost both phone and recovery codes: removes TOTP and revokes all sessions. After that the
    /// password is enough again. First make sure it really is that person; the permission check is up to the app.
    pub async fn totp_reset(&self, user: UserId) -> Result<(), AuthError> {
        self.inner.store.totp_delete(user).await?;
        self.inner.store.recovery_codes_replace(user, &[]).await?;
        self.inner.totp_attempts.reset(&user.to_string());
        self.revoke_all_sessions(user).await?;
        self.emit(events::TOTP_RESET, Some(user), true, json!({})).await;
        Ok(())
    }

    pub async fn regenerate_recovery_codes(&self, fresh: &RecentAuth) -> Result<Vec<String>, AuthError> {
        if !self.totp_active(fresh.user_id()).await? {
            return Err(AuthError::NotConfigured);
        }
        let codes = self.issue_recovery_codes(fresh.user_id()).await?;
        self.emit(events::RECOVERY_CODES_REGENERATED, Some(fresh.user_id()), true, json!({})).await;
        Ok(codes)
    }

    async fn issue_recovery_codes(&self, user: UserId) -> Result<Vec<String>, AuthError> {
        let codes = generate_recovery_codes(self.inner.cfg.recovery_code_count);
        let hashes: Vec<String> = codes.iter().filter_map(|c| hash_recovery_code(c)).collect();
        self.inner.store.recovery_codes_replace(user, &hashes).await?;
        Ok(codes)
    }

    pub(crate) async fn totp_active(&self, user: UserId) -> Result<bool, AuthError> {
        Ok(matches!(self.inner.store.totp_get(user).await?, Some(t) if t.confirmed))
    }

    /// Counts this attempt for the account (not just for the session).
    async fn allow_totp(&self, user: UserId, action: &'static str) -> Result<(), AuthError> {
        let cfg = &self.inner.cfg;
        let limit = crate::limit::Limit::new(cfg.max_totp_failures, cfg.totp_failure_window.try_into().unwrap_or_default());
        if self.inner.totp_attempts.allow(&user.to_string(), limit) {
            return Ok(());
        }
        self.emit(action, Some(user), false, json!({ "method": "totp", "reason": "too_many_attempts" })).await;
        Err(AuthError::TooManyAttempts)
    }

    async fn check_totp(&self, user: UserId, code: &str, require_confirmed: bool) -> Result<bool, AuthError> {
        let Some(t) = self.inner.store.totp_get(user).await? else { return Ok(false) };
        if require_confirmed && !t.confirmed {
            return Ok(false);
        }
        let secret = self.keyring()?.decrypt(&t.secret, &totp_aad(user))?;
        let totp = build(&secret, &self.inner.cfg.totp_issuer, "user")?;
        let unix = now().unix_timestamp().max(0) as u64;
        let Some(step) = match_step(&totp, code, unix) else { return Ok(false) };
        let ok = self.inner.store.totp_mark_used(user, step).await?;
        if ok {
            self.inner.totp_attempts.reset(&user.to_string());
        }
        Ok(ok)
    }
}
