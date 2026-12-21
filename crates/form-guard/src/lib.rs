//! Anti-spam for web forms without an external service.
//!
//! Layers: a signed proof-of-work challenge (bound to one form), a minimum and maximum age (server-side),
//! a honeypot, single use ([`ReplayStore`]) and rate limiting ([`Limit`]).
//!
//! Proof of work makes mass spamming more expensive, but does not stop a targeted attacker.
//!
//! The core knows no web framework; feature `axum` adds the extractor `Guarded<T>` and a router.
#![forbid(unsafe_code)]

mod replay;
#[cfg(feature = "axum")]
pub mod web;

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rate_limit::RateLimiter;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use replay::{MemoryReplayStore, ReplayStore};
pub use rate_limit::Limit;
#[cfg(feature = "axum")]
pub use web::{ClientKey, Guarded, GuardedForm};

/// Hidden field with the proof, for a form that is submitted the ordinary way (`data-guard-submit`).
pub const PROOF_FIELD: &str = "_guard";
/// Field that a human does not see and therefore leaves empty.
pub const HONEYPOT_FIELD: &str = "_gotcha";

/// The client side; serve it yourself or use the router from [`web`].
pub const WIDGET_JS: &str = include_str!("../assets/form-guard.js");

#[derive(Clone, Debug)]
pub struct GuardConfig {
    /// Number of leading zero bits of SHA-256(salt + nonce). 16 = about 65,000 attempts on average; every extra bit doubles it.
    pub difficulty_bits: u8,
    /// Submitted faster than this (from the moment the challenge was issued) is suspicious.
    pub min_age: Duration,
    pub max_age: Duration,
    /// Maximum size of the JSON body (axum extractor only).
    pub max_body_bytes: usize,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            difficulty_bits: 16,
            min_age: Duration::from_secs(2),
            // Generous: the widget fetches the challenge on first focus, and filling in a form can take a while.
            max_age: Duration::from_secs(20 * 60),
            max_body_bytes: 64 * 1024,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    pub salt: String,
    /// Unix seconds.
    pub issued_at: u64,
    pub difficulty: u8,
    pub signature: String,
}

/// What the client sends back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    #[serde(flatten)]
    pub challenge: Challenge,
    pub nonce: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    #[error("invalid form id")]
    InvalidForm,
    #[error("honeypot filled in")]
    Honeypot,
    #[error("invalid signature")]
    BadSignature,
    #[error("challenge expired")]
    Expired,
    #[error("submitted too fast")]
    TooFast,
    #[error("insufficient proof of work")]
    BadProof,
    #[error("challenge already used")]
    Replayed,
    #[error("rate limited")]
    RateLimited,
    #[error("malformed submission")]
    Malformed,
    #[error("body too large")]
    TooLarge,
    #[error("replay store: {0}")]
    Store(String),
}

#[derive(Clone)]
pub struct FormGuard {
    inner: Arc<Inner>,
}

struct Inner {
    secret: Vec<u8>,
    cfg: GuardConfig,
    replay: Arc<dyn ReplayStore>,
    limit: Limit,
    limiter: RateLimiter,
}

pub struct FormGuardBuilder {
    secret: Vec<u8>,
    cfg: GuardConfig,
    replay: Option<Arc<dyn ReplayStore>>,
    limit: Limit,
}

impl FormGuardBuilder {
    pub fn config(mut self, cfg: GuardConfig) -> Self {
        self.cfg = cfg;
        self
    }

    /// Default [`MemoryReplayStore`]. If you run several instances, use a shared store.
    pub fn replay_store(mut self, store: impl ReplayStore + 'static) -> Self {
        self.replay = Some(Arc::new(store));
        self
    }

    /// Default 30 requests per minute per client; `None` turns it off.
    pub fn rate_limit(mut self, limit: Limit) -> Self {
        self.limit = limit;
        self
    }

    pub fn build(self) -> Result<FormGuard, GuardError> {
        if self.secret.len() < 32 {
            return Err(GuardError::Config("secret must be at least 32 bytes"));
        }
        if self.cfg.difficulty_bits > 32 {
            return Err(GuardError::Config("difficulty_bits must be at most 32"));
        }
        if self.cfg.min_age >= self.cfg.max_age {
            return Err(GuardError::Config("min_age must be smaller than max_age"));
        }
        Ok(FormGuard {
            inner: Arc::new(Inner {
                secret: self.secret,
                cfg: self.cfg,
                replay: self.replay.unwrap_or_else(|| Arc::new(MemoryReplayStore::default())),
                limit: self.limit,
                limiter: RateLimiter::default(),
            }),
        })
    }
}

impl FormGuard {
    pub fn builder(secret: impl AsRef<[u8]>) -> FormGuardBuilder {
        FormGuardBuilder {
            secret: secret.as_ref().to_vec(),
            cfg: GuardConfig::default(),
            replay: None,
            limit: Limit::per_minute(30),
        }
    }

    pub fn config(&self) -> &GuardConfig {
        &self.inner.cfg
    }

    /// Checks the rate limit for a client (ip, api key, ...).
    pub fn check_rate(&self, client: &str) -> Result<(), GuardError> {
        if self.inner.limiter.allow(client, self.inner.limit) {
            Ok(())
        } else {
            Err(GuardError::RateLimited)
        }
    }

    pub fn issue(&self, form: &str) -> Result<Challenge, GuardError> {
        self.issue_at(form, unix_now())
    }

    fn issue_at(&self, form: &str, now: u64) -> Result<Challenge, GuardError> {
        validate_form_id(form)?;
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let salt = URL_SAFE_NO_PAD.encode(raw);
        let difficulty = self.inner.cfg.difficulty_bits;
        let tag = self.mac(form, &salt, now, difficulty).finalize().into_bytes();
        Ok(Challenge { salt, issued_at: now, difficulty, signature: URL_SAFE_NO_PAD.encode(tag) })
    }

    /// Checks a submission and consumes the challenge.
    pub async fn verify(&self, form: &str, proof: &Proof, honeypot: &str) -> Result<(), GuardError> {
        self.verify_at(form, proof, honeypot, unix_now()).await
    }

    /// [`Self::verify`] for an ordinary HTML form (`data-guard-submit`): `proof` is the value of [`PROOF_FIELD`],
    /// `honeypot` that of [`HONEYPOT_FIELD`]. Check the rate limit ([`Self::check_rate`]) and the origin of the request
    /// (`Origin`/`Sec-Fetch-Site`) yourself: unlike JSON, such a form can also be sent by another site.
    pub async fn verify_field(&self, form: &str, proof: &str, honeypot: &str) -> Result<(), GuardError> {
        if !honeypot.trim().is_empty() {
            return Err(GuardError::Honeypot);
        }
        let proof: Proof = serde_json::from_str(proof).map_err(|_| GuardError::Malformed)?;
        self.verify(form, &proof, honeypot).await
    }

    async fn verify_at(&self, form: &str, proof: &Proof, honeypot: &str, now: u64) -> Result<(), GuardError> {
        validate_form_id(form)?;
        if !honeypot.trim().is_empty() {
            return Err(GuardError::Honeypot);
        }
        let c = &proof.challenge;
        let tag = URL_SAFE_NO_PAD.decode(&c.signature).map_err(|_| GuardError::BadSignature)?;
        // `verify_slice` compares in constant time.
        self.mac(form, &c.salt, c.issued_at, c.difficulty)
            .verify_slice(&tag)
            .map_err(|_| GuardError::BadSignature)?;

        let cfg = &self.inner.cfg;
        let age = now.checked_sub(c.issued_at).ok_or(GuardError::Expired)?;
        if age > cfg.max_age.as_secs() {
            return Err(GuardError::Expired);
        }
        if age < cfg.min_age.as_secs() {
            return Err(GuardError::TooFast);
        }
        // After the difficulty is raised, older and easier challenges no longer count.
        if c.difficulty < cfg.difficulty_bits
            || leading_zero_bits(&Sha256::digest(format!("{}{}", c.salt, proof.nonce))) < u32::from(c.difficulty)
        {
            return Err(GuardError::BadProof);
        }
        // Last: only an otherwise valid submission consumes the challenge.
        let expires_at = c.issued_at + cfg.max_age.as_secs() + 1;
        if !self.inner.replay.insert_once(&c.salt, expires_at).await? {
            return Err(GuardError::Replayed);
        }
        Ok(())
    }

    fn mac(&self, form: &str, salt: &str, issued_at: u64, difficulty: u8) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.inner.secret).expect("HMAC accepts any key length");
        // `|` does not occur in form ids or salts, so the fields cannot run into each other.
        mac.update(format!("form-guard:v1|{form}|{salt}|{issued_at}|{difficulty}").as_bytes());
        mac
    }
}

fn validate_form_id(form: &str) -> Result<(), GuardError> {
    let ok = !form.is_empty()
        && form.len() <= 64
        && form.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then_some(()).ok_or(GuardError::InvalidForm)
}

fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut n = 0;
    for &b in hash {
        n += b.leading_zeros();
        if b != 0 {
            break;
        }
    }
    n
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> FormGuard {
        let cfg = GuardConfig { difficulty_bits: 8, ..Default::default() };
        FormGuard::builder([7u8; 32]).config(cfg).build().unwrap()
    }

    fn solve(c: Challenge) -> Proof {
        let nonce = (0..)
            .find(|n| leading_zero_bits(&Sha256::digest(format!("{}{n}", c.salt))) >= u32::from(c.difficulty))
            .unwrap();
        Proof { challenge: c, nonce }
    }

    #[tokio::test]
    async fn accepts_once_then_rejects_replay() {
        let g = guard();
        let p = solve(g.issue_at("contact", 1000).unwrap());
        g.verify_at("contact", &p, "", 1010).await.unwrap();
        assert!(matches!(g.verify_at("contact", &p, "", 1011).await, Err(GuardError::Replayed)));
    }

    #[tokio::test]
    async fn rejects_invalid_submissions() {
        let g = guard();
        let p = solve(g.issue_at("contact", 1000).unwrap());
        assert!(matches!(g.verify_at("newsletter", &p, "", 1010).await, Err(GuardError::BadSignature)));
        assert!(matches!(g.verify_at("contact", &p, "spam", 1010).await, Err(GuardError::Honeypot)));
        assert!(matches!(g.verify_at("contact", &p, "", 1001).await, Err(GuardError::TooFast)));
        assert!(matches!(g.verify_at("contact", &p, "", 9999).await, Err(GuardError::Expired)));
        let mut easier = p.clone();
        easier.challenge.difficulty = 0;
        assert!(matches!(g.verify_at("contact", &easier, "", 1010).await, Err(GuardError::BadSignature)));
        // None of the refused attempts consumed the challenge.
        g.verify_at("contact", &p, "", 1010).await.unwrap();
    }

    #[tokio::test]
    async fn a_field_of_an_ordinary_form() {
        let cfg = GuardConfig { difficulty_bits: 8, min_age: Duration::ZERO, ..Default::default() };
        let g = FormGuard::builder([7u8; 32]).config(cfg).build().unwrap();
        let field = serde_json::to_string(&solve(g.issue("contact").unwrap())).unwrap();
        for bad in ["", "{}", "null"] {
            assert!(matches!(g.verify_field("contact", bad, "").await, Err(GuardError::Malformed)));
        }
        assert!(matches!(g.verify_field("contact", &field, "x").await, Err(GuardError::Honeypot)));
        g.verify_field("contact", &field, "").await.unwrap();
        assert!(matches!(g.verify_field("contact", &field, "").await, Err(GuardError::Replayed)));
    }

    #[test]
    fn requires_long_secret_and_safe_form_id() {
        assert!(FormGuard::builder("kort").build().is_err());
        assert!(guard().issue("a|b").is_err());
    }
}
