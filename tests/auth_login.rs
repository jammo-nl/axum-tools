//! Password + TOTP through the whole service, with the in-memory store.

use std::sync::{Arc, Mutex};

use axum_tools::stores::memory::MemoryAuthStore;
use axum_tools::auth::{
    observer::{AuthEvent, AuthObserver},
    Auth, AuthConfig, AuthError, Keyring, Limit, LoginOutcome, SessionToken, UserId, Zeroizing,
};
use totp_rs::{Builder, Secret};

const PW: &str = "correct horse battery";

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<AuthEvent>>>);

#[async_trait::async_trait]
impl AuthObserver for Seen {
    async fn on_event(&self, e: AuthEvent) {
        self.0.lock().unwrap().push(e);
    }
}

/// (with `--all-features` the builder requires a sender)
#[cfg(any(feature = "password-reset", feature = "magic-link"))]
struct NoMail;

#[cfg(any(feature = "password-reset", feature = "magic-link"))]
#[async_trait::async_trait]
impl axum_tools::auth::LinkSender for NoMail {
    async fn send(&self, _: axum_tools::auth::LinkMessage) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
}

fn pw(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

fn service(cfg: AuthConfig) -> (Auth, Seen) {
    let seen = Seen::default();
    let key = Keyring::from_base64(1, &Keyring::generate_key_base64()).unwrap();
    let b = Auth::builder(MemoryAuthStore::default()).keyring(key).config(cfg).observer(seen.clone());
    #[cfg(any(feature = "password-reset", feature = "magic-link"))]
    let b = b.link_sender(NoMail);
    (b.build().unwrap(), seen)
}

async fn login(auth: &Auth) -> SessionToken {
    match auth.login_password("anna@example.com", pw(PW)).await.unwrap() {
        LoginOutcome::Authenticated(t) => t,
        LoginOutcome::MfaRequired { pending, .. } => pending,
    }
}

/// The code of `step` steps from now. Every step works once, and only now and one step either side.
fn code(secret: &str, step: i64) -> String {
    let secret = Secret::try_from_base32(secret).unwrap();
    let totp = Builder::new().with_secret(secret).build().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    totp.generate((now + step * 30) as u64).to_string()
}

/// An account with TOTP on; returns the secret and the recovery codes.
async fn with_totp(auth: &Auth) -> (UserId, String, Vec<String>) {
    let user = auth.register("Anna@example.com", pw(PW)).await.unwrap();
    let session = login(auth).await;
    let fresh = auth.require_recent(&session).await.unwrap();
    let secret = auth.totp_begin(&fresh).await.unwrap().secret_base32;
    let codes = auth.totp_confirm(user, &code(&secret, -1)).await.unwrap();
    (user, secret, codes)
}

#[tokio::test]
async fn totp_is_set_up_by_the_user_and_asked_at_the_next_login() {
    let (auth, _) = service(AuthConfig::default());
    let user = auth.register("anna@example.com", pw(PW)).await.unwrap();
    let session = login(&auth).await;
    let fresh = auth.require_recent(&session).await.unwrap();

    assert!(auth.totp_pending(&fresh).await.unwrap().is_none());
    let begun = auth.totp_begin(&fresh).await.unwrap();
    let again = auth.totp_pending(&fresh).await.unwrap().expect("not confirmed yet");
    assert_eq!((&begun.secret_base32, &begun.otpauth_url), (&again.secret_base32, &again.otpauth_url));
    assert!(matches!(auth.totp_confirm(user, "000000x").await, Err(AuthError::InvalidCredentials)));
    assert_eq!(auth.recovery_codes_left(user).await.unwrap(), None);
    let codes = auth.totp_confirm(user, &code(&begun.secret_base32, -1)).await.unwrap();
    assert!(auth.totp_pending(&fresh).await.unwrap().is_none());
    assert_eq!(auth.recovery_codes_left(user).await.unwrap(), Some(codes.len()));

    // a half signed-in session gives access to nothing
    let pending = login(&auth).await;
    assert!(auth.require_recent(&pending).await.is_err());
    let full = auth.complete_mfa_totp(&pending, &code(&begun.secret_base32, 0)).await.unwrap();
    assert!(auth.require_recent(&full).await.is_ok());
    // the same code not again, a recovery code does work, but also only once
    let pending = login(&auth).await;
    assert!(auth.complete_mfa_totp(&pending, &code(&begun.secret_base32, 0)).await.is_err());
    auth.complete_mfa_recovery(&pending, &codes[0]).await.unwrap();
    let pending = login(&auth).await;
    assert!(auth.complete_mfa_recovery(&pending, &codes[0]).await.is_err());
}

#[tokio::test]
async fn new_sessions_do_not_give_more_guesses() {
    let (auth, _) = service(AuthConfig { max_failed_attempts: 3, max_totp_failures: 4, ..Default::default() });
    let (_, secret, codes) = with_totp(&auth).await;
    for _ in 0..2 {
        let pending = login(&auth).await;
        for _ in 0..2 {
            assert!(auth.complete_mfa_totp(&pending, "abcdef").await.is_err());
        }
    }
    let pending = login(&auth).await;
    let right = code(&secret, 0);
    assert!(matches!(auth.complete_mfa_totp(&pending, &right).await, Err(AuthError::TooManyAttempts)), "not even the right code any more");
    auth.complete_mfa_recovery(&pending, &codes[0]).await.expect("a recovery code still works");
}

#[tokio::test]
async fn an_admin_can_take_totp_away() {
    let (auth, seen) = service(AuthConfig::default());
    let (user, secret, _) = with_totp(&auth).await;
    let pending = login(&auth).await;
    let session = auth.complete_mfa_totp(&pending, &code(&secret, 0)).await.unwrap();
    auth.totp_reset(user).await.unwrap();
    assert!(auth.session(&session).await.unwrap().is_none(), "signed out everywhere");
    assert!(matches!(auth.login_password("anna@example.com", pw(PW)).await.unwrap(), LoginOutcome::Authenticated(_)));
    assert!(seen.0.lock().unwrap().iter().any(|e| e.action == "auth.totp.reset" && e.user == Some(user)));
}

#[tokio::test]
async fn a_disabled_account_is_out_at_once() {
    let (auth, _) = service(AuthConfig::default());
    let user = auth.register("anna@example.com", pw(PW)).await.unwrap();
    let session = login(&auth).await;
    auth.set_disabled(user, true).await.unwrap();
    assert!(auth.session(&session).await.unwrap().is_none());
    assert!(auth.login_password("anna@example.com", pw(PW)).await.is_err());
    auth.set_disabled(user, false).await.unwrap();
    assert!(auth.login_password("anna@example.com", pw(PW)).await.is_ok());
}

#[tokio::test]
async fn a_failed_login_does_not_store_what_was_typed() {
    let (auth, seen) = service(AuthConfig::default());
    let user = auth.register("anna@example.com", pw(PW)).await.unwrap();
    for name in ["anna@example.com", "bob@example.com", "my-secret-password"] {
        assert!(auth.login_password(name, pw("completely wrong")).await.is_err());
    }
    let seen = seen.0.lock().unwrap();
    let failed: Vec<_> = seen.iter().filter(|e| !e.success).collect();
    assert_eq!(failed[0].user, Some(user));
    assert!(failed[0].details.get("username").is_none());
    assert_eq!(failed[1].details["username"], "b***@example.com");
    assert_eq!(failed[2].details["username"], "m***");
}

#[tokio::test]
async fn guessing_a_password_stops() {
    let (auth, seen) = service(AuthConfig {
        login_limits: axum_tools::auth::LoginLimits { per_client: Limit::per_hour(10), per_client_and_name: Limit::per_hour(3), per_name: Limit::per_hour(5) },
        ..Default::default()
    });
    let user = auth.register("anna@example.com", pw(PW)).await.unwrap();
    let try_it = |from: &'static str, name: &'static str, p: &'static str| {
        let auth = auth.clone();
        async move { auth.login_password_from(from, name, pw(p)).await }
    };
    // a successful login starts the count over
    assert!(try_it("192.0.2.1", "anna@example.com", "wrong").await.is_err());
    assert!(try_it("192.0.2.1", "anna@example.com", PW).await.is_ok());
    for _ in 0..3 {
        assert!(matches!(try_it("192.0.2.1", "anna@example.com", "wrong").await, Err(AuthError::InvalidCredentials)));
    }
    for _ in 0..3 {
        assert!(matches!(try_it("192.0.2.1", "Anna@Example.com", PW).await, Err(AuthError::TooManyAttempts)), "not even the right one any more");
    }
    let lockouts = seen.0.lock().unwrap().iter().filter(|e| e.action == "auth.lockout").map(|e| e.user).collect::<Vec<_>>();
    assert_eq!(lockouts, [Some(user)], "one report");

    // from elsewhere the account is closed after 5 attempts
    assert!(matches!(try_it("192.0.2.2", "anna@example.com", PW).await, Err(AuthError::TooManyAttempts)));
    // many names from one IPv6 network
    for n in 0..10 {
        let from = format!("2001:db8::{n}");
        assert!(matches!(auth.login_password_from(&from, &format!("name{n}"), pw("wrong")).await, Err(AuthError::InvalidCredentials)));
    }
    assert!(matches!(try_it("2001:db8::ff", "another", "wrong").await, Err(AuthError::TooManyAttempts)));
}
