//! Generic authentication for Axum.
//!
//! Features (default: `password`, `totp`, `refresh`):
//! - `password`  – username + password (argon2id, automatic rehash)
//! - `totp`      – TOTP MFA with encrypted secrets, replay protection, recovery codes
//! - `webauthn`  – passkeys: usernameless login, signup without a password, MFA, re-auth
//! - `refresh`   – "remember me" with rotating refresh tokens and reuse detection
//! - `passkey-enrollment` – passkey-only: invite, add a device, recovery
//! - `password-reset` – forgotten password through a single-use link
//! - `magic-link` – sign in through a link by e-mail (optionally followed by TOTP)
//! - `audit`, `authz` – links with the crates `audit-trail` and `authz`
//!
//! Storage: this crate only knows the store traits ([`AuthStore`]). Implementations are in separate crates
//! (`auth-suite-sqlx`, `auth-suite-memory`), or you write your own.
#![forbid(unsafe_code)]

pub mod crypto;
pub mod error;
pub mod extract;
pub mod observer;
pub mod service;
pub mod session;
pub mod store;

#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "authz")]
pub mod authz_bridge;
#[cfg(feature = "password")]
pub mod password;
#[cfg(feature = "links")]
pub mod links;
#[cfg(feature = "refresh")]
pub mod refresh;
#[cfg(feature = "totp")]
pub mod totp;
#[cfg(feature = "webauthn")]
pub mod webauthn;

pub use crypto::{EncryptedBlob, Keyring};
pub use error::{AuthError, StoreError};
pub use extract::CurrentUser;
pub use observer::{events, AuthEvent, AuthObserver};
#[cfg(feature = "audit")]
pub use audit::AuditObserver;
#[cfg(feature = "authz")]
pub use authz_bridge::Perms;
pub use rate_limit::Limit;
pub use service::{
    normalize_username, Auth, AuthBuilder, AuthConfig, LoginOutcome, MagicLinkPolicy, MfaMethod, ReauthMethod,
    RecentAuth, SessionInfo,
};
pub use session::{AuthLevel, SessionToken};
pub use store::{
    AuthStore, Ceremony, CoreStore, LinkPurpose, LinkRecord, LinkStore, PasskeyRecord, PasskeyStore, RefreshConsume, RefreshRecord, RefreshStore,
    SessionRecord, TotpRecord, TotpStore, User, UserId,
};
pub use zeroize::Zeroizing;

#[cfg(feature = "password")]
pub use password::{LoginLimits, PasswordConfig, PasswordPolicy};
#[cfg(feature = "refresh")]
pub use extract::auto_refresh;
#[cfg(feature = "refresh")]
pub use refresh::RefreshedSession;
#[cfg(feature = "links")]
pub use links::{LinkMessage, LinkSender};
#[cfg(feature = "passkey-enrollment")]
pub use webauthn::{EnrollmentInfo, EnrollmentKind, EnrollmentLink};
#[cfg(feature = "webauthn")]
pub use webauthn::PasskeyInfo;
#[cfg(feature = "links")]
pub use session::LinkToken;
#[cfg(feature = "refresh")]
pub use session::RefreshToken;
#[cfg(feature = "totp")]
pub use totp::TotpEnrollment;
