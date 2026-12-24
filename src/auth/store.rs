//! Pluggable storage, split up by functionality:
//!
//! - [`CoreStore`]    – users, sessions, ceremonies (always needed)
//! - [`TotpStore`]    – TOTP + recovery codes (feature `totp`)
//! - [`PasskeyStore`] – passkeys (feature `webauthn`)
//! - [`RefreshStore`] – refresh tokens (feature `refresh`)
//! - [`LinkStore`]    – e-mail links (features `password-reset` / `magic-link`)
//!
//! [`AuthStore`] is implemented automatically for every type that implements the traits
//! of the enabled features. Disabled features require nothing.
//!
//! Atomicity is required for: `create_user` (unique username), `totp_mark_used`,
//! `recovery_code_consume`, `session_delete`, `ceremony_take`, `refresh_consume` and `link_consume`.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::{crypto::EncryptedBlob, error::StoreError, session::AuthLevel};

pub type UserId = Uuid;

#[derive(Clone, Debug)]
pub struct User {
    pub id: UserId,
    /// Normalized (see `normalize_username`), unique.
    pub username: String,
    /// PHC string (`$argon2id$...`). `None` = account without a password (passkeys only, for example).
    pub password_hash: Option<String>,
    pub disabled: bool,
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
pub struct SessionRecord {
    /// SHA-256 hex of the token; never store the token itself.
    pub token_hash: String,
    pub user_id: UserId,
    pub level: AuthLevel,
    /// Set if the session was created through a refresh token.
    pub refresh_family: Option<Uuid>,
    pub created_at: OffsetDateTime,
    /// Last activity (updated at most every `session_touch_interval`).
    pub last_seen_at: OffsetDateTime,
    /// The last moment the user authenticated (login or re-auth).
    pub authenticated_at: OffsetDateTime,
    /// Sliding: min(last_seen + idle_ttl, created + absolute_ttl).
    pub expires_at: OffsetDateTime,
    pub failed_attempts: u32,
}

/// Short-lived server-side state for multi-step flows (WebAuthn challenges).
#[derive(Clone, Debug)]
pub struct Ceremony {
    pub id: Uuid,
    /// `None` for flows without a known user (discoverable passkey login).
    pub user_id: Option<UserId>,
    pub kind: String,
    pub state: Vec<u8>,
    pub expires_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
pub struct TotpRecord {
    pub user_id: UserId,
    /// Encrypted; store it as `secret.to_bytes()`.
    pub secret: EncryptedBlob,
    /// Only `true` after the user entered a valid code.
    pub confirmed: bool,
    /// Last time step used, against replay of the same code.
    pub last_used_step: Option<u64>,
}

/// Opaque passkey storage: the store does not need to know webauthn-rs.
#[derive(Clone, Debug)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub user_id: UserId,
    /// Unique across all users.
    pub credential_id: Vec<u8>,
    pub name: String,
    /// Serialized credential (public key + counter), not a secret.
    pub data: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

/// One refresh token. All tokens that come from one login share a `family_id`.
#[derive(Clone, Debug)]
pub struct RefreshRecord {
    pub token_hash: String,
    pub family_id: Uuid,
    pub user_id: UserId,
    /// Moment of the original login; does NOT count as recent auth.
    pub authenticated_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    /// min(created + idle_ttl, family_expires_at)
    pub expires_at: OffsetDateTime,
    pub family_expires_at: OffsetDateTime,
    /// Set once the token has been used (single use).
    pub used_at: Option<OffsetDateTime>,
}

pub enum RefreshConsume {
    /// Was unused and is now marked as used.
    Fresh(RefreshRecord),
    /// Was already used: possibly stolen (or a parallel request).
    AlreadyUsed(RefreshRecord),
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPurpose {
    PasswordReset,
    MagicLogin,
    /// First passkey for an invited account.
    PasskeyInvite,
    /// New passkey after losing all devices.
    PasskeyRecovery,
    /// Add another device, requested from a signed-in session.
    PasskeyAddDevice,
}

impl LinkPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password_reset",
            Self::MagicLogin => "magic_login",
            Self::PasskeyInvite => "passkey_invite",
            Self::PasskeyRecovery => "passkey_recovery",
            Self::PasskeyAddDevice => "passkey_add_device",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "password_reset" => Some(Self::PasswordReset),
            "magic_login" => Some(Self::MagicLogin),
            "passkey_invite" => Some(Self::PasskeyInvite),
            "passkey_recovery" => Some(Self::PasskeyRecovery),
            "passkey_add_device" => Some(Self::PasskeyAddDevice),
            _ => None,
        }
    }
}

/// Single-use e-mail link. Only the hash of the token is kept.
#[derive(Clone, Debug)]
pub struct LinkRecord {
    pub token_hash: String,
    pub user_id: UserId,
    pub purpose: LinkPurpose,
    /// SHA-256 hex of the browser binding secret (magic link), so the link only works
    /// in the browser that requested it.
    pub binding_hash: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

#[async_trait]
pub trait CoreStore: Send + Sync + 'static {
    // --- users ---
    /// Must return `StoreError::Conflict` if the username already exists.
    async fn create_user(&self, user: &User) -> Result<(), StoreError>;
    async fn user_by_id(&self, id: UserId) -> Result<Option<User>, StoreError>;
    async fn user_by_username(&self, username: &str) -> Result<Option<User>, StoreError>;
    /// Only the flag; [`Auth::set_disabled`](crate::auth::Auth::set_disabled) revokes the sessions.
    async fn set_disabled(&self, id: UserId, disabled: bool) -> Result<(), StoreError>;
    async fn set_password_hash(&self, id: UserId, hash: Option<&str>) -> Result<(), StoreError>;
    /// Removes the user and everything attached to it (also data from the other store traits).
    async fn delete_user(&self, id: UserId) -> Result<(), StoreError>;

    // --- sessions ---
    async fn session_insert(&self, s: &SessionRecord) -> Result<(), StoreError>;
    async fn session_get(&self, token_hash: &str) -> Result<Option<SessionRecord>, StoreError>;
    /// `true` if something was really removed.
    async fn session_delete(&self, token_hash: &str) -> Result<bool, StoreError>;
    /// Sliding expiry: sets `last_seen_at` and `expires_at`.
    async fn session_touch(&self, token_hash: &str, last_seen_at: OffsetDateTime, expires_at: OffsetDateTime) -> Result<(), StoreError>;
    /// After a successful re-auth: sets `authenticated_at` and resets `failed_attempts` to 0.
    async fn session_mark_authenticated(&self, token_hash: &str, at: OffsetDateTime) -> Result<(), StoreError>;
    /// Increments `failed_attempts` and returns the new value.
    async fn session_register_failure(&self, token_hash: &str) -> Result<u32, StoreError>;
    async fn sessions_delete_for_user(&self, user: UserId, except_token_hash: Option<&str>) -> Result<(), StoreError>;

    // --- ceremonies ---
    async fn ceremony_insert(&self, c: &Ceremony) -> Result<(), StoreError>;
    /// Fetch and remove in one step (single use).
    async fn ceremony_take(&self, id: Uuid) -> Result<Option<Ceremony>, StoreError>;

    // --- maintenance ---
    /// Removes everything that has expired (sessions, ceremonies, refresh tokens). Call this periodically.
    async fn purge_expired(&self, now: OffsetDateTime) -> Result<(), StoreError>;
}

#[async_trait]
pub trait TotpStore: Send + Sync + 'static {
    async fn totp_get(&self, user: UserId) -> Result<Option<TotpRecord>, StoreError>;
    async fn totp_upsert(&self, rec: &TotpRecord) -> Result<(), StoreError>;
    async fn totp_confirm(&self, user: UserId) -> Result<(), StoreError>;
    /// Atomic: sets `last_used_step = step` only if `step > last_used_step`
    /// (or if that is empty). `false` = replay.
    async fn totp_mark_used(&self, user: UserId, step: u64) -> Result<bool, StoreError>;
    async fn totp_delete(&self, user: UserId) -> Result<(), StoreError>;

    /// Recovery codes as SHA-256 hex.
    async fn recovery_codes_replace(&self, user: UserId, code_hashes: &[String]) -> Result<(), StoreError>;
    /// Atomic: marks an unused code as used. `true` if that worked.
    async fn recovery_code_consume(&self, user: UserId, code_hash: &str) -> Result<bool, StoreError>;
    async fn recovery_codes_remaining(&self, user: UserId) -> Result<usize, StoreError>;
}

#[async_trait]
pub trait PasskeyStore: Send + Sync + 'static {
    /// `StoreError::Conflict` if `credential_id` already exists.
    async fn passkey_insert(&self, p: &PasskeyRecord) -> Result<(), StoreError>;
    async fn passkeys_for_user(&self, user: UserId) -> Result<Vec<PasskeyRecord>, StoreError>;
    async fn passkey_update(&self, id: Uuid, data: &[u8], last_used_at: OffsetDateTime) -> Result<(), StoreError>;
    async fn passkey_delete(&self, user: UserId, id: Uuid) -> Result<bool, StoreError>;
}

#[async_trait]
pub trait RefreshStore: Send + Sync + 'static {
    async fn refresh_insert(&self, r: &RefreshRecord) -> Result<(), StoreError>;
    async fn refresh_get(&self, token_hash: &str) -> Result<Option<RefreshRecord>, StoreError>;
    /// Atomic: marks as used (`used_at = now`) if it was not yet.
    async fn refresh_consume(&self, token_hash: &str, now: OffsetDateTime) -> Result<RefreshConsume, StoreError>;
    /// Removes all tokens of the family and all sessions with `refresh_family == family`.
    async fn refresh_revoke_family(&self, family: Uuid) -> Result<(), StoreError>;
    async fn refresh_revoke_for_user(&self, user: UserId) -> Result<(), StoreError>;
}

#[async_trait]
pub trait LinkStore: Send + Sync + 'static {
    async fn link_insert(&self, l: &LinkRecord) -> Result<(), StoreError>;
    async fn link_get(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError>;
    /// Atomic: removes the token and returns it (single use). The caller checks the expiry.
    async fn link_consume(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError>;
    /// Number of links of this purpose for this user with `created_at >= since` (for throttling).
    async fn link_recent_count(&self, user: UserId, purpose: LinkPurpose, since: OffsetDateTime) -> Result<usize, StoreError>;
    async fn link_delete_for_user(&self, user: UserId, purpose: LinkPurpose) -> Result<(), StoreError>;
}

macro_rules! maybe_store {
    ($maybe:ident, $real:ident, $feature:literal) => {
        #[cfg(feature = $feature)]
        #[doc(hidden)]
        pub trait $maybe: $real {}
        #[cfg(feature = $feature)]
        impl<T: $real + ?Sized> $maybe for T {}

        #[cfg(not(feature = $feature))]
        #[doc(hidden)]
        pub trait $maybe {}
        #[cfg(not(feature = $feature))]
        impl<T: ?Sized> $maybe for T {}
    };
}

maybe_store!(MaybeTotpStore, TotpStore, "totp");
maybe_store!(MaybePasskeyStore, PasskeyStore, "webauthn");
maybe_store!(MaybeRefreshStore, RefreshStore, "refresh");
maybe_store!(MaybeLinkStore, LinkStore, "_links");

/// Everything [`crate::auth::Auth`] needs with the current set of features.
pub trait AuthStore: CoreStore + MaybeTotpStore + MaybePasskeyStore + MaybeRefreshStore + MaybeLinkStore {}
impl<T: CoreStore + MaybeTotpStore + MaybePasskeyStore + MaybeRefreshStore + MaybeLinkStore + ?Sized> AuthStore for T {}
