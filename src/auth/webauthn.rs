//! Passkeys through webauthn-rs.
//!
//! - Discoverable (usernameless) login: no username needed, so no user
//!   enumeration through the login flow either.
//! - Registration without a password (passkey-only accounts).
//! - Passkey as a second factor after a password.
//! - Passkey as re-auth for sensitive actions.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, CredentialID, DiscoverableAuthentication, DiscoverableKey, Passkey,
    PasskeyAuthentication, PasskeyRegistration, Url,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};
use webauthn_rs_proto::ResidentKeyRequirement;

pub use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse,
};

use crate::auth::{
    error::StoreError,
    observer::events,
    service::{normalize_username, now, RecentAuth},
    session::{AuthLevel, SessionToken},
    store::{PasskeyRecord, User, UserId},
    Auth, AuthError,
};

const KIND_REGISTER: &str = "passkey_register";
const KIND_SIGNUP: &str = "passkey_signup";
const KIND_LOGIN: &str = "passkey_login";
const KIND_MFA: &str = "passkey_mfa";
const KIND_REAUTH: &str = "passkey_reauth";

#[derive(Clone)]
pub struct PasskeyManager {
    webauthn: Arc<Webauthn>,
}

impl PasskeyManager {
    /// `rp_id` = domain (for example `example.com`), `origin` = `https://example.com`.
    pub fn new(rp_id: &str, origin: &Url, rp_name: &str) -> Result<Self, AuthError> {
        let webauthn = WebauthnBuilder::new(rp_id, origin)?.rp_name(rp_name).build()?;
        Ok(Self { webauthn: Arc::new(webauthn) })
    }
}

#[derive(Serialize, Deserialize)]
struct SignupState {
    username: String,
    reg: PasskeyRegistration,
}

#[derive(Serialize, Deserialize)]
struct TargetedState {
    state: PasskeyAuthentication,
    /// Bound to the session (pending or full) that started the flow.
    session_token_hash: String,
}

/// Asks the authenticator for a discoverable (resident) credential,
/// otherwise usernameless login does not work with that passkey.
fn require_discoverable(ccr: &mut CreationChallengeResponse) {
    if let Some(sel) = ccr.public_key.authenticator_selection.as_mut() {
        sel.resident_key = Some(ResidentKeyRequirement::Required);
        sel.require_resident_key = true;
    }
}

impl Auth {
    fn passkey_mgr(&self) -> Result<&PasskeyManager, AuthError> {
        self.inner.passkeys.as_ref().ok_or(AuthError::NotConfigured)
    }

    async fn load_passkeys(&self, user: UserId) -> Result<Vec<(PasskeyRecord, Passkey)>, AuthError> {
        self.inner
            .store
            .passkeys_for_user(user)
            .await?
            .into_iter()
            .map(|r| {
                let pk: Passkey = serde_json::from_slice(&r.data)?;
                Ok((r, pk))
            })
            .collect()
    }

    async fn store_passkey(&self, user: UserId, pk: &Passkey, name: &str) -> Result<Uuid, AuthError> {
        let rec = PasskeyRecord {
            id: Uuid::new_v4(),
            user_id: user,
            credential_id: pk.cred_id().to_vec(),
            name: name.chars().take(64).collect(),
            data: serde_json::to_vec(pk)?,
            created_at: now(),
            last_used_at: None,
        };
        match self.inner.store.passkey_insert(&rec).await {
            Ok(()) => Ok(rec.id),
            Err(StoreError::Conflict(_)) => Err(AuthError::AlreadyConfigured),
            Err(e) => Err(e.into()),
        }
    }

    /// Updates the sign counter and backup state after a successful authentication.
    async fn record_use(&self, keys: Vec<(PasskeyRecord, Passkey)>, result: &AuthenticationResult) -> Result<(), AuthError> {
        for (rec, mut pk) in keys {
            if pk.update_credential(result).is_some() {
                self.inner.store.passkey_update(rec.id, &serde_json::to_vec(&pk)?, now()).await?;
                break;
            }
        }
        Ok(())
    }

    async fn active_user(&self, id: UserId) -> Result<User, AuthError> {
        self.inner
            .store
            .user_by_id(id)
            .await?
            .filter(|u| !u.disabled)
            .ok_or(AuthError::InvalidCredentials)
    }

    // ------------------------------------------------------------------
    // Registration
    // ------------------------------------------------------------------

    /// Adds a passkey to an existing account (requires recent auth).
    pub async fn passkey_register_start(&self, fresh: &RecentAuth) -> Result<(Uuid, CreationChallengeResponse), AuthError> {
        let mgr = self.passkey_mgr()?;
        let u = self.active_user(fresh.user_id()).await?;
        let exclude: Vec<CredentialID> =
            self.load_passkeys(u.id).await?.iter().map(|(_, pk)| pk.cred_id().clone()).collect();
        let (mut ccr, reg) = mgr.webauthn.start_passkey_registration(u.id, &u.username, &u.username, Some(exclude))?;
        require_discoverable(&mut ccr);
        let id = self.put_ceremony(Some(u.id), KIND_REGISTER, &reg).await?;
        Ok((id, ccr))
    }

    async fn passkey_register_finish_inner(
        &self,
        user: UserId,
        ceremony: Uuid,
        cred: &RegisterPublicKeyCredential,
        name: &str,
    ) -> Result<Uuid, AuthError> {
        let mgr = self.passkey_mgr()?;
        let (_, reg): (_, PasskeyRegistration) = self.take_ceremony(ceremony, KIND_REGISTER, Some(user)).await?;
        let pk = mgr
            .webauthn
            .finish_passkey_registration(cred, &reg)
            .map_err(|_| AuthError::InvalidChallenge)?;
        self.store_passkey(user, &pk, name).await
    }

    /// New account without a password. The account is only created at `finish`.
    pub async fn passkey_signup_start(&self, username: &str) -> Result<(Uuid, CreationChallengeResponse), AuthError> {
        let mgr = self.passkey_mgr()?;
        let username = normalize_username(username)?;
        if self.inner.store.user_by_username(&username).await?.is_some() {
            return Err(AuthError::UsernameTaken);
        }
        let user_id = Uuid::new_v4();
        let (mut ccr, reg) = mgr.webauthn.start_passkey_registration(user_id, &username, &username, None)?;
        require_discoverable(&mut ccr);
        let id = self.put_ceremony(Some(user_id), KIND_SIGNUP, &SignupState { username, reg }).await?;
        Ok((id, ccr))
    }

    /// Creates the account and passkey and returns a full session right away.
    async fn passkey_signup_finish_inner(
        &self,
        ceremony: Uuid,
        cred: &RegisterPublicKeyCredential,
        name: &str,
    ) -> Result<(UserId, SessionToken), AuthError> {
        let mgr = self.passkey_mgr()?;
        let (user_id, st): (_, SignupState) = self.take_ceremony(ceremony, KIND_SIGNUP, None).await?;
        let user_id = user_id.ok_or(AuthError::InvalidChallenge)?;
        let pk = mgr
            .webauthn
            .finish_passkey_registration(cred, &st.reg)
            .map_err(|_| AuthError::InvalidChallenge)?;

        let user = User { id: user_id, username: st.username, password_hash: None, disabled: false, created_at: now() };
        match self.inner.store.create_user(&user).await {
            Ok(()) => {}
            Err(StoreError::Conflict(_)) => return Err(AuthError::UsernameTaken),
            Err(e) => return Err(e.into()),
        }
        if let Err(e) = self.store_passkey(user_id, &pk, name).await {
            // Do not leave an account behind without any credential.
            let _ = self.inner.store.delete_user(user_id).await;
            return Err(e);
        }
        Ok((user_id, self.create_session(user_id, AuthLevel::Full).await?))
    }

    /// Removes a passkey. Refuses if it is the last credential of an account
    /// without a password (the user would lock themselves out).
    async fn passkey_remove_inner(&self, fresh: &RecentAuth, passkey_id: Uuid) -> Result<(), AuthError> {
        let user = self.active_user(fresh.user_id()).await?;
        let keys = self.inner.store.passkeys_for_user(user.id).await?;
        if !keys.iter().any(|k| k.id == passkey_id) {
            return Err(AuthError::NotConfigured);
        }
        if user.password_hash.is_none() && keys.len() <= 1 {
            return Err(AuthError::LastCredential);
        }
        self.inner.store.passkey_delete(user.id, passkey_id).await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Usernameless login
    // ------------------------------------------------------------------

    pub async fn passkey_login_start(&self) -> Result<(Uuid, RequestChallengeResponse), AuthError> {
        let mgr = self.passkey_mgr()?;
        let (rcr, state) = mgr.webauthn.start_discoverable_authentication()?;
        let id = self.put_ceremony(None, KIND_LOGIN, &state).await?;
        Ok((id, rcr))
    }

    async fn passkey_login_finish_inner(&self, ceremony: Uuid, cred: &PublicKeyCredential) -> Result<SessionToken, AuthError> {
        let mgr = self.passkey_mgr()?;
        let (_, state): (_, DiscoverableAuthentication) = self.take_ceremony(ceremony, KIND_LOGIN, None).await?;

        // The user handle in the response is the user id used at registration.
        let (user_id, cred_id) = mgr
            .webauthn
            .identify_discoverable_authentication(cred)
            .map_err(|_| AuthError::InvalidCredentials)?;
        let user = self.active_user(user_id).await?;

        let keys = self.load_passkeys(user.id).await?;
        let used = keys.iter().find(|(_, pk)| pk.cred_id() == cred_id).ok_or(AuthError::InvalidCredentials)?;
        let used = DiscoverableKey::from(&used.1);
        let result = mgr
            .webauthn
            .finish_discoverable_authentication_v2(cred, state, &used)
            .map_err(|_| AuthError::InvalidCredentials)?;

        self.record_use(keys, &result).await?;
        self.create_session(user.id, AuthLevel::Full).await
    }

    // ------------------------------------------------------------------
    // Passkey as a second factor or as re-auth (both bound to a session)
    // ------------------------------------------------------------------

    async fn targeted_start(
        &self,
        kind: &str,
        user: UserId,
        session_token_hash: String,
    ) -> Result<(Uuid, RequestChallengeResponse), AuthError> {
        let mgr = self.passkey_mgr()?;
        let keys: Vec<Passkey> = self.load_passkeys(user).await?.into_iter().map(|(_, p)| p).collect();
        if keys.is_empty() {
            return Err(AuthError::NotConfigured);
        }
        let (rcr, state) = mgr.webauthn.start_passkey_authentication(&keys)?;
        let id = self.put_ceremony(Some(user), kind, &TargetedState { state, session_token_hash }).await?;
        Ok((id, rcr))
    }

    async fn targeted_finish(
        &self,
        kind: &str,
        ceremony: Uuid,
        token: &SessionToken,
        cred: &PublicKeyCredential,
    ) -> Result<UserId, AuthError> {
        let mgr = self.passkey_mgr()?;
        let (user, st): (_, TargetedState) = self.take_ceremony(ceremony, kind, None).await?;
        let user = user.ok_or(AuthError::InvalidChallenge)?;
        if st.session_token_hash != token.hash() {
            return Err(AuthError::InvalidChallenge);
        }
        let result = mgr
            .webauthn
            .finish_passkey_authentication(cred, &st.state)
            .map_err(|_| AuthError::InvalidCredentials)?;
        self.active_user(user).await?;
        self.record_use(self.load_passkeys(user).await?, &result).await?;
        Ok(user)
    }

    pub async fn passkey_mfa_start(&self, pending: &SessionToken) -> Result<(Uuid, RequestChallengeResponse), AuthError> {
        let rec = self.load_session(pending, AuthLevel::PendingMfa).await?;
        self.targeted_start(KIND_MFA, rec.user_id, rec.token_hash).await
    }

    async fn passkey_mfa_finish_inner(
        &self,
        pending: &SessionToken,
        ceremony: Uuid,
        cred: &PublicKeyCredential,
    ) -> Result<SessionToken, AuthError> {
        let user = self.targeted_finish(KIND_MFA, ceremony, pending, cred).await?;
        let rec = self.load_session(pending, AuthLevel::PendingMfa).await?;
        if rec.user_id != user {
            return Err(AuthError::InvalidChallenge);
        }
        self.promote(&rec).await
    }

    pub async fn passkey_reauth_start(&self, token: &SessionToken) -> Result<(Uuid, RequestChallengeResponse), AuthError> {
        let rec = self.load_session(token, AuthLevel::Full).await?;
        self.targeted_start(KIND_REAUTH, rec.user_id, rec.token_hash).await
    }

    async fn passkey_reauth_finish_inner(
        &self,
        token: &SessionToken,
        ceremony: Uuid,
        cred: &PublicKeyCredential,
    ) -> Result<(), AuthError> {
        let user = self.targeted_finish(KIND_REAUTH, ceremony, token, cred).await?;
        let rec = self.load_session(token, AuthLevel::Full).await?;
        if rec.user_id != user {
            return Err(AuthError::InvalidChallenge);
        }
        self.mark_authenticated(&rec).await
    }
}

// ----------------------------------------------------------------------
// Public API with audit events (the `_inner` functions above do the work)
// ----------------------------------------------------------------------

impl Auth {
    async fn session_user(&self, token: &SessionToken) -> Option<UserId> {
        self.inner.store.session_get(&token.hash()).await.ok().flatten().map(|r| r.user_id)
    }

    /// Step 2 of adding a passkey to an existing account (after `passkey_register_start`).
    pub async fn passkey_register_finish(
        &self,
        user: UserId,
        ceremony: Uuid,
        cred: &RegisterPublicKeyCredential,
        name: &str,
    ) -> Result<Uuid, AuthError> {
        let r = self.passkey_register_finish_inner(user, ceremony, cred, name).await;
        let details = match &r {
            Ok(id) => json!({ "passkey_id": id }),
            Err(e) => json!({ "reason": e.code() }),
        };
        self.emit(events::PASSKEY_ADDED, Some(user), r.is_ok(), details).await;
        r
    }

    /// New account without a password. Creates the account and passkey and returns a full session right away.
    /// In an invite-only setup do NOT use this (open registration) but `passkey-enrollment`.
    pub async fn passkey_signup_finish(
        &self,
        ceremony: Uuid,
        cred: &RegisterPublicKeyCredential,
        name: &str,
    ) -> Result<(UserId, SessionToken), AuthError> {
        let r = self.passkey_signup_finish_inner(ceremony, cred, name).await;
        match &r {
            Ok((user, _)) => self.emit(events::USER_REGISTERED, Some(*user), true, json!({ "method": "passkey" })).await,
            Err(e) => {
                self.emit(events::USER_REGISTERED, None, false, json!({ "method": "passkey", "reason": e.code() })).await
            }
        }
        r
    }

    /// Removes a passkey. Refuses the last credential of an account without a password.
    pub async fn passkey_remove(&self, fresh: &RecentAuth, passkey_id: Uuid) -> Result<(), AuthError> {
        let r = self.passkey_remove_inner(fresh, passkey_id).await;
        self.emit(events::PASSKEY_REMOVED, Some(fresh.user_id()), r.is_ok(), json!({ "passkey_id": passkey_id })).await;
        r
    }

    /// Finishes a usernameless passkey login (after `passkey_login_start`).
    pub async fn passkey_login_finish(&self, ceremony: Uuid, cred: &PublicKeyCredential) -> Result<SessionToken, AuthError> {
        let r = self.passkey_login_finish_inner(ceremony, cred).await;
        match &r {
            Ok(t) => {
                let user = self.session_user(t).await;
                self.emit(events::LOGIN, user, true, json!({ "method": "passkey", "mfa_required": false })).await
            }
            Err(e) => self.emit(events::LOGIN, None, false, json!({ "method": "passkey", "reason": e.code() })).await,
        }
        r
    }

    /// Passkey as a second factor after a password or magic link.
    pub async fn passkey_mfa_finish(
        &self,
        pending: &SessionToken,
        ceremony: Uuid,
        cred: &PublicKeyCredential,
    ) -> Result<SessionToken, AuthError> {
        let r = self.passkey_mfa_finish_inner(pending, ceremony, cred).await;
        match &r {
            Ok(t) => {
                let user = self.session_user(t).await;
                self.emit(events::MFA, user, true, json!({ "method": "passkey" })).await
            }
            Err(e) => self.emit(events::MFA, None, false, json!({ "method": "passkey", "reason": e.code() })).await,
        }
        r
    }

    /// Re-auth (sudo mode) with a passkey.
    pub async fn passkey_reauth_finish(
        &self,
        token: &SessionToken,
        ceremony: Uuid,
        cred: &PublicKeyCredential,
    ) -> Result<(), AuthError> {
        let r = self.passkey_reauth_finish_inner(token, ceremony, cred).await;
        let user = self.session_user(token).await;
        let details = match &r {
            Ok(()) => json!({ "method": "passkey" }),
            Err(e) => json!({ "method": "passkey", "reason": e.code() }),
        };
        self.emit(events::REAUTH, user, r.is_ok(), details).await;
        r
    }
}

// ----------------------------------------------------------------------
// Device management
// ----------------------------------------------------------------------

/// For a "my devices" page.
#[derive(Debug, Clone)]
pub struct PasskeyInfo {
    pub id: Uuid,
    pub name: String,
    pub created_at: time::OffsetDateTime,
    pub last_used_at: Option<time::OffsetDateTime>,
}

impl Auth {
    pub async fn list_passkeys(&self, user: UserId) -> Result<Vec<PasskeyInfo>, AuthError> {
        Ok(self
            .inner
            .store
            .passkeys_for_user(user)
            .await?
            .into_iter()
            .map(|p| PasskeyInfo { id: p.id, name: p.name, created_at: p.created_at, last_used_at: p.last_used_at })
            .collect())
    }
}

// ----------------------------------------------------------------------
// Enrollment links (feature `passkey-enrollment`): invite, add a device, recovery
// ----------------------------------------------------------------------

#[cfg(feature = "passkey-enrollment")]
pub use enrollment::{EnrollmentInfo, EnrollmentKind, EnrollmentLink};

#[cfg(feature = "passkey-enrollment")]
mod enrollment {
    use time::OffsetDateTime;

    use super::*;
    use crate::auth::{
        session::LinkToken,
        store::{LinkPurpose, LinkRecord},
    };

    const KIND_ENROLL: &str = "passkey_enroll";

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum EnrollmentKind {
        /// First passkey for a new, invited account.
        Invite,
        /// All devices lost: a new passkey (and by default the old ones gone) and all sessions revoked.
        Recovery,
        /// Another device for an existing account, requested from a signed-in session.
        AddDevice,
    }

    impl EnrollmentKind {
        fn purpose(self) -> LinkPurpose {
            match self {
                Self::Invite => LinkPurpose::PasskeyInvite,
                Self::Recovery => LinkPurpose::PasskeyRecovery,
                Self::AddDevice => LinkPurpose::PasskeyAddDevice,
            }
        }

        fn from_purpose(p: LinkPurpose) -> Option<Self> {
            match p {
                LinkPurpose::PasskeyInvite => Some(Self::Invite),
                LinkPurpose::PasskeyRecovery => Some(Self::Recovery),
                LinkPurpose::PasskeyAddDevice => Some(Self::AddDevice),
                _ => None,
            }
        }

        const ALL: [Self; 3] = [Self::Invite, Self::Recovery, Self::AddDevice];
    }

    /// YOU give the token to the user (QR code, chat, in person, or through your own mailer).
    pub struct EnrollmentLink {
        pub token: LinkToken,
        pub kind: EnrollmentKind,
        pub expires_at: OffsetDateTime,
    }

    /// For the enrollment page: who is this link for, and what does it do?
    #[derive(Debug, Clone)]
    pub struct EnrollmentInfo {
        pub kind: EnrollmentKind,
        pub username: String,
        pub expires_at: OffsetDateTime,
    }

    #[derive(Serialize, Deserialize)]
    struct EnrollState {
        reg: PasskeyRegistration,
        token_hash: String,
    }

    impl Auth {
        /// Creates an account without any credential: not usable until a passkey is registered through
        /// an `Invite` link. Authorization (who may invite?) is up to you.
        pub async fn create_invited_user(&self, username: &str) -> Result<UserId, AuthError> {
            let username = normalize_username(username)?;
            let user = User { id: Uuid::new_v4(), username, password_hash: None, disabled: false, created_at: now() };
            match self.inner.store.create_user(&user).await {
                Ok(()) => Ok(user.id),
                Err(StoreError::Conflict(_)) => Err(AuthError::UsernameTaken),
                Err(e) => Err(e.into()),
            }
        }

        /// Issues an enrollment link for an existing account (a new link replaces the previous one of the same kind).
        ///
        /// NOTE: the crate does not check here WHO may do this. Only call it after your own
        /// authorization check (an admin, for example, with `RecentAuth`) and log it (audit trail).
        /// For self-service use [`Auth::issue_add_device_link`].
        async fn issue_enrollment_link_inner(&self, user: UserId, kind: EnrollmentKind) -> Result<EnrollmentLink, AuthError> {
            let u = self.active_user(user).await.map_err(|_| AuthError::NotConfigured)?;
            if kind == EnrollmentKind::Invite
                && (u.password_hash.is_some() || !self.inner.store.passkeys_for_user(u.id).await?.is_empty())
            {
                return Err(AuthError::AlreadyConfigured);
            }
            let cfg = &self.inner.cfg;
            let ttl = match kind {
                EnrollmentKind::Invite => cfg.invite_link_ttl,
                EnrollmentKind::Recovery => cfg.recovery_link_ttl,
                EnrollmentKind::AddDevice => cfg.add_device_link_ttl,
            };
            let token = LinkToken::generate();
            let now = now();
            let expires_at = now + ttl;
            self.inner.store.link_delete_for_user(u.id, kind.purpose()).await?;
            self.inner
                .store
                .link_insert(&LinkRecord {
                    token_hash: token.hash(),
                    user_id: u.id,
                    purpose: kind.purpose(),
                    binding_hash: None,
                    created_at: now,
                    expires_at,
                })
                .await?;
            Ok(EnrollmentLink { token, kind, expires_at })
        }

        /// Self-service: a link (or QR code) to add a new device to your own account.
        pub async fn issue_add_device_link(&self, fresh: &RecentAuth) -> Result<EnrollmentLink, AuthError> {
            self.issue_enrollment_link(fresh.user_id(), EnrollmentKind::AddDevice).await
        }

        async fn peek_enrollment(&self, token: &LinkToken) -> Result<(LinkRecord, EnrollmentKind), AuthError> {
            let hash = token.hash();
            let rec = self.inner.store.link_get(&hash).await?.ok_or(AuthError::InvalidChallenge)?;
            let kind = EnrollmentKind::from_purpose(rec.purpose).ok_or(AuthError::InvalidChallenge)?;
            if rec.expires_at <= now() {
                self.inner.store.link_consume(&hash).await?;
                return Err(AuthError::InvalidChallenge);
            }
            Ok((rec, kind))
        }

        /// Does not consume the link.
        pub async fn check_enrollment_token(&self, token: &LinkToken) -> Result<EnrollmentInfo, AuthError> {
            let (rec, kind) = self.peek_enrollment(token).await?;
            let u = self.active_user(rec.user_id).await.map_err(|_| AuthError::InvalidChallenge)?;
            Ok(EnrollmentInfo { kind, username: u.username, expires_at: rec.expires_at })
        }

        /// Step 1: the browser gets the challenge. Does not consume the link yet, so a failed or
        /// aborted attempt does not cost a new link.
        pub async fn passkey_enroll_start(&self, token: &LinkToken) -> Result<(Uuid, CreationChallengeResponse), AuthError> {
            let mgr = self.passkey_mgr()?;
            let (rec, _) = self.peek_enrollment(token).await?;
            let u = self.active_user(rec.user_id).await.map_err(|_| AuthError::InvalidChallenge)?;
            let exclude: Vec<CredentialID> =
                self.load_passkeys(u.id).await?.iter().map(|(_, pk)| pk.cred_id().clone()).collect();
            let (mut ccr, reg) = mgr.webauthn.start_passkey_registration(u.id, &u.username, &u.username, Some(exclude))?;
            require_discoverable(&mut ccr);
            let id = self.put_ceremony(Some(u.id), KIND_ENROLL, &EnrollState { reg, token_hash: token.hash() }).await?;
            Ok((id, ccr))
        }

        /// Step 2: verifies the passkey, consumes the link, stores the passkey and returns a full session.
        ///
        /// `Recovery` replaces all old passkeys (by default) and revokes all sessions and refresh tokens.
        async fn passkey_enroll_finish_inner(
            &self,
            token: &LinkToken,
            ceremony: Uuid,
            cred: &RegisterPublicKeyCredential,
            name: &str,
        ) -> Result<(UserId, SessionToken), AuthError> {
            let mgr = self.passkey_mgr()?;
            let (user, st): (_, EnrollState) = self.take_ceremony(ceremony, KIND_ENROLL, None).await?;
            let user = user.ok_or(AuthError::InvalidChallenge)?;
            if st.token_hash != token.hash() {
                return Err(AuthError::InvalidChallenge);
            }
            let (rec, kind) = self.peek_enrollment(token).await?;
            if rec.user_id != user {
                return Err(AuthError::InvalidChallenge);
            }
            let pk = mgr
                .webauthn
                .finish_passkey_registration(cred, &st.reg)
                .map_err(|_| AuthError::InvalidChallenge)?;

            // Consume atomically before anything is stored: exactly one winner among parallel attempts.
            self.inner.store.link_consume(&token.hash()).await?.ok_or(AuthError::InvalidChallenge)?;
            let u = self.active_user(user).await.map_err(|_| AuthError::InvalidChallenge)?;

            let old = self.inner.store.passkeys_for_user(user).await?;
            self.store_passkey(user, &pk, name).await?;

            if kind == EnrollmentKind::Recovery {
                if self.inner.cfg.recovery_replaces_passkeys {
                    for o in old {
                        self.inner.store.passkey_delete(user, o.id).await?;
                    }
                }
                self.revoke_all_sessions(user).await?;
            }
            if kind != EnrollmentKind::AddDevice {
                // The invitation or recovery is done: other outstanding enrollment links lapse.
                for k in EnrollmentKind::ALL {
                    self.inner.store.link_delete_for_user(user, k.purpose()).await?;
                }
            }

            let session = self.create_session(u.id, AuthLevel::Full).await?;
            self.emit(events::ENROLLMENT_COMPLETED, Some(u.id), true, json!({ "kind": kind })).await;
            Ok((u.id, session))
        }
    }

    impl Auth {
        /// Issues an enrollment link for an existing account (a new link replaces the previous one of the same kind).
        ///
        /// NOTE: the crate does not check here WHO may do this. Only call it after your own
        /// authorization check (an admin, for example, with `RecentAuth`). The issue is logged
        /// (`auth.enrollment.issued`); the actor is the signed-in admin from the request context.
        /// For self-service use [`Auth::issue_add_device_link`].
        pub async fn issue_enrollment_link(&self, user: UserId, kind: EnrollmentKind) -> Result<EnrollmentLink, AuthError> {
            let r = self.issue_enrollment_link_inner(user, kind).await;
            self.emit(events::ENROLLMENT_ISSUED, Some(user), r.is_ok(), json!({ "kind": kind })).await;
            r
        }

        /// Step 2: verifies the passkey, consumes the link, stores the passkey and returns a full session.
        ///
        /// `Recovery` replaces all old passkeys (by default) and revokes all sessions and refresh tokens.
        pub async fn passkey_enroll_finish(
            &self,
            token: &LinkToken,
            ceremony: Uuid,
            cred: &RegisterPublicKeyCredential,
            name: &str,
        ) -> Result<(UserId, SessionToken), AuthError> {
            let r = self.passkey_enroll_finish_inner(token, ceremony, cred, name).await;
            if let Err(e) = &r {
                self.emit(events::ENROLLMENT_COMPLETED, None, false, json!({ "reason": e.code() })).await;
            }
            r
        }
    }
}
