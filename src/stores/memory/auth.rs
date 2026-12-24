//! In-memory store for tests and prototypes. Not for production.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::{store::*, StoreError};

#[derive(Default)]
struct State {
    users: HashMap<UserId, User>,
    by_name: HashMap<String, UserId>,
    totp: HashMap<UserId, TotpRecord>,
    recovery: HashMap<UserId, Vec<(String, bool)>>,
    sessions: HashMap<String, SessionRecord>,
    ceremonies: HashMap<Uuid, Ceremony>,
    passkeys: HashMap<Uuid, PasskeyRecord>,
    refresh: HashMap<String, RefreshRecord>,
    links: HashMap<String, LinkRecord>,
}

#[derive(Default)]
pub struct MemoryAuthStore {
    s: Mutex<State>,
}

impl MemoryAuthStore {
    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        self.s.lock().map_err(|_| StoreError::backend("mutex poisoned"))
    }
}

#[async_trait]
impl CoreStore for MemoryAuthStore {
    async fn create_user(&self, user: &User) -> Result<(), StoreError> {
        let mut s = self.lock()?;
        if s.by_name.contains_key(&user.username) || s.users.contains_key(&user.id) {
            return Err(StoreError::Conflict("user".into()));
        }
        s.by_name.insert(user.username.clone(), user.id);
        s.users.insert(user.id, user.clone());
        Ok(())
    }

    async fn user_by_id(&self, id: UserId) -> Result<Option<User>, StoreError> {
        Ok(self.lock()?.users.get(&id).cloned())
    }

    async fn user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        let s = self.lock()?;
        Ok(s.by_name.get(username).and_then(|id| s.users.get(id)).cloned())
    }

    async fn set_disabled(&self, id: UserId, disabled: bool) -> Result<(), StoreError> {
        if let Some(u) = self.lock()?.users.get_mut(&id) {
            u.disabled = disabled;
        }
        Ok(())
    }

    async fn set_password_hash(&self, id: UserId, hash: Option<&str>) -> Result<(), StoreError> {
        if let Some(u) = self.lock()?.users.get_mut(&id) {
            u.password_hash = hash.map(str::to_owned);
        }
        Ok(())
    }

    async fn delete_user(&self, id: UserId) -> Result<(), StoreError> {
        let mut s = self.lock()?;
        if let Some(u) = s.users.remove(&id) {
            s.by_name.remove(&u.username);
        }
        s.totp.remove(&id);
        s.recovery.remove(&id);
        s.sessions.retain(|_, r| r.user_id != id);
        s.passkeys.retain(|_, p| p.user_id != id);
        s.refresh.retain(|_, r| r.user_id != id);
        s.links.retain(|_, l| l.user_id != id);
        s.ceremonies.retain(|_, c| c.user_id != Some(id));
        Ok(())
    }

    async fn session_insert(&self, sess: &SessionRecord) -> Result<(), StoreError> {
        self.lock()?.sessions.insert(sess.token_hash.clone(), sess.clone());
        Ok(())
    }

    async fn session_get(&self, token_hash: &str) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self.lock()?.sessions.get(token_hash).cloned())
    }

    async fn session_delete(&self, token_hash: &str) -> Result<bool, StoreError> {
        Ok(self.lock()?.sessions.remove(token_hash).is_some())
    }

    async fn session_touch(&self, token_hash: &str, last_seen_at: OffsetDateTime, expires_at: OffsetDateTime) -> Result<(), StoreError> {
        if let Some(r) = self.lock()?.sessions.get_mut(token_hash) {
            r.last_seen_at = last_seen_at;
            r.expires_at = expires_at;
        }
        Ok(())
    }

    async fn session_mark_authenticated(&self, token_hash: &str, at: OffsetDateTime) -> Result<(), StoreError> {
        if let Some(r) = self.lock()?.sessions.get_mut(token_hash) {
            r.authenticated_at = at;
            r.failed_attempts = 0;
        }
        Ok(())
    }

    async fn session_register_failure(&self, token_hash: &str) -> Result<u32, StoreError> {
        let mut s = self.lock()?;
        Ok(match s.sessions.get_mut(token_hash) {
            Some(r) => {
                r.failed_attempts += 1;
                r.failed_attempts
            }
            None => u32::MAX,
        })
    }

    async fn sessions_delete_for_user(&self, user: UserId, except: Option<&str>) -> Result<(), StoreError> {
        self.lock()?
            .sessions
            .retain(|hash, r| r.user_id != user || except == Some(hash.as_str()));
        Ok(())
    }

    async fn ceremony_insert(&self, c: &Ceremony) -> Result<(), StoreError> {
        self.lock()?.ceremonies.insert(c.id, c.clone());
        Ok(())
    }

    async fn ceremony_take(&self, id: Uuid) -> Result<Option<Ceremony>, StoreError> {
        Ok(self.lock()?.ceremonies.remove(&id))
    }

    async fn purge_expired(&self, now: OffsetDateTime) -> Result<(), StoreError> {
        let mut s = self.lock()?;
        s.sessions.retain(|_, r| r.expires_at > now);
        s.ceremonies.retain(|_, c| c.expires_at > now);
        s.refresh.retain(|_, r| r.expires_at > now);
        s.links.retain(|_, l| l.expires_at > now);
        Ok(())
    }
}

#[async_trait]
impl TotpStore for MemoryAuthStore {
    async fn totp_get(&self, user: UserId) -> Result<Option<TotpRecord>, StoreError> {
        Ok(self.lock()?.totp.get(&user).cloned())
    }

    async fn totp_upsert(&self, rec: &TotpRecord) -> Result<(), StoreError> {
        self.lock()?.totp.insert(rec.user_id, rec.clone());
        Ok(())
    }

    async fn totp_confirm(&self, user: UserId) -> Result<(), StoreError> {
        if let Some(t) = self.lock()?.totp.get_mut(&user) {
            t.confirmed = true;
        }
        Ok(())
    }

    async fn totp_mark_used(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        let mut s = self.lock()?;
        match s.totp.get_mut(&user) {
            Some(t) if t.last_used_step.map_or(true, |last| step > last) => {
                t.last_used_step = Some(step);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn totp_delete(&self, user: UserId) -> Result<(), StoreError> {
        self.lock()?.totp.remove(&user);
        Ok(())
    }

    async fn recovery_codes_replace(&self, user: UserId, code_hashes: &[String]) -> Result<(), StoreError> {
        self.lock()?.recovery.insert(user, code_hashes.iter().map(|h| (h.clone(), false)).collect());
        Ok(())
    }

    async fn recovery_code_consume(&self, user: UserId, code_hash: &str) -> Result<bool, StoreError> {
        let mut s = self.lock()?;
        if let Some(codes) = s.recovery.get_mut(&user) {
            if let Some(c) = codes.iter_mut().find(|c| !c.1 && c.0 == code_hash) {
                c.1 = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn recovery_codes_remaining(&self, user: UserId) -> Result<usize, StoreError> {
        Ok(self.lock()?.recovery.get(&user).map_or(0, |c| c.iter().filter(|c| !c.1).count()))
    }
}

#[async_trait]
impl PasskeyStore for MemoryAuthStore {
    async fn passkey_insert(&self, p: &PasskeyRecord) -> Result<(), StoreError> {
        let mut s = self.lock()?;
        if s.passkeys.values().any(|x| x.credential_id == p.credential_id) {
            return Err(StoreError::Conflict("credential_id".into()));
        }
        s.passkeys.insert(p.id, p.clone());
        Ok(())
    }

    async fn passkeys_for_user(&self, user: UserId) -> Result<Vec<PasskeyRecord>, StoreError> {
        Ok(self.lock()?.passkeys.values().filter(|p| p.user_id == user).cloned().collect())
    }

    async fn passkey_update(&self, id: Uuid, data: &[u8], last_used_at: OffsetDateTime) -> Result<(), StoreError> {
        if let Some(p) = self.lock()?.passkeys.get_mut(&id) {
            p.data = data.to_vec();
            p.last_used_at = Some(last_used_at);
        }
        Ok(())
    }

    async fn passkey_delete(&self, user: UserId, id: Uuid) -> Result<bool, StoreError> {
        let mut s = self.lock()?;
        if s.passkeys.get(&id).is_some_and(|p| p.user_id == user) {
            s.passkeys.remove(&id);
            return Ok(true);
        }
        Ok(false)
    }
}

#[async_trait]
impl RefreshStore for MemoryAuthStore {
    async fn refresh_insert(&self, r: &RefreshRecord) -> Result<(), StoreError> {
        self.lock()?.refresh.insert(r.token_hash.clone(), r.clone());
        Ok(())
    }

    async fn refresh_get(&self, token_hash: &str) -> Result<Option<RefreshRecord>, StoreError> {
        Ok(self.lock()?.refresh.get(token_hash).cloned())
    }

    async fn refresh_consume(&self, token_hash: &str, now: OffsetDateTime) -> Result<RefreshConsume, StoreError> {
        let mut s = self.lock()?;
        Ok(match s.refresh.get_mut(token_hash) {
            None => RefreshConsume::NotFound,
            Some(r) if r.used_at.is_some() => RefreshConsume::AlreadyUsed(r.clone()),
            Some(r) => {
                r.used_at = Some(now);
                RefreshConsume::Fresh(r.clone())
            }
        })
    }

    async fn refresh_revoke_family(&self, family: Uuid) -> Result<(), StoreError> {
        let mut s = self.lock()?;
        s.refresh.retain(|_, r| r.family_id != family);
        s.sessions.retain(|_, r| r.refresh_family != Some(family));
        Ok(())
    }

    async fn refresh_revoke_for_user(&self, user: UserId) -> Result<(), StoreError> {
        self.lock()?.refresh.retain(|_, r| r.user_id != user);
        Ok(())
    }
}

#[async_trait]
impl LinkStore for MemoryAuthStore {
    async fn link_insert(&self, l: &LinkRecord) -> Result<(), StoreError> {
        self.lock()?.links.insert(l.token_hash.clone(), l.clone());
        Ok(())
    }

    async fn link_get(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError> {
        Ok(self.lock()?.links.get(token_hash).cloned())
    }

    async fn link_consume(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError> {
        Ok(self.lock()?.links.remove(token_hash))
    }

    async fn link_recent_count(&self, user: UserId, purpose: LinkPurpose, since: OffsetDateTime) -> Result<usize, StoreError> {
        Ok(self
            .lock()?
            .links
            .values()
            .filter(|l| l.user_id == user && l.purpose == purpose && l.created_at >= since)
            .count())
    }

    async fn link_delete_for_user(&self, user: UserId, purpose: LinkPurpose) -> Result<(), StoreError> {
        self.lock()?.links.retain(|_, l| !(l.user_id == user && l.purpose == purpose));
        Ok(())
    }
}
