//! SQLite implementation of the `axum-auth` store traits (sqlx, runtime queries: no `DATABASE_URL` needed at compile time).
//!
//! Times are unix seconds (INTEGER), uuids and binary fields are BLOB.

use std::str::FromStr;

use async_trait::async_trait;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow},
    Row, Sqlite, SqlitePool,
};
use time::OffsetDateTime;
use uuid::Uuid;

use axum_auth::{store::*, AuthLevel, EncryptedBlob, StoreError};

const SCHEMA: &str = include_str!("../../migrations/sqlite/auth.sql");

#[derive(Clone)]
pub struct SqliteAuthStore {
    pool: SqlitePool,
}

impl SqliteAuthStore {
    /// Uses your own pool. Set `foreign_keys(true)` on it for cascading deletes
    /// (the store also deletes explicitly, so it works without as well).
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// For example `sqlite://auth.db` or `sqlite::memory:` (note: in-memory is per connection).
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let opts = SqliteConnectOptions::from_str(url)
            .map_err(be)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await.map_err(be)?;
        Ok(Self { pool })
    }

    /// Creates the tables (idempotent). The `auth_` prefix prevents clashes with your own tables.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::raw_sql(SCHEMA).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn be(e: sqlx::Error) -> StoreError {
    if let Some(db) = e.as_database_error() {
        if db.is_unique_violation() {
            return StoreError::Conflict(db.message().to_owned());
        }
    }
    StoreError::backend(e)
}

fn ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

fn dt(v: i64) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::from_unix_timestamp(v).map_err(StoreError::backend)
}

fn dt_opt(v: Option<i64>) -> Result<Option<OffsetDateTime>, StoreError> {
    v.map(dt).transpose()
}

fn g<'r, T>(r: &'r SqliteRow, col: &str) -> Result<T, StoreError>
where
    T: sqlx::Decode<'r, Sqlite> + sqlx::Type<Sqlite>,
{
    r.try_get(col).map_err(be)
}

fn user_row(r: &SqliteRow) -> Result<User, StoreError> {
    Ok(User {
        id: g(r, "id")?,
        username: g(r, "username")?,
        password_hash: g(r, "password_hash")?,
        disabled: g(r, "disabled")?,
        created_at: dt(g(r, "created_at")?)?,
    })
}

fn session_row(r: &SqliteRow) -> Result<SessionRecord, StoreError> {
    let level: String = g(r, "level")?;
    let failed: i64 = g(r, "failed_attempts")?;
    Ok(SessionRecord {
        token_hash: g(r, "token_hash")?,
        user_id: g(r, "user_id")?,
        level: AuthLevel::parse(&level).ok_or_else(|| StoreError::backend("invalid session level"))?,
        refresh_family: g(r, "refresh_family")?,
        created_at: dt(g(r, "created_at")?)?,
        last_seen_at: dt(g(r, "last_seen_at")?)?,
        authenticated_at: dt(g(r, "authenticated_at")?)?,
        expires_at: dt(g(r, "expires_at")?)?,
        failed_attempts: failed.clamp(0, u32::MAX as i64) as u32,
    })
}

fn totp_row(r: &SqliteRow) -> Result<TotpRecord, StoreError> {
    let secret: Vec<u8> = g(r, "secret")?;
    let step: Option<i64> = g(r, "last_used_step")?;
    Ok(TotpRecord {
        user_id: g(r, "user_id")?,
        secret: EncryptedBlob::from_bytes(&secret).map_err(|_| StoreError::backend("corrupt totp secret"))?,
        confirmed: g(r, "confirmed")?,
        last_used_step: step.map(|s| s as u64),
    })
}

fn passkey_row(r: &SqliteRow) -> Result<PasskeyRecord, StoreError> {
    Ok(PasskeyRecord {
        id: g(r, "id")?,
        user_id: g(r, "user_id")?,
        credential_id: g(r, "credential_id")?,
        name: g(r, "name")?,
        data: g(r, "data")?,
        created_at: dt(g(r, "created_at")?)?,
        last_used_at: dt_opt(g(r, "last_used_at")?)?,
    })
}

fn refresh_row(r: &SqliteRow) -> Result<RefreshRecord, StoreError> {
    Ok(RefreshRecord {
        token_hash: g(r, "token_hash")?,
        family_id: g(r, "family_id")?,
        user_id: g(r, "user_id")?,
        authenticated_at: dt(g(r, "authenticated_at")?)?,
        created_at: dt(g(r, "created_at")?)?,
        expires_at: dt(g(r, "expires_at")?)?,
        family_expires_at: dt(g(r, "family_expires_at")?)?,
        used_at: dt_opt(g(r, "used_at")?)?,
    })
}

fn link_row(r: &SqliteRow) -> Result<LinkRecord, StoreError> {
    let purpose: String = g(r, "purpose")?;
    Ok(LinkRecord {
        token_hash: g(r, "token_hash")?,
        user_id: g(r, "user_id")?,
        purpose: LinkPurpose::parse(&purpose).ok_or_else(|| StoreError::backend("invalid link purpose"))?,
        binding_hash: g(r, "binding_hash")?,
        created_at: dt(g(r, "created_at")?)?,
        expires_at: dt(g(r, "expires_at")?)?,
    })
}

// ---------------------------------------------------------------------------
// CoreStore
// ---------------------------------------------------------------------------

#[async_trait]
impl CoreStore for SqliteAuthStore {
    async fn create_user(&self, user: &User) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO auth_users (id, username, password_hash, disabled, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(user.id)
            .bind(&user.username)
            .bind(user.password_hash.as_deref())
            .bind(user.disabled)
            .bind(ts(user.created_at))
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn user_by_id(&self, id: UserId) -> Result<Option<User>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_users WHERE id = ?").bind(id).fetch_optional(&self.pool).await.map_err(be)?;
        row.as_ref().map(user_row).transpose()
    }

    async fn user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_users WHERE username = ?")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(user_row).transpose()
    }

    async fn set_disabled(&self, id: UserId, disabled: bool) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_users SET disabled = ? WHERE id = ?").bind(disabled).bind(id).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn set_password_hash(&self, id: UserId, hash: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_users SET password_hash = ? WHERE id = ?").bind(hash).bind(id).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn delete_user(&self, id: UserId) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        for sql in [
            "DELETE FROM auth_ceremonies WHERE user_id = ?",
            "DELETE FROM auth_links WHERE user_id = ?",
            "DELETE FROM auth_refresh_tokens WHERE user_id = ?",
            "DELETE FROM auth_passkeys WHERE user_id = ?",
            "DELETE FROM auth_recovery_codes WHERE user_id = ?",
            "DELETE FROM auth_totp WHERE user_id = ?",
            "DELETE FROM auth_sessions WHERE user_id = ?",
            "DELETE FROM auth_users WHERE id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *tx).await.map_err(be)?;
        }
        tx.commit().await.map_err(be)
    }

    async fn session_insert(&self, s: &SessionRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_sessions (token_hash, user_id, level, refresh_family, created_at, last_seen_at, \
             authenticated_at, expires_at, failed_attempts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&s.token_hash)
        .bind(s.user_id)
        .bind(s.level.as_str())
        .bind(s.refresh_family)
        .bind(ts(s.created_at))
        .bind(ts(s.last_seen_at))
        .bind(ts(s.authenticated_at))
        .bind(ts(s.expires_at))
        .bind(s.failed_attempts as i64)
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn session_get(&self, token_hash: &str) -> Result<Option<SessionRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_sessions WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(session_row).transpose()
    }

    async fn session_delete(&self, token_hash: &str) -> Result<bool, StoreError> {
        let r = sqlx::query("DELETE FROM auth_sessions WHERE token_hash = ?").bind(token_hash).execute(&self.pool).await.map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn session_touch(&self, token_hash: &str, last_seen_at: OffsetDateTime, expires_at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?")
            .bind(ts(last_seen_at))
            .bind(ts(expires_at))
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn session_mark_authenticated(&self, token_hash: &str, at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_sessions SET authenticated_at = ?, failed_attempts = 0 WHERE token_hash = ?")
            .bind(ts(at))
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn session_register_failure(&self, token_hash: &str) -> Result<u32, StoreError> {
        let row = sqlx::query("UPDATE auth_sessions SET failed_attempts = failed_attempts + 1 WHERE token_hash = ? RETURNING failed_attempts")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        match row {
            Some(r) => {
                let n: i64 = g(&r, "failed_attempts")?;
                Ok(n.clamp(0, u32::MAX as i64) as u32)
            }
            None => Ok(u32::MAX),
        }
    }

    async fn sessions_delete_for_user(&self, user: UserId, except: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_sessions WHERE user_id = ? AND (? IS NULL OR token_hash <> ?)")
            .bind(user)
            .bind(except)
            .bind(except)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn ceremony_insert(&self, c: &Ceremony) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO auth_ceremonies (id, user_id, kind, state, expires_at) VALUES (?, ?, ?, ?, ?)")
            .bind(c.id)
            .bind(c.user_id)
            .bind(&c.kind)
            .bind(&c.state)
            .bind(ts(c.expires_at))
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn ceremony_take(&self, id: Uuid) -> Result<Option<Ceremony>, StoreError> {
        let row = sqlx::query("DELETE FROM auth_ceremonies WHERE id = ? RETURNING id, user_id, kind, state, expires_at")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.map(|r| {
            Ok(Ceremony {
                id: g(&r, "id")?,
                user_id: g(&r, "user_id")?,
                kind: g(&r, "kind")?,
                state: g(&r, "state")?,
                expires_at: dt(g(&r, "expires_at")?)?,
            })
        })
        .transpose()
    }

    async fn purge_expired(&self, now: OffsetDateTime) -> Result<(), StoreError> {
        for sql in [
            "DELETE FROM auth_sessions WHERE expires_at <= ?",
            "DELETE FROM auth_ceremonies WHERE expires_at <= ?",
            "DELETE FROM auth_refresh_tokens WHERE expires_at <= ?",
            "DELETE FROM auth_links WHERE expires_at <= ?",
        ] {
            sqlx::query(sql).bind(ts(now)).execute(&self.pool).await.map_err(be)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// TotpStore
// ---------------------------------------------------------------------------

#[async_trait]
impl TotpStore for SqliteAuthStore {
    async fn totp_get(&self, user: UserId) -> Result<Option<TotpRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_totp WHERE user_id = ?").bind(user).fetch_optional(&self.pool).await.map_err(be)?;
        row.as_ref().map(totp_row).transpose()
    }

    async fn totp_upsert(&self, rec: &TotpRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_totp (user_id, secret, confirmed, last_used_step) VALUES (?, ?, ?, ?) \
             ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, confirmed = excluded.confirmed, \
             last_used_step = excluded.last_used_step",
        )
        .bind(rec.user_id)
        .bind(rec.secret.to_bytes())
        .bind(rec.confirmed)
        .bind(rec.last_used_step.map(|s| s as i64))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn totp_confirm(&self, user: UserId) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_totp SET confirmed = 1 WHERE user_id = ?").bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn totp_mark_used(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        let r = sqlx::query("UPDATE auth_totp SET last_used_step = ? WHERE user_id = ? AND (last_used_step IS NULL OR last_used_step < ?)")
            .bind(step as i64)
            .bind(user)
            .bind(step as i64)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected() == 1)
    }

    async fn totp_delete(&self, user: UserId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_totp WHERE user_id = ?").bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn recovery_codes_replace(&self, user: UserId, code_hashes: &[String]) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        sqlx::query("DELETE FROM auth_recovery_codes WHERE user_id = ?").bind(user).execute(&mut *tx).await.map_err(be)?;
        for h in code_hashes {
            sqlx::query("INSERT INTO auth_recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user)
                .bind(h)
                .execute(&mut *tx)
                .await
                .map_err(be)?;
        }
        tx.commit().await.map_err(be)
    }

    async fn recovery_code_consume(&self, user: UserId, code_hash: &str) -> Result<bool, StoreError> {
        let r = sqlx::query("UPDATE auth_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL")
            .bind(ts(OffsetDateTime::now_utc()))
            .bind(user)
            .bind(code_hash)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected() == 1)
    }

    async fn recovery_codes_remaining(&self, user: UserId) -> Result<usize, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM auth_recovery_codes WHERE user_id = ? AND used_at IS NULL")
            .bind(user)
            .fetch_one(&self.pool)
            .await
            .map_err(be)?;
        let n: i64 = g(&row, "n")?;
        Ok(n.max(0) as usize)
    }
}

// ---------------------------------------------------------------------------
// PasskeyStore
// ---------------------------------------------------------------------------

#[async_trait]
impl PasskeyStore for SqliteAuthStore {
    async fn passkey_insert(&self, p: &PasskeyRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_passkeys (id, user_id, credential_id, name, data, created_at, last_used_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(p.id)
        .bind(p.user_id)
        .bind(&p.credential_id)
        .bind(&p.name)
        .bind(&p.data)
        .bind(ts(p.created_at))
        .bind(p.last_used_at.map(ts))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn passkeys_for_user(&self, user: UserId) -> Result<Vec<PasskeyRecord>, StoreError> {
        let rows = sqlx::query("SELECT * FROM auth_passkeys WHERE user_id = ? ORDER BY created_at")
            .bind(user)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(passkey_row).collect()
    }

    async fn passkey_update(&self, id: Uuid, data: &[u8], last_used_at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_passkeys SET data = ?, last_used_at = ? WHERE id = ?")
            .bind(data)
            .bind(ts(last_used_at))
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn passkey_delete(&self, user: UserId, id: Uuid) -> Result<bool, StoreError> {
        let r = sqlx::query("DELETE FROM auth_passkeys WHERE id = ? AND user_id = ?").bind(id).bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(r.rows_affected() > 0)
    }
}

// ---------------------------------------------------------------------------
// RefreshStore
// ---------------------------------------------------------------------------

#[async_trait]
impl RefreshStore for SqliteAuthStore {
    async fn refresh_insert(&self, r: &RefreshRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_refresh_tokens (token_hash, family_id, user_id, authenticated_at, created_at, \
             expires_at, family_expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&r.token_hash)
        .bind(r.family_id)
        .bind(r.user_id)
        .bind(ts(r.authenticated_at))
        .bind(ts(r.created_at))
        .bind(ts(r.expires_at))
        .bind(ts(r.family_expires_at))
        .bind(r.used_at.map(ts))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn refresh_get(&self, token_hash: &str) -> Result<Option<RefreshRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_refresh_tokens WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(refresh_row).transpose()
    }

    async fn refresh_consume(&self, token_hash: &str, now: OffsetDateTime) -> Result<RefreshConsume, StoreError> {
        // Atomic: only the first call sees used_at IS NULL.
        let row = sqlx::query("UPDATE auth_refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL RETURNING *")
            .bind(ts(now))
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        if let Some(r) = row {
            return Ok(RefreshConsume::Fresh(refresh_row(&r)?));
        }
        Ok(match self.refresh_get(token_hash).await? {
            Some(rec) => RefreshConsume::AlreadyUsed(rec),
            None => RefreshConsume::NotFound,
        })
    }

    async fn refresh_revoke_family(&self, family: Uuid) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        sqlx::query("DELETE FROM auth_sessions WHERE refresh_family = ?").bind(family).execute(&mut *tx).await.map_err(be)?;
        sqlx::query("DELETE FROM auth_refresh_tokens WHERE family_id = ?").bind(family).execute(&mut *tx).await.map_err(be)?;
        tx.commit().await.map_err(be)
    }

    async fn refresh_revoke_for_user(&self, user: UserId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_refresh_tokens WHERE user_id = ?").bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// LinkStore
// ---------------------------------------------------------------------------

#[async_trait]
impl LinkStore for SqliteAuthStore {
    async fn link_insert(&self, l: &LinkRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_links (token_hash, user_id, purpose, binding_hash, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&l.token_hash)
        .bind(l.user_id)
        .bind(l.purpose.as_str())
        .bind(l.binding_hash.as_deref())
        .bind(ts(l.created_at))
        .bind(ts(l.expires_at))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn link_get(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_links WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(link_row).transpose()
    }

    async fn link_consume(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError> {
        // Atomic: DELETE ... RETURNING, so only one caller gets the token.
        let row = sqlx::query("DELETE FROM auth_links WHERE token_hash = ? RETURNING *")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(link_row).transpose()
    }

    async fn link_recent_count(&self, user: UserId, purpose: LinkPurpose, since: OffsetDateTime) -> Result<usize, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM auth_links WHERE user_id = ? AND purpose = ? AND created_at >= ?")
            .bind(user)
            .bind(purpose.as_str())
            .bind(ts(since))
            .fetch_one(&self.pool)
            .await
            .map_err(be)?;
        let n: i64 = g(&row, "n")?;
        Ok(n.max(0) as usize)
    }

    async fn link_delete_for_user(&self, user: UserId, purpose: LinkPurpose) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_links WHERE user_id = ? AND purpose = ?")
            .bind(user)
            .bind(purpose.as_str())
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }
}
