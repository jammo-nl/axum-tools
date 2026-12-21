//! Postgres implementation of the `axum-auth` store traits (sqlx, runtime queries: no `DATABASE_URL`
//! needed at compile time). Times are `TIMESTAMPTZ`, uuids `UUID`, binary fields `BYTEA`.

use std::str::FromStr;

use async_trait::async_trait;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgRow},
    PgPool, Postgres, Row,
};
use time::OffsetDateTime;
use uuid::Uuid;

use axum_auth::{store::*, AuthLevel, EncryptedBlob, StoreError};

const SCHEMA: &str = include_str!("../../migrations/postgres/auth.sql");

#[derive(Clone)]
pub struct PgAuthStore {
    pool: PgPool,
}

impl PgAuthStore {
    /// Uses your own pool.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Convenience for small apps, for example `postgres://user:pass@localhost/db`. For TLS, enable the sqlx feature
    /// (`tls-rustls` or `tls-native-tls`) in your own `Cargo.toml`.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let opts = PgConnectOptions::from_str(url).map_err(be)?;
        let pool = PgPoolOptions::new().max_connections(8).connect_with(opts).await.map_err(be)?;
        Ok(Self { pool })
    }

    /// Creates the tables (idempotent). The `auth_` prefix prevents clashes with your own tables.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        super::run_migration(&self.pool, SCHEMA).await.map_err(be)
    }

    pub fn pool(&self) -> &PgPool {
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

fn g<'r, T>(r: &'r PgRow, col: &str) -> Result<T, StoreError>
where
    T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>,
{
    r.try_get(col).map_err(be)
}

fn user_row(r: &PgRow) -> Result<User, StoreError> {
    Ok(User {
        id: g(r, "id")?,
        username: g(r, "username")?,
        password_hash: g(r, "password_hash")?,
        disabled: g(r, "disabled")?,
        created_at: g(r, "created_at")?,
    })
}

fn session_row(r: &PgRow) -> Result<SessionRecord, StoreError> {
    let level: String = g(r, "level")?;
    let failed: i32 = g(r, "failed_attempts")?;
    Ok(SessionRecord {
        token_hash: g(r, "token_hash")?,
        user_id: g(r, "user_id")?,
        level: AuthLevel::parse(&level).ok_or_else(|| StoreError::backend("invalid session level"))?,
        refresh_family: g(r, "refresh_family")?,
        created_at: g(r, "created_at")?,
        last_seen_at: g(r, "last_seen_at")?,
        authenticated_at: g(r, "authenticated_at")?,
        expires_at: g(r, "expires_at")?,
        failed_attempts: failed.max(0) as u32,
    })
}

fn totp_row(r: &PgRow) -> Result<TotpRecord, StoreError> {
    let secret: Vec<u8> = g(r, "secret")?;
    let step: Option<i64> = g(r, "last_used_step")?;
    Ok(TotpRecord {
        user_id: g(r, "user_id")?,
        secret: EncryptedBlob::from_bytes(&secret).map_err(|_| StoreError::backend("corrupt totp secret"))?,
        confirmed: g(r, "confirmed")?,
        last_used_step: step.map(|s| s as u64),
    })
}

fn passkey_row(r: &PgRow) -> Result<PasskeyRecord, StoreError> {
    Ok(PasskeyRecord {
        id: g(r, "id")?,
        user_id: g(r, "user_id")?,
        credential_id: g(r, "credential_id")?,
        name: g(r, "name")?,
        data: g(r, "data")?,
        created_at: g(r, "created_at")?,
        last_used_at: g(r, "last_used_at")?,
    })
}

fn refresh_row(r: &PgRow) -> Result<RefreshRecord, StoreError> {
    Ok(RefreshRecord {
        token_hash: g(r, "token_hash")?,
        family_id: g(r, "family_id")?,
        user_id: g(r, "user_id")?,
        authenticated_at: g(r, "authenticated_at")?,
        created_at: g(r, "created_at")?,
        expires_at: g(r, "expires_at")?,
        family_expires_at: g(r, "family_expires_at")?,
        used_at: g(r, "used_at")?,
    })
}

fn link_row(r: &PgRow) -> Result<LinkRecord, StoreError> {
    let purpose: String = g(r, "purpose")?;
    Ok(LinkRecord {
        token_hash: g(r, "token_hash")?,
        user_id: g(r, "user_id")?,
        purpose: LinkPurpose::parse(&purpose).ok_or_else(|| StoreError::backend("invalid link purpose"))?,
        binding_hash: g(r, "binding_hash")?,
        created_at: g(r, "created_at")?,
        expires_at: g(r, "expires_at")?,
    })
}

// ---------------------------------------------------------------------------
// CoreStore
// ---------------------------------------------------------------------------

#[async_trait]
impl CoreStore for PgAuthStore {
    async fn create_user(&self, user: &User) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO auth_users (id, username, password_hash, disabled, created_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(user.id)
            .bind(&user.username)
            .bind(user.password_hash.as_deref())
            .bind(user.disabled)
            .bind(user.created_at)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn user_by_id(&self, id: UserId) -> Result<Option<User>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_users WHERE id = $1").bind(id).fetch_optional(&self.pool).await.map_err(be)?;
        row.as_ref().map(user_row).transpose()
    }

    async fn user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_users WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(user_row).transpose()
    }

    async fn set_disabled(&self, id: UserId, disabled: bool) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_users SET disabled = $1 WHERE id = $2").bind(disabled).bind(id).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn set_password_hash(&self, id: UserId, hash: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_users SET password_hash = $1 WHERE id = $2").bind(hash).bind(id).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn delete_user(&self, id: UserId) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        for sql in [
            "DELETE FROM auth_ceremonies WHERE user_id = $1",
            "DELETE FROM auth_links WHERE user_id = $1",
            "DELETE FROM auth_refresh_tokens WHERE user_id = $1",
            "DELETE FROM auth_passkeys WHERE user_id = $1",
            "DELETE FROM auth_recovery_codes WHERE user_id = $1",
            "DELETE FROM auth_totp WHERE user_id = $1",
            "DELETE FROM auth_sessions WHERE user_id = $1",
            "DELETE FROM auth_users WHERE id = $1",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *tx).await.map_err(be)?;
        }
        tx.commit().await.map_err(be)
    }

    async fn session_insert(&self, s: &SessionRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_sessions (token_hash, user_id, level, refresh_family, created_at, last_seen_at, \
             authenticated_at, expires_at, failed_attempts) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&s.token_hash)
        .bind(s.user_id)
        .bind(s.level.as_str())
        .bind(s.refresh_family)
        .bind(s.created_at)
        .bind(s.last_seen_at)
        .bind(s.authenticated_at)
        .bind(s.expires_at)
        .bind(s.failed_attempts.min(i32::MAX as u32) as i32)
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn session_get(&self, token_hash: &str) -> Result<Option<SessionRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_sessions WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(session_row).transpose()
    }

    async fn session_delete(&self, token_hash: &str) -> Result<bool, StoreError> {
        let r = sqlx::query("DELETE FROM auth_sessions WHERE token_hash = $1").bind(token_hash).execute(&self.pool).await.map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn session_touch(&self, token_hash: &str, last_seen_at: OffsetDateTime, expires_at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_sessions SET last_seen_at = $1, expires_at = $2 WHERE token_hash = $3")
            .bind(last_seen_at)
            .bind(expires_at)
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn session_mark_authenticated(&self, token_hash: &str, at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_sessions SET authenticated_at = $1, failed_attempts = 0 WHERE token_hash = $2")
            .bind(at)
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn session_register_failure(&self, token_hash: &str) -> Result<u32, StoreError> {
        let row = sqlx::query("UPDATE auth_sessions SET failed_attempts = failed_attempts + 1 WHERE token_hash = $1 RETURNING failed_attempts")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        match row {
            Some(r) => {
                let n: i32 = g(&r, "failed_attempts")?;
                Ok(n.max(0) as u32)
            }
            None => Ok(u32::MAX),
        }
    }

    async fn sessions_delete_for_user(&self, user: UserId, except: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_sessions WHERE user_id = $1 AND ($2::text IS NULL OR token_hash <> $2)")
            .bind(user)
            .bind(except)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn ceremony_insert(&self, c: &Ceremony) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO auth_ceremonies (id, user_id, kind, state, expires_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(c.id)
            .bind(c.user_id)
            .bind(&c.kind)
            .bind(&c.state)
            .bind(c.expires_at)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn ceremony_take(&self, id: Uuid) -> Result<Option<Ceremony>, StoreError> {
        let row = sqlx::query("DELETE FROM auth_ceremonies WHERE id = $1 RETURNING id, user_id, kind, state, expires_at")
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
                expires_at: g(&r, "expires_at")?,
            })
        })
        .transpose()
    }

    async fn purge_expired(&self, now: OffsetDateTime) -> Result<(), StoreError> {
        for sql in [
            "DELETE FROM auth_sessions WHERE expires_at <= $1",
            "DELETE FROM auth_ceremonies WHERE expires_at <= $1",
            "DELETE FROM auth_refresh_tokens WHERE expires_at <= $1",
            "DELETE FROM auth_links WHERE expires_at <= $1",
        ] {
            sqlx::query(sql).bind(now).execute(&self.pool).await.map_err(be)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// TotpStore
// ---------------------------------------------------------------------------

#[async_trait]
impl TotpStore for PgAuthStore {
    async fn totp_get(&self, user: UserId) -> Result<Option<TotpRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_totp WHERE user_id = $1").bind(user).fetch_optional(&self.pool).await.map_err(be)?;
        row.as_ref().map(totp_row).transpose()
    }

    async fn totp_upsert(&self, rec: &TotpRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_totp (user_id, secret, confirmed, last_used_step) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, confirmed = excluded.confirmed, \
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
        sqlx::query("UPDATE auth_totp SET confirmed = TRUE WHERE user_id = $1").bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn totp_mark_used(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        let r = sqlx::query("UPDATE auth_totp SET last_used_step = $1 WHERE user_id = $2 AND (last_used_step IS NULL OR last_used_step < $1)")
            .bind(step as i64)
            .bind(user)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected() == 1)
    }

    async fn totp_delete(&self, user: UserId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_totp WHERE user_id = $1").bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }

    async fn recovery_codes_replace(&self, user: UserId, code_hashes: &[String]) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        sqlx::query("DELETE FROM auth_recovery_codes WHERE user_id = $1").bind(user).execute(&mut *tx).await.map_err(be)?;
        for h in code_hashes {
            sqlx::query("INSERT INTO auth_recovery_codes (user_id, code_hash) VALUES ($1, $2)")
                .bind(user)
                .bind(h)
                .execute(&mut *tx)
                .await
                .map_err(be)?;
        }
        tx.commit().await.map_err(be)
    }

    async fn recovery_code_consume(&self, user: UserId, code_hash: &str) -> Result<bool, StoreError> {
        let r = sqlx::query("UPDATE auth_recovery_codes SET used_at = $1 WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL")
            .bind(OffsetDateTime::now_utc())
            .bind(user)
            .bind(code_hash)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected() == 1)
    }

    async fn recovery_codes_remaining(&self, user: UserId) -> Result<usize, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM auth_recovery_codes WHERE user_id = $1 AND used_at IS NULL")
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
impl PasskeyStore for PgAuthStore {
    async fn passkey_insert(&self, p: &PasskeyRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_passkeys (id, user_id, credential_id, name, data, created_at, last_used_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(p.id)
        .bind(p.user_id)
        .bind(&p.credential_id)
        .bind(&p.name)
        .bind(&p.data)
        .bind(p.created_at)
        .bind(p.last_used_at)
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn passkeys_for_user(&self, user: UserId) -> Result<Vec<PasskeyRecord>, StoreError> {
        let rows = sqlx::query("SELECT * FROM auth_passkeys WHERE user_id = $1 ORDER BY created_at")
            .bind(user)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(passkey_row).collect()
    }

    async fn passkey_update(&self, id: Uuid, data: &[u8], last_used_at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query("UPDATE auth_passkeys SET data = $1, last_used_at = $2 WHERE id = $3")
            .bind(data)
            .bind(last_used_at)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }

    async fn passkey_delete(&self, user: UserId, id: Uuid) -> Result<bool, StoreError> {
        let r = sqlx::query("DELETE FROM auth_passkeys WHERE id = $1 AND user_id = $2").bind(id).bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(r.rows_affected() > 0)
    }
}

// ---------------------------------------------------------------------------
// RefreshStore
// ---------------------------------------------------------------------------

#[async_trait]
impl RefreshStore for PgAuthStore {
    async fn refresh_insert(&self, r: &RefreshRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_refresh_tokens (token_hash, family_id, user_id, authenticated_at, created_at, \
             expires_at, family_expires_at, used_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&r.token_hash)
        .bind(r.family_id)
        .bind(r.user_id)
        .bind(r.authenticated_at)
        .bind(r.created_at)
        .bind(r.expires_at)
        .bind(r.family_expires_at)
        .bind(r.used_at)
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn refresh_get(&self, token_hash: &str) -> Result<Option<RefreshRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_refresh_tokens WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(refresh_row).transpose()
    }

    async fn refresh_consume(&self, token_hash: &str, now: OffsetDateTime) -> Result<RefreshConsume, StoreError> {
        // Atomic: a concurrent second UPDATE waits for the first and then no longer sees used_at as NULL.
        let row = sqlx::query("UPDATE auth_refresh_tokens SET used_at = $1 WHERE token_hash = $2 AND used_at IS NULL RETURNING *")
            .bind(now)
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
        sqlx::query("DELETE FROM auth_sessions WHERE refresh_family = $1").bind(family).execute(&mut *tx).await.map_err(be)?;
        sqlx::query("DELETE FROM auth_refresh_tokens WHERE family_id = $1").bind(family).execute(&mut *tx).await.map_err(be)?;
        tx.commit().await.map_err(be)
    }

    async fn refresh_revoke_for_user(&self, user: UserId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_refresh_tokens WHERE user_id = $1").bind(user).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// LinkStore
// ---------------------------------------------------------------------------

#[async_trait]
impl LinkStore for PgAuthStore {
    async fn link_insert(&self, l: &LinkRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO auth_links (token_hash, user_id, purpose, binding_hash, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&l.token_hash)
        .bind(l.user_id)
        .bind(l.purpose.as_str())
        .bind(l.binding_hash.as_deref())
        .bind(l.created_at)
        .bind(l.expires_at)
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn link_get(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError> {
        let row = sqlx::query("SELECT * FROM auth_links WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(link_row).transpose()
    }

    async fn link_consume(&self, token_hash: &str) -> Result<Option<LinkRecord>, StoreError> {
        // Atomic: DELETE ... RETURNING, so only one caller gets the token.
        let row = sqlx::query("DELETE FROM auth_links WHERE token_hash = $1 RETURNING *")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        row.as_ref().map(link_row).transpose()
    }

    async fn link_recent_count(&self, user: UserId, purpose: LinkPurpose, since: OffsetDateTime) -> Result<usize, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM auth_links WHERE user_id = $1 AND purpose = $2 AND created_at >= $3")
            .bind(user)
            .bind(purpose.as_str())
            .bind(since)
            .fetch_one(&self.pool)
            .await
            .map_err(be)?;
        let n: i64 = g(&row, "n")?;
        Ok(n.max(0) as usize)
    }

    async fn link_delete_for_user(&self, user: UserId, purpose: LinkPurpose) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM auth_links WHERE user_id = $1 AND purpose = $2")
            .bind(user)
            .bind(purpose.as_str())
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(())
    }
}
