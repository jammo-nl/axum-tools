-- Schema for SqliteAuthStore. Idempotent (IF NOT EXISTS); run by `SqliteAuthStore::migrate()`.
-- Times are unix seconds (UTC). Uuids are BLOB(16).

CREATE TABLE IF NOT EXISTS auth_users (
    id            BLOB PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash       TEXT PRIMARY KEY,
    user_id          BLOB NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    level            TEXT NOT NULL,
    refresh_family   BLOB,
    created_at       INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    authenticated_at INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    failed_attempts  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS auth_sessions_user    ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS auth_sessions_family  ON auth_sessions(refresh_family);
CREATE INDEX IF NOT EXISTS auth_sessions_expires ON auth_sessions(expires_at);

-- No FK on user_id: with passkey signup the user does not exist yet.
CREATE TABLE IF NOT EXISTS auth_ceremonies (
    id         BLOB PRIMARY KEY,
    user_id    BLOB,
    kind       TEXT NOT NULL,
    state      BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_totp (
    user_id        BLOB PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,
    secret         BLOB NOT NULL,           -- EncryptedBlob::to_bytes()
    confirmed      INTEGER NOT NULL DEFAULT 0,
    last_used_step INTEGER
);

CREATE TABLE IF NOT EXISTS auth_recovery_codes (
    user_id   BLOB NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS auth_passkeys (
    id            BLOB PRIMARY KEY,
    user_id       BLOB NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    data          BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX IF NOT EXISTS auth_passkeys_user ON auth_passkeys(user_id);

CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
    token_hash        TEXT PRIMARY KEY,
    family_id         BLOB NOT NULL,
    user_id           BLOB NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    authenticated_at  INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    family_expires_at INTEGER NOT NULL,
    used_at           INTEGER
);
CREATE INDEX IF NOT EXISTS auth_refresh_family  ON auth_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS auth_refresh_user    ON auth_refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS auth_refresh_expires ON auth_refresh_tokens(expires_at);

CREATE TABLE IF NOT EXISTS auth_links (
    token_hash   TEXT PRIMARY KEY,
    user_id      BLOB NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    purpose      TEXT NOT NULL,
    binding_hash TEXT,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_links_user    ON auth_links(user_id, purpose, created_at);
CREATE INDEX IF NOT EXISTS auth_links_expires ON auth_links(expires_at);
