-- Schema for AnyAuthStore (SQLite and Postgres). Idempotent; run by `AnyAuthStore::migrate()`.
-- Times are unix seconds (UTC), flags 0/1. Uuids and binary values (hex) are TEXT.

CREATE TABLE IF NOT EXISTS auth_users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    disabled      BIGINT NOT NULL DEFAULT 0,
    created_at    BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash       TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    level            TEXT NOT NULL,
    refresh_family   TEXT,
    created_at       BIGINT NOT NULL,
    last_seen_at     BIGINT NOT NULL,
    authenticated_at BIGINT NOT NULL,
    expires_at       BIGINT NOT NULL,
    failed_attempts  BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS auth_sessions_user    ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS auth_sessions_family  ON auth_sessions(refresh_family);
CREATE INDEX IF NOT EXISTS auth_sessions_expires ON auth_sessions(expires_at);

-- No FK on user_id: with passkey signup the user does not exist yet.
CREATE TABLE IF NOT EXISTS auth_ceremonies (
    id         TEXT PRIMARY KEY,
    user_id    TEXT,
    kind       TEXT NOT NULL,
    state      TEXT NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_totp (
    user_id        TEXT PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,
    secret         TEXT NOT NULL,           -- EncryptedBlob::to_bytes(), hex
    confirmed      BIGINT NOT NULL DEFAULT 0,
    last_used_step BIGINT
);

CREATE TABLE IF NOT EXISTS auth_recovery_codes (
    user_id   TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   BIGINT,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS auth_passkeys (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    data          TEXT NOT NULL,
    created_at    BIGINT NOT NULL,
    last_used_at  BIGINT
);
CREATE INDEX IF NOT EXISTS auth_passkeys_user ON auth_passkeys(user_id);

CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
    token_hash        TEXT PRIMARY KEY,
    family_id         TEXT NOT NULL,
    user_id           TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    authenticated_at  BIGINT NOT NULL,
    created_at        BIGINT NOT NULL,
    expires_at        BIGINT NOT NULL,
    family_expires_at BIGINT NOT NULL,
    used_at           BIGINT
);
CREATE INDEX IF NOT EXISTS auth_refresh_family  ON auth_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS auth_refresh_user    ON auth_refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS auth_refresh_expires ON auth_refresh_tokens(expires_at);

CREATE TABLE IF NOT EXISTS auth_links (
    token_hash   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    purpose      TEXT NOT NULL,
    binding_hash TEXT,
    created_at   BIGINT NOT NULL,
    expires_at   BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_links_user    ON auth_links(user_id, purpose, created_at);
CREATE INDEX IF NOT EXISTS auth_links_expires ON auth_links(expires_at);
