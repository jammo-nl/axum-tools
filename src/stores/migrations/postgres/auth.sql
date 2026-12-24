-- Schema for PgAuthStore. Idempotent (IF NOT EXISTS); run by `PgAuthStore::migrate()`.

CREATE TABLE IF NOT EXISTS auth_users (
    id            UUID PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    disabled      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash       TEXT PRIMARY KEY,
    user_id          UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    level            TEXT NOT NULL,
    refresh_family   UUID,
    created_at       TIMESTAMPTZ NOT NULL,
    last_seen_at     TIMESTAMPTZ NOT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    failed_attempts  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS auth_sessions_user    ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS auth_sessions_family  ON auth_sessions(refresh_family);
CREATE INDEX IF NOT EXISTS auth_sessions_expires ON auth_sessions(expires_at);

-- No FK on user_id: with passkey signup the user does not exist yet.
CREATE TABLE IF NOT EXISTS auth_ceremonies (
    id         UUID PRIMARY KEY,
    user_id    UUID,
    kind       TEXT NOT NULL,
    state      BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_totp (
    user_id        UUID PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,
    secret         BYTEA NOT NULL,           -- EncryptedBlob::to_bytes()
    confirmed      BOOLEAN NOT NULL DEFAULT FALSE,
    last_used_step BIGINT
);

CREATE TABLE IF NOT EXISTS auth_recovery_codes (
    user_id   UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS auth_passkeys (
    id            UUID PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    data          BYTEA NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    last_used_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS auth_passkeys_user ON auth_passkeys(user_id);

CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
    token_hash        TEXT PRIMARY KEY,
    family_id         UUID NOT NULL,
    user_id           UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    authenticated_at  TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    family_expires_at TIMESTAMPTZ NOT NULL,
    used_at           TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS auth_refresh_family  ON auth_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS auth_refresh_user    ON auth_refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS auth_refresh_expires ON auth_refresh_tokens(expires_at);

CREATE TABLE IF NOT EXISTS auth_links (
    token_hash   TEXT PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    purpose      TEXT NOT NULL,
    binding_hash TEXT,
    created_at   TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_links_user    ON auth_links(user_id, purpose, created_at);
CREATE INDEX IF NOT EXISTS auth_links_expires ON auth_links(expires_at);
