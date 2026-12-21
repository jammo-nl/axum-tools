-- Schema for AnyAuditStore (SQLite and Postgres). The triggers come from ../sqlite or ../postgres.

CREATE TABLE IF NOT EXISTS audit_log (
    seq        BIGINT PRIMARY KEY NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL,
    payload    TEXT,                -- NULL = erased (AuditStore::erase_scope)
    payload_hash TEXT NOT NULL,
    at_ms      BIGINT NOT NULL,
    action     TEXT NOT NULL,
    outcome    TEXT NOT NULL,
    scope      TEXT,
    actor_kind TEXT,
    actor_id   TEXT,
    target_kind TEXT,
    target_id  TEXT
);
CREATE INDEX IF NOT EXISTS audit_log_scope  ON audit_log(scope, seq);
CREATE INDEX IF NOT EXISTS audit_log_action ON audit_log(action, seq);
CREATE INDEX IF NOT EXISTS audit_log_actor  ON audit_log(actor_kind, actor_id, seq);
CREATE INDEX IF NOT EXISTS audit_log_target ON audit_log(target_kind, target_id, seq);
CREATE INDEX IF NOT EXISTS audit_log_at     ON audit_log(at_ms);
