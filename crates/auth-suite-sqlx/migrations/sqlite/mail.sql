-- Mail queue (mail-kit, feature `queue`). Times are seconds since 1970.

CREATE TABLE IF NOT EXISTS mail_queue (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    scope      TEXT,
    about      TEXT,
    recipient  TEXT NOT NULL,
    subject    TEXT NOT NULL,
    message    TEXT NOT NULL,       -- empty once it is sent
    status     TEXT NOT NULL,       -- queued | sent | failed
    tries      BIGINT NOT NULL,
    error      TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    next_at    BIGINT NOT NULL,
    sent_at    BIGINT
);
CREATE INDEX IF NOT EXISTS mail_queue_next  ON mail_queue(status, next_at);
CREATE INDEX IF NOT EXISTS mail_queue_scope ON mail_queue(scope);
CREATE INDEX IF NOT EXISTS mail_queue_about ON mail_queue(about);
