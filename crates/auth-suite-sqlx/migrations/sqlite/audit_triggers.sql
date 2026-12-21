
-- Append-only: only erasing the content is allowed (payload to NULL, the rest unchanged). A DBA can drop these triggers;
-- the hash chain gives that away.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
WHEN NOT (NEW.payload IS NULL AND NEW.seq IS OLD.seq AND NEW.prev_hash IS OLD.prev_hash AND NEW.hash IS OLD.hash
    AND NEW.payload_hash IS OLD.payload_hash AND NEW.at_ms IS OLD.at_ms AND NEW.action IS OLD.action
    AND NEW.outcome IS OLD.outcome AND NEW.scope IS OLD.scope AND NEW.actor_kind IS OLD.actor_kind
    AND NEW.actor_id IS OLD.actor_id AND NEW.target_kind IS OLD.target_kind AND NEW.target_id IS OLD.target_id)
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
