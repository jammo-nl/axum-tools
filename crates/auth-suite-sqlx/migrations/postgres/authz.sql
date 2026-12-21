CREATE TABLE IF NOT EXISTS authz_roles (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authz_role_permissions (
    role       TEXT NOT NULL REFERENCES authz_roles(name) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    PRIMARY KEY (role, permission)
);
-- scope '' = global
CREATE TABLE IF NOT EXISTS authz_assignments (
    subject    TEXT NOT NULL,
    role       TEXT NOT NULL REFERENCES authz_roles(name) ON DELETE CASCADE,
    scope      TEXT NOT NULL DEFAULT '',
    granted_by TEXT,
    granted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (subject, role, scope)
);
CREATE INDEX IF NOT EXISTS authz_assignments_role ON authz_assignments(role, scope);
