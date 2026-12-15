-- Access tokens of a project's sign-in gate (see the hub's gate.rs): a script or
-- another server sends one in the X-Hinoko-Token header to get through the
-- gate of the project's domains without signing in. Only its SHA-256 is kept;
-- revoking it deletes it.
CREATE TABLE gate_tokens (
    id           UUID PRIMARY KEY,
    project_id   UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   BYTEA NOT NULL UNIQUE,
    created_by   UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- None: it never expires.
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    UNIQUE (project_id, name)
);
