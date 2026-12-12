-- The sign-in gate of a project (see the hub's gate.rs): whether its domains
-- ask for a hinoko sign-in, and the paths left open.
ALTER TABLE projects
    ADD COLUMN gate_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN gate_open_paths TEXT[] NOT NULL DEFAULT '{}';

-- A code a signed-in browser carries back to a protected domain, exchanged
-- there for a gate session: single-use, short-lived, only its SHA-256 kept.
CREATE TABLE gate_codes (
    code_hash  BYTEA PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    hostname   TEXT NOT NULL,
    -- Where to go back to on that domain: a path, with its query.
    target     TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX gate_codes_expires_at ON gate_codes (expires_at);

-- A browser signed in to one protected domain: that domain's cookie holds a
-- random token, only its SHA-256 is kept. It ends with the hub session that
-- opened it (sign-out, revocation, expiry), and with its project.
CREATE TABLE gate_sessions (
    token_hash BYTEA PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    hostname   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX gate_sessions_session_id ON gate_sessions (session_id);
CREATE INDEX gate_sessions_project_id ON gate_sessions (project_id);
CREATE INDEX gate_sessions_expires_at ON gate_sessions (expires_at);

-- Sign-ins through a project's gate: the project, and the domain signed in to.
ALTER TABLE sign_in_attempts
    ADD COLUMN project_id UUID REFERENCES projects (id) ON DELETE SET NULL,
    ADD COLUMN host TEXT;
