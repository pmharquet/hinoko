-- A project is a git repository on one of the servers. Its repository state is
-- what the server's agent last reported, kept while the server is offline.
CREATE TABLE projects (
    id         UUID PRIMARY KEY,
    server_id  UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    path       TEXT NOT NULL,
    -- cloning | failed | ready
    state      TEXT NOT NULL,
    -- Why the clone failed, as git put it.
    error      TEXT,
    found      BOOLEAN NOT NULL DEFAULT true,
    -- hinoko_protocol::RepoInfo
    repo       JSONB,
    checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, path)
);
