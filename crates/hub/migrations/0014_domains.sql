-- The domains of a project: where it can be reached. The last check of each
-- (hinoko_protocol::DomainCheck) is kept with the time it was made.
CREATE TABLE domains (
    id         UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    hostname   TEXT NOT NULL,
    -- The domain shown under the project's name.
    is_primary BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_at TIMESTAMPTZ,
    last_check JSONB
);
-- A domain belongs to one project.
CREATE UNIQUE INDEX domains_by_hostname ON domains (hostname);
CREATE UNIQUE INDEX domains_one_primary ON domains (project_id) WHERE is_primary;
