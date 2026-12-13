-- What deploying a project runs, in order, in its folder on the server.
ALTER TABLE projects ADD COLUMN deploy_commands TEXT[] NOT NULL DEFAULT '{}';

-- hinoko updates itself from a detached container, which outlives the
-- agent and hub it recreates (same commands as `SELF_UPDATE` in projects.rs).
UPDATE projects SET deploy_commands = ARRAY[
    'docker rm -f hinoko-self-update >/dev/null 2>&1 || true',
    'docker run -d --name hinoko-self-update -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" docker:cli compose up -d --build --remove-orphans'
] WHERE builtin;

CREATE TABLE deployments (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- running, succeeded or failed
    status TEXT NOT NULL,
    -- The branch or tag switched to first, if any.
    target TEXT,
    started_by UUID REFERENCES users (id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    error TEXT,
    failed_command INT,
    exit_code INT,
    log TEXT NOT NULL DEFAULT ''
);
CREATE INDEX deployments_by_project ON deployments (project_id, started_at DESC);
-- One deployment at a time per project.
CREATE UNIQUE INDEX deployments_one_running ON deployments (project_id) WHERE status = 'running';
