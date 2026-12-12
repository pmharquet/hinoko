-- Archives of a project's folder, and of its Docker volumes when Docker is
-- there, written on the project's server by its agent.
CREATE TABLE backups (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- running, succeeded or failed
    status TEXT NOT NULL,
    -- manual or scheduled
    trigger TEXT NOT NULL,
    started_by UUID REFERENCES users (id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    -- The .tar.gz file on the server, once written, and its size in bytes.
    location TEXT,
    size BIGINT,
    -- The Docker volumes archived with the folder.
    volumes TEXT[] NOT NULL DEFAULT '{}',
    -- Why the volumes are not in it: no_docker, own_stack or compose_failed.
    folder_only TEXT,
    error TEXT,
    -- The agent's message on failure, or Compose's with compose_failed.
    detail TEXT,
    -- The last restore of the backup: running, succeeded or failed.
    restore_status TEXT,
    restored_by UUID REFERENCES users (id) ON DELETE SET NULL,
    restore_started_at TIMESTAMPTZ,
    restore_finished_at TIMESTAMPTZ,
    restore_error TEXT,
    restore_detail TEXT
);
CREATE INDEX backups_by_project ON backups (project_id, started_at DESC);
-- One backup or restore at a time per project.
CREATE UNIQUE INDEX backups_one_running ON backups (project_id)
    WHERE status = 'running' OR restore_status = 'running';

-- When a project is backed up on its own; times in UTC.
CREATE TABLE backup_schedules (
    project_id UUID PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    -- off, daily or weekly
    frequency TEXT NOT NULL,
    -- Minutes after midnight.
    at_minute INT NOT NULL,
    -- Weekly: 0 for Monday to 6 for Sunday.
    weekday INT NOT NULL DEFAULT 0,
    -- Scheduled backups kept, the newest.
    keep INT NOT NULL,
    -- The next run, while on. A run missed while the server was offline (or
    -- the hub stopped) stays due and happens once, as soon as possible.
    due_at TIMESTAMPTZ
);
CREATE INDEX backup_schedules_due ON backup_schedules (due_at) WHERE due_at IS NOT NULL;
