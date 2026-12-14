-- Dumps of the hub's database (pg_dump, custom format), written by the hub's
-- own agent on the hub's machine, in its backup folder.
CREATE TABLE hub_backups (
    id UUID PRIMARY KEY,
    -- The server the dump is kept on: the hub's own.
    server_id UUID REFERENCES servers (id) ON DELETE SET NULL,
    -- running, succeeded or failed
    status TEXT NOT NULL,
    -- manual or scheduled
    trigger TEXT NOT NULL,
    started_by UUID REFERENCES users (id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    -- The .dump file on the server, once written, and its size in bytes.
    location TEXT,
    size BIGINT,
    error TEXT,
    -- What pg_dump, pg_restore or Docker said on failure.
    detail TEXT
);
CREATE INDEX hub_backups_by_date ON hub_backups (started_at DESC);
-- One at a time.
CREATE UNIQUE INDEX hub_backups_one_running ON hub_backups ((true)) WHERE status = 'running';

-- When the hub's database is backed up on its own, a single row; times in UTC.
CREATE TABLE hub_backup_schedule (
    id BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    -- off, daily or weekly
    frequency TEXT NOT NULL,
    -- Minutes after midnight.
    at_minute INT NOT NULL,
    -- Weekly: 0 for Monday to 6 for Sunday.
    weekday INT NOT NULL DEFAULT 0,
    -- Scheduled backups kept, the newest.
    keep INT NOT NULL,
    -- The next run, while on. A run missed while the hub's agent was offline
    -- stays due and happens once, as soon as possible.
    due_at TIMESTAMPTZ
);
