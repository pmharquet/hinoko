-- The security checklist each server's agent last reported
-- (hinoko_protocol::SecurityReport): one row per server, replaced at each
-- report. The hub adds its own checks when it reads it.
CREATE TABLE security_reports (
    server_id  UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    checked_at TIMESTAMPTZ NOT NULL,
    -- The checks, as the agent sent them (hinoko_protocol::SecurityCheck).
    checks     JSONB NOT NULL
);
