-- What a server's charts and alerts need beyond CPU, memory, disk and network.

-- Each sample's load average, shares of CPU time stolen and waiting for the
-- disk, and swap (hinoko_protocol::MetricSample). None from an older agent.
ALTER TABLE metrics
    ADD COLUMN load1 REAL,
    ADD COLUMN load5 REAL,
    ADD COLUMN load15 REAL,
    ADD COLUMN steal REAL,
    ADD COLUMN iowait REAL,
    ADD COLUMN swap_used BIGINT,
    ADD COLUMN swap_total BIGINT;

-- The inodes and Docker's disk use each server's agent last reported
-- (hinoko_protocol::DiskReport): one row per server, replaced at each report.
CREATE TABLE disk_reports (
    server_id    UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    checked_at   TIMESTAMPTZ NOT NULL,
    inodes_used  BIGINT,
    inodes_total BIGINT,
    -- hinoko_protocol::DockerDiskUsage; NULL when Docker could not be reached.
    docker       JSONB
);

-- Processes the kernel killed for lack of memory (hinoko_protocol::OomKill),
-- kept as long as the metrics.
CREATE TABLE oom_kills (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    at        TIMESTAMPTZ NOT NULL,
    process   TEXT,
    pid       INTEGER,
    container TEXT
);
CREATE INDEX oom_kills_by_server ON oom_kills (server_id, at DESC);
CREATE INDEX oom_kills_by_time ON oom_kills (at);
