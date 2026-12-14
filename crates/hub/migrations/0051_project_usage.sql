-- What each project uses on its server.

-- When each server's agent measured its running containers
-- (hinoko_protocol::UsageReport): a report may hold none. Kept as long as the
-- metrics.
CREATE TABLE usage_reports (
    server_id UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    ts        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (server_id, ts)
);
CREATE INDEX usage_reports_by_time ON usage_reports (ts);

-- What each running container used, at each report, with the project it
-- belonged to then. Kept as long as the metrics.
CREATE TABLE container_usage (
    server_id   UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    -- When the agent measured it.
    ts          TIMESTAMPTZ NOT NULL,
    container   TEXT NOT NULL,
    -- NULL: none of the server's projects, the other containers.
    project_id  UUID REFERENCES projects (id) ON DELETE SET NULL,
    -- Share of the server's CPU, in percent.
    cpu         REAL NOT NULL,
    memory      BIGINT NOT NULL,
    -- Bytes per second; NULL without a network of its own (the host's).
    net_rx      BIGINT,
    net_tx      BIGINT,
    block_read  BIGINT NOT NULL,
    block_write BIGINT NOT NULL,
    PRIMARY KEY (server_id, ts, container)
);
CREATE INDEX container_usage_by_project ON container_usage (project_id, ts)
    WHERE project_id IS NOT NULL;
CREATE INDEX container_usage_by_time ON container_usage (ts);

-- The disk each project of a server takes (hinoko_protocol::ProjectDiskReport),
-- as its agent last measured it every hour: replaced at each report.
CREATE TABLE project_disk (
    server_id  UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    -- NULL: the images and volumes of the other containers.
    project_id UUID REFERENCES projects (id) ON DELETE CASCADE,
    checked_at TIMESTAMPTZ NOT NULL,
    -- NULL: not measured, or Docker could not be reached.
    folder     BIGINT,
    images     BIGINT,
    volumes    BIGINT
);
CREATE INDEX project_disk_by_server ON project_disk (server_id);
