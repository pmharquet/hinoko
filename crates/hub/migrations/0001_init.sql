CREATE TABLE servers (
    id            UUID PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    hostname      TEXT NOT NULL,
    os            TEXT NOT NULL,
    ip            TEXT,
    cpu_cores     INTEGER NOT NULL,
    memory_total  BIGINT NOT NULL,
    disk_total    BIGINT NOT NULL,
    agent_version TEXT NOT NULL,
    last_seen     TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE metrics (
    server_id   UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    ts          TIMESTAMPTZ NOT NULL,
    cpu         REAL NOT NULL,
    mem_used    BIGINT NOT NULL,
    disk_used   BIGINT NOT NULL,
    net_rx      BIGINT NOT NULL,
    net_tx      BIGINT NOT NULL,
    uptime_secs BIGINT NOT NULL,
    PRIMARY KEY (server_id, ts)
);
