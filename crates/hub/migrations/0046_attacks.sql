-- Attempts to get into the servers and the hub (hinoko_protocol::AttackEvent):
-- what the agents collect (SSH, their reverse proxy) and what the hub sees
-- (its sign-in, its tunnel-only listener).

-- Each attempt as told, kept a few days (attacks::RAW_KEPT): the spike alert
-- reads the last hour from here. `count` alike attempts are one row.
CREATE TABLE attack_events (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- NULL: the hub itself.
    server_id UUID REFERENCES servers (id) ON DELETE CASCADE,
    at        TIMESTAMPTZ NOT NULL,
    -- hinoko_protocol::AttackKind::as_str
    kind      TEXT NOT NULL,
    address   TEXT NOT NULL,
    username  TEXT,
    path      TEXT,
    host      TEXT,
    count     INTEGER NOT NULL CHECK (count > 0)
);
CREATE INDEX attack_events_at ON attack_events (at);
CREATE INDEX attack_events_server_at ON attack_events (server_id, at);

-- The attempts of each address per hour, kept as long as the metrics: what
-- the attacks page counts, maps and ranks.
CREATE TABLE attack_hourly (
    hour      TIMESTAMPTZ NOT NULL,
    server_id UUID REFERENCES servers (id) ON DELETE CASCADE,
    kind      TEXT NOT NULL,
    address   TEXT NOT NULL,
    count     BIGINT NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    UNIQUE NULLS NOT DISTINCT (hour, server_id, kind, address)
);
CREATE INDEX attack_hourly_server_hour ON attack_hourly (server_id, hour);
CREATE INDEX attack_hourly_hour ON attack_hourly (hour);

-- The usernames tried and the paths probed per hour, kept as long as the
-- metrics: which one a row holds follows from its kind.
CREATE TABLE attack_targets_hourly (
    hour      TIMESTAMPTZ NOT NULL,
    server_id UUID REFERENCES servers (id) ON DELETE CASCADE,
    kind      TEXT NOT NULL,
    target    TEXT NOT NULL,
    count     BIGINT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (hour, server_id, kind, target)
);
CREATE INDEX attack_targets_hourly_server_hour ON attack_targets_hourly (server_id, hour);
CREATE INDEX attack_targets_hourly_hour ON attack_targets_hourly (hour);
