-- The history of each domain (see the hub's domain_history.rs), kept as long
-- as the metrics.

-- What hinoko's reverse proxy served for the domain, minute by minute, as the
-- agent of its server counted it.
CREATE TABLE domain_traffic (
    domain_id UUID NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    -- The minute the count began.
    minute TIMESTAMPTZ NOT NULL,
    requests BIGINT NOT NULL,
    status_2xx BIGINT NOT NULL,
    status_3xx BIGINT NOT NULL,
    status_4xx BIGINT NOT NULL,
    status_5xx BIGINT NOT NULL,
    -- Time to answer, in milliseconds; none without requests.
    latency_p50_ms DOUBLE PRECISION,
    latency_p95_ms DOUBLE PRECISION,
    bytes_in BIGINT NOT NULL,
    bytes_out BIGINT NOT NULL,
    PRIMARY KEY (domain_id, minute)
);
CREATE INDEX domain_traffic_by_minute ON domain_traffic (minute);

-- Every check of the domain.
CREATE TABLE domain_checks (
    domain_id UUID NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    checked_at TIMESTAMPTZ NOT NULL,
    -- What it found: ok, attention or down (hinoko_protocol::DomainStatus).
    status TEXT NOT NULL,
    -- How long the HTTPS answer took; none when nothing answered.
    latency_ms INTEGER,
    PRIMARY KEY (domain_id, checked_at)
);
CREATE INDEX domain_checks_by_time ON domain_checks (checked_at);

-- A domain's alert for server errors opens above this share of its requests.
ALTER TABLE settings
    ADD COLUMN alert_error_percent INTEGER NOT NULL DEFAULT 5
        CHECK (alert_error_percent BETWEEN 1 AND 99);
