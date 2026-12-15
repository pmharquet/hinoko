-- The vulnerability watch: what each server's scanner last found
-- (hinoko_protocol::VulnerabilityScan), and the feeds that rate it.

-- A server's last scan, replaced by the next one.
CREATE TABLE vulnerability_scans (
    server_id       UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    -- When it started, by the agent's clock.
    scanned_at      TIMESTAMPTZ NOT NULL,
    -- When the hub got it, by its own clock: the next nightly scan counts from it.
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    scanner_version TEXT
);

-- Each location the scan looked at: the system, an image, a project.
CREATE TABLE vulnerability_locations (
    id             BIGSERIAL PRIMARY KEY,
    server_id      UUID NOT NULL REFERENCES vulnerability_scans (server_id) ON DELETE CASCADE,
    -- host, image or project
    kind           TEXT NOT NULL,
    image          TEXT,
    project_id     UUID REFERENCES projects (id) ON DELETE CASCADE,
    error          TEXT,
    os             TEXT,
    os_end_of_life BOOLEAN NOT NULL DEFAULT false,
    packages       INTEGER NOT NULL DEFAULT 0,
    files          TEXT[] NOT NULL DEFAULT '{}',
    containers     TEXT[] NOT NULL DEFAULT '{}',
    -- The software whose end of life is watched (hinoko_protocol::InstalledSoftware).
    software       JSONB NOT NULL DEFAULT '[]'
);
CREATE INDEX vulnerability_locations_by_server ON vulnerability_locations (server_id);

-- The vulnerable packages of a location.
CREATE TABLE vulnerability_findings (
    location_id   BIGINT NOT NULL REFERENCES vulnerability_locations (id) ON DELETE CASCADE,
    vulnerability TEXT NOT NULL,
    package       TEXT NOT NULL,
    installed     TEXT NOT NULL,
    fixed         TEXT,
    -- unknown, low, medium, high or critical
    severity      TEXT NOT NULL,
    title         TEXT,
    file          TEXT
);
CREATE INDEX vulnerability_findings_by_location ON vulnerability_findings (location_id);
CREATE INDEX vulnerability_findings_by_vulnerability ON vulnerability_findings (vulnerability);

-- CISA's catalog of vulnerabilities exploited in the wild.
CREATE TABLE kev_vulnerabilities (
    cve        TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    added_on   DATE NOT NULL,
    ransomware BOOLEAN NOT NULL DEFAULT false
);

-- FIRST's EPSS: the probability of an exploitation within 30 days.
CREATE TABLE epss_scores (
    cve        TEXT PRIMARY KEY,
    score      REAL NOT NULL,
    percentile REAL NOT NULL
);

-- endoflife.date's release cycles of the products the scanner looks for.
CREATE TABLE end_of_life_cycles (
    product TEXT NOT NULL,
    cycle   TEXT NOT NULL,
    -- When support ends; none when no date is set.
    ends_on DATE,
    -- Ended, when the feed says so without a date.
    ended   BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (product, cycle)
);

-- When each feed was last downloaded, and why the last try failed.
CREATE TABLE vulnerability_feeds (
    -- kev, epss or end_of_life
    feed         TEXT PRIMARY KEY,
    refreshed_at TIMESTAMPTZ,
    attempted_at TIMESTAMPTZ NOT NULL,
    error        TEXT
);
