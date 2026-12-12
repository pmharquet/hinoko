-- Hub-wide settings: a single row.
CREATE TABLE settings (
    id                    BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    -- NULL until a name is chosen: the web UI shows its own default.
    workspace_name        TEXT,
    metrics_retention_days INTEGER NOT NULL DEFAULT 8
        CHECK (metrics_retention_days BETWEEN 7 AND 365)
);

INSERT INTO settings (id) VALUES (true);
