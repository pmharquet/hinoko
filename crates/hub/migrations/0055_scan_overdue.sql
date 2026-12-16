-- The Scan overdue alert: a server had no successful vulnerability scan for
-- longer than the threshold.

-- Its threshold in days; none turns it off for the whole workspace.
ALTER TABLE settings
    ADD COLUMN alert_scan_overdue_days INTEGER DEFAULT 30
        CHECK (alert_scan_overdue_days BETWEEN 1 AND 365);

-- Since when the alert watches each server, counted from then when no scan
-- succeeded since: when the server was added, or when this alert shipped for
-- the servers already there, or when it was turned back on. None while it is
-- turned off for the server.
ALTER TABLE servers ADD COLUMN scan_reminder_since TIMESTAMPTZ DEFAULT now();

-- When the hub got the last scan whose system scan succeeded.
ALTER TABLE vulnerability_scans ADD COLUMN succeeded_at TIMESTAMPTZ;
UPDATE vulnerability_scans s SET succeeded_at = s.received_at
WHERE EXISTS (
    SELECT 1 FROM vulnerability_locations l
    WHERE l.server_id = s.server_id AND l.kind = 'host' AND l.error IS NULL
);
