-- How many findings of a location its agent left out of the scan, past what
-- a location keeps or a message holds (hinoko_protocol::ScannedLocation).
ALTER TABLE vulnerability_locations ADD COLUMN left_out INTEGER NOT NULL DEFAULT 0;
