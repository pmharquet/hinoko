-- When the hub got an attempt, on its own clock: at the earliest when it was
-- made, whatever the clock of its server, which dates it (`at`). The automatic
-- ban rule leaves out what it was told before its window (see
-- `bans::ban_automatically`). NULL for the attempts stored before.
ALTER TABLE attack_events ADD COLUMN told_at TIMESTAMPTZ;
