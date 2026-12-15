-- The automatic ban rule (see `bans::ban_automatically`): an address that
-- made `auto_ban_attempts` attempts (`attack_events`) within
-- `auto_ban_window_minutes` is banned for `auto_ban_minutes`.
ALTER TABLE settings
    ADD COLUMN auto_ban BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN auto_ban_attempts INTEGER NOT NULL DEFAULT 10
        CHECK (auto_ban_attempts BETWEEN 1 AND 10000),
    ADD COLUMN auto_ban_window_minutes INTEGER NOT NULL DEFAULT 10
        CHECK (auto_ban_window_minutes BETWEEN 1 AND 1440),
    ADD COLUMN auto_ban_minutes INTEGER NOT NULL DEFAULT 1440
        CHECK (auto_ban_minutes BETWEEN 1 AND 43200);

-- Banned by the rule rather than by an account.
ALTER TABLE bans ADD COLUMN automatic BOOLEAN NOT NULL DEFAULT false;

-- Where the rule starts counting an address's attempts: when its last ban
-- began or was lifted, so that the attempts it was banned for don't ban it
-- again. A row older than the longest window is deleted.
CREATE TABLE auto_ban_since (
    address TEXT PRIMARY KEY,
    since   TIMESTAMPTZ NOT NULL
);
