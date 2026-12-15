-- Banned addresses (see `bans`): every server's firewall drops their packets
-- and its reverse proxy gives them no answer, until `until`. The hub deletes
-- a row once its ban ended.
CREATE TABLE bans (
    -- One IPv4 or IPv6 address, as the hub writes it.
    address   TEXT PRIMARY KEY,
    since     TIMESTAMPTZ NOT NULL DEFAULT now(),
    until     TIMESTAMPTZ NOT NULL,
    -- The account that banned it; NULL once that account is gone.
    banned_by UUID REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX bans_until ON bans (until);

-- Addresses and CIDR ranges never banned, as the hub wrote them, in the
-- order they were given.
CREATE TABLE ban_allowlist (
    entry    TEXT PRIMARY KEY,
    position INTEGER NOT NULL
);

-- Where a session signed in from (see `auth::client_address`): the addresses
-- of the sessions still valid are never banned. NULL for the sessions made
-- before.
ALTER TABLE sessions ADD COLUMN client TEXT;
