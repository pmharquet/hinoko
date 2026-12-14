-- The hub's secrets (its WireGuard key, the tunnel's authority and certificate
-- keys, the keys that sign ID tokens, the TOTP secrets) are encrypted with a
-- key kept outside the database: HINOKO_SECRET_KEY, or the hub's key file.
-- This holds a value encrypted with it, so that a hub given another key, or
-- none, refuses to start rather than write secrets nobody could read back.
CREATE TABLE secret_key_check (
    id         BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    sealed     BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
