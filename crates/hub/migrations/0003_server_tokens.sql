-- One agent token per server. Only the SHA-256 of the token is stored.
-- A row may exist before the server has ever connected, so it is keyed by
-- the server name rather than by servers.id.
CREATE TABLE server_tokens (
    id          UUID PRIMARY KEY,
    server_name TEXT NOT NULL UNIQUE,
    token_hash  BYTEA NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    last_used   TIMESTAMPTZ
);
