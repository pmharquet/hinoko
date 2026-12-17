-- The tokens MCP clients read the hub with (hub's mcp module), each with the
-- rights of its account. Only the SHA-256 of a token is kept.
CREATE TABLE mcp_tokens (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    token_hash   BYTEA NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);
CREATE INDEX mcp_tokens_user ON mcp_tokens (user_id);
