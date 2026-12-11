-- Embedded WireGuard (VPN mode, HINOKO_VPN). The tables stay empty while it is off.
-- The hub's key pair lives here rather than in a volume: the hub and the CLI
-- (`docker compose run --rm hub token create ...`, another container) both need it.
CREATE TABLE vpn_hub (
    id          BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    private_key TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One peer per enrolled server (kind 'server', named after its token) or
-- admin device (kind 'device'). Only the public key is stored: the peer's
-- private key is printed once, inside its generated config.
CREATE TABLE vpn_peers (
    name       TEXT PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('server', 'device')),
    address    TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at TIMESTAMPTZ
);
