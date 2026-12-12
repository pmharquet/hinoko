-- The hub's own certificate authority, for the protected domains it serves
-- inside its tunnel (HINOKO_VPN_ONLY): a public authority would have to reach
-- those names, and would publish them in its certificate logs. Devices of the
-- tunnel trust its root once. Keys are PKCS#8 (ECDSA P-256).
CREATE TABLE tunnel_ca (
    id          BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    key_der     BYTEA NOT NULL,
    -- PEM.
    certificate TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What it issued for each name (or wildcard), until it is reissued before
-- its end.
CREATE TABLE tunnel_certificates (
    hostname    TEXT PRIMARY KEY,
    -- PEM, like the key.
    certificate TEXT NOT NULL,
    key         TEXT NOT NULL,
    not_after   TIMESTAMPTZ NOT NULL
);
