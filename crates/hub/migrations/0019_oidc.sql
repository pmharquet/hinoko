-- hinoko as an OpenID Connect provider (the hub's oidc module): the apps that
-- sign in with hinoko accounts, the keys ID tokens are signed with, and what
-- the apps were given. Secrets, codes and tokens are only stored hashed
-- (SHA-256 of 32 random bytes: nothing to brute-force).

-- An app (OAuth client); its id is the client id. A public app runs in the
-- browser: it has no secret, PKCE stands in for it.
CREATE TABLE oidc_apps (
    id                        UUID PRIMARY KEY,
    name                      TEXT NOT NULL,
    public                    BOOLEAN NOT NULL,
    secret_hash               BYTEA,
    -- Compared as they are, character for character.
    redirect_uris             TEXT[] NOT NULL,
    post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    refresh_tokens            BOOLEAN NOT NULL DEFAULT false,
    project_id                UUID REFERENCES projects (id) ON DELETE SET NULL,
    enabled                   BOOLEAN NOT NULL DEFAULT true,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    secret_rotated_at         TIMESTAMPTZ,
    last_used_at              TIMESTAMPTZ,
    CHECK (public = (secret_hash IS NULL))
);

-- RS256 keys. The one not retired signs; retired ones stay published in the
-- JWKS for a while, so tokens they signed still verify.
CREATE TABLE oidc_keys (
    kid         TEXT PRIMARY KEY,
    -- PKCS#1 RSAPrivateKey.
    private_der BYTEA NOT NULL,
    -- Base64url modulus and exponent, as the JWKS publishes them.
    n           TEXT NOT NULL,
    e           TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at  TIMESTAMPTZ
);

CREATE UNIQUE INDEX oidc_keys_one_active ON oidc_keys ((retired_at IS NULL)) WHERE retired_at IS NULL;

-- What an app was given in one hub session; its tokens hang on it. Signing
-- out of hinoko ends the session, and with it the grant and its tokens.
CREATE TABLE oidc_grants (
    id           UUID PRIMARY KEY,
    app_id       UUID NOT NULL REFERENCES oidc_apps (id) ON DELETE CASCADE,
    session_id   UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (app_id, session_id)
);

CREATE INDEX oidc_grants_session ON oidc_grants (session_id);

-- Authorization codes: single use, short-lived, bound to the app, the
-- redirect URI and the session. A used code is kept until it expires, so that
-- exchanging it again revokes what the first exchange gave.
CREATE TABLE oidc_codes (
    code_hash      BYTEA PRIMARY KEY,
    app_id         UUID NOT NULL REFERENCES oidc_apps (id) ON DELETE CASCADE,
    session_id     UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    scope          TEXT NOT NULL,
    nonce          TEXT,
    code_challenge TEXT,
    expires_at     TIMESTAMPTZ NOT NULL,
    used_at        TIMESTAMPTZ,
    grant_id       UUID REFERENCES oidc_grants (id) ON DELETE SET NULL
);

CREATE INDEX oidc_codes_expires_at ON oidc_codes (expires_at);

CREATE TABLE oidc_tokens (
    token_hash BYTEA PRIMARY KEY,
    grant_id   UUID NOT NULL REFERENCES oidc_grants (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    scope      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX oidc_tokens_grant ON oidc_tokens (grant_id);
CREATE INDEX oidc_tokens_expires_at ON oidc_tokens (expires_at);
