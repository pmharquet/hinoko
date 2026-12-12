-- Two-factor authentication (TOTP). The secret is stored as is, like the
-- hub's other secrets; backups are to be treated as secrets.
CREATE TABLE user_totp (
    user_id    UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret     BYTEA NOT NULL,
    -- NULL while the setup is not confirmed by a first code: it protects nothing yet.
    enabled_at TIMESTAMPTZ,
    -- The latest time step a code was accepted for: the same step is never accepted twice.
    last_step  BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- SHA-256 of the normalized code. A used code is deleted.
CREATE TABLE recovery_codes (
    id         BIGSERIAL PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, code_hash)
);

-- A sign-in whose password was right and that waits for the second factor:
-- no session exists yet. Only the SHA-256 of the cookie's token is stored.
CREATE TABLE two_factor_pending (
    token_hash BYTEA PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- 'code': the account has a second factor. 'setup': it has none and the workspace requires one.
    step       TEXT NOT NULL CHECK (step IN ('code', 'setup')),
    -- 'setup' only: the second factor was set up, the sign-in is left to complete.
    enrolled   BOOLEAN NOT NULL DEFAULT false,
    -- Wrong codes so far: past a few, the pending sign-in is deleted.
    attempts   INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX two_factor_pending_expiry ON two_factor_pending (expires_at);

ALTER TABLE settings ADD COLUMN require_two_factor BOOLEAN NOT NULL DEFAULT false;

-- Which step of the sign-in an attempt was at: a wrong password, or a wrong second factor.
ALTER TABLE sign_in_attempts
    ADD COLUMN step TEXT NOT NULL DEFAULT 'password' CHECK (step IN ('password', 'second_factor'));
CREATE INDEX sign_in_attempts_second_factor ON sign_in_attempts (username, at DESC)
    WHERE step = 'second_factor';
