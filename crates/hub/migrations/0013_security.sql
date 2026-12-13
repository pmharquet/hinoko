-- Journal of sign-in attempts (the security page). Never holds the password.
-- `client` is the address as the sign-in throttle counts it (IPv6 grouped by /64).
CREATE TABLE sign_in_attempts (
    id         BIGSERIAL PRIMARY KEY,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    username   TEXT NOT NULL,
    client     TEXT NOT NULL,
    user_agent TEXT,
    success    BOOLEAN NOT NULL
);

CREATE INDEX sign_in_attempts_at ON sign_in_attempts (at DESC);
