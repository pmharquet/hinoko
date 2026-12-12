-- OpenID Connect Back-Channel Logout 1.0: where the hub tells an app that the
-- hub session it was signed in from has ended, and whether the app wants the
-- `sid` claim in the logout token.
ALTER TABLE oidc_apps
    ADD COLUMN backchannel_logout_uri TEXT,
    ADD COLUMN backchannel_logout_session_required BOOLEAN NOT NULL DEFAULT false;
