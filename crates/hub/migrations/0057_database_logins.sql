-- Sign-ins to a project's database servers entered in hinoko, in place of
-- what the container's environment says (hinoko_protocol::DatabaseLogin).
-- The password is sealed with the hub's key (secrets::seal_text) and never
-- sent to a browser.

CREATE TABLE database_logins (
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- The container's name.
    container  TEXT NOT NULL,
    username   TEXT NOT NULL,
    password   TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, container)
);
