-- The reverse proxy hinoko runs on a server (`hinoko-proxy`, see the hub's
-- proxy.rs): whether it should run, and the last failure the activity
-- journal told, so that a failure is told once however often it is reported.
ALTER TABLE servers
    ADD COLUMN proxy_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN proxy_failure TEXT;
