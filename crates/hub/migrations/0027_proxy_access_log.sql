-- The reverse proxy's access log (see the hub's proxy.rs): whether Caddy writes
-- each request for a routed name to the output of `hinoko-proxy`.
ALTER TABLE servers ADD COLUMN proxy_access_log BOOLEAN NOT NULL DEFAULT false;
