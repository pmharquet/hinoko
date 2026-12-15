-- Whether a visitor of a domain that leads to a container stays on the same
-- container when its service runs several (see `ProxyRoute::sticky`).
ALTER TABLE domains
    ADD COLUMN sticky BOOLEAN NOT NULL DEFAULT false;
