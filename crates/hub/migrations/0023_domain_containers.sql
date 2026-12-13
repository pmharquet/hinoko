-- Or the container a domain leads to: a Compose service of its project, and
-- a port of that service's container. A domain leads to a port of the server
-- or to a container, not both.
ALTER TABLE domains
    ADD COLUMN container_service TEXT,
    ADD COLUMN container_port INT CHECK (container_port BETWEEN 1 AND 65535),
    ADD CONSTRAINT domains_one_target CHECK (
        (container_service IS NULL) = (container_port IS NULL)
        AND (container_service IS NULL OR port IS NULL)
    );
