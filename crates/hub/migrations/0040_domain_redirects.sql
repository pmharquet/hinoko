-- Or the address a domain redirects its visitors to (see `domain_redirect`):
-- an HTTPS URL as the hub wrote it, answered with 308 when permanent, else
-- 307, with the path and query asked for after it when kept. A domain leads
-- to a port of the server, a container or another address, one at most.
ALTER TABLE domains
    ADD COLUMN redirect_to TEXT,
    ADD COLUMN redirect_permanent BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN redirect_keep_path BOOLEAN NOT NULL DEFAULT true,
    DROP CONSTRAINT domains_one_target,
    ADD CONSTRAINT domains_one_target CHECK (
        (container_service IS NULL) = (container_port IS NULL)
        AND num_nonnulls(port, container_service, redirect_to) <= 1
    );
