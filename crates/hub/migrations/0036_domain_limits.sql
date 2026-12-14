-- Who may reach a domain and how large a request to it may be (see
-- `domain_limits`): the client addresses its proxy serves, IPs and CIDR
-- ranges as the hub wrote them (empty: anyone), and the largest request
-- body in MiB (NULL: no limit).
ALTER TABLE domains
    ADD COLUMN allowed_addresses TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN max_request_mb INTEGER CHECK (max_request_mb BETWEEN 1 AND 10240);
