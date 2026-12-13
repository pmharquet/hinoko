-- The response headers a domain sets on its app's answers: an ordered list of
-- {"name", "value"} objects, checked by the hub (see `domain_headers`).
ALTER TABLE domains ADD COLUMN response_headers JSONB NOT NULL DEFAULT '[]';
