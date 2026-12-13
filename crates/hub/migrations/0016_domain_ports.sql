-- The port of the project's server a domain leads to: the entry point it is
-- for. Several domains may share one.
ALTER TABLE domains ADD COLUMN port INT CHECK (port BETWEEN 1 AND 65535);
