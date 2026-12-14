-- An optional email address on each account, sent to apps that sign in with
-- hinoko (OpenID Connect `email` scope). Stored lowercase; unique.
ALTER TABLE users ADD COLUMN email TEXT;
CREATE UNIQUE INDEX users_email_unique ON users (lower(email));
