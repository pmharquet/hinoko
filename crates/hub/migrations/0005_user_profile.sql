-- UI language saved on the account; NULL follows the browser.
ALTER TABLE users ADD COLUMN locale TEXT;

-- Sessions get a public id (the token hash is never exposed), a coarse
-- description of the device and the time of their last request.
ALTER TABLE sessions ADD COLUMN id UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE;
ALTER TABLE sessions ADD COLUMN device TEXT;
ALTER TABLE sessions ADD COLUMN last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE INDEX sessions_user_id ON sessions (user_id);
