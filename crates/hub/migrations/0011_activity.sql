-- What happened on the hub, newest last. Names are copied so an entry
-- outlives the server or project it is about (hence no foreign keys on them).
CREATE TABLE activity (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind TEXT NOT NULL,
    server_id UUID,
    server_name TEXT,
    project_id UUID,
    project_name TEXT,
    user_id UUID REFERENCES users (id) ON DELETE SET NULL,
    username TEXT,
    details JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX activity_by_time ON activity (at);
CREATE INDEX activity_by_server ON activity (server_id, id DESC);
CREATE INDEX activity_by_project ON activity (project_id, id DESC);

-- Entries older than this are unread; new accounts start with nothing unread.
ALTER TABLE users ADD COLUMN activity_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
