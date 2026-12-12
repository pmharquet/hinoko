-- The project of hinoko's own checkout, registered from the local agent: at most
-- one, and it cannot be removed.
ALTER TABLE projects ADD COLUMN builtin BOOLEAN NOT NULL DEFAULT false;
CREATE UNIQUE INDEX projects_one_builtin ON projects (builtin) WHERE builtin;
