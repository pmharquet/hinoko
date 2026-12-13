-- A project can be a plain folder, without git: what its agent last reported
-- of it (hinoko_protocol::FolderInfo). Set, the project is a plain folder and
-- `repo` is NULL; NULL, a git repository. Each report of the agent decides.
ALTER TABLE projects ADD COLUMN folder JSONB;
