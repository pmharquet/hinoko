-- An account is an administrator, with every right, or a member, who only
-- signs in to the projects an administrator chose (their protected domains
-- and the apps that sign in with hinoko). The accounts made before roles keep
-- every right; a new account is a member unless it says otherwise.
ALTER TABLE users
    ADD COLUMN role TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'member'));
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'member';

-- The projects whose sign-in a member may pass. An administrator passes them
-- all and has no rows here.
CREATE TABLE user_projects (
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, project_id)
);
CREATE INDEX user_projects_project ON user_projects (project_id);
