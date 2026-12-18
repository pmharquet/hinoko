-- The AI workspaces the hub deleted, whose removal on their server is still
-- to be done: their container, and their folder when delete_files. The agent
-- deletes a workspace's folder only when it is named here, never for missing
-- from the hub's list, so a hub restored from an older database or a list
-- cut short deletes nobody's work. A row goes once the agent says it removed
-- the workspace.
CREATE TABLE ai_workspace_deletions (
    workspace_id UUID PRIMARY KEY,
    -- No reference: the row outlives its server. A server removed while
    -- offline gets them when it is added again under the same name.
    server_id UUID NOT NULL,
    server_name TEXT NOT NULL,
    -- false for a workspace removed with its files kept: its container alone.
    delete_files BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX ai_workspace_deletions_by_server ON ai_workspace_deletions (server_id);

-- Queues the workspaces a deletion takes, in its transaction, however they
-- go: a workspace deleted, its project removed, its server removed. A
-- cascade fires the trigger of each table on the way: the first one queues
-- them, while the rows above it are still there.
CREATE FUNCTION queue_ai_workspace_deletions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'servers' THEN
        INSERT INTO ai_workspace_deletions (workspace_id, server_id, server_name)
        SELECT w.id, OLD.id, OLD.name
        FROM ai_workspaces w JOIN projects p ON p.id = w.project_id
        WHERE p.server_id = OLD.id
        ON CONFLICT (workspace_id) DO NOTHING;
    ELSIF TG_TABLE_NAME = 'projects' THEN
        INSERT INTO ai_workspace_deletions (workspace_id, server_id, server_name)
        SELECT w.id, s.id, s.name
        FROM ai_workspaces w JOIN servers s ON s.id = OLD.server_id
        WHERE w.project_id = OLD.id
        ON CONFLICT (workspace_id) DO NOTHING;
    ELSE
        INSERT INTO ai_workspace_deletions (workspace_id, server_id, server_name)
        SELECT OLD.id, s.id, s.name
        FROM projects p JOIN servers s ON s.id = p.server_id
        WHERE p.id = OLD.project_id
        ON CONFLICT (workspace_id) DO NOTHING;
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER servers_queue_ai_workspace_deletions BEFORE DELETE ON servers
    FOR EACH ROW EXECUTE FUNCTION queue_ai_workspace_deletions();
CREATE TRIGGER projects_queue_ai_workspace_deletions BEFORE DELETE ON projects
    FOR EACH ROW EXECUTE FUNCTION queue_ai_workspace_deletions();
CREATE TRIGGER ai_workspaces_queue_deletions BEFORE DELETE ON ai_workspaces
    FOR EACH ROW EXECUTE FUNCTION queue_ai_workspace_deletions();
