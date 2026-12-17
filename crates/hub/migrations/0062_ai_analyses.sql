-- The investigation of alerts (hub's ai module): what was kept around an
-- alert when it opened, and the analyses asked of the AI provider.

-- Visitor addresses are replaced with pseudonyms in what is sent.
ALTER TABLE ai_settings ADD COLUMN pseudonymize_ips BOOLEAN NOT NULL DEFAULT false;

-- Projects nothing is sent about: their alerts are not analyzed, and their
-- logs, containers and events are left out of a server's analysis.
CREATE TABLE ai_excluded_projects (
    project_id UUID PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE
);

-- The commit a deployment ended on: the deployments since the last success
-- show the commits in between.
ALTER TABLE deployments ADD COLUMN commit_sha TEXT;

-- What the hub kept around an alert when it opened, redacted
-- (hinoko_protocol::IncidentContext): a later redeploy does not erase it.
CREATE TABLE alert_contexts (
    alert_id UUID PRIMARY KEY REFERENCES alerts (id) ON DELETE CASCADE,
    context JSONB NOT NULL
);

-- An analysis of an alert or of a failed deployment
-- (hinoko_protocol::AiAnalysis).
CREATE TABLE ai_analyses (
    id UUID PRIMARY KEY,
    alert_id UUID REFERENCES alerts (id) ON DELETE CASCADE,
    deployment_id UUID REFERENCES deployments (id) ON DELETE CASCADE,
    requested_by UUID REFERENCES users (id) ON DELETE SET NULL,
    -- running, done or failed
    status TEXT NOT NULL,
    -- The locale it is written in.
    language TEXT NOT NULL,
    model TEXT,
    -- Exactly what was sent, redacted: the system and the user message.
    sent_system TEXT,
    sent_user TEXT,
    -- hinoko_protocol::AiFindings, once done.
    findings JSONB,
    -- Why it failed: the provider's error, the request too large…
    error TEXT,
    input_tokens BIGINT,
    output_tokens BIGINT,
    -- up or down
    feedback TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    CHECK ((alert_id IS NULL) <> (deployment_id IS NULL))
);
CREATE INDEX ai_analyses_by_alert ON ai_analyses (alert_id, created_at DESC);
CREATE INDEX ai_analyses_by_deployment ON ai_analyses (deployment_id, created_at DESC);
-- One analysis at a time per alert and per deployment.
CREATE UNIQUE INDEX ai_analyses_one_running_alert ON ai_analyses (alert_id)
    WHERE status = 'running' AND alert_id IS NOT NULL;
CREATE UNIQUE INDEX ai_analyses_one_running_deployment ON ai_analyses (deployment_id)
    WHERE status = 'running' AND deployment_id IS NOT NULL;
