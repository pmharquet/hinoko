-- Actions applied from what an AI analysis proposed (hub's ai::actions):
-- each runs once, on an administrator's click, while its alert is open.
CREATE TABLE ai_action_runs (
    analysis_id UUID NOT NULL REFERENCES ai_analyses (id) ON DELETE CASCADE,
    -- Its position in the analysis' proposals.
    position INT NOT NULL,
    alert_id UUID NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    -- hinoko_protocol::AiAction
    action TEXT NOT NULL,
    -- A container, a release or an address.
    target TEXT,
    applied_by UUID REFERENCES users (id) ON DELETE SET NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (analysis_id, position)
);
CREATE INDEX ai_action_runs_by_alert ON ai_action_runs (alert_id, applied_at);
