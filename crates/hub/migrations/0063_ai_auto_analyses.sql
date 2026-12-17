-- Automatic analyses (hub's ai::auto): started by the hub when an alert opens,
-- from the severity in ai_settings, not by an account. One per alert kind and
-- subject over a window, so a flapping alert is analyzed once.
ALTER TABLE ai_analyses ADD COLUMN automatic BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX ai_analyses_automatic ON ai_analyses (created_at DESC) WHERE automatic;
