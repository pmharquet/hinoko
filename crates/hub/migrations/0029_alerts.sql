-- Alerts: conditions the hub watches for (hinoko_protocol::AlertKind). One
-- opens when its condition starts and resolves when it ends.

-- The thresholds of the alerts that have one.
ALTER TABLE settings
    ADD COLUMN alert_offline_minutes INTEGER NOT NULL DEFAULT 5
        CHECK (alert_offline_minutes BETWEEN 1 AND 1440),
    ADD COLUMN alert_disk_percent INTEGER NOT NULL DEFAULT 90
        CHECK (alert_disk_percent BETWEEN 50 AND 99);

-- When a backup schedule was turned on: a project never backed up since is
-- late from then. For the schedules already on, the first backup tried
-- stands for it.
ALTER TABLE backup_schedules ADD COLUMN on_since TIMESTAMPTZ;
UPDATE backup_schedules bs
SET on_since = COALESCE(
    (SELECT min(b.started_at) FROM backups b WHERE b.project_id = bs.project_id),
    now()
)
WHERE frequency <> 'off';

CREATE TABLE alerts (
    id UUID PRIMARY KEY,
    kind TEXT NOT NULL,
    -- info, warning or critical
    severity TEXT NOT NULL,
    -- The server, project or domain it is about, by kind.
    subject_id UUID NOT NULL,
    -- Names are copied, like in the activity journal: they outlive what
    -- they name.
    server_id UUID,
    server_name TEXT,
    project_id UUID,
    project_name TEXT,
    domain_id UUID,
    domain TEXT,
    details JSONB NOT NULL DEFAULT '{}',
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ
);
-- One open alert per condition and subject.
CREATE UNIQUE INDEX alerts_one_open ON alerts (kind, subject_id) WHERE resolved_at IS NULL;
CREATE INDEX alerts_by_resolution ON alerts (resolved_at);

-- Where alerts are sent, for the whole workspace.
CREATE TABLE notification_channels (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    -- webhook, ntfy, discord or telegram
    kind TEXT NOT NULL,
    -- The least severe alerts it gets.
    min_severity TEXT NOT NULL,
    -- Secrets, never sent back by the API: the URL (webhook, ntfy topic,
    -- Discord), the token (Telegram bot, ntfy access).
    url TEXT,
    token TEXT,
    -- Telegram: the chat sent to.
    chat_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What to send each channel: one row per alert change, so a change is never
-- sent twice. Failed attempts are retried with a growing delay.
CREATE TABLE notification_deliveries (
    id BIGSERIAL PRIMARY KEY,
    channel_id UUID NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    -- opened or resolved
    event TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at TIMESTAMPTZ,
    -- Given up: the last attempt failed, or the channel refused it.
    failed_at TIMESTAMPTZ,
    last_error TEXT,
    UNIQUE (channel_id, alert_id, event)
);
CREATE INDEX notification_deliveries_due ON notification_deliveries (next_attempt_at)
    WHERE sent_at IS NULL AND failed_at IS NULL;
