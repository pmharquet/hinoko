-- The AI analysis of alerts: the provider it calls and the limits it keeps
-- to (hinoko_protocol::AiSettings). A single row; off until turned on.
CREATE TABLE ai_settings (
    id BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    enabled BOOLEAN NOT NULL DEFAULT false,
    -- The provider's OpenAI-compatible API, e.g. https://api.openai.com/v1.
    base_url TEXT,
    model TEXT,
    -- Sealed (secrets::seal_text), never sent back by the API.
    api_key TEXT,
    -- Alerts of this severity and above are analyzed when they open; NULL:
    -- only on demand.
    auto_min_severity TEXT,
    -- The language of automatic analyses: a locale of the web UI.
    language TEXT NOT NULL DEFAULT 'en',
    daily_tokens INTEGER NOT NULL DEFAULT 200000
        CHECK (daily_tokens BETWEEN 1000 AND 100000000),
    monthly_tokens INTEGER NOT NULL DEFAULT 2000000
        CHECK (monthly_tokens BETWEEN 1000 AND 1000000000),
    max_input_tokens INTEGER NOT NULL DEFAULT 16000
        CHECK (max_input_tokens BETWEEN 1000 AND 1000000),
    max_output_tokens INTEGER NOT NULL DEFAULT 2000
        CHECK (max_output_tokens BETWEEN 100 AND 100000),
    -- Turning it on needs somewhere to send.
    CHECK (NOT enabled OR (base_url IS NOT NULL AND model IS NOT NULL))
);

INSERT INTO ai_settings (id) VALUES (true);

-- The tokens the provider counted (or the hub estimated), per day in UTC:
-- what the daily and monthly budgets compare against.
CREATE TABLE ai_usage (
    day DATE PRIMARY KEY,
    calls INTEGER NOT NULL DEFAULT 0,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0
);
