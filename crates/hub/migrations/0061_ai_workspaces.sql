-- AI workspaces (hinoko_protocol::AiWorkspace): a clone of a project's
-- repository in a container of its own on the project's server, where an AI
-- agent works. Every secret here is sealed (secrets::seal_text) and never
-- sent back to a browser.

-- The AI agents a workspace can run (hinoko_protocol::AiPreset): the
-- built-in ones, which can't be changed, and custom ones.
CREATE TABLE ai_presets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- The key of a built-in preset; NULL for a custom one.
    builtin TEXT UNIQUE,
    name TEXT NOT NULL,
    -- NULL: the harness image of the hub's version.
    image TEXT,
    command TEXT NOT NULL,
    -- Variables of the API keys the AI agent reads, set per workspace.
    key_vars TEXT[] NOT NULL DEFAULT '{}',
    -- Variables of subscription tokens, set per account.
    token_vars TEXT[] NOT NULL DEFAULT '{}',
    -- Folders of the home kept with each workspace.
    state_dirs TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (builtin IS NULL OR image IS NULL)
);

INSERT INTO ai_presets (builtin, name, command, key_vars, token_vars, state_dirs) VALUES
    ('claude_code', 'Claude Code', 'claude', '{ANTHROPIC_API_KEY}', '{CLAUDE_CODE_OAUTH_TOKEN}', '{.claude}'),
    ('codex', 'Codex', 'codex', '{OPENAI_API_KEY}', '{CODEX_AUTH_JSON}', '{.codex}'),
    ('opencode', 'opencode', 'opencode', '{ANTHROPIC_API_KEY,OPENAI_API_KEY,OPENROUTER_API_KEY}', '{}',
        '{.config/opencode,.local/share/opencode}'),
    ('aider', 'Aider', 'aider', '{ANTHROPIC_API_KEY,OPENAI_API_KEY,OPENROUTER_API_KEY}', '{}', '{}'),
    ('goose', 'Goose', 'goose session', '{ANTHROPIC_API_KEY,OPENAI_API_KEY,OPENROUTER_API_KEY}', '{}',
        '{.config/goose,.local/share/goose}');

CREATE TABLE ai_workspaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- The branch is 'ai/' || name.
    name TEXT NOT NULL,
    -- What the preset was when the workspace was created: it keeps it.
    preset_id UUID REFERENCES ai_presets (id) ON DELETE SET NULL,
    preset_name TEXT NOT NULL,
    image TEXT,
    command TEXT NOT NULL,
    token_vars TEXT[] NOT NULL DEFAULT '{}',
    state_dirs TEXT[] NOT NULL DEFAULT '{}',
    -- The repository cloned, without credentials, and the branch it started from.
    url TEXT NOT NULL,
    base TEXT,
    -- Whose subscription tokens it uses, when use_tokens.
    owner_id UUID REFERENCES users (id) ON DELETE SET NULL,
    use_tokens BOOLEAN NOT NULL DEFAULT false,
    millicpus INTEGER NOT NULL,
    memory_mb INTEGER NOT NULL,
    pids INTEGER NOT NULL,
    docker_socket BOOLEAN NOT NULL DEFAULT false,
    author_name TEXT NOT NULL,
    author_email TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'creating'
        CHECK (state IN ('creating', 'running', 'stopped', 'failed')),
    error TEXT,
    -- SHA-256 of the last spec its container was made from: another one
    -- makes the container again at the next start.
    spec_hash BYTEA,
    used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, name)
);

CREATE INDEX ai_workspaces_running ON ai_workspaces (state) WHERE state IN ('creating', 'running');

-- API keys of a workspace, sealed.
CREATE TABLE ai_workspace_keys (
    workspace_id UUID NOT NULL REFERENCES ai_workspaces (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, name)
);

-- Subscription tokens of an account, sealed: only that account's workspaces
-- get them.
CREATE TABLE ai_tokens (
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, name)
);

-- What a project's workspaces clone and push with: a token that reaches the
-- repository alone, or a deploy key. Sealed.
CREATE TABLE project_push_credentials (
    project_id UUID PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('token', 'ssh_key')),
    username TEXT,
    secret TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
