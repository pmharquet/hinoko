-- Tells the hub, which listens on `hinoko_ended`, that a session or an agent
-- token ended, whatever ended it: a sign-out, a revocation, a password
-- change, the account's removal, the expiry sweep, the CLI. The live stream,
-- followed logs, terminals and agents standing on it check it again at once
-- instead of asking every few seconds.

CREATE FUNCTION notify_session_ended() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('hinoko_ended', 'session:' || OLD.id);
    RETURN NULL;
END;
$$;

CREATE TRIGGER sessions_deleted AFTER DELETE ON sessions
    FOR EACH ROW EXECUTE FUNCTION notify_session_ended();

-- Cut short: an expiry moved closer may already have passed.
CREATE TRIGGER sessions_shortened AFTER UPDATE OF expires_at ON sessions
    FOR EACH ROW WHEN (NEW.expires_at < OLD.expires_at)
    EXECUTE FUNCTION notify_session_ended();

CREATE FUNCTION notify_agent_token_ended() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('hinoko_ended', 'agent_token:' || OLD.id);
    RETURN NULL;
END;
$$;

CREATE TRIGGER server_tokens_deleted AFTER DELETE ON server_tokens
    FOR EACH ROW EXECUTE FUNCTION notify_agent_token_ended();

-- Revoked or replaced: an agent connected with the old token is cut off.
CREATE TRIGGER server_tokens_ended AFTER UPDATE ON server_tokens
    FOR EACH ROW WHEN (
        NEW.token_hash IS DISTINCT FROM OLD.token_hash
        OR (NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL)
    )
    EXECUTE FUNCTION notify_agent_token_ended();
