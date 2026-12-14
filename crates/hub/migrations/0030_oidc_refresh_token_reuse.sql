-- Refresh tokens of OpenID Connect apps are marked used instead of deleted
-- when rotated (see the hub's oidc/provider.rs). A used one that comes back was
-- stolen, or the app's copy was: the whole grant is revoked. Used tokens are
-- pruned with the others once expired.
ALTER TABLE oidc_tokens ADD COLUMN used_at TIMESTAMPTZ;
