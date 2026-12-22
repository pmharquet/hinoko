//! The credentials of AI workspaces, sealed with the hub's key and never
//! sent back to a browser:
//!
//! - API keys, per workspace (`ai_workspace_keys`);
//! - subscription tokens, per account (`ai_tokens`): only the workspaces
//!   that account created with `use_tokens` get them, never another
//!   account's;
//! - what a project's workspaces clone and push with (`project_push_credentials`):
//!   a token scoped to the repository, or a deploy key.
//!
//! A change reaches a workspace's container the next time it starts from
//! stopped, which makes the container again.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use hinoko_protocol::{
    ActivityKind, AiKeyInput, AiToken, GitCredential, PushCredential, PushCredentialInput,
    PushCredentialKind, SecretInput, Timestamp, WorkspaceVar, is_workspace_var,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    http::error::ApiError,
    projects,
    secrets::{self, Column},
    state::AppState,
};

/// Most API keys per workspace and tokens per account: with both, a
/// container gets fewer variables than `MAX_WORKSPACE_VARS`.
pub const MAX_KEYS: usize = 24;
pub const MAX_TOKENS: usize = 8;
/// Longest key or token, in bytes: Codex's sign-in is a JSON file.
pub const MAX_SECRET: usize = 32 * 1024;
const MAX_PUSH_TOKEN: usize = 4096;
const MAX_SSH_KEY: usize = 16 * 1024;
const MAX_USERNAME: usize = 100;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{id}/keys/{name}",
            put(set_key).delete(remove_key),
        )
        .route("/ai/tokens", get(list_tokens))
        .route("/ai/tokens/{name}", put(set_token).delete(remove_token))
        .route(
            "/projects/{id}/push-credential",
            get(get_push).put(set_push).delete(remove_push),
        )
}

fn invalid(code: &'static str) -> ApiError {
    ApiError::code(StatusCode::BAD_REQUEST, code)
}

/// A variable the container may get: not one of hinoko's nor one the agent
/// sets.
fn valid_var(name: &str) -> Result<(), ApiError> {
    if is_workspace_var(name) {
        Ok(())
    } else {
        Err(invalid("invalid_variable"))
    }
}

fn valid_secret(value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() || value.len() > MAX_SECRET || value.contains('\0') {
        Err(invalid("invalid_secret"))
    } else {
        Ok(())
    }
}

/// The keys a new workspace is made with: valid, each variable once.
pub fn valid_keys(keys: Vec<AiKeyInput>) -> Result<Vec<AiKeyInput>, ApiError> {
    if keys.len() > MAX_KEYS {
        return Err(invalid("too_many_keys"));
    }
    for (n, key) in keys.iter().enumerate() {
        valid_var(&key.name)?;
        valid_secret(&key.value)?;
        if keys[..n].iter().any(|other| other.name == key.name) {
            return Err(invalid("invalid_variable"));
        }
    }
    Ok(keys)
}

pub async fn insert_keys(
    tx: &mut PgConnection,
    workspace: Uuid,
    keys: &[AiKeyInput],
) -> sqlx::Result<()> {
    for key in keys {
        sqlx::query(
            "INSERT INTO ai_workspace_keys (workspace_id, name, value) VALUES ($1, $2, $3)",
        )
        .bind(workspace)
        .bind(&key.name)
        .bind(secrets::seal_text(Column::WorkspaceKey, &key.value))
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

/// Sealed values, opened. One the key can't open fails the whole: a
/// workspace must not start without a key it was given.
fn opened(column: Column, rows: Vec<(String, String)>) -> Result<Vec<WorkspaceVar>, ApiError> {
    rows.into_iter()
        .map(|(name, sealed)| {
            let value = secrets::open_text(column, &sealed).map_err(ApiError::internal)?;
            Ok(WorkspaceVar { name, value })
        })
        .collect()
}

/// The API keys of a workspace, opened.
pub async fn workspace_keys(db: &PgPool, workspace: Uuid) -> Result<Vec<WorkspaceVar>, ApiError> {
    let rows = sqlx::query_as(
        "SELECT name, value FROM ai_workspace_keys WHERE workspace_id = $1 ORDER BY name",
    )
    .bind(workspace)
    .fetch_all(db)
    .await?;
    opened(Column::WorkspaceKey, rows)
}

/// The subscription tokens of an account, opened.
pub async fn account_tokens(db: &PgPool, user: Uuid) -> Result<Vec<WorkspaceVar>, ApiError> {
    let rows = sqlx::query_as("SELECT name, value FROM ai_tokens WHERE user_id = $1 ORDER BY name")
        .bind(user)
        .fetch_all(db)
        .await?;
    opened(Column::AiToken, rows)
}

/// What the project's workspaces clone and push with, opened.
pub async fn push_credential(
    db: &PgPool,
    project: Uuid,
) -> Result<Option<GitCredential>, ApiError> {
    let row: Option<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT kind, username, secret FROM project_push_credentials WHERE project_id = $1",
    )
    .bind(project)
    .fetch_optional(db)
    .await?;
    let Some((kind, username, sealed)) = row else {
        return Ok(None);
    };
    let secret = secrets::open_text(Column::PushCredential, &sealed).map_err(ApiError::internal)?;
    Ok(Some(match kind.as_str() {
        "ssh_key" => GitCredential::SshKey { key: secret },
        _ => GitCredential::Token {
            username,
            token: secret,
        },
    }))
}

fn changed(scope: &str, user: Uuid, removed: bool) -> Entry {
    let entry = Entry::new(ActivityKind::AiCredentialChanged)
        .user(user)
        .detail("scope", scope);
    if removed {
        entry.detail("removed", true)
    } else {
        entry
    }
}

// ---------------------------------------------------------------- workspace keys

async fn set_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((id, name)): Path<(Uuid, String)>,
    Json(body): Json<SecretInput>,
) -> Result<StatusCode, ApiError> {
    valid_var(&name)?;
    valid_secret(&body.value)?;
    let row = super::load(&state.db, id).await?;
    let mut tx = state.db.begin().await?;
    // One key added at a time per workspace, so the count holds.
    sqlx::query("SELECT 1 FROM ai_workspaces WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let others: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ai_workspace_keys WHERE workspace_id = $1 AND name <> $2",
    )
    .bind(id)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await?;
    if usize::try_from(others).unwrap_or(usize::MAX) >= MAX_KEYS {
        return Err(ApiError::code(StatusCode::CONFLICT, "too_many_keys"));
    }
    sqlx::query(
        "INSERT INTO ai_workspace_keys (workspace_id, name, value) VALUES ($1, $2, $3) \
         ON CONFLICT (workspace_id, name) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(id)
    .bind(&name)
    .bind(secrets::seal_text(Column::WorkspaceKey, &body.value))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let entry = changed("workspace", user.id, false)
        .server(row.server_id)
        .project(row.project_id)
        .detail("workspace", &row.name)
        .detail("variable", &name);
    activity::record(&state, entry).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((id, name)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let row = super::load(&state.db, id).await?;
    let removed =
        sqlx::query("DELETE FROM ai_workspace_keys WHERE workspace_id = $1 AND name = $2")
            .bind(id)
            .bind(&name)
            .execute(&state.db)
            .await?;
    if removed.rows_affected() > 0 {
        let entry = changed("workspace", user.id, true)
            .server(row.server_id)
            .project(row.project_id)
            .detail("workspace", &row.name)
            .detail("variable", &name);
        activity::record(&state, entry).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- account tokens

/// The signed-in account's subscription tokens: their variables alone.
async fn list_tokens(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Vec<AiToken>>, ApiError> {
    let rows: Vec<(String, Timestamp)> =
        sqlx::query_as("SELECT name, updated_at FROM ai_tokens WHERE user_id = $1 ORDER BY name")
            .bind(user.id)
            .fetch_all(&state.db)
            .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(name, updated_at)| AiToken { name, updated_at })
            .collect(),
    ))
}

/// Sets a token of the signed-in account: no account sets another's.
async fn set_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
    Json(body): Json<SecretInput>,
) -> Result<StatusCode, ApiError> {
    valid_var(&name)?;
    valid_secret(&body.value)?;
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    let others: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ai_tokens WHERE user_id = $1 AND name <> $2")
            .bind(user.id)
            .bind(&name)
            .fetch_one(&mut *tx)
            .await?;
    if usize::try_from(others).unwrap_or(usize::MAX) >= MAX_TOKENS {
        return Err(ApiError::code(StatusCode::CONFLICT, "too_many_tokens"));
    }
    sqlx::query(
        "INSERT INTO ai_tokens (user_id, name, value) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id, name) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(user.id)
    .bind(&name)
    .bind(secrets::seal_text(Column::AiToken, &body.value))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    activity::record(
        &state,
        changed("account", user.id, false).detail("variable", &name),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let removed = sqlx::query("DELETE FROM ai_tokens WHERE user_id = $1 AND name = $2")
        .bind(user.id)
        .bind(&name)
        .execute(&state.db)
        .await?;
    if removed.rows_affected() > 0 {
        activity::record(
            &state,
            changed("account", user.id, true).detail("variable", &name),
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- push credential

fn kind_of(value: &str) -> PushCredentialKind {
    match value {
        "ssh_key" => PushCredentialKind::SshKey,
        _ => PushCredentialKind::Token,
    }
}

fn kind_name(kind: PushCredentialKind) -> &'static str {
    match kind {
        PushCredentialKind::Token => "token",
        PushCredentialKind::SshKey => "ssh_key",
    }
}

/// What the project's workspaces push with: never the secret.
async fn get_push(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Option<PushCredential>>, ApiError> {
    projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let row: Option<(String, Option<String>, Timestamp)> = sqlx::query_as(
        "SELECT kind, username, updated_at FROM project_push_credentials WHERE project_id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    Ok(Json(row.map(|(kind, username, updated_at)| {
        PushCredential {
            kind: kind_of(&kind),
            username,
            updated_at,
        }
    })))
}

/// The credential as stored: its kind, username and secret, checked. git's
/// credential helpers read lines, so no value may hold a line break.
fn valid_push(
    input: PushCredentialInput,
) -> Result<(PushCredentialKind, Option<String>, String), ApiError> {
    match input {
        PushCredentialInput::Token { username, token } => {
            let username = username
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty());
            let username_ok = username.as_deref().is_none_or(|u| {
                u.len() <= MAX_USERNAME
                    && !u
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '@'))
            });
            if !username_ok {
                return Err(invalid("invalid_username"));
            }
            let token = token.trim();
            if token.is_empty()
                || token.len() > MAX_PUSH_TOKEN
                || token.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(invalid("invalid_secret"));
            }
            Ok((PushCredentialKind::Token, username, token.to_owned()))
        }
        PushCredentialInput::SshKey { key } => {
            let key = key.trim();
            let pem = key.starts_with("-----BEGIN ") && key.ends_with("PRIVATE KEY-----");
            if !pem || key.len() > MAX_SSH_KEY || key.contains('\0') {
                return Err(invalid("invalid_key"));
            }
            Ok((PushCredentialKind::SshKey, None, key.to_owned()))
        }
    }
}

async fn set_push(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<PushCredentialInput>,
) -> Result<StatusCode, ApiError> {
    let (kind, username, secret) = valid_push(body)?;
    let project = projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    sqlx::query(
        "INSERT INTO project_push_credentials (project_id, kind, username, secret) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (project_id) DO UPDATE SET kind = EXCLUDED.kind, \
         username = EXCLUDED.username, secret = EXCLUDED.secret, updated_at = now()",
    )
    .bind(id)
    .bind(kind_name(kind))
    .bind(&username)
    .bind(secrets::seal_text(Column::PushCredential, &secret))
    .execute(&state.db)
    .await?;
    let entry = changed("project", user.id, false)
        .server(project.server_id)
        .project(id)
        .detail("credential", kind_name(kind));
    activity::record(&state, entry).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_push(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let removed: Option<(String, Uuid)> = sqlx::query_as(
        "DELETE FROM project_push_credentials c USING projects p \
         WHERE c.project_id = $1 AND p.id = c.project_id RETURNING c.kind, p.server_id",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    if let Some((kind, server_id)) = removed {
        let entry = changed("project", user.id, true)
            .server(server_id)
            .project(id)
            .detail("credential", kind);
        activity::record(&state, entry).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str, value: &str) -> AiKeyInput {
        AiKeyInput {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn checks_keys_before_sealing_them() {
        assert!(
            valid_keys(vec![
                key("ANTHROPIC_API_KEY", "sk-1"),
                key("GOOSE_PROVIDER", "anthropic")
            ])
            .is_ok()
        );
        for bad in [
            vec![key("HINOKO_AGENT_TOKEN", "x")],
            vec![key("HOME", "/root")],
            vec![key("A B", "x")],
            vec![key("OPENAI_API_KEY", " ")],
            vec![key("OPENAI_API_KEY", "a\0b")],
            vec![key("OPENAI_API_KEY", &"x".repeat(MAX_SECRET + 1))],
            vec![key("OPENAI_API_KEY", "a"), key("OPENAI_API_KEY", "b")],
            (0..=MAX_KEYS).map(|n| key(&format!("K{n}"), "x")).collect(),
        ] {
            assert!(valid_keys(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn push_credentials_hold_no_line_break() {
        let token = |username: Option<&str>, token: &str| PushCredentialInput::Token {
            username: username.map(Into::into),
            token: token.into(),
        };
        let (kind, username, secret) = valid_push(token(Some(" bot "), " ghp_abc ")).unwrap();
        assert_eq!(kind, PushCredentialKind::Token);
        assert_eq!(username.as_deref(), Some("bot"));
        assert_eq!(secret, "ghp_abc");
        assert_eq!(valid_push(token(Some(" "), "t")).unwrap().1, None);
        for bad in [
            token(None, ""),
            token(None, "ghp\npassword=x"),
            token(None, "a b"),
            token(Some("bot\nhost=evil"), "t"),
            token(Some("me:pass"), "t"),
        ] {
            assert!(valid_push(bad).is_err());
        }
        let key = |key: &str| PushCredentialInput::SshKey { key: key.into() };
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY-----";
        let (kind, _, secret) = valid_push(key(&format!("\n{pem}\n"))).unwrap();
        assert_eq!(kind, PushCredentialKind::SshKey);
        assert_eq!(secret, pem);
        assert!(valid_push(key("ssh-ed25519 AAAA me@host")).is_err());
    }
}
