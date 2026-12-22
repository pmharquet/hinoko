//! The tokens MCP clients send: each account makes its own on its profile
//! (`/api/me/mcp-tokens`, the password confirming it), and administrators
//! see and revoke every account's on the sign-in page
//! (`/api/security/mcp-tokens`).
//!
//! A token is made like an agent's ([`crate::agents::tokens`]): 32 random bytes,
//! shown once, and only its SHA-256 kept.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use hinoko_protocol::{ActivityKind, McpToken, McpTokenSecret, NewMcpToken, Timestamp};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    accounts::auth::{self, CurrentUser},
    activity::{self, Entry},
    http::error::ApiError,
    state::AppState,
};

/// Tokens an account may hold.
const MAX_PER_ACCOUNT: i64 = 20;
const MAX_NAME_CHARS: usize = 100;

/// The signed-in account's own tokens: outside `auth::require_admin`.
pub fn own_router() -> Router<AppState> {
    Router::new()
        .route("/me/mcp-tokens", get(list_own).post(create))
        .route("/me/mcp-tokens/{id}", delete(revoke_own))
}

/// Every account's tokens, for administrators.
pub fn admin_router() -> Router<AppState> {
    Router::new()
        .route("/security/mcp-tokens", get(list_all))
        .route("/security/mcp-tokens/{id}", delete(revoke_any))
}

/// The account a token belongs to, as it is now.
#[derive(Debug, Clone)]
pub(super) struct Account {
    pub user: Uuid,
    pub admin: bool,
}

/// The account of `token`, and its last use noted.
pub(super) async fn authenticate(db: &PgPool, token: &str) -> sqlx::Result<Option<Account>> {
    let row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT t.id, u.id, u.role FROM mcp_tokens t JOIN users u ON u.id = t.user_id \
         WHERE t.token_hash = $1",
    )
    .bind(crate::agents::tokens::hash(token))
    .fetch_optional(db)
    .await?;
    let Some((id, user, role)) = row else {
        return Ok(None);
    };
    // Written at most once a minute.
    sqlx::query(
        "UPDATE mcp_tokens SET last_used_at = now() WHERE id = $1 \
         AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(id)
    .execute(db)
    .await?;
    Ok(Some(Account {
        user,
        admin: auth::role_of(&role) == hinoko_protocol::AccountRole::Admin,
    }))
}

type Row = (Uuid, String, String, Timestamp, Option<Timestamp>);

fn token((id, name, username, created_at, last_used_at): Row) -> McpToken {
    McpToken {
        id,
        name,
        username,
        created_at,
        last_used_at,
    }
}

/// The tokens of `user`, or of every account, newest first.
async fn listed(db: &PgPool, user: Option<Uuid>) -> sqlx::Result<Vec<McpToken>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT t.id, t.name, u.username, t.created_at, t.last_used_at \
         FROM mcp_tokens t JOIN users u ON u.id = t.user_id \
         WHERE $1::uuid IS NULL OR t.user_id = $1 \
         ORDER BY t.created_at DESC, t.id",
    )
    .bind(user)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(token).collect())
}

async fn list_own(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Vec<McpToken>>, ApiError> {
    Ok(Json(listed(&state.db, Some(user.id)).await?))
}

async fn list_all(State(state): State<AppState>) -> Result<Json<Vec<McpToken>>, ApiError> {
    Ok(Json(listed(&state.db, None).await?))
}

/// A name of 1 to 100 characters, without slashes or control characters.
fn valid_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    let count = name.chars().count();
    if (1..=MAX_NAME_CHARS).contains(&count) && !name.chars().any(|c| c == '/' || c.is_control()) {
        Ok(name)
    } else {
        Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_name"))
    }
}

/// Makes a token for the signed-in account, once its password is confirmed:
/// a stolen session alone can't make one that outlives it.
async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NewMcpToken>,
) -> Result<(StatusCode, Json<McpTokenSecret>), ApiError> {
    let name = valid_name(&body.name)?;
    auth::confirm_password(&state, &user, body.password).await?;
    let secret = crate::agents::tokens::generate().map_err(ApiError::internal)?;
    let mut tx = state.db.begin().await?;
    // One account's tokens are counted one creation at a time.
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_tokens WHERE user_id = $1")
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
    if held >= MAX_PER_ACCOUNT {
        return Err(ApiError::code(StatusCode::CONFLICT, "too_many_mcp_tokens"));
    }
    let (id, created_at): (Uuid, Timestamp) = sqlx::query_as(
        "INSERT INTO mcp_tokens (id, user_id, name, token_hash) VALUES ($1, $2, $3, $4) \
         RETURNING id, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(user.id)
    .bind(name)
    .bind(crate::agents::tokens::hash(&secret))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(user = %user.username, %name, "MCP token created");
    let entry = Entry::new(ActivityKind::McpTokenCreated)
        .user(user.id)
        .detail("token", name);
    activity::record(&state, entry).await;
    let token = McpToken {
        id,
        name: name.to_owned(),
        username: user.username,
        created_at,
        last_used_at: None,
    };
    Ok((StatusCode::CREATED, Json(McpTokenSecret { token, secret })))
}

/// Revokes a token of `user`, or of any account; its client is refused from
/// its next request. Returns its name and the account it belonged to.
async fn revoke(db: &PgPool, id: Uuid, user: Option<Uuid>) -> Result<(String, String), ApiError> {
    let gone: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM mcp_tokens t USING users u \
         WHERE t.id = $1 AND ($2::uuid IS NULL OR t.user_id = $2) AND u.id = t.user_id \
         RETURNING t.name, u.username",
    )
    .bind(id)
    .bind(user)
    .fetch_optional(db)
    .await?;
    gone.ok_or_else(ApiError::not_found)
}

async fn revoke_own(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (name, _) = revoke(&state.db, id, Some(user.id)).await?;
    tracing::info!(user = %user.username, %name, "MCP token revoked");
    let entry = Entry::new(ActivityKind::McpTokenRevoked)
        .user(user.id)
        .detail("token", name)
        .detail("owner", &user.username);
    activity::record(&state, entry).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_any(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (name, owner) = revoke(&state.db, id, None).await?;
    tracing::info!(token = %id, by = %user.username, "MCP token revoked");
    let entry = Entry::new(ActivityKind::McpTokenRevoked)
        .user(user.id)
        .detail("token", name)
        .detail("owner", owner);
    activity::record(&state, entry).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Revokes every token of `user`, for the moments its sessions and app tokens
/// end for security (password change, sign-out of the other sessions, rights
/// taken away). Run it in the transaction that ends them, and journal the
/// names it returns with [`journal_ended`] once that commits.
pub(crate) async fn end_all(conn: &mut PgConnection, user: Uuid) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("DELETE FROM mcp_tokens WHERE user_id = $1 RETURNING name")
        .bind(user)
        .fetch_all(conn)
        .await
}

/// Records the tokens [`end_all`] revoked: `by` made the change, `owner` is
/// the account they belonged to.
pub(crate) async fn journal_ended(state: &AppState, by: Uuid, owner: &str, names: Vec<String>) {
    for name in names {
        let entry = Entry::new(ActivityKind::McpTokenRevoked)
            .user(by)
            .detail("token", name)
            .detail("owner", owner)
            .detail("ended", "true");
        activity::record(state, entry).await;
    }
}
