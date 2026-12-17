//! The tokens MCP clients send: each account makes its own on its profile
//! (`/api/me/mcp-tokens`, the password confirming it), and administrators
//! see and revoke every account's on the sign-in page
//! (`/api/security/mcp-tokens`).
//!
//! A token is made like an agent's ([`crate::tokens`]): 32 random bytes,
//! shown once, and only its SHA-256 kept.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use hinoko_protocol::{McpToken, McpTokenSecret, NewMcpToken, Timestamp};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    api::ApiError,
    auth::{self, CurrentUser},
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
    .bind(crate::tokens::hash(token))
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
    let secret = crate::tokens::generate().map_err(ApiError::internal)?;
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
    .bind(crate::tokens::hash(&secret))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(user = %user.username, %name, "MCP token created");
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
/// its next request.
async fn revoke(db: &PgPool, id: Uuid, user: Option<Uuid>) -> Result<StatusCode, ApiError> {
    let gone =
        sqlx::query("DELETE FROM mcp_tokens WHERE id = $1 AND ($2::uuid IS NULL OR user_id = $2)")
            .bind(id)
            .bind(user)
            .execute(db)
            .await?
            .rows_affected();
    if gone == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_own(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    revoke(&state.db, id, Some(user.id)).await
}

async fn revoke_any(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let status = revoke(&state.db, id, None).await?;
    tracing::info!(token = %id, by = %user.username, "MCP token revoked");
    Ok(status)
}
