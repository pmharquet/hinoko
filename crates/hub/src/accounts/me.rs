//! `/api/me`: the signed-in user's own account. Every route acts on the
//! session's user only; there is no way to name another user. Members reach
//! these routes too: they are outside `auth::require_admin`.
//!
//! The last administrator cannot delete its account: nobody could manage the
//! hub any more, and as the last account the hub would go back to first-run
//! setup, claimable by anyone who can reach it.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use hinoko_protocol::{
    AccountDeletion, PasswordChange, Profile, ProfileUpdate, SessionInfo, Timestamp,
};
use uuid::Uuid;

use crate::{
    accounts::{
        auth::{self, CurrentUser, PreferenceRow},
        users,
    },
    http::error::ApiError,
    mcp,
    oidc::logout::{self, Ended},
    state::AppState,
};

/// Locales the web UI ships in (`web/src/i18n`).
pub const LOCALES: [&str; 7] = ["en", "fr", "zh-CN", "pt-BR", "es", "de", "ja"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/me",
            get(get_profile)
                .patch(update_profile)
                .delete(delete_account),
        )
        .route("/me/password", post(change_password))
        .route(
            "/me/sessions",
            get(list_sessions).delete(revoke_other_sessions),
        )
        .route("/me/sessions/{id}", delete(revoke_session))
}

async fn load_profile(state: &AppState, user_id: Uuid) -> Result<Profile, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        username: String,
        email: Option<String>,
        created_at: Timestamp,
        last_admin: bool,
        #[sqlx(flatten)]
        preferences: PreferenceRow,
    }
    let row: Row = sqlx::query_as(
        "SELECT username, email, created_at, locale, time_zone, date_format, time_format, \
         role = 'admin' AND (SELECT count(*) FROM users WHERE role = 'admin') <= 1 AS last_admin \
         FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(&state.db)
    .await?;
    Ok(Profile {
        username: row.username,
        email: row.email,
        preferences: row.preferences.into(),
        created_at: row.created_at,
        last_admin: row.last_admin,
    })
}

async fn get_profile(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Profile>, ApiError> {
    Ok(Json(load_profile(&state, user.id).await?))
}

async fn update_profile(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(update): Json<ProfileUpdate>,
) -> Result<Json<Profile>, ApiError> {
    let username = update
        .username
        .as_deref()
        .map(auth::validate_username)
        .transpose()?;
    // An empty address removes it, like `null`.
    let email = match &update.email {
        None => None,
        Some(None) => Some(None),
        Some(Some(email)) if email.trim().is_empty() => Some(None),
        Some(Some(email)) => Some(Some(auth::validate_email(email)?)),
    };
    if let Some(Some(locale)) = &update.locale
        && !LOCALES.contains(&locale.as_str())
    {
        return Err(ApiError::bad_request("unsupported locale"));
    }
    if let Some(Some(time_zone)) = &update.time_zone {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)")
                .bind(time_zone)
                .fetch_one(&state.db)
                .await?;
        if !known {
            return Err(ApiError::bad_request("unknown time zone"));
        }
    }

    // A new name needs the password: a stolen session must not take it.
    let username = username.filter(|name| *name != user.username);
    if username.is_some() {
        let Some(password) = update.password else {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "password required"));
        };
        auth::confirm_password(&state, &user, password).await?;
    }

    let mut tx = state.db.begin().await?;
    if let Some(username) = username {
        sqlx::query("UPDATE users SET username = $1 WHERE id = $2")
            .bind(username)
            .bind(user.id)
            .execute(&mut *tx)
            .await
            .map_err(|err| match &err {
                sqlx::Error::Database(db) if db.is_unique_violation() => {
                    ApiError::new(StatusCode::CONFLICT, "username already taken")
                }
                _ => err.into(),
            })?;
    }
    if let Some(email) = email {
        sqlx::query("UPDATE users SET email = $1 WHERE id = $2")
            .bind(email)
            .bind(user.id)
            .execute(&mut *tx)
            .await
            .map_err(|err| match &err {
                sqlx::Error::Database(db) if db.is_unique_violation() => {
                    ApiError::new(StatusCode::CONFLICT, "email already used")
                }
                _ => err.into(),
            })?;
    }
    // Each preference changes only when sent; `null` clears it.
    let preferences = [
        ("UPDATE users SET locale = $1 WHERE id = $2", update.locale),
        (
            "UPDATE users SET time_zone = $1 WHERE id = $2",
            update.time_zone,
        ),
        (
            "UPDATE users SET date_format = $1 WHERE id = $2",
            update.date_format.map(|f| f.map(|f| f.as_str().to_owned())),
        ),
        (
            "UPDATE users SET time_format = $1 WHERE id = $2",
            update.time_format.map(|f| f.map(|f| f.as_str().to_owned())),
        ),
    ];
    for (sql, value) in preferences {
        let Some(value) = value else { continue };
        sqlx::query(sql)
            .bind(value)
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Json(load_profile(&state, user.id).await?))
}

/// Changes the password, signs out every other session of the user and
/// revokes its MCP tokens.
async fn change_password(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(change): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    auth::validate_password(&change.new_password)?;
    auth::confirm_password(&state, &user, change.current_password).await?;
    let hash = auth::hash_blocking(&state, change.new_password).await?;

    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(hash)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    let ended = Ended::OthersOf {
        user: user.id,
        keep: user.session_id,
    };
    let apps = logout::collect(&mut *tx, &ended).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id <> $2")
        .bind(user.id)
        .bind(user.session_id)
        .execute(&mut *tx)
        .await?;
    let tokens = mcp::end_all(&mut tx, user.id).await?;
    tx.commit().await?;
    logout::notify(&state, apps);
    mcp::journal_ended(&state, user.id, &user.username, tokens).await;
    tracing::info!(username = %user.username, "password changed");
    Ok(StatusCode::NO_CONTENT)
}

/// The user's live sessions, the current one first, then the most recently used.
async fn list_sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Vec<SessionInfo>>, ApiError> {
    type Row = (Uuid, Timestamp, Timestamp, Timestamp, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, created_at, last_seen_at, expires_at, device FROM sessions \
         WHERE user_id = $1 AND expires_at > now() \
         ORDER BY (id = $2) DESC, last_seen_at DESC",
    )
    .bind(user.id)
    .bind(user.session_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, created_at, last_seen_at, expires_at, device)| SessionInfo {
                    id,
                    created_at,
                    last_seen_at,
                    expires_at,
                    device,
                    current: id == user.session_id,
                },
            )
            .collect(),
    ))
}

/// Signs out one of the user's other sessions (the current one signs out with logout).
async fn revoke_session(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if id == user.session_id {
        return Err(ApiError::bad_request(
            "the current session ends with /api/auth/logout",
        ));
    }
    let mut tx = state.db.begin().await?;
    // Another account's session is not deleted below, and nobody is told.
    let apps = logout::collect(&mut *tx, &Ended::Session(id)).await?;
    let deleted = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
    }
    tx.commit().await?;
    logout::notify(&state, apps);
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_other_sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<StatusCode, ApiError> {
    let ended = Ended::OthersOf {
        user: user.id,
        keep: user.session_id,
    };
    let mut tx = state.db.begin().await?;
    let apps = logout::collect(&mut *tx, &ended).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id <> $2")
        .bind(user.id)
        .bind(user.session_id)
        .execute(&mut *tx)
        .await?;
    let tokens = mcp::end_all(&mut tx, user.id).await?;
    tx.commit().await?;
    logout::notify(&state, apps);
    mcp::journal_ended(&state, user.id, &user.username, tokens).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes the account and its sessions, then signs out; refused for the last
/// administrator.
async fn delete_account(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(deletion): Json<AccountDeletion>,
) -> Result<Response, ApiError> {
    if deletion.username.trim() != user.username {
        return Err(ApiError::bad_request("username does not match"));
    }
    auth::confirm_password(&state, &user, deletion.password).await?;

    // Same lock as the first-run setup: two deletions cannot both see an
    // administrator left.
    let mut tx = state.db.begin().await?;
    users::lock_accounts(&mut tx).await?;
    // Sessions go with the user (ON DELETE CASCADE).
    let apps = logout::collect(&mut *tx, &Ended::User(user.id)).await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    if users::admin_count(&mut tx).await? == 0 {
        return Err(users::last_admin());
    }
    tx.commit().await?;
    logout::notify(&state, apps);
    tracing::info!(username = %user.username, "account deleted");
    Ok(auth::signed_out(&state).into_response())
}

/// These tests need Postgres: run them with `DATABASE_URL` set to a server
/// where the user may create databases, and `cargo test -- --include-ignored`.
#[cfg(test)]
mod tests;
