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
mod tests {
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::*;
    use crate::api;

    const PASSWORD: &str = "correct horse";

    fn hub(pool: &PgPool) -> Router {
        let state = AppState::new(pool.clone(), false);
        Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state)
    }

    async fn create_user(pool: &PgPool, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, $3, 'admin')",
        )
        .bind(id)
        .bind(username)
        .bind(auth::hash_password(PASSWORD).unwrap())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn sign_in(pool: &PgPool, user: Uuid) -> String {
        auth::create_session(pool, user, Some("Firefox · Linux".into()))
            .await
            .unwrap()
    }

    async fn call(
        hub: &Router,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        let res = hub.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn session_count(pool: &PgPool, user: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
            .bind(user)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn reads_and_updates_the_profile(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        create_user(&pool, "bob").await;
        let token = sign_in(&pool, alice).await;

        let (status, profile) = call(&hub, "GET", "/api/me", &token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(profile["username"], "alice");
        assert_eq!(profile["preferences"]["locale"], Value::Null);
        assert_eq!(profile["last_admin"], false);

        // A new name needs the password; the same name, or none, does not.
        let (status, body) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "username": "alicia" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "password required");
        let (status, body) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "username": "alicia", "password": "wrong horse" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "wrong password");
        let (status, profile) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "username": " alice ", "locale": "fr" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(profile["username"], "alice");
        assert_eq!(profile["preferences"]["locale"], "fr");

        let (status, _) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "username": "bob", "password": PASSWORD })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "username": "  " })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "locale": "xx" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, profile) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "username": " alicia ", "locale": "ja", "password": PASSWORD })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(profile["username"], "alicia");
        assert_eq!(profile["preferences"]["locale"], "ja");

        // `null` resets the language; a missing field leaves it alone.
        let (_, profile) = call(&hub, "PATCH", "/api/me", &token, Some(json!({}))).await;
        assert_eq!(profile["preferences"]["locale"], "ja");
        let (_, profile) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "locale": null })),
        )
        .await;
        assert_eq!(profile["preferences"]["locale"], Value::Null);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn saves_the_display_preferences(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;

        for bad in [
            json!({ "time_zone": "Mars/Olympus" }),
            json!({ "date_format": "dym" }),
            json!({ "time_format": "h36" }),
        ] {
            let (status, _) = call(&hub, "PATCH", "/api/me", &token, Some(bad.clone())).await;
            assert!(status.is_client_error(), "{bad} was accepted");
        }

        let (status, profile) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "time_zone": "Asia/Tokyo", "date_format": "ymd", "time_format": "h24" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let expected = json!({
            "locale": null,
            "time_zone": "Asia/Tokyo",
            "date_format": "ymd",
            "time_format": "h24",
        });
        assert_eq!(profile["preferences"], expected);

        // The session status carries them too, so the UI applies them on sign-in.
        let req = Request::builder()
            .uri("/api/auth/status")
            .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME))
            .body(Body::empty())
            .unwrap();
        let res = hub.clone().oneshot(req).await.unwrap();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["user"]["preferences"], expected);

        let (_, profile) = call(
            &hub,
            "PATCH",
            "/api/me",
            &token,
            Some(json!({ "time_zone": null, "time_format": null })),
        )
        .await;
        assert_eq!(profile["preferences"]["time_zone"], Value::Null);
        assert_eq!(profile["preferences"]["date_format"], "ymd");
        assert_eq!(profile["preferences"]["time_format"], Value::Null);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn password_change_revokes_the_other_sessions(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let current = sign_in(&pool, alice).await;
        let other = sign_in(&pool, alice).await;
        let bob = create_user(&pool, "bob").await;
        let bobs = sign_in(&pool, bob).await;

        let wrong = json!({ "current_password": "nope nope", "new_password": "new password" });
        let (status, _) = call(&hub, "POST", "/api/me/password", &current, Some(wrong)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let short = json!({ "current_password": PASSWORD, "new_password": "short" });
        let (status, _) = call(&hub, "POST", "/api/me/password", &current, Some(short)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let change = json!({ "current_password": PASSWORD, "new_password": "new password" });
        let (status, _) = call(&hub, "POST", "/api/me/password", &current, Some(change)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        assert_eq!(
            call(&hub, "GET", "/api/me", &current, None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&hub, "GET", "/api/me", &other, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        // Another user's sessions are untouched.
        assert_eq!(
            call(&hub, "GET", "/api/me", &bobs, None).await.0,
            StatusCode::OK
        );

        let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(alice)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(auth::verify_password("new password", &hash));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn wrong_passwords_are_throttled(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;
        let wrong = json!({ "current_password": "nope nope", "new_password": "new password" });
        let mut statuses = Vec::new();
        for _ in 0..6 {
            statuses.push(
                call(
                    &hub,
                    "POST",
                    "/api/me/password",
                    &token,
                    Some(wrong.clone()),
                )
                .await
                .0,
            );
        }
        assert_eq!(statuses[..5], [StatusCode::FORBIDDEN; 5]);
        assert_eq!(statuses[5], StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn lists_and_revokes_sessions(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let current = sign_in(&pool, alice).await;
        sign_in(&pool, alice).await;
        sign_in(&pool, alice).await;
        let bob = create_user(&pool, "bob").await;
        let bobs = sign_in(&pool, bob).await;

        let (status, sessions) = call(&hub, "GET", "/api/me/sessions", &current, None).await;
        assert_eq!(status, StatusCode::OK);
        let sessions = sessions.as_array().unwrap().clone();
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions[0]["current"], true);
        assert!(sessions[1..].iter().all(|s| s["current"] == false));
        assert_eq!(sessions[0]["device"], "Firefox · Linux");

        // Bob cannot sign out Alice's sessions, nor Alice her current one this way.
        let other_id = sessions[1]["id"].as_str().unwrap();
        let (status, _) = call(
            &hub,
            "DELETE",
            &format!("/api/me/sessions/{other_id}"),
            &bobs,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let current_id = sessions[0]["id"].as_str().unwrap();
        let (status, _) = call(
            &hub,
            "DELETE",
            &format!("/api/me/sessions/{current_id}"),
            &current,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = call(
            &hub,
            "DELETE",
            &format!("/api/me/sessions/{other_id}"),
            &current,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(session_count(&pool, alice).await, 2);

        let (status, _) = call(&hub, "DELETE", "/api/me/sessions", &current, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(session_count(&pool, alice).await, 1);
        assert_eq!(session_count(&pool, bob).await, 1);
        assert_eq!(
            call(&hub, "GET", "/api/me", &current, None).await.0,
            StatusCode::OK
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_last_account_cannot_be_deleted(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;

        let (_, profile) = call(&hub, "GET", "/api/me", &token, None).await;
        assert_eq!(profile["last_admin"], true);
        let deletion = json!({ "password": PASSWORD, "username": "alice" });
        let (status, _) = call(&hub, "DELETE", "/api/me", &token, Some(deletion)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(auth::user_count(&pool).await.unwrap(), 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn deletes_the_account_and_its_sessions(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;
        sign_in(&pool, alice).await;
        let bob = create_user(&pool, "bob").await;
        sign_in(&pool, bob).await;

        let typo = json!({ "password": PASSWORD, "username": "alise" });
        let (status, _) = call(&hub, "DELETE", "/api/me", &token, Some(typo)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let wrong = json!({ "password": "nope nope", "username": "alice" });
        let (status, _) = call(&hub, "DELETE", "/api/me", &token, Some(wrong)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let deletion = json!({ "password": PASSWORD, "username": "alice" });
        let (status, _) = call(&hub, "DELETE", "/api/me", &token, Some(deletion)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(session_count(&pool, alice).await, 0);
        assert_eq!(session_count(&pool, bob).await, 1);
        assert_eq!(auth::user_count(&pool).await.unwrap(), 1);
        assert_eq!(
            call(&hub, "GET", "/api/me", &token, None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}
