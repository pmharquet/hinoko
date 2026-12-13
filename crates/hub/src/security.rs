//! `/api/security`: what the security page shows and does. There are no roles
//! yet, so every account sees the sign-in journal and every session, and may
//! sign any of them out (the same trust as `/api/me`).

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AccountSession, ActivityKind, AgentTokenInfo, Hardening, SignInAttempt, SignInJournal,
    SignInStep,
};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::CurrentUser,
    oidc::logout::{self, Ended},
    state::AppState,
};

/// Attempts returned by the journal.
const JOURNAL_LIMIT: i64 = 100;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/security/sign-ins", get(sign_ins))
        .route("/security/sessions", get(sessions))
        .route("/security/sessions/{id}", delete(revoke_session))
        .route("/security/tokens", get(tokens))
        .route("/security/hardening", get(hardening))
}

async fn sign_ins(State(state): State<AppState>) -> Result<Json<SignInJournal>, ApiError> {
    type Row = (
        DateTime<Utc>,
        String,
        String,
        Option<String>,
        bool,
        String,
        Option<Uuid>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT at, username, client, user_agent, success, step, project_id, host \
         FROM sign_in_attempts \
         ORDER BY at DESC, id DESC LIMIT $1",
    )
    .bind(JOURNAL_LIMIT)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(SignInJournal {
        attempts: rows
            .into_iter()
            .map(
                |(at, username, client, user_agent, success, step, project_id, host)| {
                    SignInAttempt {
                        at,
                        username,
                        client,
                        user_agent,
                        success,
                        step: SignInStep::parse(&step),
                        project_id,
                        host,
                    }
                },
            )
            .collect(),
        throttled: state.sign_in_throttle.refused(),
    }))
}

/// Live sessions of every account: the current one first, then the most recently used.
async fn sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Vec<AccountSession>>, ApiError> {
    type Row = (
        Uuid,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, u.username, s.created_at, s.last_seen_at, s.expires_at, s.device \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.expires_at > now() \
         ORDER BY (s.id = $1) DESC, s.last_seen_at DESC",
    )
    .bind(user.session_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, username, created_at, last_seen_at, expires_at, device)| AccountSession {
                    id,
                    username,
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

/// Signs out any other session; its live connections end within seconds (see `live.rs`).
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
    let apps = logout::collect(&mut *tx, &Ended::Session(id)).await?;
    let revoked: Option<(String, Option<String>)> = sqlx::query_as(
        "DELETE FROM sessions s USING users u WHERE s.id = $1 AND u.id = s.user_id \
         RETURNING u.username, s.device",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((owner, device)) = revoked else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
    };
    tx.commit().await?;
    logout::notify(&state, apps);
    tracing::info!(session = %id, by = %user.username, "session revoked");
    activity::record(
        &state,
        Entry::new(ActivityKind::SessionRevoked)
            .user(user.id)
            .detail("username", owner)
            .detail_opt("device", device),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn tokens(State(state): State<AppState>) -> Result<Json<Vec<AgentTokenInfo>>, ApiError> {
    type Row = (
        String,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT server_name, created_at, rotated_at, revoked_at, last_used \
         FROM server_tokens ORDER BY server_name",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(server_name, created_at, rotated_at, revoked_at, last_used)| AgentTokenInfo {
                    server_name,
                    created_at,
                    rotated_at,
                    revoked_at,
                    last_used,
                },
            )
            .collect(),
    ))
}

async fn hardening(State(state): State<AppState>) -> Json<Hardening> {
    Json(Hardening {
        secure_cookie: state.secure_cookie,
        trust_proxy: state.trust_proxy,
    })
}

/// These tests need Postgres: see `me.rs`.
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
    use crate::{api, auth};

    fn hub(pool: &PgPool) -> Router {
        let state = AppState::new(pool.clone(), false);
        Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state)
    }

    async fn create_user(pool: &PgPool, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(username)
            .bind(auth::hash_password("correct horse").unwrap())
            .execute(pool)
            .await
            .unwrap();
        id
    }

    async fn call(
        hub: &Router,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(token) = cookie {
            req = req.header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
        }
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

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn security_routes_require_a_session(pool: PgPool) {
        let hub = hub(&pool);
        for path in ["sign-ins", "sessions", "tokens", "hardening"] {
            let uri = format!("/api/security/{path}");
            let (status, _) = call(&hub, "GET", &uri, None, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        }
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn journals_sign_ins_without_the_password(pool: PgPool) {
        let hub = hub(&pool);
        create_user(&pool, "alice").await;
        let long_name = "x".repeat(500);
        for (name, password) in [
            ("alice", "wrong password"),
            ("alice", "correct horse"),
            (long_name.as_str(), "hunter2 hunter2"),
        ] {
            let (_, _) = call(
                &hub,
                "POST",
                "/api/auth/login",
                None,
                Some(json!({ "username": name, "password": password })),
            )
            .await;
        }
        let token = auth::create_session(&pool, Uuid::new_v4(), None).await;
        assert!(token.is_err(), "unknown user cannot get a session");
        let alice: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let token = auth::create_session(&pool, alice, None).await.unwrap();

        let (status, journal) =
            call(&hub, "GET", "/api/security/sign-ins", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        let attempts = journal["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 3);
        // Newest first: the long username, then the success, then the failure.
        assert_eq!(attempts[0]["username"].as_str().unwrap().len(), 64);
        assert_eq!(attempts[0]["success"], false);
        assert_eq!(attempts[1]["success"], true);
        assert_eq!(attempts[2]["success"], false);
        let dump = journal.to_string();
        assert!(!dump.contains("wrong password") && !dump.contains("hunter2"));
        assert_eq!(journal["throttled"], json!([]));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn lists_and_revokes_the_sessions_of_every_account(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let bob = create_user(&pool, "bob").await;
        let alice_token = auth::create_session(&pool, alice, Some("Firefox · Linux".into()))
            .await
            .unwrap();
        let bob_token = auth::create_session(&pool, bob, None).await.unwrap();

        let (status, sessions) = call(
            &hub,
            "GET",
            "/api/security/sessions",
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let sessions = sessions.as_array().unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0]["username"], "alice");
        assert_eq!(sessions[0]["current"], true);
        let bobs = sessions[1]["id"].as_str().unwrap().to_owned();

        let own = sessions[0]["id"].as_str().unwrap();
        let (status, _) = call(
            &hub,
            "DELETE",
            &format!("/api/security/sessions/{own}"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let uri = format!("/api/security/sessions/{bobs}");
        let (status, _) = call(&hub, "DELETE", &uri, Some(&alice_token), None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (kind, user, details): (String, Option<Uuid>, serde_json::Value) =
            sqlx::query_as("SELECT kind, user_id, details FROM activity")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(kind, "session_revoked");
        assert_eq!(user, Some(alice));
        assert_eq!(details["username"], "bob");
        let (status, _) = call(&hub, "DELETE", &uri, Some(&alice_token), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Bob's cookie no longer works.
        let (status, _) = call(
            &hub,
            "GET",
            "/api/security/hardening",
            Some(&bob_token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn lists_tokens_and_hardening(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = auth::create_session(&pool, alice, None).await.unwrap();
        crate::tokens::create(&pool, "prod", &crate::tokens::hash("a"))
            .await
            .unwrap();
        crate::tokens::rotate(&pool, "prod", &crate::tokens::hash("b"))
            .await
            .unwrap();

        let (_, tokens) = call(&hub, "GET", "/api/security/tokens", Some(&token), None).await;
        assert_eq!(tokens[0]["server_name"], "prod");
        assert!(tokens[0]["rotated_at"].is_string());
        assert_eq!(tokens[0]["last_used"], Value::Null);
        let dump = tokens.to_string();
        assert!(!dump.contains("hash"));

        let (_, hardening) = call(&hub, "GET", "/api/security/hardening", Some(&token), None).await;
        assert_eq!(
            hardening,
            json!({ "secure_cookie": false, "trust_proxy": false })
        );
    }
}
