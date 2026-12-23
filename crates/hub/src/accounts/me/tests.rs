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
