//! `/api/users`: the hub's accounts, managed by any signed-in account. There
//! are no roles: every account has the same rights. Deleting someone else
//! needs the caller's own password; one's own account is deleted from the
//! profile page (`/api/me`).

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use chrono::{DateTime, Utc};
use hinoko_protocol::{ActivityKind, Member, MemberDeletion, NewMember};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::{self, CurrentUser},
    oidc::logout::{self, Ended},
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/users", get(list).post(create))
        .route("/users/{id}", delete(remove))
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    username: String,
    created_at: DateTime<Utc>,
    last_active: Option<DateTime<Utc>>,
    two_factor: bool,
}

impl Row {
    fn into_member(self, current: Uuid) -> Member {
        Member {
            current: self.id == current,
            id: self.id,
            username: self.username,
            created_at: self.created_at,
            last_active: self.last_active,
            two_factor: self.two_factor,
        }
    }
}

async fn list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Vec<Member>>, ApiError> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT u.id, u.username, u.created_at,
                (SELECT max(s.last_seen_at) FROM sessions s WHERE s.user_id = u.id) AS last_active,
                EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id
                        AND t.enabled_at IS NOT NULL) AS two_factor
         FROM users u ORDER BY u.created_at, u.username",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter().map(|r| r.into_member(user.id)).collect(),
    ))
}

async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(new): Json<NewMember>,
) -> Result<(StatusCode, Json<Member>), ApiError> {
    let username = auth::validate_username(&new.username)?.to_owned();
    auth::validate_password(&new.password)?;
    let hash = auth::hash_blocking(&state, new.password).await?;
    let row: Row = sqlx::query_as(
        "INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)
         RETURNING id, username, created_at, NULL::timestamptz AS last_active,
                   false AS two_factor",
    )
    .bind(Uuid::new_v4())
    .bind(&username)
    .bind(hash)
    .fetch_one(&state.db)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            ApiError::new(StatusCode::CONFLICT, "username already taken")
        }
        _ => err.into(),
    })?;
    tracing::info!(%username, by = %user.username, "account created");
    activity::record(
        &state,
        Entry::new(ActivityKind::MemberAdded)
            .user(user.id)
            .detail("username", &username),
    )
    .await;
    Ok((StatusCode::CREATED, Json(row.into_member(user.id))))
}

/// Deletes another account and, with it, its sessions.
async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(deletion): Json<MemberDeletion>,
) -> Result<StatusCode, ApiError> {
    if id == user.id {
        return Err(ApiError::bad_request(
            "your own account is deleted from your profile",
        ));
    }
    auth::confirm_password(&state, &user, deletion.password).await?;

    // Same lock as the first-run setup and `DELETE /api/me`: two deletions
    // cannot both see another account left.
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hinoko-setup'))")
        .execute(&mut *tx)
        .await?;
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    if accounts <= 1 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the last account cannot be deleted: the hub would go back to first-run setup",
        ));
    }
    // Sessions go with the user (ON DELETE CASCADE).
    let apps = logout::collect(&mut *tx, &Ended::User(id)).await?;
    let username: Option<String> =
        sqlx::query_scalar("DELETE FROM users WHERE id = $1 RETURNING username")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(username) = username else {
        return Err(ApiError::not_found());
    };
    tx.commit().await?;
    logout::notify(&state, apps);
    tracing::info!(%username, by = %user.username, "account deleted");
    activity::record(
        &state,
        Entry::new(ActivityKind::MemberRemoved)
            .user(user.id)
            .detail("username", &username),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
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
        sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(username)
            .bind(auth::hash_password(PASSWORD).unwrap())
            .execute(pool)
            .await
            .unwrap();
        id
    }

    async fn sign_in(pool: &PgPool, user: Uuid) -> String {
        auth::create_session(pool, user, None).await.unwrap()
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

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn creates_a_member_who_can_sign_in(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;

        for body in [
            json!({ "username": "  ", "password": "long enough" }),
            json!({ "username": "bob", "password": "short" }),
        ] {
            let (status, _) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let body = json!({ "username": " bob ", "password": "long enough" });
        let (status, member) = call(&hub, "POST", "/api/users", &token, Some(body.clone())).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(member["username"], "bob");
        assert_eq!(member["current"], false);
        let (status, _) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, list) = call(&hub, "GET", "/api/users", &token, None).await;
        assert_eq!(status, StatusCode::OK);
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["username"], "alice");
        assert_eq!(list[0]["current"], true);
        assert!(list[0]["last_active"].is_string());
        assert!(list[1]["last_active"].is_null());

        // The new account signs in with its initial password.
        let login = Request::builder()
            .method("POST")
            .uri("/api/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "username": "bob", "password": "long enough" }).to_string(),
            ))
            .unwrap();
        let res = hub.clone().oneshot(login).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn deletes_another_member_and_its_sessions(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;
        let bob = create_user(&pool, "bob").await;
        let bob_token = sign_in(&pool, bob).await;
        create_user(&pool, "carol").await;
        let uri = format!("/api/users/{bob}");

        let wrong = json!({ "password": "nope nope" });
        let (status, _) = call(&hub, "DELETE", &uri, &token, Some(wrong)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(auth::user_count(&pool).await.unwrap(), 3);

        let ok = json!({ "password": PASSWORD });
        let (status, _) = call(&hub, "DELETE", &uri, &token, Some(ok.clone())).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(auth::user_count(&pool).await.unwrap(), 2);
        let (status, _) = call(&hub, "GET", "/api/me", &bob_token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call(&hub, "DELETE", &uri, &token, Some(ok)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    async fn kinds(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn records_members_and_renames_in_the_journal(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;
        let body = json!({ "username": "bob", "password": "long enough" });
        let (_, bob) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
        let patch = json!({ "workspace_name": "Acme" });
        call(&hub, "PATCH", "/api/settings", &token, Some(patch.clone())).await;
        // Unchanged name: nothing to record.
        call(&hub, "PATCH", "/api/settings", &token, Some(patch)).await;
        let uri = format!("/api/users/{}", bob["id"].as_str().unwrap());
        let ok = json!({ "password": PASSWORD });
        call(&hub, "DELETE", &uri, &token, Some(ok)).await;
        assert_eq!(
            kinds(&pool).await,
            ["member_added", "workspace_renamed", "member_removed"]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn refuses_to_delete_oneself(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;
        let body = json!({ "password": PASSWORD });
        let (status, _) = call(
            &hub,
            "DELETE",
            &format!("/api/users/{alice}"),
            &token,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(auth::user_count(&pool).await.unwrap(), 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn reads_and_updates_the_settings(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = sign_in(&pool, alice).await;

        let (status, settings) = call(&hub, "GET", "/api/settings", &token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(settings["workspace_name"].is_null());
        assert_eq!(settings["metrics_retention_days"], 8);

        let patch = json!({ "workspace_name": " Acme ", "metrics_retention_days": 30 });
        let (status, settings) = call(&hub, "PATCH", "/api/settings", &token, Some(patch)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(settings["workspace_name"], "Acme");
        assert_eq!(settings["metrics_retention_days"], 30);

        // A field left out does not change; `null` clears the name.
        let (_, settings) = call(
            &hub,
            "PATCH",
            "/api/settings",
            &token,
            Some(json!({ "workspace_name": null })),
        )
        .await;
        assert!(settings["workspace_name"].is_null());
        assert_eq!(settings["metrics_retention_days"], 30);

        for bad in [
            json!({ "metrics_retention_days": 3 }),
            json!({ "metrics_retention_days": 4000 }),
            json!({ "workspace_name": "x".repeat(100) }),
        ] {
            let (status, _) = call(&hub, "PATCH", "/api/settings", &token, Some(bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let (_, settings) = call(&hub, "GET", "/api/settings", &token, None).await;
        assert_eq!(settings["metrics_retention_days"], 30);

        let (status, about) = call(&hub, "GET", "/api/settings/about", &token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(about["hub_version"], env!("CARGO_PKG_VERSION"));
        assert!(about["agents"].as_array().unwrap().is_empty());
    }
}
