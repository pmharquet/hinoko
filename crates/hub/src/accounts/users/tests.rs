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
        json!({ "username": "  ", "password": "long enough", "role": "member" }),
        json!({ "username": "bob", "password": "short", "role": "member" }),
    ] {
        let (status, _) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // The role is never left to a default.
    let body = json!({ "username": "bob", "password": "long enough" });
    let (status, _) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let body = json!({ "username": " bob ", "password": "long enough", "role": "member" });
    let (status, member) = call(&hub, "POST", "/api/users", &token, Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(member["username"], "bob");
    assert_eq!(member["current"], false);
    assert_eq!(member["role"], "member");
    assert_eq!(member["projects"], json!([]));
    let (status, _) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, list) = call(&hub, "GET", "/api/users", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["username"], "alice");
    assert_eq!(list[0]["current"], true);
    assert_eq!(list[0]["role"], "admin");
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
    let body = json!({ "username": "bob", "password": "long enough", "role": "member" });
    let (_, bob) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    let patch = json!({ "workspace_name": "Acme" });
    call(&hub, "PATCH", "/api/settings", &token, Some(patch.clone())).await;
    // Unchanged name: nothing to record.
    call(&hub, "PATCH", "/api/settings", &token, Some(patch)).await;
    let uri = format!("/api/users/{}", bob["id"].as_str().unwrap());
    let access = json!({ "role": "admin" });
    call(
        &hub,
        "PUT",
        &format!("{uri}/access"),
        &token,
        Some(access.clone()),
    )
    .await;
    // The same access again: nothing to record.
    call(&hub, "PUT", &format!("{uri}/access"), &token, Some(access)).await;
    let ok = json!({ "password": PASSWORD });
    call(&hub, "DELETE", &uri, &token, Some(ok)).await;
    assert_eq!(
        kinds(&pool).await,
        [
            "member_added",
            "workspace_renamed",
            "member_access_changed",
            "member_removed"
        ]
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
    assert_eq!(settings["alerts"]["error_percent"], 5);

    let alerts =
        json!({ "alerts": { "offline_minutes": 10, "disk_percent": 80, "error_percent": 20 } });
    let (status, settings) = call(&hub, "PATCH", "/api/settings", &token, Some(alerts)).await;
    assert_eq!(status, StatusCode::OK);
    // A web that does not know Scan overdue leaves it at 30 days.
    assert_eq!(
        settings["alerts"],
        json!({ "offline_minutes": 10, "disk_percent": 80, "error_percent": 20, "scan_overdue_days": 30 })
    );
    let off = json!({ "alerts": { "offline_minutes": 10, "disk_percent": 80, "error_percent": 20, "scan_overdue_days": null } });
    let (status, settings) = call(&hub, "PATCH", "/api/settings", &token, Some(off)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(settings["alerts"]["scan_overdue_days"].is_null());
    let too_long = json!({ "alerts": { "offline_minutes": 10, "disk_percent": 80, "error_percent": 20, "scan_overdue_days": 366 } });
    let (status, _) = call(&hub, "PATCH", "/api/settings", &token, Some(too_long)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, about) = call(&hub, "GET", "/api/settings/about", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(about["hub_version"], env!("CARGO_PKG_VERSION"));
    assert!(about["agents"].as_array().unwrap().is_empty());
}

/// A project of the test server, with no domain: enough to be granted.
async fn project(pool: &PgPool, name: &str) -> Uuid {
    let server = crate::projects::tests::server(pool).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state)
             VALUES ($1, $2, $3, '/srv/' || $3, 'ready')",
    )
    .bind(id)
    .bind(server)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn create_member(pool: &PgPool, username: &str, projects: &[Uuid]) -> Uuid {
    let id = create_user(pool, username).await;
    sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    for project in projects {
        sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
            .bind(id)
            .bind(project)
            .execute(pool)
            .await
            .unwrap();
    }
    id
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_member_reaches_only_its_own_account(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let app = project(&pool, "app").await;
    let bob = create_member(&pool, "bob", &[app]).await;
    let token = sign_in(&pool, bob).await;
    let server = crate::projects::tests::server(&pool).await;

    let (status, me) = call(&hub, "GET", "/api/auth/status", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["user"]["role"], "member");
    for uri in ["/api/me", "/api/me/sessions", "/api/me/2fa"] {
        let (status, _) = call(&hub, "GET", uri, &token, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
    let patch = json!({ "email": "bob@example.com" });
    let (status, _) = call(&hub, "PATCH", "/api/me", &token, Some(patch)).await;
    assert_eq!(status, StatusCode::OK);
    let enroll = json!({ "password": PASSWORD });
    let (status, setup) = call(&hub, "POST", "/api/me/2fa/setup", &token, Some(enroll)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(setup["secret"].is_string());
    let change = json!({ "current_password": PASSWORD, "new_password": "another long one" });
    let (status, _) = call(&hub, "POST", "/api/me/password", &token, Some(change)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    for (method, uri, body) in [
        ("GET", "/api/servers".to_owned(), None),
        ("GET", format!("/api/servers/{server}/metrics"), None),
        ("GET", format!("/api/servers/{server}/terminal"), None),
        ("GET", "/api/live".to_owned(), None),
        ("GET", "/api/projects".to_owned(), None),
        ("GET", format!("/api/projects/{app}"), None),
        ("GET", format!("/api/projects/{app}/gate"), None),
        ("GET", "/api/deployments".to_owned(), None),
        ("GET", "/api/activity".to_owned(), None),
        ("GET", "/api/domains".to_owned(), None),
        ("GET", "/api/settings".to_owned(), None),
        ("GET", "/api/security/sessions".to_owned(), None),
        ("GET", "/api/security/sign-ins".to_owned(), None),
        ("GET", "/api/oidc/apps".to_owned(), None),
        ("GET", "/api/vpn".to_owned(), None),
        ("GET", "/api/users".to_owned(), None),
        (
            "POST",
            "/api/users".to_owned(),
            Some(json!({ "username": "eve", "password": "long enough", "role": "admin" })),
        ),
        (
            "PUT",
            format!("/api/users/{bob}/access"),
            Some(json!({ "role": "admin" })),
        ),
        (
            "DELETE",
            format!("/api/users/{alice}"),
            Some(json!({ "password": PASSWORD })),
        ),
        (
            "POST",
            format!("/api/users/{alice}/2fa/reset"),
            Some(json!({ "password": PASSWORD })),
        ),
        (
            "PATCH",
            "/api/settings".to_owned(),
            Some(json!({ "require_two_factor": false })),
        ),
    ] {
        let (status, body) = call(&hub, method, &uri, &token, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(body["error"], "admin_required", "{method} {uri}");
    }
    // Nothing changed behind the refusals.
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
        .bind(bob)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "member");
    assert_eq!(auth::user_count(&pool).await.unwrap(), 2);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn chooses_the_projects_of_a_member(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let token = sign_in(&pool, alice).await;
    let (app, wiki) = (project(&pool, "app").await, project(&pool, "wiki").await);

    let body = json!({
        "username": "bob", "password": "long enough", "role": "member",
        "projects": [wiki, app, app],
    });
    let (status, bob) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    // Sorted by name, without repeats.
    assert_eq!(bob["projects"], json!([app, wiki]));
    let bob: Uuid = serde_json::from_value(bob["id"].clone()).unwrap();
    assert!(may_sign_in_to(&pool, bob, Some(app)).await.unwrap());
    assert!(!may_sign_in_to(&pool, bob, None).await.unwrap());
    assert!(may_sign_in_to(&pool, alice, None).await.unwrap());

    // An administrator gets no list: it passes every project.
    let body = json!({
        "username": "carol", "password": "long enough", "role": "admin",
        "projects": [app],
    });
    let (_, carol) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    assert_eq!(carol["role"], "admin");
    assert_eq!(carol["projects"], json!([]));

    let body = json!({
        "username": "dave", "password": "long enough", "role": "member",
        "projects": [Uuid::new_v4()],
    });
    let (status, body) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "unknown_project");
    assert_eq!(
        auth::user_count(&pool).await.unwrap(),
        3,
        "nothing half made"
    );

    // A deleted project leaves the list.
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(wiki)
        .execute(&pool)
        .await
        .unwrap();
    let (_, list) = call(&hub, "GET", "/api/users", &token, None).await;
    assert_eq!(list[1]["projects"], json!([app]));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn records_the_projects_given_and_taken(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let token = sign_in(&pool, alice).await;
    let (app, wiki, docs) = (
        project(&pool, "app").await,
        project(&pool, "wiki").await,
        project(&pool, "docs").await,
    );
    let body = json!({
        "username": "bob", "password": "long enough", "role": "member",
        "projects": [wiki, app],
    });
    let (_, bob) = call(&hub, "POST", "/api/users", &token, Some(body)).await;
    let access = format!("/api/users/{}/access", bob["id"].as_str().unwrap());
    let body = json!({ "role": "member", "projects": [wiki, docs] });
    call(&hub, "PUT", &access, &token, Some(body)).await;
    // An administrator passes every project: none listed.
    call(
        &hub,
        "PUT",
        &access,
        &token,
        Some(json!({ "role": "admin" })),
    )
    .await;
    // Back to a member: what it gets.
    let body = json!({ "role": "member", "projects": [app] });
    call(&hub, "PUT", &access, &token, Some(body)).await;

    let details: Vec<Value> =
        sqlx::query_scalar("SELECT details FROM activity WHERE kind LIKE 'member_%' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        details,
        [
            json!({ "username": "bob", "role": "member", "given": "app\nwiki" }),
            json!({ "username": "bob", "role": "member", "given": "docs", "taken": "app" }),
            json!({ "username": "bob", "role": "admin" }),
            json!({ "username": "bob", "role": "member", "given": "app" }),
        ]
    );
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
async fn taking_rights_away_signs_the_account_out(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let token = sign_in(&pool, alice).await;
    let (app, wiki) = (project(&pool, "app").await, project(&pool, "wiki").await);
    let bob = create_member(&pool, "bob", &[app]).await;
    sign_in(&pool, bob).await;
    let uri = format!("/api/users/{bob}/access");

    // One more project: the sessions stay.
    let access = json!({ "role": "member", "projects": [app, wiki] });
    let (status, member) = call(&hub, "PUT", &uri, &token, Some(access)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(member["projects"], json!([app, wiki]));
    assert_eq!(session_count(&pool, bob).await, 1);

    // One project less: signed out everywhere.
    let access = json!({ "role": "member", "projects": [wiki] });
    call(&hub, "PUT", &uri, &token, Some(access)).await;
    assert_eq!(session_count(&pool, bob).await, 0);
    assert!(!may_sign_in_to(&pool, bob, Some(app)).await.unwrap());

    // Made an administrator: the sessions stay, and the list goes.
    let bob_token = sign_in(&pool, bob).await;
    let (_, member) = call(&hub, "PUT", &uri, &token, Some(json!({ "role": "admin" }))).await;
    assert_eq!(member["role"], "admin");
    assert_eq!(member["projects"], json!([]));
    let (status, _) = call(&hub, "GET", "/api/servers", &bob_token, None).await;
    assert_eq!(status, StatusCode::OK);

    // A member again: signed out.
    let access = json!({ "role": "member", "projects": [wiki] });
    call(&hub, "PUT", &uri, &token, Some(access)).await;
    assert_eq!(session_count(&pool, bob).await, 0);
    let (status, _) = call(&hub, "GET", "/api/me", &bob_token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let unknown = json!({ "role": "member", "projects": [Uuid::new_v4()] });
    let (status, _) = call(&hub, "PUT", &uri, &token, Some(unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let gone = format!("/api/users/{}/access", Uuid::new_v4());
    let (status, _) = call(&hub, "PUT", &gone, &token, Some(json!({ "role": "admin" }))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn always_keeps_an_administrator(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let token = sign_in(&pool, alice).await;
    let bob = create_member(&pool, "bob", &[]).await;
    let bob_token = sign_in(&pool, bob).await;

    // One's own access is changed by someone else.
    let access = json!({ "role": "member" });
    let (status, _) = call(
        &hub,
        "PUT",
        &format!("/api/users/{alice}/access"),
        &token,
        Some(access),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The last administrator cannot delete itself; a member can.
    let (_, profile) = call(&hub, "GET", "/api/me", &token, None).await;
    assert_eq!(profile["last_admin"], true);
    let deletion = json!({ "password": PASSWORD, "username": "alice" });
    let (status, body) = call(&hub, "DELETE", "/api/me", &token, Some(deletion)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "last_admin");
    let (_, profile) = call(&hub, "GET", "/api/me", &bob_token, None).await;
    assert_eq!(profile["last_admin"], false);
    let deletion = json!({ "password": PASSWORD, "username": "bob" });
    let (status, _) = call(&hub, "DELETE", "/api/me", &bob_token, Some(deletion)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // With a second administrator, the first may go.
    let carol = create_user(&pool, "carol").await;
    let (_, profile) = call(&hub, "GET", "/api/me", &token, None).await;
    assert_eq!(profile["last_admin"], false);
    let deletion = json!({ "password": PASSWORD, "username": "alice" });
    let (status, _) = call(&hub, "DELETE", "/api/me", &token, Some(deletion)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let carol_token = sign_in(&pool, carol).await;
    let (_, profile) = call(&hub, "GET", "/api/me", &carol_token, None).await;
    assert_eq!(profile["last_admin"], true);
}

#[sqlx::test(migrations = false)]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn accounts_made_before_roles_stay_administrators(pool: PgPool) {
    roles_after_upgrade(&pool, |version| version < 35).await;
}

/// The upgrade of a hub that already ran the later migrations of `dev`
/// (up to 0045) when 0035 arrives: sqlx applies a missing one whatever
/// its order.
#[sqlx::test(migrations = false)]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn roles_arrive_after_later_migrations(pool: PgPool) {
    roles_after_upgrade(&pool, |version| version != 35 && version <= 45).await;
}

/// Runs the migrations `before` keeps, adds an account, then runs them
/// all: that account is an administrator, a new one a member.
async fn roles_after_upgrade(pool: &PgPool, before: impl Fn(i64) -> bool) {
    let all = sqlx::migrate!();
    let first = sqlx::migrate::Migrator {
        migrations: all
            .migrations
            .iter()
            .filter(|m| before(m.version))
            .cloned()
            .collect::<Vec<_>>()
            .into(),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    first.run(pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, 'old', '!')")
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
    all.run(pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, 'new', '!')")
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
    let roles: Vec<(String, String)> =
        sqlx::query_as("SELECT username, role FROM users ORDER BY username")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(
        roles,
        [
            ("new".to_owned(), "member".to_owned()),
            ("old".to_owned(), "admin".to_owned())
        ]
    );
}
