use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use super::*;
use crate::vpn::Vpn;

/// A state whose pool never connects: enough for requests rejected before any query.
fn app() -> Router {
    let pool = sqlx::PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
    let state = AppState::new(pool, false);
    Router::new()
        .nest("/api", router(state.clone()))
        .with_state(state)
}

async fn status_of(hub: &Router, method: &str, uri: &str) -> StatusCode {
    status_with(hub, method, uri, &[]).await
}

async fn status_with(
    hub: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> StatusCode {
    let mut req = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let req = req.body(Body::empty()).unwrap();
    hub.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn cross_origin_writes_are_refused() {
    let hub = app();
    let host = ("host", "hinoko.example.com");
    for (method, uri) in [
        ("POST", "/api/auth/setup"),
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/logout"),
        ("POST", "/api/auth/2fa/verify"),
        ("PATCH", "/api/me"),
        ("POST", "/api/me/password"),
        ("POST", "/api/me/2fa/setup"),
        ("DELETE", "/api/me/sessions"),
        ("POST", "/api/projects"),
        ("PUT", "/api/vpn/zones"),
    ] {
        for origin in ["https://evil.test", "https://app.example.com", "null"] {
            let status = status_with(&hub, method, uri, &[("origin", origin), host]).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {uri} from {origin}"
            );
        }
        let status = status_with(&hub, method, uri, &[("sec-fetch-site", "same-site"), host]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri} same-site");
        // From a page of the hub, or no page: on to the route.
        let ours = [("origin", "https://hinoko.example.com"), host];
        assert_ne!(
            status_with(&hub, method, uri, &ours).await,
            StatusCode::FORBIDDEN
        );
        assert_ne!(
            status_with(&hub, method, uri, &[host]).await,
            StatusCode::FORBIDDEN
        );
    }
    // Reading stays possible: the session middleware answers.
    let status = status_with(
        &hub,
        "GET",
        "/api/me",
        &[("origin", "https://evil.test"), host],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn data_routes_require_a_session() {
    let hub = app();
    for uri in [
        "/api/servers",
        "/api/servers/00000000-0000-4000-8000-000000000001",
        "/api/servers/00000000-0000-4000-8000-000000000001/metrics",
        "/api/servers/00000000-0000-4000-8000-000000000001/resources",
        "/api/live",
        "/api/vpn",
        "/api/me",
        "/api/me/sessions",
        "/api/me/mcp-tokens",
        "/api/security/mcp-tokens",
        "/api/projects",
        "/api/projects/00000000-0000-4000-8000-000000000001",
        "/api/projects/00000000-0000-4000-8000-000000000001/commits",
        "/api/servers/00000000-0000-4000-8000-000000000001/files",
        "/api/servers/pending",
        "/api/projects/00000000-0000-4000-8000-000000000001/refs",
        "/api/projects/00000000-0000-4000-8000-000000000001/deployments",
        "/api/deployments/00000000-0000-4000-8000-000000000001/log",
        "/api/deployments",
        "/api/backups",
        "/api/backups/schedules",
        "/api/servers/00000000-0000-4000-8000-000000000001/containers",
        "/api/servers/00000000-0000-4000-8000-000000000001/containers/web/logs",
        "/api/servers/00000000-0000-4000-8000-000000000001/container-stats",
        "/api/projects/00000000-0000-4000-8000-000000000001/containers",
        "/api/domains",
        "/api/network",
        "/api/settings",
        "/api/settings/about",
        "/api/users",
        "/api/servers/00000000-0000-4000-8000-000000000001/terminal",
        "/api/servers/00000000-0000-4000-8000-000000000001/proxy",
        "/api/projects/00000000-0000-4000-8000-000000000001/gate",
        "/api/vpn/ca.crt",
        "/api/vpn/zones",
        "/api/activity",
        "/api/activity/unread",
        "/api/ai",
        "/api/alerts/1",
        "/api/deployments/1/analyses",
        "/api/ai/analyses/1/sent",
        "/api/alerts",
        "/api/attacks",
        "/api/notification-channels",
        "/api/security/sign-ins",
        "/api/security/sessions",
        "/api/security/tokens",
        "/api/security/hardening",
        "/api/bans",
        "/api/hub-backups",
        "/api/hub-backups/schedule",
        "/api/backups/downloads/t",
        "/api/servers/1/security",
        "/api/vulnerabilities",
        "/api/servers/1/usage",
        "/api/projects/1/usage",
        "/api/projects/1/databases",
        "/api/domains/1/history",
        "/api/domains/1/top",
        "/api/projects/1/gate/tokens",
        "/api/oidc/apps",
        "/api/security/app-tokens",
        "/api/projects/1/workspaces",
        "/api/workspaces/1",
        "/api/workspaces/1/status",
        "/api/workspaces/1/diff",
        "/api/workspaces/1/terminal",
        "/api/ai/presets",
        "/api/ai/tokens",
        "/api/projects/1/push-credential",
    ] {
        assert_eq!(
            status_of(&hub, "GET", uri).await,
            StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
}

#[tokio::test]
async fn account_actions_require_a_session() {
    let hub = app();
    for (method, uri) in [
        ("PATCH", "/api/me"),
        ("DELETE", "/api/me"),
        ("POST", "/api/me/password"),
        ("DELETE", "/api/me/sessions"),
        (
            "DELETE",
            "/api/me/sessions/00000000-0000-4000-8000-000000000001",
        ),
        ("POST", "/api/me/mcp-tokens"),
        (
            "DELETE",
            "/api/me/mcp-tokens/00000000-0000-4000-8000-000000000001",
        ),
        (
            "DELETE",
            "/api/security/mcp-tokens/00000000-0000-4000-8000-000000000001",
        ),
        ("POST", "/api/projects"),
        ("POST", "/api/projects/clone"),
        (
            "DELETE",
            "/api/projects/00000000-0000-4000-8000-000000000001",
        ),
        (
            "PATCH",
            "/api/projects/00000000-0000-4000-8000-000000000001",
        ),
        (
            "PUT",
            "/api/projects/00000000-0000-4000-8000-000000000001/track",
        ),
        (
            "POST",
            "/api/projects/00000000-0000-4000-8000-000000000001/fetch",
        ),
        (
            "POST",
            "/api/projects/00000000-0000-4000-8000-000000000001/deploy",
        ),
        (
            "PUT",
            "/api/projects/00000000-0000-4000-8000-000000000001/commands",
        ),
        (
            "POST",
            "/api/projects/00000000-0000-4000-8000-000000000001/checkout",
        ),
        (
            "POST",
            "/api/projects/00000000-0000-4000-8000-000000000001/backups",
        ),
        (
            "PUT",
            "/api/projects/00000000-0000-4000-8000-000000000001/backup-schedule",
        ),
        (
            "DELETE",
            "/api/backups/00000000-0000-4000-8000-000000000001",
        ),
        (
            "POST",
            "/api/backups/00000000-0000-4000-8000-000000000001/restore",
        ),
        (
            "POST",
            "/api/projects/00000000-0000-4000-8000-000000000001/domains",
        ),
        (
            "DELETE",
            "/api/domains/00000000-0000-4000-8000-000000000001",
        ),
        (
            "PUT",
            "/api/domains/00000000-0000-4000-8000-000000000001/primary",
        ),
        (
            "POST",
            "/api/domains/00000000-0000-4000-8000-000000000001/check",
        ),
        ("PATCH", "/api/settings"),
        ("POST", "/api/users"),
        ("DELETE", "/api/users/00000000-0000-4000-8000-000000000001"),
        ("POST", "/api/servers"),
        ("PATCH", "/api/servers/00000000-0000-4000-8000-000000000001"),
        (
            "DELETE",
            "/api/servers/00000000-0000-4000-8000-000000000001",
        ),
        (
            "POST",
            "/api/servers/00000000-0000-4000-8000-000000000001/token",
        ),
        ("POST", "/api/servers/pending/web"),
        ("DELETE", "/api/servers/pending/web"),
        (
            "POST",
            "/api/servers/00000000-0000-4000-8000-000000000001/containers/web/restart",
        ),
        (
            "DELETE",
            "/api/servers/00000000-0000-4000-8000-000000000001/containers/web",
        ),
        (
            "POST",
            "/api/servers/00000000-0000-4000-8000-000000000001/images/prune",
        ),
        (
            "POST",
            "/api/projects/00000000-0000-4000-8000-000000000001/restart",
        ),
        (
            "POST",
            "/api/ai/analyses/00000000-0000-4000-8000-000000000001/actions/0",
        ),
        (
            "PUT",
            "/api/servers/00000000-0000-4000-8000-000000000001/proxy",
        ),
        (
            "PUT",
            "/api/projects/00000000-0000-4000-8000-000000000001/gate",
        ),
        ("PUT", "/api/vpn/zones"),
        ("POST", "/api/activity/seen"),
        ("PATCH", "/api/ai"),
        ("POST", "/api/ai/test"),
        ("POST", "/api/alerts/1/analyze"),
        ("POST", "/api/deployments/1/analyze"),
        ("PUT", "/api/ai/analyses/1/feedback"),
        ("POST", "/api/notification-channels"),
        ("PATCH", "/api/notification-channels/1"),
        ("DELETE", "/api/notification-channels/1"),
        ("POST", "/api/notification-channels/1/test"),
        ("DELETE", "/api/security/sessions/1"),
        ("POST", "/api/bans"),
        ("DELETE", "/api/bans/192.0.2.1"),
        ("PUT", "/api/bans/allowlist"),
        ("PUT", "/api/bans/rule"),
        ("POST", "/api/hub-backups"),
        ("PUT", "/api/hub-backups/schedule"),
        ("DELETE", "/api/hub-backups/1"),
        ("POST", "/api/backups/1/download"),
        ("POST", "/api/hub-backups/1/download"),
        ("POST", "/api/servers/1/security"),
        ("POST", "/api/vulnerabilities/scan"),
        ("PUT", "/api/vulnerabilities/reminder"),
        ("POST", "/api/vulnerabilities/dismissals"),
        ("DELETE", "/api/vulnerabilities/dismissals/1"),
        ("POST", "/api/projects/1/databases/read"),
        ("PUT", "/api/projects/1/databases/login"),
        ("DELETE", "/api/projects/1/databases/login"),
        ("PUT", "/api/domains/1/port"),
        ("PUT", "/api/domains/1/headers"),
        ("PUT", "/api/domains/1/limits"),
        ("POST", "/api/domains/1/limits/lockout"),
        ("PUT", "/api/domains/1/sticky"),
        ("PUT", "/api/servers/1/proxy/access-log"),
        ("POST", "/api/projects/1/gate/tokens"),
        ("DELETE", "/api/projects/1/gate/tokens/1"),
        ("POST", "/api/users/1/2fa/reset"),
        ("PUT", "/api/users/1/access"),
        ("POST", "/api/oidc/apps"),
        ("PUT", "/api/oidc/apps/1"),
        ("DELETE", "/api/oidc/apps/1"),
        ("POST", "/api/oidc/apps/1/secret"),
        ("DELETE", "/api/security/app-tokens/1"),
        ("POST", "/api/projects/1/workspaces"),
        ("DELETE", "/api/workspaces/1"),
        ("POST", "/api/workspaces/1/start"),
        ("POST", "/api/workspaces/1/stop"),
        ("POST", "/api/workspaces/1/commit"),
        ("POST", "/api/workspaces/1/push"),
        ("POST", "/api/ai/presets"),
        ("PUT", "/api/ai/presets/1"),
        ("DELETE", "/api/ai/presets/1"),
        ("PUT", "/api/workspaces/1/keys/web"),
        ("DELETE", "/api/workspaces/1/keys/web"),
        ("PUT", "/api/ai/tokens/web"),
        ("DELETE", "/api/ai/tokens/web"),
        ("PUT", "/api/projects/1/push-credential"),
        ("DELETE", "/api/projects/1/push-credential"),
    ] {
        assert_eq!(
            status_of(&hub, method, uri).await,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
    }
}

#[tokio::test]
async fn agent_endpoint_keeps_its_own_auth() {
    let hub = app();
    // Not behind the session middleware: it is routed and does its own bearer check.
    let status = status_of(&hub, "GET", "/api/agent").await;
    assert_ne!(status, StatusCode::NOT_FOUND);
}

async fn signed_in(db: &PgPool) -> String {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(id)
    .execute(db)
    .await
    .unwrap();
    auth::create_session(db, id, None).await.unwrap()
}

async fn call(
    hub: &Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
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
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn declares_the_tunnels_zones(db: PgPool) {
    let token = signed_in(&db).await;
    let vpn = Arc::new(Vpn::for_tests(true));
    let state = AppState::new(db.clone(), false).with_vpn(Some(vpn.clone()));
    let hub = Router::new()
        .nest("/api", router(state.clone()))
        .with_state(state);

    // None at first: no root to install.
    let (status, body) = call(&hub, "GET", "/api/vpn/zones", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json(&body),
        json!({ "zones": [], "root_replaced_at": null })
    );
    let (status, _) = call(&hub, "GET", "/api/vpn/ca.crt", &token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for (zones, code, detail) in [
        (
            json!(["example.com", "com"]),
            "invalid_tunnel_zone",
            json!("com"),
        ),
        (
            json!(["*.example.com"]),
            "invalid_tunnel_zone",
            json!("*.example.com"),
        ),
        (
            json!(
                (0..21)
                    .map(|i| format!("z{i}.example.com"))
                    .collect::<Vec<_>>()
            ),
            "too_many_tunnel_zones",
            Value::Null,
        ),
    ] {
        let update = json!({ "zones": zones });
        let (status, body) = call(&hub, "PUT", "/api/vpn/zones", &token, Some(update)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json(&body)["error"], code);
        assert_eq!(json(&body)["detail"], detail);
    }

    let update = json!({ "zones": [" Example.com ", "apps.example.org"] });
    let (status, body) = call(&hub, "PUT", "/api/vpn/zones", &token, Some(update)).await;
    assert_eq!(status, StatusCode::OK);
    let zones = json(&body);
    assert_eq!(zones["zones"], json!(["apps.example.org", "example.com"]));
    assert!(zones["root_replaced_at"].is_string());
    assert!(vpn.routes.covers("app.example.com"));
    assert!(!vpn.routes.covers("github.com"));
    let (status, root) = call(&hub, "GET", "/api/vpn/ca.crt", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(root.starts_with("-----BEGIN CERTIFICATE-----"));

    // The same zones again: the same root, nothing to journal.
    let update = json!({ "zones": ["example.com", "apps.example.org"] });
    let (_, again) = call(&hub, "PUT", "/api/vpn/zones", &token, Some(update)).await;
    assert_eq!(json(&again), zones);
    let (_, same_root) = call(&hub, "GET", "/api/vpn/ca.crt", &token, None).await;
    assert_eq!(same_root, root);

    // Other zones: another root.
    let update = json!({ "zones": ["example.com"] });
    call(&hub, "PUT", "/api/vpn/zones", &token, Some(update)).await;
    let (_, new_root) = call(&hub, "GET", "/api/vpn/ca.crt", &token, None).await;
    assert_ne!(new_root, root);
    assert!(!vpn.routes.covers("x.apps.example.org"));
    let details: Vec<Value> = sqlx::query_scalar(
        "SELECT details FROM activity WHERE kind = 'tunnel_zones_changed' ORDER BY id",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        details,
        [
            json!({ "zones": "apps.example.org, example.com" }),
            json!({ "zones": "example.com" })
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn has_no_zones_without_vpn(db: PgPool) {
    let token = signed_in(&db).await;
    let state = AppState::new(db.clone(), false);
    let hub = Router::new()
        .nest("/api", router(state.clone()))
        .with_state(state);
    let (status, _) = call(&hub, "GET", "/api/vpn/zones", &token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let update = json!({ "zones": ["example.com"] });
    let (status, _) = call(&hub, "PUT", "/api/vpn/zones", &token, Some(update)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
