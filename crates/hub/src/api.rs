//! REST routes under `/api`.

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use hinoko_protocol::{
    ActivityKind, MetricPoint, MetricRange, TunnelZones, TunnelZonesUpdate, VpnStatus,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    agents, ai, alerts, attacks,
    auth::{self, CurrentUser},
    backups, bans, containers, databases, db, deployments, domain_history, domains, downloads,
    gate, hub_backups, live, mcp, me, notify, oidc, projects, proxy, resources, security,
    security_checks, servers, settings,
    state::AppState,
    terminal, twofactor, usage, users,
    vpn::{
        Vpn,
        ca::{self, NoZones},
        zones::{self, Zones, ZonesError},
    },
    vulnerabilities, workspaces,
};

/// Everything but `/auth/*`, `/gate/authorize` and `/agent` requires a session.
/// Every request but `GET` and `HEAD` must come from a page of the hub, or
/// from no web page at all (see [`auth::cross_origin_write`]).
///
/// Behind the session, every route is for administrators only
/// ([`auth::require_admin`]) but the signed-in account's own (`/me`,
/// `/me/2fa`, `/me/mcp-tokens`): a new route is closed to members unless
/// added to `own`.
pub fn router(state: AppState) -> Router<AppState> {
    let same_origin_writes =
        middleware::from_fn_with_state(state.clone(), auth::refuse_cross_origin_writes);
    let admin = Router::new()
        .route("/servers/{id}/metrics", get(get_metrics))
        .route(
            "/live",
            get(live::connect).layer(middleware::from_fn_with_state(
                state.clone(),
                auth::require_same_origin,
            )),
        )
        .route("/vpn", get(vpn_status))
        .route("/vpn/ca.crt", get(vpn_root))
        .route("/vpn/zones", get(get_zones).put(set_zones))
        .merge(activity::router())
        .merge(ai::router())
        .merge(alerts::router())
        .merge(attacks::router())
        .merge(notify::router())
        .merge(security::router())
        .merge(bans::router())
        .merge(projects::router())
        .merge(deployments::router())
        .merge(backups::router())
        .merge(hub_backups::router())
        .merge(downloads::router())
        .merge(servers::router())
        .merge(security_checks::router())
        .merge(vulnerabilities::router())
        .merge(resources::router())
        .merge(usage::router())
        .merge(containers::router(state.clone()))
        .merge(databases::router())
        .merge(domains::router())
        .merge(domain_history::router())
        .merge(proxy::router())
        .merge(gate::router())
        .merge(settings::router())
        .merge(twofactor::admin_router())
        .merge(users::router())
        .merge(oidc::api_router())
        .merge(mcp::admin_router())
        .merge(terminal::router(state.clone()))
        .merge(workspaces::router(state.clone()))
        .route_layer(middleware::from_fn(auth::require_admin));
    let own = Router::new()
        .merge(me::router())
        .merge(mcp::own_router())
        .merge(twofactor::router());
    let protected = admin
        .merge(own)
        .route_layer(middleware::from_fn_with_state(state, auth::require_session));
    Router::new()
        .merge(protected)
        .merge(auth::router())
        .merge(gate::public_router())
        .merge(twofactor::auth_router())
        .route("/agent", get(agents::connect))
        .route_layer(same_origin_writes)
}

/// An error answer: `{ "error": <message or code>, "detail"?: <text> }`.
#[derive(Debug)]
pub struct ApiError(StatusCode, String, Option<String>);

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self(status, message.into(), None)
    }

    /// An error the web UI recognizes by its `code` (e.g. `server_offline`).
    pub fn code(status: StatusCode, code: &'static str) -> Self {
        Self::new(status, code)
    }

    /// Adds a free-form explanation, such as what git printed.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.2 = Some(detail.into());
        self
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized() -> Self {
        Self::unauthorized_with("authentication required")
    }

    pub fn unauthorized_with(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    /// The message or code it answers with.
    pub fn message(&self) -> &str {
        &self.1
    }

    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(%err, "internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(%err, "database error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = match self.2 {
            Some(detail) => serde_json::json!({ "error": self.1, "detail": detail }),
            None => serde_json::json!({ "error": self.1 }),
        };
        (self.0, Json(body)).into_response()
    }
}

async fn vpn_status(State(state): State<AppState>) -> Json<VpnStatus> {
    Json(Vpn::status(state.vpn.as_deref()))
}

/// The root certificate devices trust to open protected domains inside the
/// tunnel (see `vpn::ca`), to install: made on first use. None until the
/// tunnel has zones.
async fn vpn_root(State(state): State<AppState>) -> Result<Response, ApiError> {
    if state.vpn.is_none() {
        return Err(ApiError::not_found());
    }
    let root = ca::root(&state.db).await.map_err(|err| {
        if err.is::<NoZones>() {
            ApiError::not_found()
        } else {
            ApiError::internal(err)
        }
    })?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"hinoko-tunnel.crt\"",
            ),
        ],
        root.certificate,
    )
        .into_response())
}

async fn get_zones(State(state): State<AppState>) -> Result<Json<TunnelZones>, ApiError> {
    if state.vpn.is_none() {
        return Err(ApiError::not_found());
    }
    tunnel_zones(&state).await.map(Json)
}

/// Replaces the tunnel's zones. Other zones make a new root, so every
/// server's proxy gets new certificates, and the names now outside are
/// closed inside the tunnel.
async fn set_zones(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<TunnelZonesUpdate>,
) -> Result<Json<TunnelZones>, ApiError> {
    let Some(vpn) = &state.vpn else {
        return Err(ApiError::not_found());
    };
    let zones = Zones::parse(&body.zones).map_err(|err| match err {
        ZonesError::Invalid(zone) => {
            ApiError::code(StatusCode::BAD_REQUEST, "invalid_tunnel_zone").with_detail(zone)
        }
        ZonesError::TooMany => ApiError::code(StatusCode::BAD_REQUEST, "too_many_tunnel_zones"),
    })?;
    if zones != zones::load(&state.db).await? {
        zones::save(&state.db, &zones).await?;
        vpn.routes.set_zones(zones.clone());
        let entry = Entry::new(ActivityKind::TunnelZonesChanged)
            .user(user.id)
            .detail_opt(
                "zones",
                (!zones.is_empty()).then(|| zones.as_slice().join(", ")),
            );
        activity::record(&state, entry).await;
        proxy::sync_all(&state).await?;
    }
    tunnel_zones(&state).await.map(Json)
}

/// The tunnel's zones, and when the root that vouches for them, made now if
/// needed, is replaced.
async fn tunnel_zones(state: &AppState) -> Result<TunnelZones, ApiError> {
    let zones = zones::load(&state.db).await?;
    let root_replaced_at = match ca::root(&state.db).await {
        Ok(root) => Some(root.replaced_at()),
        Err(err) if err.is::<NoZones>() => None,
        Err(err) => return Err(ApiError::internal(err)),
    };
    Ok(TunnelZones {
        zones: zones.as_slice().to_vec(),
        root_replaced_at,
    })
}

#[derive(Deserialize)]
struct MetricsQuery {
    range: Option<MetricRange>,
    buckets: Option<u32>,
}

async fn get_metrics(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<Vec<MetricPoint>>, ApiError> {
    let range = q.range.unwrap_or(MetricRange::Day);
    let buckets = q.buckets.unwrap_or(72).clamp(1, 500);
    Ok(Json(
        db::metric_points(&state.db, id, range, buckets).await?,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{body::Body, http::Request};
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::*;

    /// A state whose pool never connects: enough for requests rejected before any query.
    fn app() -> Router {
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
        let state = AppState::new(pool, false);
        Router::new()
            .nest("/api", router(state.clone()))
            .with_state(state)
    }

    async fn status_of(method: &str, uri: &str) -> StatusCode {
        status_with(method, uri, &[]).await
    }

    async fn status_with(method: &str, uri: &str, headers: &[(&str, &str)]) -> StatusCode {
        let mut req = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req.body(Body::empty()).unwrap();
        app().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn cross_origin_writes_are_refused() {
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
        ] {
            for origin in ["https://evil.test", "https://app.example.com", "null"] {
                let status = status_with(method, uri, &[("origin", origin), host]).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{method} {uri} from {origin}"
                );
            }
            let status = status_with(method, uri, &[("sec-fetch-site", "same-site"), host]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri} same-site");
            // From a page of the hub, or no page: on to the route.
            let ours = [("origin", "https://hinoko.example.com"), host];
            assert_ne!(status_with(method, uri, &ours).await, StatusCode::FORBIDDEN);
            assert_ne!(
                status_with(method, uri, &[host]).await,
                StatusCode::FORBIDDEN
            );
        }
        // Reading stays possible: the session middleware answers.
        let status = status_with("GET", "/api/me", &[("origin", "https://evil.test"), host]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn data_routes_require_a_session() {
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
        ] {
            assert_eq!(
                status_of("GET", uri).await,
                StatusCode::UNAUTHORIZED,
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn account_actions_require_a_session() {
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
        ] {
            assert_eq!(
                status_of(method, uri).await,
                StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
        }
    }

    #[tokio::test]
    async fn agent_endpoint_keeps_its_own_auth() {
        // Not behind the session middleware: it is routed and does its own bearer check.
        let status = status_of("GET", "/api/agent").await;
        assert_ne!(status, StatusCode::NOT_FOUND);
    }

    async fn signed_in(db: &PgPool) -> String {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')")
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
}
