//! REST routes under `/api`.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use hinoko_protocol::{MetricPoint, MetricRange, VpnStatus};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    activity, agents, alerts, auth, backups, containers, db, deployments, domains, gate, live, me,
    notify, oidc, projects, proxy, security, servers, settings, state::AppState, terminal,
    twofactor, users, vpn::Vpn,
};

/// Everything but `/auth/*`, `/gate/authorize` and `/agent` requires a session.
/// Every request but `GET` and `HEAD` must come from a page of the hub, or
/// from no web page at all (see [`auth::cross_origin_write`]).
pub fn router(state: AppState) -> Router<AppState> {
    let same_origin_writes =
        middleware::from_fn_with_state(state.clone(), auth::refuse_cross_origin_writes);
    let protected = Router::new()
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
        .merge(activity::router())
        .merge(alerts::router())
        .merge(notify::router())
        .merge(me::router())
        .merge(security::router())
        .merge(projects::router())
        .merge(deployments::router())
        .merge(backups::router())
        .merge(servers::router())
        .merge(containers::router(state.clone()))
        .merge(domains::router())
        .merge(proxy::router())
        .merge(gate::router())
        .merge(settings::router())
        .merge(twofactor::router())
        .merge(users::router())
        .merge(oidc::api_router())
        .merge(terminal::router(state.clone()))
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
/// tunnel (see `vpn::ca`), to install: made on first use.
async fn vpn_root(State(state): State<AppState>) -> Result<Response, ApiError> {
    if state.vpn.is_none() {
        return Err(ApiError::not_found());
    }
    let root = crate::vpn::ca::root(&state.db)
        .await
        .map_err(ApiError::internal)?;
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
    use axum::{body::Body, http::Request};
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
            "/api/live",
            "/api/vpn",
            "/api/me",
            "/api/me/sessions",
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
                "POST",
                "/api/projects/00000000-0000-4000-8000-000000000001/restart",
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
}
