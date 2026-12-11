//! REST routes under `/api`.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use hinoko_protocol::{MetricPoint, MetricRange, ServerSummary};
use serde::Deserialize;
use uuid::Uuid;

use crate::{agents, db, live, state::AppState};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/servers", get(list_servers))
        .route("/servers/{id}", get(get_server))
        .route("/servers/{id}/metrics", get(get_metrics))
        .route("/agent", get(agents::connect))
        .route("/live", get(live::connect))
}

pub struct ApiError(StatusCode, String);

impl ApiError {
    fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "not found".into())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(%err, "database error");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

async fn list_servers(State(state): State<AppState>) -> Result<Json<Vec<ServerSummary>>, ApiError> {
    Ok(Json(
        db::list_servers(&state.db, |id| state.is_online(id)).await?,
    ))
}

async fn get_server(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerSummary>, ApiError> {
    db::get_server(&state.db, id, state.is_online(id))
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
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
