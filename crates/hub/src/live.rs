//! WebSocket endpoint streaming live events to web clients.

use std::time::Duration;

use axum::{
    Extension,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
};
use tokio::sync::broadcast::error::RecvError;

use crate::{auth::CurrentUser, state::AppState};

/// How often a connection checks that its session still exists.
const SESSION_CHECK: Duration = Duration::from_secs(10);

pub async fn connect(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |socket| handle(socket, state, user))
}

/// Streams events until the client leaves or its session ends (sign-out,
/// revocation, password change, expiry), so a revoked session loses its
/// live connection within seconds.
async fn handle(mut socket: WebSocket, state: AppState, user: CurrentUser) {
    let mut events = state.live.subscribe();
    let mut check = tokio::time::interval(SESSION_CHECK);
    loop {
        tokio::select! {
            _ = check.tick() => {
                let alive: sqlx::Result<bool> = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND expires_at > now())",
                )
                .bind(user.session_id)
                .fetch_one(&state.db)
                .await;
                // A database hiccup keeps the connection; only a gone session ends it.
                if matches!(alive, Ok(false)) {
                    break;
                }
            }
            event = events.recv() => match event {
                Ok(event) => {
                    let Ok(json) = serde_json::to_string(&event) else { continue };
                    if socket.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

/// These tests need Postgres: see `me.rs`.
#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode, header},
    };
    use sqlx::PgPool;
    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::{api, auth, state::AppState};

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn refuses_upgrades_from_other_origins(pool: PgPool) {
        let state = AppState::new(pool.clone(), false);
        let hub: Router = Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state);
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, 'alice', 'x')")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        let token = auth::create_session(&pool, user, None).await.unwrap();
        let status = |origin: Option<&'static str>| {
            let hub = hub.clone();
            let token = token.clone();
            async move {
                let mut req = Request::get("/api/live")
                    .header(header::HOST, "hinoko.example.com")
                    .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
                if let Some(origin) = origin {
                    req = req.header(header::ORIGIN, origin);
                }
                hub.oneshot(req.body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(status(None).await, StatusCode::FORBIDDEN);
        assert_eq!(
            status(Some("https://other.example.com")).await,
            StatusCode::FORBIDDEN
        );
        // From the hub's own page the request reaches the WebSocket upgrade,
        // which a plain request cannot complete.
        assert_ne!(
            status(Some("https://hinoko.example.com")).await,
            StatusCode::FORBIDDEN
        );
    }
}
