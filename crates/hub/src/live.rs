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
