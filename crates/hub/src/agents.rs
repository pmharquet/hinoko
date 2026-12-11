//! WebSocket endpoint agents connect to.
//!
//! Protocol: the agent authenticates with `Authorization: Bearer <token>`,
//! sends one `hello` message, then a `metrics` message per sample.

use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use hinoko_protocol::{AgentMessage, LiveEvent};
use uuid::Uuid;

use crate::{db, state::AppState};

pub async fn connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if !token.is_some_and(|t| constant_time_eq(t.as_bytes(), state.agent_token.as_bytes())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    ws.on_upgrade(move |socket| handle(socket, state))
}

async fn handle(mut socket: WebSocket, state: AppState) {
    let server_id = match wait_hello(&mut socket, &state).await {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(%err, "agent handshake failed");
            return;
        }
    };
    state.set_online(server_id, true);
    if let Ok(Some(server)) = db::get_server(&state.db, server_id, true).await {
        tracing::info!(name = %server.name, "agent connected");
        state.publish(LiveEvent::ServerOnline { server });
    }

    while let Some(msg) = socket.next().await {
        let text = match msg {
            Ok(Message::Text(text)) => text,
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };
        match serde_json::from_str::<AgentMessage>(&text) {
            Ok(AgentMessage::Metrics(sample)) => {
                if let Err(err) = db::insert_sample(&state.db, server_id, &sample).await {
                    tracing::warn!(%err, "cannot store sample");
                    continue;
                }
                state.publish(LiveEvent::Metrics { server_id, sample });
            }
            Ok(AgentMessage::Hello(_)) => tracing::debug!("ignoring repeated hello"),
            Err(err) => tracing::warn!(%err, "invalid agent message"),
        }
    }

    state.set_online(server_id, false);
    state.publish(LiveEvent::ServerOffline { server_id });
    tracing::info!(%server_id, "agent disconnected");
}

async fn wait_hello(socket: &mut WebSocket, state: &AppState) -> anyhow::Result<Uuid> {
    let first = tokio::time::timeout(std::time::Duration::from_secs(10), socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("no hello within 10 s"))?
        .ok_or_else(|| anyhow::anyhow!("closed before hello"))??;
    let Message::Text(text) = first else {
        anyhow::bail!("first message is not text");
    };
    match serde_json::from_str::<AgentMessage>(&text)? {
        AgentMessage::Hello(hello) => Ok(db::upsert_server(&state.db, &hello).await?),
        AgentMessage::Metrics(_) => anyhow::bail!("metrics sent before hello"),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn compares_tokens() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
