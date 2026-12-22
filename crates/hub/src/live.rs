//! WebSocket endpoint streaming live events to web clients.
//!
//! Each event is serialized once, when published, and the same bytes go to
//! every client. `metrics` go only to the clients showing that server, which
//! they tell with `LiveCommand::WatchMetrics`; every other event goes to all.

use std::{collections::HashSet, time::Duration};

use axum::{
    Extension,
    body::Bytes,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, Utf8Bytes, WebSocket},
    },
    response::Response,
};
use hinoko_protocol::{LiveCommand, LiveEvent};
use tokio::{
    sync::broadcast::error::RecvError,
    time::{Instant, MissedTickBehavior},
};
use uuid::Uuid;

use crate::{
    accounts::auth::{self, CurrentUser},
    state::AppState,
};

/// How often the hub pings each client. A page that shows no server can get
/// no event for minutes, and proxies close a connection idle for a minute or
/// so (nginx by default, Cloudflare): the web would then reconnect and ask
/// again for everything the stream keeps up to date.
const PING: Duration = Duration::from_secs(30);

/// Largest message a client may send: a `LiveCommand` naming over a thousand
/// servers fits.
const MAX_COMMAND: usize = 64 * 1024;

/// A live event as it goes out, serialized once for every client.
#[derive(Debug)]
pub struct LiveMessage {
    pub event: LiveEvent,
    json: Utf8Bytes,
}

impl LiveMessage {
    pub fn new(event: LiveEvent) -> serde_json::Result<Self> {
        let json = serde_json::to_string(&event)?.into();
        Ok(Self { event, json })
    }

    /// The event's JSON: a clone shares its bytes.
    pub fn json(&self) -> Utf8Bytes {
        self.json.clone()
    }
}

/// What a client asked to receive beyond the events every client gets.
#[derive(Debug, Default)]
struct Watched {
    /// The servers whose metrics the client shows.
    metrics: HashSet<Uuid>,
}

impl Watched {
    fn apply(&mut self, command: LiveCommand) {
        match command {
            LiveCommand::WatchMetrics { server_ids } => {
                self.metrics = server_ids.into_iter().collect();
            }
        }
    }

    fn wants(&self, event: &LiveEvent) -> bool {
        match event {
            LiveEvent::Metrics { server_id, .. } => self.metrics.contains(server_id),
            _ => true,
        }
    }
}

pub async fn connect(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.max_message_size(MAX_COMMAND)
        .max_frame_size(MAX_COMMAND)
        .on_upgrade(move |socket| handle(socket, state, user, PING))
}

/// Streams events until the client leaves or its session ends (sign-out,
/// revocation, password change, expiry), so a revoked session loses its
/// live connection within a second or so. A client that falls behind is cut off
/// too: it lost events, and reconnecting makes it ask again for what they
/// told.
async fn handle(mut socket: WebSocket, state: AppState, user: CurrentUser, ping_every: Duration) {
    let mut events = state.live.subscribe();
    let signed_out = auth::session_ended(&state, user.session_id);
    tokio::pin!(signed_out);
    let mut ping = tokio::time::interval_at(Instant::now() + ping_every, ping_every);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut watched = Watched::default();
    loop {
        tokio::select! {
            // A database hiccup keeps the connection; only a gone session ends it.
            () = &mut signed_out => break,
            _ = ping.tick() => {
                if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
            event = events.recv() => match event {
                Ok(message) => {
                    if !watched.wants(&message.event) {
                        continue;
                    }
                    if socket.send(Message::Text(message.json())).await.is_err() {
                        break;
                    }
                }
                // The channel dropped events this client had not sent yet.
                Err(RecvError::Lagged(missed)) => {
                    tracing::debug!(missed, "live client fell behind, closing its stream");
                    break;
                }
                Err(RecvError::Closed) => break,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                Some(Ok(Message::Text(text))) => match serde_json::from_str(&text) {
                    Ok(command) => watched.apply(command),
                    Err(err) => tracing::debug!(%err, "invalid live command"),
                },
                Some(Ok(_)) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests;
