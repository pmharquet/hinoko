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

use crate::{auth::CurrentUser, state::AppState};

/// How often a connection checks that its session still exists.
const SESSION_CHECK: Duration = Duration::from_secs(10);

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
/// live connection within seconds. A client that falls behind is cut off
/// too: it lost events, and reconnecting makes it ask again for what they
/// told.
async fn handle(mut socket: WebSocket, state: AppState, user: CurrentUser, ping_every: Duration) {
    let mut events = state.live.subscribe();
    let mut check = tokio::time::interval(SESSION_CHECK);
    let mut ping = tokio::time::interval_at(Instant::now() + ping_every, ping_every);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut watched = Watched::default();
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
mod tests {
    use std::{net::SocketAddr, sync::Arc};

    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode, header},
        routing::get,
    };
    use chrono::Utc;
    use futures_util::{SinkExt, StreamExt};
    use hinoko_protocol::{MetricSample, Preferences};
    use sqlx::{PgPool, postgres::PgPoolOptions};
    use tokio::net::TcpStream;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message as Ws};
    use tower::ServiceExt;

    use super::*;
    use crate::{api, auth};

    type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

    /// A hub whose database never answers: the session check keeps every
    /// connection.
    fn state() -> AppState {
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://invalid@127.0.0.1:1/none")
            .unwrap();
        AppState::new(pool, false)
    }

    fn metrics(server_id: Uuid) -> LiveEvent {
        LiveEvent::Metrics {
            server_id,
            sample: MetricSample {
                ts: Utc::now(),
                cpu: 1.0,
                mem_used: 1,
                disk_used: 1,
                net_rx: 0,
                net_tx: 0,
                uptime_secs: 1,
                ..MetricSample::default()
            },
        }
    }

    /// Serves the live stream to anyone, as one signed-in user, pinging every
    /// `ping_every`.
    async fn serve(state: AppState, ping_every: Duration) -> SocketAddr {
        let user = CurrentUser {
            id: Uuid::new_v4(),
            username: "pol".into(),
            role: hinoko_protocol::AccountRole::Admin,
            preferences: Preferences::default(),
            session_id: Uuid::new_v4(),
        };
        let app =
            Router::new()
                .route(
                    "/live",
                    get(move |State(state): State<AppState>, ws: WebSocketUpgrade| {
                        let user = user.clone();
                        async move {
                            ws.on_upgrade(move |socket| handle(socket, state, user, ping_every))
                        }
                    }),
                )
                .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    async fn client(addr: SocketAddr, watch: Option<&[Uuid]>) -> Client {
        let mut client = tokio_tungstenite::connect_async(format!("ws://{addr}/live"))
            .await
            .unwrap()
            .0;
        if let Some(server_ids) = watch {
            let command = LiveCommand::WatchMetrics {
                server_ids: server_ids.to_vec(),
            };
            let text = serde_json::to_string(&command).unwrap();
            client.send(Ws::text(text)).await.unwrap();
        }
        client
    }

    /// The events a client received, up to and including the first `until`
    /// accepts.
    async fn received(client: &mut Client, until: impl Fn(&LiveEvent) -> bool) -> Vec<LiveEvent> {
        let mut events = Vec::new();
        loop {
            let next = tokio::time::timeout(Duration::from_secs(5), client.next())
                .await
                .expect("timed out")
                .expect("ended")
                .unwrap();
            let Ws::Text(text) = next else { continue };
            let event: LiveEvent = serde_json::from_str(&text).unwrap();
            let done = until(&event);
            events.push(event);
            if done {
                return events;
            }
        }
    }

    fn metrics_of(events: &[LiveEvent]) -> HashSet<Uuid> {
        events
            .iter()
            .filter_map(|e| match e {
                LiveEvent::Metrics { server_id, .. } => Some(*server_id),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn metrics_go_only_to_the_watched_servers() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut watched = Watched::default();
        assert!(!watched.wants(&metrics(a)), "a new connection watches none");
        assert!(watched.wants(&LiveEvent::ServerOffline { server_id: a }));

        watched.apply(LiveCommand::WatchMetrics {
            server_ids: vec![a],
        });
        assert!(watched.wants(&metrics(a)));
        assert!(!watched.wants(&metrics(b)));
        assert!(watched.wants(&LiveEvent::ContainersChanged { server_id: b }));

        // Each list replaces the previous one.
        watched.apply(LiveCommand::WatchMetrics {
            server_ids: vec![b],
        });
        assert!(!watched.wants(&metrics(a)));
        assert!(watched.wants(&metrics(b)));
        watched.apply(LiveCommand::WatchMetrics { server_ids: vec![] });
        assert!(!watched.wants(&metrics(b)));
    }

    #[tokio::test]
    async fn serializes_each_event_once_for_every_client() {
        let state = state();
        // Nobody listens: nothing to serialize, nothing sent.
        state.publish(LiveEvent::ServerOffline {
            server_id: Uuid::new_v4(),
        });
        let mut clients: Vec<_> = (0..3).map(|_| state.live.subscribe()).collect();
        let server_id = Uuid::new_v4();
        state.publish(LiveEvent::ServerOffline { server_id });
        let messages: Vec<_> = clients.iter_mut().map(|c| c.try_recv().unwrap()).collect();
        let frames: Vec<_> = messages.iter().map(|m| m.json()).collect();
        // Every client sends the very same bytes.
        assert!(
            frames
                .iter()
                .all(|f| f.as_str().as_ptr() == frames[0].as_str().as_ptr())
        );
        assert!(messages.iter().all(|m| Arc::ptr_eq(m, &messages[0])));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&frames[0]).unwrap(),
            serde_json::json!({ "type": "server_offline", "server_id": server_id })
        );
    }

    #[tokio::test]
    async fn sends_each_client_the_metrics_of_the_servers_it_watches() {
        let state = state();
        let addr = serve(state.clone(), PING).await;
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut watching_a = client(addr, Some(&[a])).await;
        let mut watching_both = client(addr, Some(&[a, b])).await;
        let mut watching_none = client(addr, None).await;

        // A command reaches the hub some time after the connection: metrics
        // keep coming until each client got the ones it watches.
        let publisher = {
            let state = state.clone();
            tokio::spawn(async move {
                loop {
                    state.publish(metrics(a));
                    state.publish(metrics(b));
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let is_metrics = |e: &LiveEvent| matches!(e, LiveEvent::Metrics { .. });
        let mut got_a = received(&mut watching_a, is_metrics).await;
        let mut got_both = Vec::new();
        while metrics_of(&got_both).len() < 2 {
            got_both.extend(received(&mut watching_both, is_metrics).await);
        }
        publisher.abort();
        let _ = publisher.await;

        // Every client gets the other events.
        let end = Uuid::new_v4();
        state.publish(LiveEvent::ServerRemoved { server_id: end });
        let is_end = |e: &LiveEvent| matches!(e, LiveEvent::ServerRemoved { server_id } if *server_id == end);
        got_a.extend(received(&mut watching_a, is_end).await);
        got_both.extend(received(&mut watching_both, is_end).await);
        let got_none = received(&mut watching_none, is_end).await;

        assert_eq!(metrics_of(&got_a), HashSet::from([a]));
        assert_eq!(metrics_of(&got_both), HashSet::from([a, b]));
        assert_eq!(got_none.len(), 1, "no metrics: {got_none:?}");

        // Watching another server stops the metrics of the previous one.
        let command = LiveCommand::WatchMetrics {
            server_ids: vec![b],
        };
        watching_a
            .send(Ws::text(serde_json::to_string(&command).unwrap()))
            .await
            .unwrap();
        let mut got = Vec::new();
        while !metrics_of(&got).contains(&b) {
            state.publish(metrics(a));
            state.publish(metrics(b));
            got.extend(received(&mut watching_a, is_metrics).await);
        }
        // Once `b` comes, the command was applied: `a` no longer does.
        state.publish(metrics(a));
        state.publish(LiveEvent::ServerRemoved { server_id: end });
        let after = received(&mut watching_a, is_end).await;
        assert!(!metrics_of(&after).contains(&a), "{after:?}");
    }

    /// The next frame, within five seconds; `None` once the connection ended.
    async fn next_frame(client: &mut Client) -> Option<Ws> {
        match tokio::time::timeout(Duration::from_secs(5), client.next())
            .await
            .expect("timed out")
        {
            Some(Ok(Ws::Close(_)) | Err(_)) | None => None,
            Some(Ok(frame)) => Some(frame),
        }
    }

    #[tokio::test]
    async fn pings_a_quiet_client() {
        let addr = serve(state(), Duration::from_millis(50)).await;
        // No event, no metrics watched: only the pings keep proxies from
        // closing the connection.
        let mut client = client(addr, None).await;
        for _ in 0..2 {
            let frame = next_frame(&mut client).await;
            assert!(matches!(frame, Some(Ws::Ping(_))), "{frame:?}");
        }
    }

    #[tokio::test]
    async fn closes_the_stream_of_a_client_that_fell_behind() {
        let state = state();
        let addr = serve(state.clone(), PING).await;
        let mut client = client(addr, None).await;
        while state.live.receiver_count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // More events than the channel holds, published before the
        // connection's task can run (the test runtime has one thread): it
        // misses some.
        for _ in 0..300 {
            state.publish(LiveEvent::ServerOffline {
                server_id: Uuid::new_v4(),
            });
        }
        // Rather than go on as if nothing was lost, the hub closes the
        // stream: the web reconnects and asks again for what it shows.
        let mut sent = 0;
        while let Some(frame) = next_frame(&mut client).await {
            if let Ws::Text(_) = frame {
                sent += 1;
            }
        }
        assert!(sent < 300, "{sent} events sent");
    }

    /// Needs Postgres: see `me.rs`.
    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn refuses_upgrades_from_other_origins(pool: PgPool) {
        let state = AppState::new(pool.clone(), false);
        let hub: Router = Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state);
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', 'x', 'admin')")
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
