//! Terminals: a browser's WebSocket relayed to a root shell its agent runs on
//! a server.
//!
//! The browser opens `/api/servers/{id}/terminal?cols=…&rows=…` with its
//! session cookie, from a page of this hub only. It sends keystrokes as binary
//! messages and `TerminalCommand`s as text; it gets the shell's output as
//! binary messages, acknowledges each once written to its screen, and gets a
//! `TerminalEvent` when the terminal ends, right before the hub closes it.
//!
//! The agent keeps at most `TERMINAL_WINDOW` output messages unacknowledged,
//! so a flood or a slow browser holds the shell back: what waits here per
//! terminal is bounded. A terminal ends with its shell, when the browser
//! leaves, when the server goes offline, or within `REVALIDATE_EVERY` of its
//! session being signed out or revoked; the hub then has the agent close it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Router,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hinoko_protocol::{
    ActivityKind, HubMessage, TERMINAL_WINDOW, TerminalCommand, TerminalEnd, TerminalEvent,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{
    activity::{self, Entry as Activity},
    auth::{self, CurrentUser},
    state::{AgentLink, AppState},
};

/// Terminals open at once on one server.
pub const MAX_PER_SERVER: usize = 8;
/// How long the agent may take to start the shell.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How often an open terminal checks that its session is still signed in.
const REVALIDATE_EVERY: Duration = Duration::from_secs(3);
/// Largest message from the browser: keystrokes, a paste is cut in pieces.
const MAX_MESSAGE: usize = 64 * 1024;
/// Largest terminal, in characters.
const MAX_COLS: u16 = 1_000;
const MAX_ROWS: u16 = 500;

pub fn router() -> Router<AppState> {
    Router::new().route("/servers/{id}/terminal", get(connect))
}

/// What the agent said about a terminal.
#[derive(Debug, PartialEq, Eq)]
pub enum FromAgent {
    Opened,
    Output(Vec<u8>),
    Exit {
        exit_code: Option<i32>,
        error: Option<String>,
    },
}

/// The open terminals, to route the agents' messages to their browser.
#[derive(Default)]
pub struct Terminals {
    open: Mutex<HashMap<Uuid, Entry>>,
}

struct Entry {
    server_id: Uuid,
    events: mpsc::Sender<FromAgent>,
}

/// A terminal while its browser is connected; dropping it forgets it.
pub struct Registration {
    pub id: Uuid,
    pub server_id: Uuid,
    pub events: mpsc::Receiver<FromAgent>,
    terminals: Arc<Terminals>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.terminals.lock().remove(&self.id);
    }
}

impl Terminals {
    /// A new terminal on `server_id`, unless it has `MAX_PER_SERVER` open.
    pub fn register(self: &Arc<Self>, server_id: Uuid) -> Option<Registration> {
        let mut open = self.lock();
        if open.values().filter(|e| e.server_id == server_id).count() >= MAX_PER_SERVER {
            return None;
        }
        let id = Uuid::new_v4();
        // The agent's window, its exit message, and its last ack's worth.
        let (events, rx) = mpsc::channel(TERMINAL_WINDOW + 2);
        open.insert(id, Entry { server_id, events });
        Some(Registration {
            id,
            server_id,
            events: rx,
            terminals: self.clone(),
        })
    }

    /// Hands what the agent of `server_id` said to the terminal's browser.
    /// Messages for a terminal of another server, or one already gone, are
    /// dropped; an agent that sends more than its window loses the terminal.
    pub fn deliver(&self, server_id: Uuid, id: Uuid, event: FromAgent) {
        let mut open = self.lock();
        let Some(entry) = open.get(&id).filter(|e| e.server_id == server_id) else {
            return;
        };
        if entry.events.try_send(event).is_err() {
            tracing::warn!(%server_id, terminal = %id, "terminal output beyond its window, closing it");
            open.remove(&id);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Entry>> {
        self.open.lock().expect("terminals lock poisoned")
    }
}

#[derive(Deserialize)]
struct Size {
    cols: Option<u16>,
    rows: Option<u16>,
}

async fn connect(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<Uuid>,
    Query(size): Query<Size>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // The session cookie goes with any request to the hub's host: only its own
    // pages may open a shell with it.
    if !same_origin(&headers, state.trust_proxy) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cols, rows) = clamp(size.cols.unwrap_or(80), size.rows.unwrap_or(24));
    ws.max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| relay(socket, state, server_id, user, (cols, rows)))
}

fn clamp(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS))
}

/// Whether a WebSocket upgrade comes from a page of this hub: the `Origin` a
/// browser sends must name the host the request was sent to (as the reverse
/// proxy received it, with `HINOKO_TRUST_PROXY`).
fn same_origin(headers: &HeaderMap, trust_proxy: bool) -> bool {
    let value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let Some((scheme, origin)) = value(header::ORIGIN).and_then(|o| o.split_once("://")) else {
        return false;
    };
    let host = trust_proxy
        .then(|| value(header::HeaderName::from_static("x-forwarded-host")))
        .flatten()
        // The first host when proxies added theirs.
        .map(|h| h.split(',').next().unwrap_or_default())
        .or_else(|| value(header::HOST));
    let Some(host) = host else {
        return false;
    };
    let normalize = |authority: &str| {
        let authority = authority.trim().to_ascii_lowercase();
        let default_port = match scheme.to_ascii_lowercase().as_str() {
            "https" => ":443",
            _ => ":80",
        };
        authority
            .strip_suffix(default_port)
            .map(str::to_owned)
            .unwrap_or(authority)
    };
    !origin.is_empty() && normalize(origin) == normalize(host)
}

/// One terminal, from the browser's connection to its end.
pub async fn relay(
    mut socket: WebSocket,
    state: AppState,
    server_id: Uuid,
    user: CurrentUser,
    (cols, rows): (u16, u16),
) {
    let end = match state.agent(server_id) {
        None => Some(ended(TerminalEnd::ServerOffline)),
        Some(link) => match state.terminals.register(server_id) {
            None => Some(ended(TerminalEnd::TooMany)),
            Some(terminal) => {
                let id = terminal.id;
                link.send(HubMessage::TerminalOpen {
                    session: id,
                    cols,
                    rows,
                });
                let end = pump(&mut socket, &state, &link, terminal, &user).await;
                link.send(HubMessage::TerminalClose { session: id });
                end
            }
        },
    };
    // `None`: the browser left, there is nobody to tell.
    if let Some(event) = end {
        if let Ok(json) = serde_json::to_string(&event) {
            let _ = socket.send(Message::Text(json.into())).await;
        }
        let _ = socket.send(Message::Close(None)).await;
    }
}

fn ended(reason: TerminalEnd) -> TerminalEvent {
    TerminalEvent::Ended {
        reason,
        exit_code: None,
        detail: None,
    }
}

/// Relays between the browser and the agent until the terminal ends.
async fn pump(
    socket: &mut WebSocket,
    state: &AppState,
    link: &AgentLink,
    mut terminal: Registration,
    user: &CurrentUser,
) -> Option<TerminalEvent> {
    let id = terminal.id;
    let mut opened = false;
    let open_timeout = tokio::time::sleep(OPEN_TIMEOUT);
    tokio::pin!(open_timeout);
    let mut revalidate = tokio::time::interval(REVALIDATE_EVERY);
    revalidate.tick().await;
    // Output messages sent to the browser that it has not acknowledged yet.
    let mut unacked = 0usize;
    loop {
        tokio::select! {
            event = terminal.events.recv() => match event {
                Some(FromAgent::Opened) => {
                    opened = true;
                    let entry = Activity::new(ActivityKind::TerminalOpened)
                        .server(terminal.server_id)
                        .user(user.id);
                    activity::record(state, entry).await;
                }
                Some(FromAgent::Output(data)) => {
                    opened = true;
                    if socket.send(Message::Binary(data.into())).await.is_err() {
                        return None;
                    }
                    unacked += 1;
                }
                Some(FromAgent::Exit { exit_code, error: None }) => {
                    return Some(TerminalEvent::Ended { reason: TerminalEnd::Exited, exit_code, detail: None });
                }
                Some(FromAgent::Exit { error: Some(detail), .. }) => {
                    return Some(TerminalEvent::Ended { reason: TerminalEnd::Failed, exit_code: None, detail: Some(detail) });
                }
                // Dropped for overflowing its window.
                None => return Some(ended(TerminalEnd::Failed)),
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Binary(keys))) => link.send(HubMessage::TerminalInput { session: id, data: keys.into() }),
                Some(Ok(Message::Text(text))) => match serde_json::from_str::<TerminalCommand>(&text) {
                    Ok(TerminalCommand::Resize { cols, rows }) => {
                        let (cols, rows) = clamp(cols, rows);
                        link.send(HubMessage::TerminalResize { session: id, cols, rows });
                    }
                    Ok(TerminalCommand::Ack) if unacked > 0 => {
                        unacked -= 1;
                        link.send(HubMessage::TerminalAck { session: id });
                    }
                    Ok(TerminalCommand::Ack) => {}
                    Err(err) => tracing::debug!(%err, "invalid terminal command"),
                },
                Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
                Some(Ok(_)) => {}
            },
            () = link.closed() => return Some(ended(TerminalEnd::ServerOffline)),
            () = &mut open_timeout, if !opened => {
                tracing::warn!(terminal = %id, "the agent did not open the terminal (outdated agent?)");
                return Some(ended(TerminalEnd::Failed));
            }
            _ = revalidate.tick() => match auth::session_is_active(&state.db, user.session_id).await {
                Ok(true) => {}
                Ok(false) => return Some(ended(TerminalEnd::SignedOut)),
                Err(err) => tracing::warn!(%err, "cannot revalidate a terminal's session"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn accepts_only_pages_of_the_hub() {
        let same = |pairs: &[(&'static str, &str)]| same_origin(&headers(pairs), false);
        assert!(same(&[
            ("origin", "http://localhost:5173"),
            ("host", "localhost:5173")
        ]));
        assert!(same(&[
            ("origin", "https://Hinoko.example.com"),
            ("host", "hinoko.example.com:443")
        ]));
        assert!(same(&[
            ("origin", "http://10.73.0.1:8080"),
            ("host", "10.73.0.1:8080")
        ]));
        assert!(!same(&[
            ("origin", "https://evil.example"),
            ("host", "hinoko.example.com")
        ]));
        assert!(!same(&[
            ("origin", "https://hinoko.example.com.evil"),
            ("host", "hinoko.example.com")
        ]));
        assert!(!same(&[
            ("origin", "http://localhost:5174"),
            ("host", "localhost:5173")
        ]));
        assert!(!same(&[("origin", "null"), ("host", "localhost")]));
        assert!(!same(&[("host", "localhost")]), "no origin");
        assert!(!same(&[("origin", "http://localhost")]), "no host");
    }

    #[test]
    fn reads_the_proxy_s_host_only_when_trusted() {
        let pairs = [
            ("origin", "https://hinoko.example.com"),
            ("host", "127.0.0.1:8080"),
            ("x-forwarded-host", "hinoko.example.com"),
        ];
        assert!(same_origin(&headers(&pairs), true));
        assert!(!same_origin(&headers(&pairs), false));
        let spoofed = [
            ("origin", "https://evil.example"),
            ("host", "hinoko.example.com"),
            ("x-forwarded-host", "evil.example"),
        ];
        assert!(!same_origin(&headers(&spoofed), false));
    }

    #[test]
    fn limits_terminals_per_server() {
        let terminals = Arc::new(Terminals::default());
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut open: Vec<_> = (0..MAX_PER_SERVER)
            .map(|_| terminals.register(a).unwrap())
            .collect();
        assert!(terminals.register(a).is_none());
        assert!(
            terminals.register(b).is_some(),
            "other servers are not counted"
        );
        open.pop();
        assert!(
            terminals.register(a).is_some(),
            "a closed one frees its place"
        );
    }

    #[test]
    fn routes_only_the_server_s_own_terminals() {
        let terminals = Arc::new(Terminals::default());
        let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mut terminal = terminals.register(server).unwrap();
        terminals.deliver(other, terminal.id, FromAgent::Output(b"spoofed".to_vec()));
        terminals.deliver(server, terminal.id, FromAgent::Output(b"ls".to_vec()));
        assert_eq!(
            terminal.events.try_recv(),
            Ok(FromAgent::Output(b"ls".to_vec()))
        );
        assert!(terminal.events.try_recv().is_err());
    }

    #[test]
    fn drops_a_terminal_flooded_beyond_its_window() {
        let terminals = Arc::new(Terminals::default());
        let server = Uuid::new_v4();
        let mut terminal = terminals.register(server).unwrap();
        for _ in 0..TERMINAL_WINDOW + 3 {
            terminals.deliver(server, terminal.id, FromAgent::Output(vec![b'y']));
        }
        let mut received = 0;
        while let Ok(event) = terminal.events.try_recv() {
            assert_eq!(event, FromAgent::Output(vec![b'y']));
            received += 1;
        }
        assert_eq!(received, TERMINAL_WINDOW + 2);
        assert!(terminal.events.is_closed(), "the sender is gone");
    }

    /// The relay between a WebSocket client and a fake agent.
    mod relay {
        use std::net::SocketAddr;

        use futures_util::{SinkExt, StreamExt};
        use hinoko_protocol::Preferences;
        use sqlx::postgres::PgPoolOptions;
        use tokio::net::TcpStream;
        use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message as Ws};

        use super::*;

        type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

        struct Hub {
            state: AppState,
            server_id: Uuid,
            link: Arc<AgentLink>,
            /// What the hub sends the agent.
            agent: mpsc::UnboundedReceiver<HubMessage>,
            addr: SocketAddr,
        }

        /// A hub with one connected agent, serving the relay without the
        /// session check (its database never answers: what needs it fails).
        async fn hub() -> Hub {
            let pool = PgPoolOptions::new()
                .acquire_timeout(Duration::from_millis(50))
                .connect_lazy("postgres://invalid@127.0.0.1:1/none")
                .unwrap();
            let state = AppState::new(pool, false);
            let server_id = Uuid::new_v4();
            let (outgoing, agent) = mpsc::unbounded_channel();
            let link = Arc::new(AgentLink::new(outgoing));
            state.attach_agent(server_id, link.clone());
            let user = CurrentUser {
                id: Uuid::new_v4(),
                username: "pol".into(),
                preferences: Preferences::default(),
                session_id: Uuid::new_v4(),
            };
            let app = Router::new()
                .route(
                    "/terminal",
                    get(move |State(state): State<AppState>, ws: WebSocketUpgrade| {
                        let user = user.clone();
                        async move {
                            ws.on_upgrade(move |socket| {
                                relay(socket, state, server_id, user, (100, 30))
                            })
                        }
                    }),
                )
                .with_state(state.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });
            Hub {
                state,
                server_id,
                link,
                agent,
                addr,
            }
        }

        async fn browser(hub: &Hub) -> Client {
            let url = format!("ws://{}/terminal", hub.addr);
            tokio_tungstenite::connect_async(url).await.unwrap().0
        }

        async fn next<T>(future: impl Future<Output = Option<T>>) -> T {
            tokio::time::timeout(Duration::from_secs(5), future)
                .await
                .expect("timed out")
                .expect("ended")
        }

        /// The `Ended` event the client gets, then the end of the connection.
        async fn end_of(client: &mut Client) -> TerminalEvent {
            let Ws::Text(text) = next(client.next()).await.unwrap() else {
                panic!("not text");
            };
            assert!(matches!(next(client.next()).await, Ok(Ws::Close(_))));
            serde_json::from_str(&text).unwrap()
        }

        async fn opened(hub: &mut Hub) -> Uuid {
            match next(hub.agent.recv()).await {
                HubMessage::TerminalOpen {
                    session,
                    cols: 100,
                    rows: 30,
                } => session,
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn relays_between_the_browser_and_the_agent() {
            let mut hub = hub().await;
            let mut client = browser(&hub).await;
            let session = opened(&mut hub).await;
            let terminals = hub.state.terminals.clone();
            terminals.deliver(hub.server_id, session, FromAgent::Opened);
            terminals.deliver(hub.server_id, session, FromAgent::Output(b"$ ".to_vec()));
            assert_eq!(next(client.next()).await.unwrap(), Ws::binary(&b"$ "[..]));

            // An ack per output message reaches the agent, no more.
            for _ in 0..2 {
                client.send(Ws::text(r#"{"type":"ack"}"#)).await.unwrap();
            }
            client.send(Ws::binary(&b"top\r"[..])).await.unwrap();
            assert!(
                matches!(next(hub.agent.recv()).await, HubMessage::TerminalAck { session: s } if s == session)
            );
            assert!(matches!(
                next(hub.agent.recv()).await,
                HubMessage::TerminalInput { data, .. } if data == b"top\r"
            ));

            client
                .send(Ws::text(r#"{"type":"resize","cols":5000,"rows":0}"#))
                .await
                .unwrap();
            assert!(matches!(
                next(hub.agent.recv()).await,
                HubMessage::TerminalResize {
                    cols: MAX_COLS,
                    rows: 1,
                    ..
                }
            ));

            let exit = FromAgent::Exit {
                exit_code: Some(0),
                error: None,
            };
            terminals.deliver(hub.server_id, session, exit);
            assert_eq!(
                end_of(&mut client).await,
                TerminalEvent::Ended {
                    reason: TerminalEnd::Exited,
                    exit_code: Some(0),
                    detail: None
                }
            );
            assert!(
                matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
            );
            assert!(terminals.lock().is_empty());
        }

        #[tokio::test]
        async fn tells_why_the_shell_did_not_start() {
            let mut hub = hub().await;
            let mut client = browser(&hub).await;
            let session = opened(&mut hub).await;
            let exit = FromAgent::Exit {
                exit_code: None,
                error: Some("cannot start /bin/sh".into()),
            };
            hub.state.terminals.deliver(hub.server_id, session, exit);
            assert_eq!(
                end_of(&mut client).await,
                TerminalEvent::Ended {
                    reason: TerminalEnd::Failed,
                    exit_code: None,
                    detail: Some("cannot start /bin/sh".into())
                }
            );
        }

        #[tokio::test]
        async fn closing_the_browser_closes_the_terminal() {
            let mut hub = hub().await;
            let mut client = browser(&hub).await;
            let session = opened(&mut hub).await;
            client.close(None).await.unwrap();
            assert!(
                matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
            );
        }

        #[tokio::test]
        async fn ends_when_the_server_goes_offline() {
            let mut hub = hub().await;
            let mut client = browser(&hub).await;
            opened(&mut hub).await;
            hub.link.close();
            assert_eq!(end_of(&mut client).await, ended(TerminalEnd::ServerOffline));
        }

        #[tokio::test]
        async fn refuses_an_offline_server_or_one_terminal_too_many() {
            let mut hub = hub().await;
            let open: Vec<_> = (0..MAX_PER_SERVER)
                .map(|_| hub.state.terminals.register(hub.server_id).unwrap())
                .collect();
            let mut client = browser(&hub).await;
            assert_eq!(end_of(&mut client).await, ended(TerminalEnd::TooMany));
            drop(open);

            hub.state.detach_agent(hub.server_id, &hub.link);
            let mut client = browser(&hub).await;
            assert_eq!(end_of(&mut client).await, ended(TerminalEnd::ServerOffline));
            assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");
        }
    }
}
