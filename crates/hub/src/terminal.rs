//! Terminals: a browser's WebSocket relayed to a root shell its agent runs on
//! a server, or to a shell in one of its containers.
//!
//! The browser opens `/api/servers/{id}/terminal?cols=…&rows=…` with its
//! session cookie, from a page of this hub only; with `&container=<name>`, the
//! shell is in that container, for an agent that can open one
//! (`AgentHello::container_tools`): an older one would open the server's. It sends keystrokes as binary
//! messages and `TerminalCommand`s as text; it gets the shell's output as
//! binary messages, acknowledges each once written to its screen, and gets a
//! `TerminalEvent` when the terminal ends, right before the hub closes it.
//!
//! The agent keeps at most `TERMINAL_WINDOW` output messages unacknowledged,
//! so a flood or a slow browser holds the shell back: what waits here per
//! terminal is bounded. A terminal ends with its shell, when the browser
//! leaves, when the server goes offline, or within a second or so of its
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
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use hinoko_protocol::{
    ActivityKind, HubMessage, TERMINAL_WINDOW, TerminalCommand, TerminalEnd, TerminalEvent,
    WorkspaceSession, is_container_name,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{
    accounts::auth::{self, CurrentUser},
    activity::{self, Entry as Activity},
    agents::link::AgentLink,
    http::error::ApiError,
    state::AppState,
};

/// Terminals open at once on one server.
pub const MAX_PER_SERVER: usize = 8;
/// How long the agent may take to start the shell.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest message from the browser: keystrokes, a paste is cut in pieces.
pub(crate) const MAX_MESSAGE: usize = 64 * 1024;
/// Largest terminal, in characters.
const MAX_COLS: u16 = 1_000;
const MAX_ROWS: u16 = 500;

pub fn router(state: AppState) -> Router<AppState> {
    // The session cookie goes with any request to the hub's host: only its own
    // pages may open a shell with it.
    Router::new().route(
        "/servers/{id}/terminal",
        get(connect)
            .layer(middleware::from_fn_with_state(
                state.clone(),
                auth::require_same_origin,
            ))
            .layer(middleware::from_fn_with_state(state, require_enabled)),
    )
}

/// Refuses every terminal when the hub has them turned off
/// (`HINOKO_TERMINAL=false`).
pub(crate) async fn require_enabled(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if !state.terminal {
        return ApiError::code(StatusCode::FORBIDDEN, "terminal_disabled").into_response();
    }
    next.run(req).await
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
struct Opening {
    cols: Option<u16>,
    rows: Option<u16>,
    /// A shell in this container rather than on the server.
    container: Option<String>,
}

async fn connect(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<Uuid>,
    Query(opening): Query<Opening>,
    ws: WebSocketUpgrade,
) -> Response {
    if opening
        .container
        .as_deref()
        .is_some_and(|c| !is_container_name(c))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let size = clamp(opening.cols.unwrap_or(80), opening.rows.unwrap_or(24));
    let shell = Shell {
        server_id,
        container: opening.container,
        attach: None,
        project: None,
    };
    ws.max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| relay(socket, state, shell, user, size))
}

/// Where a terminal's shell runs: on the server, or in one of its containers.
#[derive(Debug, Clone)]
pub struct Shell {
    pub server_id: Uuid,
    /// A valid container name (`is_container_name`).
    pub container: Option<String>,
    /// In an AI workspace's container: the tmux session to attach to.
    pub attach: Option<WorkspaceSession>,
    /// The project the container belongs to, when known beforehand.
    pub project: Option<Uuid>,
}

pub(crate) fn clamp(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS))
}

/// One terminal, from the browser's connection to its end.
pub async fn relay(
    mut socket: WebSocket,
    state: AppState,
    shell: Shell,
    user: CurrentUser,
    (cols, rows): (u16, u16),
) {
    let server_id = shell.server_id;
    let end = match state.agent(server_id) {
        None => Some(ended(TerminalEnd::ServerOffline)),
        // Its agent refuses on its own too: this only says why.
        Some(_) if state.proxies.capabilities(server_id).terminal_off => {
            Some(ended(TerminalEnd::Disabled))
        }
        Some(_)
            if shell.container.is_some()
                && !state.proxies.capabilities(server_id).container_tools =>
        {
            Some(ended(TerminalEnd::AgentOutdated))
        }
        // An older agent would open a shell instead of the session.
        Some(_) if shell.attach.is_some() && !state.proxies.capabilities(server_id).workspaces => {
            Some(ended(TerminalEnd::AgentOutdated))
        }
        Some(link) => match state.terminals.register(server_id) {
            None => Some(ended(TerminalEnd::TooMany)),
            Some(terminal) => {
                let id = terminal.id;
                link.send(HubMessage::TerminalOpen {
                    session: id,
                    cols,
                    rows,
                    container: shell.container.clone(),
                    attach: shell.attach,
                });
                let end = pump(&mut socket, &state, &link, terminal, &user, &shell).await;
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
    shell: &Shell,
) -> Option<TerminalEvent> {
    let id = terminal.id;
    let mut opened = false;
    let open_timeout = tokio::time::sleep(OPEN_TIMEOUT);
    tokio::pin!(open_timeout);
    let signed_out = auth::session_ended(state, user.session_id);
    tokio::pin!(signed_out);
    // Output messages sent to the browser that it has not acknowledged yet.
    let mut unacked = 0usize;
    loop {
        tokio::select! {
            event = terminal.events.recv() => match event {
                Some(FromAgent::Opened) => {
                    opened = true;
                    // Aside: finding a container's project asks its agent.
                    let (state, shell, user_id) = (state.clone(), shell.clone(), user.id);
                    tokio::spawn(async move {
                        activity::record(&state, opened_entry(&state, &shell, user_id).await).await;
                    });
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
            () = &mut signed_out => return Some(ended(TerminalEnd::SignedOut)),
        }
    }
}

/// The journal's entry for a terminal that opened: in a container, with its
/// name and the project it belongs to.
async fn opened_entry(state: &AppState, shell: &Shell, user_id: Uuid) -> Activity {
    let entry = Activity::new(ActivityKind::TerminalOpened)
        .server(shell.server_id)
        .user(user_id);
    let Some(name) = &shell.container else {
        return entry;
    };
    if let Some(project) = shell.project {
        let session = shell.attach.map(|session| match session {
            WorkspaceSession::Agent => "agent",
            WorkspaceSession::Shell => "shell",
        });
        return entry
            .project(project)
            .detail("container", name)
            .detail_opt("session", session);
    }
    let containers = crate::containers::of_server_or_none(state, shell.server_id).await;
    let project = match containers.iter().find(|c| &c.name == name || &c.id == name) {
        Some(container) => crate::containers::project_of(state, shell.server_id, container).await,
        None => None,
    };
    let entry = entry.detail("container", name);
    match project {
        Some(project) => entry.project(project),
        None => entry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_hub_with_terminals_off_refuses_them_all() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://invalid@127.0.0.1:1/none")
            .unwrap();
        let path = "/servers/00000000-0000-4000-8000-000000000001/terminal";
        let body = |terminal: bool| {
            let state = AppState::new(pool.clone(), false).with_terminal(terminal);
            let app = router(state.clone()).with_state(state);
            async move {
                let request = Request::get(path).body(Body::empty()).unwrap();
                let answer = app.oneshot(request).await.unwrap();
                let status = answer.status();
                let bytes = axum::body::to_bytes(answer.into_body(), 4096)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }
        };
        let (status, text) = body(false).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(text.contains("terminal_disabled"), "{text}");
        // On, the request goes on to the next checks, which refuse it for
        // another reason (the browser's origin).
        let (_, text) = body(true).await;
        assert!(!text.contains("terminal_disabled"), "{text}");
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

        /// Where the test's terminal runs: what the routes pick.
        #[derive(Deserialize)]
        struct TestOpening {
            container: Option<String>,
            attach: Option<WorkspaceSession>,
            project: Option<Uuid>,
        }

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
                role: hinoko_protocol::AccountRole::Admin,
                preferences: Preferences::default(),
                session_id: Uuid::new_v4(),
            };
            let app = Router::new()
                .route(
                    "/terminal",
                    get(
                        move |State(state): State<AppState>,
                              Query(opening): Query<TestOpening>,
                              ws: WebSocketUpgrade| {
                            let user = user.clone();
                            let shell = Shell {
                                server_id,
                                container: opening.container,
                                attach: opening.attach,
                                project: opening.project,
                            };
                            async move {
                                ws.on_upgrade(move |socket| {
                                    relay(socket, state, shell, user, (100, 30))
                                })
                            }
                        },
                    ),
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
            browser_at(hub, "/terminal").await
        }

        async fn browser_at(hub: &Hub, path: &str) -> Client {
            let url = format!("ws://{}{path}", hub.addr);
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
                    container: None,
                    attach: None,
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
        async fn an_agent_that_refuses_terminals_gets_none() {
            let mut hub = hub().await;
            let can = crate::proxy::Capabilities {
                terminal_off: true,
                ..Default::default()
            };
            crate::proxy::announced(&hub.state, hub.server_id, can);
            let mut client = browser(&hub).await;
            assert_eq!(end_of(&mut client).await, ended(TerminalEnd::Disabled));
            assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");
        }

        #[tokio::test]
        async fn opens_a_shell_in_a_container_only_on_an_agent_that_can() {
            let mut hub = hub().await;
            // An older agent would open the server's shell instead.
            let mut client = browser_at(&hub, "/terminal?container=web").await;
            assert_eq!(end_of(&mut client).await, ended(TerminalEnd::AgentOutdated));
            assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");

            let can = crate::proxy::Capabilities {
                container_tools: true,
                ..Default::default()
            };
            crate::proxy::announced(&hub.state, hub.server_id, can);
            let mut client = browser_at(&hub, "/terminal?container=web").await;
            let session = match next(hub.agent.recv()).await {
                HubMessage::TerminalOpen {
                    session,
                    container: Some(container),
                    ..
                } if container == "web" => session,
                other => panic!("{other:?}"),
            };
            // The server's own shell is still the default.
            let mut server = browser(&hub).await;
            opened(&mut hub).await;
            server.close(None).await.unwrap();
            next(hub.agent.recv()).await;
            client.close(None).await.unwrap();
            assert!(
                matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
            );
        }

        #[tokio::test]
        async fn attaches_to_a_workspace_s_session_only_on_an_agent_that_runs_them() {
            let mut hub = hub().await;
            let tools = crate::proxy::Capabilities {
                container_tools: true,
                ..Default::default()
            };
            crate::proxy::announced(&hub.state, hub.server_id, tools);
            let path = "/terminal?container=hinoko-workspace-1&attach=agent";
            // An older agent would open a shell in the container instead.
            let mut client = browser_at(&hub, path).await;
            assert_eq!(end_of(&mut client).await, ended(TerminalEnd::AgentOutdated));
            assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");

            let can = crate::proxy::Capabilities {
                workspaces: true,
                ..tools
            };
            crate::proxy::announced(&hub.state, hub.server_id, can);
            let mut client = browser_at(&hub, path).await;
            let session = match next(hub.agent.recv()).await {
                HubMessage::TerminalOpen {
                    session,
                    container: Some(container),
                    attach: Some(WorkspaceSession::Agent),
                    ..
                } if container == "hinoko-workspace-1" => session,
                other => panic!("{other:?}"),
            };
            client.close(None).await.unwrap();
            assert!(
                matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
            );
        }

        #[tokio::test]
        async fn journals_a_workspace_s_terminal_with_its_project_and_session() {
            let project = Uuid::new_v4();
            let shell = Shell {
                server_id: Uuid::new_v4(),
                container: Some("hinoko-workspace-1".into()),
                attach: Some(WorkspaceSession::Shell),
                project: Some(project),
            };
            let pool = PgPoolOptions::new()
                .connect_lazy("postgres://invalid@127.0.0.1:1/none")
                .unwrap();
            let state = AppState::new(pool, false);
            let entry = opened_entry(&state, &shell, Uuid::new_v4()).await;
            assert_eq!(entry.project.and_then(|p| p.id), Some(project));
            assert_eq!(entry.details["container"], "hinoko-workspace-1");
            assert_eq!(entry.details["session"], "shell");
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
