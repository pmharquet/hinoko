//! WebSocket endpoint agents connect to.
//!
//! Protocol: the agent authenticates with `Authorization: Bearer <token>`, its
//! own per-server token (see `tokens`), then sends one `hello` message, then a
//! `metrics` message per sample, a `projects` message per scan of the projects
//! it watches, its server's security checklist and disk report, the
//! out-of-memory kills of its kernel, the lines of the container
//! logs it follows, what changed among its containers, and a `reply` to each
//! of the hub's requests (`HubMessage`).
//! The sign-in gate of its proxy asks questions of its own (`gate`), answered
//! as they come.

pub mod link;
pub mod reply;
pub mod tokens;

use axum::{
    Extension,
    extract::{
        ConnectInfo, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use hinoko_protocol::{AgentMessage, HubMessage, LiveEvent, SAMPLE_INTERVAL_SECS, Timestamp};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::mpsc;

use uuid::Uuid;

use crate::{
    accounts::{
        auth::{self, ClientAddr},
        revocations::Credential,
    },
    activity,
    agents::{link::AgentLink, tokens::Grant},
    backups, containers, domains,
    projects::{self, deployments},
    protection::{attacks, bans, vulnerabilities},
    proxy::{self, gate},
    servers::{checklist, db, resources, usage},
    state::AppState,
    terminal::FromAgent,
    workspaces,
};

/// How long a connection may stay silent before the agent is taken offline.
/// An agent sends a sample every `SAMPLE_INTERVAL_SECS`, so a few missed ones
/// mean a dead peer (a lost network, a frozen host) that never closed the socket.
const IDLE_LIMIT: Duration = Duration::from_secs(SAMPLE_INTERVAL_SECS * 6);

pub async fn connect(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // Where the server connects from: never banned (see `bans`).
    let peer = peer.map(|Extension(ConnectInfo(ClientAddr(addr)))| addr.ip());
    let address = auth::client_ip(state.trust_proxy, &headers, peer);
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(tokens::from_bearer)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match tokens::authenticate(&state.db, token).await {
        Ok(Some(grant)) => {
            ws.on_upgrade(move |socket| handle(socket, state, grant, address, IDLE_LIMIT))
        }
        Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
        Err(err) => {
            tracing::error!(%err, "cannot check agent token");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn handle(
    mut socket: WebSocket,
    state: AppState,
    grant: Grant,
    address: Option<IpAddr>,
    idle_limit: Duration,
) {
    let (server_id, install_dir, compose_project, can) =
        match wait_hello(&mut socket, &state, &grant).await {
            Ok(hello) => hello,
            Err(err) => {
                tracing::warn!(%err, "agent handshake failed");
                return;
            }
        };
    let (outgoing_tx, mut outgoing) = mpsc::unbounded_channel::<HubMessage>();
    let link = Arc::new(AgentLink::new(outgoing_tx));
    proxy::announced(&state, server_id, can);
    if state.attach_agent(server_id, link.clone()) {
        // The replaced connection may end up to `IDLE_LIMIT` later, and
        // changes nothing then: a scan lost with it is forgotten now, before
        // this connection says how the scanner is.
        vulnerabilities::disconnected(&state, server_id);
    }
    state.set_online(server_id, true);
    state.set_own_compose(server_id, compose_project);
    if let Some(path) = install_dir {
        projects::register_builtin(&state, server_id, &path).await;
    }
    projects::refresh_watch(&state, server_id).await;
    if let Ok(Some(server)) = db::get_server(&state.db, server_id, true).await {
        tracing::info!(name = %server.name, "agent connected");
        let server = state.with_tunnel(server);
        state.publish(LiveEvent::ServerOnline { server });
        activity::server_connected(&state, server_id).await;
    }
    proxy::connected(&state, server_id, can).await;
    bans::connected(&state, server_id, address).await;
    if can.workspaces {
        workspaces::sync_in_background(&state, server_id);
    }

    // A revocation or rotation, done from the CLI too, cuts this connection
    // within a second or so.
    let revoked = state
        .revocations
        .ended(Credential::AgentToken(grant.id), || {
            tokens::standing(&state.db, &grant)
        });
    tokio::pin!(revoked);
    // Pushed back by every message of the agent, and by nothing else.
    let idle = tokio::time::sleep(idle_limit);
    tokio::pin!(idle);
    let mut heard = false;
    // Whether this connection told the server's clock, with a first sample.
    let mut clock_told = false;
    loop {
        // Reset once the message is handled: a slow handler must not eat the limit.
        if std::mem::take(&mut heard) {
            idle.as_mut()
                .reset(tokio::time::Instant::now() + idle_limit);
        }
        let msg = tokio::select! {
            msg = socket.next() => {
                heard = true;
                msg
            }
            () = &mut idle => {
                tracing::warn!(name = %grant.server_name, "agent silent, disconnecting");
                break;
            }
            Some(out) = outgoing.recv() => {
                let Ok(json) = serde_json::to_string(&out) else { continue };
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
                continue;
            }
            () = &mut revoked => {
                tracing::info!(name = %grant.server_name, "agent token revoked, disconnecting");
                break;
            }
        };
        let Some(msg) = msg else { break };
        let text = match msg {
            Ok(Message::Text(text)) => text,
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };
        match serde_json::from_str::<AgentMessage>(&text) {
            Ok(AgentMessage::Metrics(mut sample)) => {
                let now = Timestamp::now();
                state.set_clock(server_id, sample.ts, now);
                // Kept as if its clock was right when it is ahead: dated
                // ahead, it would stay the latest one until its date passes.
                sample.ts = sample.ts.min(now);
                if !std::mem::replace(&mut clock_told, true) {
                    attacks::clock_told(&state, server_id, now).await;
                }
                if let Err(err) = db::insert_sample(&state.db, server_id, &sample).await {
                    tracing::warn!(%err, "cannot store sample");
                    continue;
                }
                state.publish(LiveEvent::Metrics { server_id, sample });
            }
            Ok(AgentMessage::Projects { projects, checked }) => {
                projects::apply_reports(&state, server_id, projects).await;
                projects::mark_checked(&state, server_id, &checked).await;
            }
            Ok(AgentMessage::Network(facts)) => state.set_network(server_id, facts),
            Ok(AgentMessage::Security(report)) => {
                if let Err(err) = checklist::reported(&state, server_id, report).await {
                    tracing::warn!(%err, "cannot store the security checklist");
                }
            }
            Ok(AgentMessage::Disk(report)) => {
                if let Err(err) = resources::disk_reported(&state.db, server_id, &report).await {
                    tracing::warn!(%err, "cannot store the disk report");
                }
            }
            Ok(AgentMessage::Attacks { events }) => {
                tracing::debug!(%server_id, count = events.len(), "attacks");
                if !clock_told {
                    state.attacks.hold(server_id, &events);
                    continue;
                }
                attacks::told(&state, server_id, &events, Timestamp::now()).await;
            }
            Ok(AgentMessage::AttackSources { ssh }) => {
                state.attacks.set_ssh(server_id, ssh);
            }
            Ok(AgentMessage::Usage(mut report)) => {
                // Like the samples, which it is read with.
                report.at = report.at.min(Timestamp::now());
                if let Err(err) = usage::reported(&state, server_id, report).await {
                    tracing::warn!(%err, "cannot store the containers' usage");
                }
            }
            Ok(AgentMessage::ProjectDisk(report)) => {
                if let Err(err) = usage::disk_reported(&state, server_id, report).await {
                    tracing::warn!(%err, "cannot store the projects' disk use");
                }
            }
            Ok(AgentMessage::Scanner(status)) => {
                vulnerabilities::scanner_reported(&state, server_id, status);
            }
            Ok(AgentMessage::Vulnerabilities(scan)) => {
                vulnerabilities::scanned(&state, server_id, scan).await;
            }
            Ok(AgentMessage::OomKills { kills }) => {
                tracing::info!(%server_id, count = kills.len(), "out-of-memory kills");
                if let Err(err) = resources::oom_killed(&state.db, server_id, &kills).await {
                    tracing::warn!(%err, "cannot store the out-of-memory kills");
                }
            }
            Ok(AgentMessage::DeployLog { deployment, text }) => {
                deployments::append(&state, server_id, deployment, &text).await;
            }
            Ok(AgentMessage::BackupProgress {
                backup,
                step,
                done,
                total,
            }) => {
                backups::progress(&state, server_id, backup, step, done, total).await;
            }
            Ok(AgentMessage::Logs { stream, lines }) => link.feed_logs(stream, lines),
            Ok(AgentMessage::LogsEnded { stream, reason }) => link.end_logs(stream, reason),
            Ok(AgentMessage::ContainerRestarts { restarts }) => {
                containers::auto_restarted(&state, server_id, restarts).await;
            }
            Ok(AgentMessage::ContainersChanged) => {
                state.publish(LiveEvent::ContainersChanged { server_id });
            }
            Ok(AgentMessage::Reply { id, reply, error }) => {
                link.resolve(id, reply.with_error(error))
            }
            Ok(AgentMessage::ProxyStatus { seq, status }) => {
                proxy::reported(&state, server_id, seq, status).await;
            }
            Ok(AgentMessage::ProxyTraffic { minute, routes }) => {
                if let Err(err) =
                    domains::history::store_traffic(&state.db, server_id, minute, &routes).await
                {
                    tracing::warn!(%err, "cannot store the proxy's traffic");
                }
            }
            Ok(AgentMessage::ProxyCounting { stopped_since }) => {
                state.proxies.counting(server_id, stopped_since);
            }
            Ok(AgentMessage::TerminalOpened { session }) => {
                state
                    .terminals
                    .deliver(server_id, session, FromAgent::Opened);
            }
            Ok(AgentMessage::TerminalOutput { session, data }) => {
                state
                    .terminals
                    .deliver(server_id, session, FromAgent::Output(data));
            }
            Ok(AgentMessage::TerminalExit {
                session,
                exit_code,
                error,
            }) => {
                let exit = FromAgent::Exit { exit_code, error };
                state.terminals.deliver(server_id, session, exit);
            }
            Ok(AgentMessage::Gate { id, query }) => {
                let (state, link) = (state.clone(), link.clone());
                tokio::spawn(async move {
                    let answer = gate::answer(&state, server_id, query).await;
                    link.send(HubMessage::Gate { id, answer });
                });
            }
            Ok(AgentMessage::Hello(_)) => tracing::debug!("ignoring repeated hello"),
            Err(err) => tracing::warn!(%err, "invalid agent message"),
        }
    }

    // No request can start waiting once the receiver is gone: fail the waiting ones.
    drop(outgoing);
    link.close();
    if !state.detach_agent(server_id, &link) {
        // A newer connection of this server replaced this one: it is the one
        // that decides whether the server is online.
        tracing::info!(%server_id, "replaced agent connection ended");
        return;
    }
    // Before any await, during which a newer connection could say how the
    // scanner is: this would erase it.
    vulnerabilities::disconnected(&state, server_id);
    state.set_online(server_id, false);
    if let Err(err) = db::touch_last_seen(&state.db, server_id).await {
        tracing::warn!(%err, "cannot date the agent's disconnection");
    }
    state.publish(LiveEvent::ServerOffline { server_id });
    proxy::disconnected(&state, server_id).await;
    bans::disconnected(&state, server_id);
    activity::server_disconnected(&state, server_id);
    tracing::info!(%server_id, "agent disconnected");
}

async fn wait_hello(
    socket: &mut WebSocket,
    state: &AppState,
    grant: &Grant,
) -> anyhow::Result<(Uuid, Option<String>, Option<String>, proxy::Capabilities)> {
    let first = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("no hello within 10 s"))?
        .ok_or_else(|| anyhow::anyhow!("closed before hello"))??;
    let Message::Text(text) = first else {
        anyhow::bail!("first message is not text");
    };
    match serde_json::from_str::<AgentMessage>(&text)? {
        AgentMessage::Hello(hello) => {
            // The token decides which server this is, whatever name the agent claims.
            if hello.name != grant.server_name {
                tracing::debug!(claimed = %hello.name, "agent name ignored, using the token's server");
            }
            let server_id = db::upsert_server(&state.db, &grant.server_name, &hello).await?;
            // Only this hub's own agent can make its install the built-in
            // project: another server running hinoko is just another server.
            let local = state.is_local_agent(hello.local_key.as_deref());
            let (install_dir, compose_project) = if local {
                (hello.install_dir, hello.compose_project)
            } else {
                if hello.install_dir.is_some() {
                    tracing::debug!(server = %grant.server_name, "hinoko install of another machine ignored");
                }
                (None, None)
            };
            let can = proxy::Capabilities {
                gate: hello.gate,
                gate_tokens: hello.gate_tokens,
                tunnel: hello.tunnel,
                folders: hello.folders,
                headers: hello.headers,
                local,
                containers: hello.containers,
                access_log: hello.access_log,
                limits: hello.limits,
                security: hello.security,
                container_tools: hello.container_tools,
                redirects: hello.redirects,
                backup_files: hello.backup_files,
                vulnerabilities: hello.vulnerabilities,
                one_off_scans: hello.one_off_scans,
                traffic: hello.traffic,
                network_on_demand: hello.network_on_demand,
                bans: hello.bans,
                terminal_off: !hello.terminal,
                workspaces: hello.workspaces,
                databases: hello.databases,
            };
            Ok((server_id, install_dir, compose_project, can))
        }
        _ => anyhow::bail!("message sent before hello"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{projects::tests::server, state::AppState};
    use axum::{Router, routing::get};
    use futures_util::SinkExt;
    use hinoko_protocol::{
        AgentReply, AgentRequest, AttackEvent, AttackKind, MetricSample, ScannerStatus,
        UsageReport, VulnerabilityScan,
    };
    use sqlx::PgPool;
    use tokio_tungstenite::tungstenite::Message as Ws;

    /// Serves `handle` with the token of server "web" and a short idle limit.
    async fn serve(state: AppState, idle: Duration) -> std::net::SocketAddr {
        let hash = tokens::hash("hk_test");
        tokens::create(&state.db, "web", &hash).await.unwrap();
        let grant = tokens::authenticate(&state.db, "hk_test")
            .await
            .unwrap()
            .unwrap();
        let app =
            Router::new()
                .route(
                    "/agent",
                    get(move |State(state): State<AppState>, ws: WebSocketUpgrade| {
                        let grant = grant.clone();
                        async move {
                            ws.on_upgrade(move |socket| handle(socket, state, grant, None, idle))
                        }
                    }),
                )
                .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn hello() -> Ws {
        let hello = serde_json::json!({
            "type": "hello", "name": "web", "hostname": "web", "os": "Linux", "ip": null,
            "cpu_cores": 2, "memory_total": 1, "disk_total": 1, "agent_version": "0.1.0",
            "install_dir": null, "compose_project": null, "local_key": null,
            "gate": false, "tunnel": false, "containers": false, "folders": false,
            "access_log": false, "headers": false, "container_tools": false,
            "gate_tokens": false, "limits": false, "security": false, "redirects": false,
        });
        Ws::text(hello.to_string())
    }

    async fn wait_for(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..100 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_silent_agent_goes_offline(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db, false);
        let mut live = state.live.subscribe();
        let addr = serve(state.clone(), Duration::from_millis(400)).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
            .await
            .unwrap();
        socket.send(hello()).await.unwrap();
        wait_for("the agent to be online", || state.is_online(server_id)).await;
        // The socket stays open and says nothing: the hub must give up.
        wait_for("the silent agent to go offline", || {
            !state.is_online(server_id)
        })
        .await;
        // The event follows the flag once the last-seen write is done: wait for it.
        let offline = tokio::time::timeout(Duration::from_secs(10), async {
            while let Ok(message) = live.recv().await {
                if matches!(message.event, LiveEvent::ServerOffline { server_id: id } if id == server_id)
                {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(offline, "the offline event is published");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_replaced_silent_connection_does_not_take_the_server_offline(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db, false);
        let addr = serve(state.clone(), Duration::from_millis(400)).await;
        let url = format!("ws://{addr}/agent");
        // A goes half-open: it said hello, then nothing.
        let (mut a, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        a.send(hello()).await.unwrap();
        wait_for("A to be online", || state.is_online(server_id)).await;
        // The agent reconnects (B) and keeps talking, well past A's idle limit.
        let (mut b, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        b.send(hello()).await.unwrap();
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            b.send(hello()).await.unwrap();
            assert!(state.is_online(server_id), "B keeps the server online");
        }
        assert!(state.agent(server_id).is_some(), "B stays attached");
    }

    type Socket = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// Connects an agent that can scan.
    async fn scanning_agent(url: &str) -> Socket {
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let mut hello: serde_json::Value =
            serde_json::from_str(hello().to_text().unwrap()).unwrap();
        hello["vulnerabilities"] = true.into();
        socket.send(Ws::text(hello.to_string())).await.unwrap();
        socket
    }

    async fn say(socket: &mut Socket, message: AgentMessage) {
        let json = serde_json::to_string(&message).unwrap();
        socket.send(Ws::text(json)).await.unwrap();
    }

    async fn say_scanner(socket: &mut Socket, scanning: bool) {
        let status = ScannerStatus {
            available: true,
            scanning,
        };
        say(socket, AgentMessage::Scanner(status)).await;
    }

    /// The next scan the hub asks for within `limit`.
    async fn scan_asked(socket: &mut Socket, limit: Duration) -> Option<u64> {
        tokio::time::timeout(limit, async {
            while let Some(Ok(message)) = socket.next().await {
                let Ws::Text(text) = message else { continue };
                if let Ok(HubMessage::Request {
                    id,
                    request: AgentRequest::ScanVulnerabilities { .. },
                }) = serde_json::from_str(&text)
                {
                    return Some(id);
                }
            }
            None
        })
        .await
        .unwrap_or(None)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_scan_lost_with_a_replaced_connection_is_asked_again(db: PgPool) {
        const SOON: Duration = Duration::from_secs(10);
        let server_id = server(&db).await;
        let state = AppState::new(db, false);
        // The replaced connections stay open, silent, for the whole test.
        let addr = serve(state.clone(), Duration::from_secs(600)).await;
        let url = format!("ws://{addr}/agent");
        let scanning = || state.scanners.status(server_id).is_some_and(|s| s.scanning);

        let mut a = scanning_agent(&url).await;
        say_scanner(&mut a, false).await;
        let id = scan_asked(&mut a, SOON).await.expect("a first scan");
        say(&mut a, AgentMessage::reply(id, AgentReply::ScanStarted)).await;
        wait_for("A to scan", scanning).await;

        // The server restarts during the scan, and the hub sees nothing of it.
        let mut b = scanning_agent(&url).await;
        say_scanner(&mut b, false).await;
        let id = scan_asked(&mut b, SOON).await.expect("the lost scan again");
        say(&mut b, AgentMessage::reply(id, AgentReply::ScanStarted)).await;
        wait_for("B to scan", scanning).await;

        // The agent only changes connection: it goes on with its scan, says
        // so, then sends what it found. Nothing is asked twice.
        let mut c = scanning_agent(&url).await;
        say_scanner(&mut c, true).await;
        let scan = VulnerabilityScan {
            scanned_at: Timestamp::now(),
            scanner_version: None,
            locations: Vec::new(),
            images_error: None,
        };
        say(&mut c, AgentMessage::Vulnerabilities(scan)).await;
        say_scanner(&mut c, false).await;
        assert_eq!(scan_asked(&mut c, Duration::from_secs(1)).await, None);
        assert_eq!(
            state.scanners.status(server_id),
            Some(ScannerStatus {
                available: true,
                scanning: false
            })
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_revoked_token_cuts_its_agent_at_once(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db.clone(), false);
        let _listener = crate::accounts::revocations::listen_through(&state.revocations, &db).await;
        let addr = serve(state.clone(), IDLE_LIMIT).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
            .await
            .unwrap();
        socket.send(hello()).await.unwrap();
        wait_for("the agent to be online", || state.is_online(server_id)).await;
        // The CLI revokes it, from another process.
        assert!(tokens::revoke(&db, "web").await.unwrap());
        let closed = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(Ok(message)) = socket.next().await {
                if let Ws::Close(_) = message {
                    break;
                }
            }
        });
        assert!(
            closed.await.is_ok(),
            "the connection is cut within a second"
        );
        wait_for("the agent to go offline", || !state.is_online(server_id)).await;
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_sample_tells_the_clock_of_its_server(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db, false);
        let addr = serve(state.clone(), Duration::from_secs(60)).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
            .await
            .unwrap();
        socket.send(hello()).await.unwrap();
        let sample = MetricSample {
            ts: Timestamp::now() - time::Duration::minutes(10),
            ..Default::default()
        };
        say(&mut socket, AgentMessage::Metrics(sample)).await;
        wait_for("the sample", || !state.clocks_behind().0.is_empty()).await;
        let (servers, behind) = state.clocks_behind();
        assert_eq!(servers, [server_id]);
        assert!((600.0..660.0).contains(&behind[0]), "{behind:?}");
    }

    const fn minutes(count: i64) -> time::Duration {
        time::Duration::minutes(count)
    }

    const ON_TIME: time::Duration = minutes(0);
    const HOUR_AHEAD: time::Duration = minutes(-60);
    const YEAR_AHEAD: time::Duration = time::Duration::days(-365);
    /// Further ahead than a `Timestamp` goes.
    const FURTHEST: time::Duration = time::Duration::days(-365 * 9_000);

    /// What a clock `behind` the hub's says at `now`: at most the last second
    /// a `Timestamp` holds.
    fn clock(now: Timestamp, behind: time::Duration) -> Timestamp {
        now.checked_add(-behind)
            .unwrap_or_else(|| "9999-12-31T23:59:59Z".parse().unwrap())
    }

    /// An agent of "web", connected to a hub that just started.
    async fn connected(state: &AppState) -> Socket {
        let addr = serve(state.clone(), Duration::from_secs(60)).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
            .await
            .unwrap();
        socket.send(hello()).await.unwrap();
        socket
    }

    async fn sampled(socket: &mut Socket, ts: Timestamp, disk_used: u64) {
        let sample = MetricSample {
            ts,
            disk_used,
            ..Default::default()
        };
        say(socket, AgentMessage::Metrics(sample)).await;
    }

    /// The samples kept (`ts`, `disk_used`), the oldest first, once there are
    /// `count` of them or after 5 seconds.
    async fn kept(db: &PgPool, count: usize) -> Vec<(Timestamp, i64)> {
        let mut rows = Vec::new();
        for _ in 0..100 {
            rows = sqlx::query_as("SELECT ts, disk_used FROM metrics ORDER BY ts")
                .fetch_all(db)
                .await
                .unwrap();
            if rows.len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rows
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_sample_dated_ahead_is_kept_at_the_time_it_came_in(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let mut socket = connected(&state).await;
        let mut seen = Vec::new();
        let gaps = [minutes(15), ON_TIME, minutes(-15), YEAR_AHEAD, FURTHEST];
        for behind in gaps {
            // Two samples, dated the same by the clock that can't go further.
            let mut told = Vec::new();
            for disk in [1, 2] {
                let now = Timestamp::now();
                let ts = clock(now, behind);
                sampled(&mut socket, ts, disk).await;
                told.push(ts);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let rows = kept(&db, 2).await;
            let now = Timestamp::now();
            let in_order = rows.iter().map(|r| r.1).eq([1, 2]);
            // Its own date when it is not ahead.
            let dated = rows.iter().zip(&told).all(|((ts, _), told)| {
                let wanted = if behind < ON_TIME { now } else { *told };
                *ts <= now && (wanted - *ts).abs() < time::Duration::seconds(6)
            });
            // The gap is the one the agent told, not the one of the date kept.
            let gap = state.clocks_behind().1[0] - (now - told[1]).as_seconds_f64();

            // The clock is set right.
            sampled(&mut socket, Timestamp::now(), 3).await;
            kept(&db, 3).await;
            let latest = db::get_server(&db, server_id, true).await.unwrap().unwrap();
            let latest = latest.latest.unwrap().disk_used;
            seen.push((behind, in_order, dated, gap.abs() < 6.0, latest));
            sqlx::query("DELETE FROM metrics")
                .execute(&db)
                .await
                .unwrap();
        }
        assert_eq!(
            seen,
            gaps.map(|behind| (behind, true, true, true, 3)),
            "(behind, both kept in order, dated right, gap told, latest once set right)"
        );
        // The browsers get the date kept.
        let now = Timestamp::now();
        while let Ok(message) = live.try_recv() {
            if let LiveEvent::Metrics { sample, .. } = &message.event {
                assert!(sample.ts <= now, "{}", sample.ts);
            }
        }
    }

    /// Ten attempts in ten minutes ban an address. The agent tells what it kept
    /// as soon as it is back, before its first sample.
    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn attempts_kept_while_the_hub_was_away_keep_their_spacing(db: PgPool) {
        // What the hub knew of the clock (none: it restarted), the clock that
        // dated the attempts, and the one that dates the first sample.
        let cases = [
            ("on time", Some(ON_TIME), ON_TIME, ON_TIME),
            ("behind", Some(minutes(15)), minutes(15), minutes(15)),
            ("ahead by an hour", Some(HOUR_AHEAD), HOUR_AHEAD, HOUR_AHEAD),
            ("ahead by a year", Some(YEAR_AHEAD), YEAR_AHEAD, YEAR_AHEAD),
            ("ahead as far as can be", Some(FURTHEST), FURTHEST, FURTHEST),
            ("unknown, on time", None, ON_TIME, ON_TIME),
            ("unknown, behind", None, minutes(15), minutes(15)),
            ("unknown, ahead by an hour", None, HOUR_AHEAD, HOUR_AHEAD),
            ("unknown, ahead by a year", None, YEAR_AHEAD, YEAR_AHEAD),
            ("unknown, ahead as far as can be", None, FURTHEST, FURTHEST),
            ("put ahead meanwhile", Some(ON_TIME), HOUR_AHEAD, HOUR_AHEAD),
            ("set right meanwhile", Some(HOUR_AHEAD), ON_TIME, ON_TIME),
            ("set right after the attempts", None, YEAR_AHEAD, ON_TIME),
        ];
        let mut seen = Vec::new();
        for (i, (case, known, dated, told)) in cases.into_iter().enumerate() {
            let state = AppState::new(db.clone(), false);
            let server_id = server(&db).await;
            let now = Timestamp::now();
            if let Some(behind) = known {
                state.set_clock(server_id, clock(now, behind), now);
            }
            let slow = format!("203.0.113.{}", 2 * i);
            let burst = format!("203.0.113.{}", 2 * i + 1);
            let made = |ago: time::Duration, address: &str| AttackEvent {
                at: clock(now, dated) - ago,
                kind: AttackKind::SshPassword,
                address: address.to_owned(),
                username: None,
                path: None,
                host: None,
                count: 1,
            };
            // Ten in 45 minutes, and ten in 5.
            let mut events: Vec<_> = (0..10)
                .flat_map(|n| {
                    [
                        made(minutes(5) * n, &slow),
                        made(minutes(1) * n / 2, &burst),
                    ]
                })
                .collect();
            events.sort_by_key(|e| e.at);
            let mut socket = connected(&state).await;
            say(&mut socket, AgentMessage::Attacks { events }).await;
            sampled(&mut socket, clock(now, told), 1).await;
            assert_eq!(kept(&db, 1).await.len(), 1, "{case}");

            let mut stored: Vec<Timestamp> = sqlx::query_scalar(
                "SELECT at FROM attack_events WHERE address = $1 ORDER BY at DESC",
            )
            .bind(&slow)
            .fetch_all(&db)
            .await
            .unwrap();
            // On the hub's clock, but for a server behind.
            for at in &mut stored {
                *at += dated.max(ON_TIME);
            }
            let spaced = (0..10)
                .zip(&stored)
                .all(|(n, at)| (now - minutes(5 * n) - *at).abs() < time::Duration::seconds(5));
            let banned = bans::ban_automatically(&state).await.unwrap();
            let banned: Vec<_> = banned.into_iter().map(|b| b.address).collect();
            seen.push((case, stored.len(), spaced, banned == [burst]));
            sqlx::query("DELETE FROM metrics")
                .execute(&db)
                .await
                .unwrap();
        }
        assert_eq!(
            seen,
            cases.map(|(case, ..)| (case, 10, true, true)),
            "(clock, attempts, at the time they were made, only the burst banned)"
        );
    }

    /// The clock is set right, or behind the hub's, before the agent is back:
    /// some of the attempts it dated ahead are in the hub's past by then.
    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_clock_set_right_while_the_hub_was_away_bans_nobody(db: PgPool) {
        let mut seen = Vec::new();
        // How far ahead the clock was, how many minutes the agent was away, and
        // how far behind the clock is set.
        let cases = [
            (minutes(30), 60, ON_TIME),
            (minutes(60), 120, ON_TIME),
            (minutes(60), 130, minutes(15)),
        ];
        for (ahead, away, behind) in cases {
            let state = AppState::new(db.clone(), false);
            let server_id = server(&db).await;
            let now = Timestamp::now();
            state.set_clock(server_id, now + ahead, now);
            let address = format!("203.0.113.{away}");
            // One every 2 minutes, each with its own username.
            let events = (0..=away / 2)
                .rev()
                .map(|n| AttackEvent {
                    at: now + ahead - minutes(2 * n),
                    kind: AttackKind::SshPassword,
                    address: address.clone(),
                    username: Some(format!("user{n}")),
                    path: None,
                    host: None,
                    count: 1,
                })
                .collect();
            let mut socket = connected(&state).await;
            say(&mut socket, AgentMessage::Attacks { events }).await;
            sampled(&mut socket, clock(Timestamp::now(), behind), 1).await;
            assert_eq!(
                kept(&db, 1).await.len(),
                1,
                "{ahead} ahead, then {behind} behind"
            );

            // On the server's clock, as the rule counts them.
            let lately: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM attack_events \
                 WHERE address = $1 AND at > now() - INTERVAL '10 minutes' \
                                             - make_interval(secs => $2)",
            )
            .bind(&address)
            .bind(behind.as_seconds_f64())
            .fetch_one(&db)
            .await
            .unwrap();
            let banned = bans::ban_automatically(&state).await.unwrap().len();
            seen.push((ahead, behind, lately, banned));
            // The next case is the same server: these attempts, told just now,
            // would be read on its clock.
            for query in ["DELETE FROM metrics", "DELETE FROM attack_events"] {
                sqlx::query(query).execute(&db).await.unwrap();
            }
        }
        assert_eq!(
            seen,
            cases.map(|(ahead, _, behind)| (ahead, behind, 5, 0)),
            "(ahead, then behind, attempts in the last 10 minutes, bans)"
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_servers_charts_end_with_what_it_just_told(db: PgPool) {
        use tower::ServiceExt;
        let server_id = server(&db).await;
        let state = AppState::new(db.clone(), false);
        let addr = serve(state.clone(), Duration::from_secs(60)).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
            .await
            .unwrap();
        socket.send(hello()).await.unwrap();
        let mut seen = Vec::new();
        // On time, behind the hub's clock, then ahead.
        for behind in [0, 90, -90] {
            let ts = Timestamp::now() - time::Duration::minutes(behind);
            let sample = MetricSample {
                ts,
                ..Default::default()
            };
            say(&mut socket, AgentMessage::Metrics(sample)).await;
            let report = UsageReport {
                at: ts,
                containers: Vec::new(),
            };
            say(&mut socket, AgentMessage::Usage(report)).await;
            let mut reports = 0;
            while reports == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                reports = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM usage_reports")
                    .fetch_one(&db)
                    .await
                    .unwrap();
            }
            for chart in ["metrics", "usage"] {
                let uri = format!("/servers/{server_id}/{chart}?range=1h&buckets=12");
                let app = crate::servers::router().merge(usage::router());
                let request = axum::http::Request::get(uri).body(axum::body::Body::empty());
                let answer = app
                    .with_state(state.clone())
                    .oneshot(request.unwrap())
                    .await
                    .unwrap();
                let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
                let body: serde_json::Value = serde_json::from_slice(&body.unwrap()).unwrap();
                let at = |date: &serde_json::Value| -> Timestamp {
                    date.as_str().unwrap().parse().unwrap()
                };
                let points = body["points"].as_array().unwrap();
                let left = points.first().map(|p| at(&body["until"]) - at(&p["ts"]));
                // Drawn from the start of the last slot, 5 minutes long.
                let last =
                    left.is_some_and(|left| left.is_positive() && left.whole_seconds() <= 5 * 60);
                seen.push((chart, behind, points.len(), last));
            }
            for table in ["DELETE FROM metrics", "DELETE FROM usage_reports"] {
                sqlx::query(table).execute(&db).await.unwrap();
            }
        }
        assert_eq!(
            seen,
            [0, 90, -90]
                .map(|behind| [("metrics", behind, 1, true), ("usage", behind, 1, true)])
                .concat(),
            "(chart, minutes behind, points, in the last slot)"
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn an_agent_that_keeps_talking_stays_online(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db, false);
        let addr = serve(state.clone(), Duration::from_millis(400)).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
            .await
            .unwrap();
        socket.send(hello()).await.unwrap();
        wait_for("the agent to be online", || state.is_online(server_id)).await;
        // Well past the idle limit, with a message every 150 ms.
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            socket.send(hello()).await.unwrap();
            assert!(state.is_online(server_id));
        }
    }
}
