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

use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use hinoko_protocol::{AgentMessage, HubMessage, LiveEvent};
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc;

use uuid::Uuid;

use crate::{
    activity, backups, containers, db, deployments, gate, projects, proxy, resources,
    security_checks,
    state::{AgentLink, AppState},
    terminal::FromAgent,
    tokens::{self, Grant},
};

/// How often a live connection checks that its token is still valid.
const REVALIDATE_EVERY: Duration = Duration::from_secs(3);

pub async fn connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(tokens::from_bearer)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match tokens::authenticate(&state.db, token).await {
        Ok(Some(grant)) => ws.on_upgrade(move |socket| handle(socket, state, grant)),
        Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
        Err(err) => {
            tracing::error!(%err, "cannot check agent token");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn handle(mut socket: WebSocket, state: AppState, grant: Grant) {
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
    state.attach_agent(server_id, link.clone());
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

    // The token is re-checked periodically so that a revocation or rotation
    // done from another process (the CLI) cuts this connection within seconds.
    let mut revalidate = tokio::time::interval(REVALIDATE_EVERY);
    revalidate.tick().await;
    loop {
        let msg = tokio::select! {
            msg = socket.next() => msg,
            Some(out) = outgoing.recv() => {
                let Ok(json) = serde_json::to_string(&out) else { continue };
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
                continue;
            }
            _ = revalidate.tick() => {
                match tokens::is_valid(&state.db, &grant).await {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(name = %grant.server_name, "agent token revoked, disconnecting");
                        break;
                    }
                    Err(err) => tracing::warn!(%err, "cannot revalidate agent token"),
                }
                continue;
            }
        };
        let Some(msg) = msg else { break };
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
            Ok(AgentMessage::Projects { projects, checked }) => {
                projects::apply_reports(&state, server_id, projects).await;
                projects::mark_checked(&state, server_id, &checked).await;
            }
            Ok(AgentMessage::Network(facts)) => state.set_network(server_id, facts),
            Ok(AgentMessage::Security(report)) => {
                if let Err(err) = security_checks::reported(&state, server_id, report).await {
                    tracing::warn!(%err, "cannot store the security checklist");
                }
            }
            Ok(AgentMessage::Disk(report)) => {
                if let Err(err) = resources::disk_reported(&state.db, server_id, &report).await {
                    tracing::warn!(%err, "cannot store the disk report");
                }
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
            Ok(AgentMessage::Reply { id, reply }) => link.resolve(id, reply),
            Ok(AgentMessage::ProxyStatus { seq, status }) => {
                proxy::reported(&state, server_id, seq, status).await;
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
    state.detach_agent(server_id, &link);
    state.set_online(server_id, false);
    if let Err(err) = db::touch_last_seen(&state.db, server_id).await {
        tracing::warn!(%err, "cannot date the agent's disconnection");
    }
    state.publish(LiveEvent::ServerOffline { server_id });
    if state.agent(server_id).is_none() {
        proxy::disconnected(&state, server_id).await;
    }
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
            };
            Ok((server_id, install_dir, compose_project, can))
        }
        _ => anyhow::bail!("message sent before hello"),
    }
}
