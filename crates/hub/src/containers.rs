//! Docker containers of the servers: list, start / stop / restart, delete
//! once stopped, what the running ones use, their logs followed live over a
//! WebSocket, and the server's unused images pruned. The agent talks to
//! Docker; the hub relays.
//!
//! The agent keeps the list from Docker's events and says when it changed;
//! the web clients hear it as `LiveEvent::ContainersChanged` and ask again,
//! rather than asking every few seconds. A list that is not `live` (an older
//! agent, or Docker's events not followed) is asked again as before.
//!
//! A project's containers are those Compose started from its folder: their
//! `com.docker.compose.project.working_dir` label is the project's path. The
//! built-in hinoko project also owns the containers of the Compose project its
//! own agent runs in (`AppState::own_compose`), since Compose may have run from
//! another folder than the install.
//!
//! A log is followed only from the hub's own pages (`Origin` checked), and
//! ends within a second or so of its session being signed out or revoked.
//!
//! What running containers use is measured by the agent only when asked:
//! the web asks every few seconds while it shows them.
//!
//! A container of hinoko's own Compose project is not deleted from here: the
//! hub and its agent run in it.
//!
//! Starts, stops, restarts, deletions and prunes go to the activity journal,
//! and so do the restarts done by Docker itself (restart policies), which the
//! agent reports: at most one entry per container and `QUIET`, so a container
//! restarting in a loop does not flood the journal.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::StatusCode,
    middleware,
    response::Response,
    routing::{delete, get, post},
};
use futures_util::future::join_all;
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, AutoRestart, ContainerAction,
    ContainerInfo, ContainerList, ContainerLogEvent, ContainerState, ContainerStats, LogsEnd,
    MAX_LOG_TAIL, PrunedImages, Timestamp, is_container_name, paths,
};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    accounts::auth::{self, CurrentUser},
    activity::{self, Entry},
    agents::{
        self,
        link::{AgentLink, LogFeed, RequestError},
    },
    http::error::ApiError,
    projects::{self, REQUEST_TIMEOUT},
    state::AppState,
};

/// Longest wait for a start, stop or restart: a bit more than the agent's own.
const ACTION_TIMEOUT: Duration = Duration::from_secs(200);
/// Longest wait for the containers wanted on the side (`of_server_or_none`).
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Lines of a log read back before following it, unless asked otherwise.
const DEFAULT_TAIL: u32 = 200;
/// Shortest time between two journal entries about a container's automatic
/// restarts; those in between are counted in the next one.
const QUIET: Duration = Duration::from_secs(60 * 60);
/// Longest wait for a prune: a bit more than the agent's own.
const PRUNE_TIMEOUT: Duration = Duration::from_secs(10 * 60 + 10);

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/servers/{id}/containers", get(list))
        // The session cookie goes with any request to the hub's host: only its
        // own pages may follow a log with it.
        .route(
            "/servers/{id}/containers/{container}/logs",
            get(logs).layer(middleware::from_fn_with_state(
                state,
                auth::require_same_origin,
            )),
        )
        .route("/servers/{id}/containers/{container}/{action}", post(act))
        .route("/servers/{id}/containers/{container}", delete(remove))
        .route("/servers/{id}/container-stats", get(stats))
        .route("/servers/{id}/images/prune", post(prune_images))
        .route("/projects/{id}/containers", get(project_containers))
        .route("/projects/{id}/restart", post(restart_project))
}

// ---------------------------------------------------------------- routes

async fn list(
    State(state): State<AppState>,
    Path(server_id): Path<Uuid>,
) -> Result<Json<ContainerList>, ApiError> {
    Ok(Json(server_containers(&state, server_id).await?))
}

pub(crate) async fn act(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((server_id, container, action)): Path<(Uuid, String, ContainerAction)>,
) -> Result<Json<ContainerInfo>, ApiError> {
    let container = valid_container(container)?;
    let link = agents::reply::connected(&state, server_id)?;
    let container = run(&link, container, action).await?;
    let kind = match action {
        ContainerAction::Start => ActivityKind::ContainerStarted,
        ContainerAction::Stop => ActivityKind::ContainerStopped,
        ContainerAction::Restart => ActivityKind::ContainerRestarted,
    };
    let project = project_at(
        &state,
        server_id,
        container.working_dir.as_deref(),
        container.compose_project.as_deref(),
    )
    .await;
    let entry = Entry::new(kind)
        .server(server_id)
        .user(user.id)
        .detail("container", &container.name);
    activity::record(&state, with_project(entry, project)).await;
    Ok(Json(container))
}

/// Deletes a container that does not run, keeping its volumes.
async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((server_id, container)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let name = valid_container(container)?;
    let link = with_tools(&state, server_id)?;
    let list = server_containers(&state, server_id).await?;
    if !list.docker {
        return Err(ApiError::code(StatusCode::CONFLICT, "no_docker"));
    }
    let container = list
        .containers
        .into_iter()
        .find(|c| c.name == name || c.id == name)
        .ok_or_else(|| ApiError::code(StatusCode::NOT_FOUND, "container_not_found"))?;
    if is_own_compose(
        state.own_compose(server_id).as_deref(),
        container.compose_project.as_deref(),
    ) {
        return Err(ApiError::code(StatusCode::CONFLICT, "own_container"));
    }
    if runs(&container) {
        return Err(ApiError::code(StatusCode::CONFLICT, "container_running"));
    }
    let request = AgentRequest::RemoveContainer {
        container: container.id.clone(),
    };
    match link.request(request, ACTION_TIMEOUT).await {
        Ok(AgentReply::Error {
            code: AgentError::NotFound,
            ..
        }) => return Err(ApiError::code(StatusCode::NOT_FOUND, "container_not_found")),
        Ok(AgentReply::Error {
            code: AgentError::ContainerRunning,
            ..
        }) => return Err(ApiError::code(StatusCode::CONFLICT, "container_running")),
        result => match agents::reply::answer(result)? {
            AgentReply::Deleted => {}
            other => return Err(agents::reply::unexpected(other)),
        },
    }
    let project = project_of(&state, server_id, &container).await;
    let entry = Entry::new(ActivityKind::ContainerDeleted)
        .server(server_id)
        .user(user.id)
        .detail("container", &container.name);
    activity::record(&state, with_project(entry, project)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// What the server's running containers use now; none without Docker.
async fn stats(
    State(state): State<AppState>,
    Path(server_id): Path<Uuid>,
) -> Result<Json<Vec<ContainerStats>>, ApiError> {
    let link = with_tools(&state, server_id)?;
    match link
        .request(AgentRequest::ContainerStats, REQUEST_TIMEOUT)
        .await
    {
        Ok(AgentReply::Error {
            code: AgentError::NoDocker,
            ..
        }) => Ok(Json(Vec::new())),
        result => match agents::reply::answer(result)? {
            AgentReply::ContainerStats { stats } => Ok(Json(stats)),
            other => Err(agents::reply::unexpected(other)),
        },
    }
}

/// Deletes every image of the server that no container uses.
pub(crate) async fn prune_images(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<Uuid>,
) -> Result<Json<PrunedImages>, ApiError> {
    let link = with_tools(&state, server_id)?;
    let reply = link.request(AgentRequest::PruneImages, PRUNE_TIMEOUT).await;
    let pruned = match agents::reply::answer(reply)? {
        AgentReply::ImagesPruned { pruned } => pruned,
        other => return Err(agents::reply::unexpected(other)),
    };
    let entry = Entry::new(ActivityKind::ImagesPruned)
        .server(server_id)
        .user(user.id)
        .detail("size", pruned.space);
    activity::record(&state, entry).await;
    Ok(Json(pruned))
}

/// The containers of the project, from its server.
async fn project_containers(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ContainerList>, ApiError> {
    let project = projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(project_list(&state, &project).await?))
}

/// The containers of the project, from its server.
pub(crate) async fn project_list(
    state: &AppState,
    project: &hinoko_protocol::ProjectSummary,
) -> Result<ContainerList, ApiError> {
    let list = server_containers(state, project.server_id).await?;
    let own = own_compose(state, project);
    Ok(of_project(&project.path, own.as_deref(), list))
}

/// Restarts every container of the project, all at once.
async fn restart_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<ContainerList>, ApiError> {
    let project = projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let list = server_containers(&state, project.server_id).await?;
    if !list.docker {
        return Err(ApiError::code(StatusCode::CONFLICT, "no_docker"));
    }
    let compose = own_compose(&state, &project);
    let list = of_project(&project.path, compose.as_deref(), list);
    let own = list.containers;
    if own.is_empty() {
        return Err(ApiError::code(StatusCode::CONFLICT, "no_containers"));
    }
    let link = agents::reply::connected(&state, project.server_id)?;
    let restarts = own
        .into_iter()
        .map(|c| run(&link, c.id, ContainerAction::Restart));
    let (restarted, failed): (Vec<_>, Vec<_>) = join_all(restarts)
        .await
        .into_iter()
        .partition(Result::is_ok);
    let mut containers: Vec<_> = restarted.into_iter().filter_map(Result::ok).collect();
    containers.sort_by(|a, b| a.name.cmp(&b.name));
    if !containers.is_empty() {
        let names: Vec<_> = containers.iter().map(|c| c.name.as_str()).collect();
        let entry = Entry::new(ActivityKind::ContainerRestarted)
            .server(project.server_id)
            .project(project.id)
            .user(user.id)
            .detail("container", names.join(", "));
        activity::record(&state, entry).await;
    }
    if let Some(Err(err)) = failed.into_iter().next() {
        return Err(err);
    }
    Ok(Json(ContainerList {
        docker: true,
        containers,
        live: list.live,
        own_compose: list.own_compose,
    }))
}

#[derive(Deserialize)]
struct LogsQuery {
    tail: Option<u32>,
    /// Only lines written after this time (to resume after a gap).
    since: Option<Timestamp>,
}

/// Follows a container's log over a WebSocket (`ContainerLogEvent`s), until
/// the browser leaves or the log ends.
async fn logs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((server_id, container)): Path<(Uuid, String)>,
    Query(q): Query<LogsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let container = valid_container(container)?;
    let tail = q.tail.unwrap_or(DEFAULT_TAIL).min(MAX_LOG_TAIL);
    Ok(ws.on_upgrade(move |socket| async move {
        let request = |stream| AgentRequest::FollowLogs {
            stream,
            container,
            tail,
            since: q.since,
        };
        let signed_out = auth::session_ended(&state, user.session_id);
        follow(socket, state.agent(server_id), request, signed_out).await;
    }))
}

/// Records the restarts Docker did by itself, as the agent saw them.
pub async fn auto_restarted(state: &AppState, server_id: Uuid, restarts: Vec<AutoRestart>) {
    for restart in restarts {
        let Some(count) =
            state
                .restarts
                .admit(server_id, &restart.container, restart.count, Instant::now())
        else {
            continue;
        };
        let project = project_at(
            state,
            server_id,
            restart.working_dir.as_deref(),
            restart.compose_project.as_deref(),
        )
        .await;
        let entry = Entry::new(ActivityKind::ContainerAutoRestarted)
            .server(server_id)
            .detail("container", &restart.container)
            .detail("count", count);
        activity::record(state, with_project(entry, project)).await;
    }
}

/// When the journal last told of each container's automatic restarts, and
/// how many it has not told yet.
#[derive(Default)]
pub struct RestartJournal {
    told: Mutex<HashMap<(Uuid, String), Told>>,
}

struct Told {
    at: Instant,
    untold: u32,
}

impl RestartJournal {
    /// How many restarts of the container to record now (those just seen and
    /// those held back), if it was not recorded within `QUIET`.
    fn admit(&self, server_id: Uuid, container: &str, count: u32, now: Instant) -> Option<u32> {
        let mut told = self.told.lock().expect("restart journal lock poisoned");
        let key = (server_id, container.to_owned());
        if let Some(last) = told.get_mut(&key) {
            if now.duration_since(last.at) < QUIET {
                last.untold = last.untold.saturating_add(count);
                return None;
            }
            let total = last.untold.saturating_add(count);
            *last = Told { at: now, untold: 0 };
            return Some(total);
        }
        // Forget containers quiet for long; their held-back restarts are old news.
        told.retain(|_, t| now.duration_since(t.at) < QUIET * 24);
        told.insert(key, Told { at: now, untold: 0 });
        Some(count)
    }
}

// ---------------------------------------------------------------- helpers

/// The project a container of the server belongs to, if any (see `project_at`).
pub(crate) async fn project_of(
    state: &AppState,
    server_id: Uuid,
    container: &ContainerInfo,
) -> Option<Uuid> {
    project_at(
        state,
        server_id,
        container.working_dir.as_deref(),
        container.compose_project.as_deref(),
    )
    .await
}

/// The project a container belongs to, if any: the one whose folder Compose
/// started it from, else the built-in project for a container of hinoko's own
/// Compose project.
async fn project_at(
    state: &AppState,
    server_id: Uuid,
    working_dir: Option<&str>,
    compose_project: Option<&str>,
) -> Option<Uuid> {
    let by_dir = match working_dir.and_then(paths::normalize) {
        Some(dir) => {
            query_project(
                &state.db,
                "SELECT id FROM projects WHERE server_id = $1 AND path = $2",
                server_id,
                Some(dir),
            )
            .await
        }
        None => None,
    };
    if by_dir.is_some() || !is_own_compose(state.own_compose(server_id).as_deref(), compose_project)
    {
        return by_dir;
    }
    query_project(
        &state.db,
        "SELECT id FROM projects WHERE server_id = $1 AND builtin",
        server_id,
        None,
    )
    .await
}

async fn query_project(
    db: &PgPool,
    sql: &'static str,
    server_id: Uuid,
    path: Option<String>,
) -> Option<Uuid> {
    let query = sqlx::query_scalar(sql).bind(server_id);
    let query = match path {
        Some(path) => query.bind(path),
        None => query,
    };
    query
        .fetch_optional(db)
        .await
        .inspect_err(|err| tracing::warn!(%err, "cannot find a container's project"))
        .ok()
        .flatten()
}

/// Whether `compose_project` is the Compose project of hinoko's own containers.
fn is_own_compose(own: Option<&str>, compose_project: Option<&str>) -> bool {
    matches!((own, compose_project), (Some(own), Some(name)) if own == name)
}

/// The Compose project of hinoko's own containers, for the built-in project only.
fn own_compose(state: &AppState, project: &hinoko_protocol::ProjectSummary) -> Option<String> {
    project
        .builtin
        .then(|| state.own_compose(project.server_id))
        .flatten()
}

fn with_project(entry: Entry, project: Option<Uuid>) -> Entry {
    match project {
        Some(id) => entry.project(id),
        None => entry,
    }
}

/// The server's agent, when it measures, deletes and prunes
/// (`AgentHello::container_tools`).
fn with_tools(state: &AppState, server_id: Uuid) -> Result<Arc<AgentLink>, ApiError> {
    let link = agents::reply::connected(state, server_id)?;
    if state.proxies.capabilities(server_id).container_tools {
        Ok(link)
    } else {
        Err(ApiError::code(StatusCode::CONFLICT, "agent_outdated"))
    }
}

/// Whether the container runs, or is about to: it has to be stopped before
/// it is deleted.
fn runs(container: &ContainerInfo) -> bool {
    matches!(
        container.state,
        ContainerState::Running | ContainerState::Restarting | ContainerState::Paused
    )
}

fn valid_container(container: String) -> Result<String, ApiError> {
    if is_container_name(&container) {
        Ok(container)
    } else {
        Err(ApiError::code(StatusCode::NOT_FOUND, "container_not_found"))
    }
}

/// The server's containers for a look that may come back empty-handed: none
/// when its agent is offline, slow, or has no Docker.
pub async fn of_server_or_none(state: &AppState, server_id: Uuid) -> Vec<ContainerInfo> {
    let Some(link) = state.agent(server_id) else {
        return Vec::new();
    };
    match link.request(AgentRequest::Containers, LOOKUP_TIMEOUT).await {
        Ok(AgentReply::Containers { containers, .. }) => containers,
        _ => Vec::new(),
    }
}

/// The server's containers; none, and `docker: false`, without Docker there.
pub(crate) async fn server_containers(
    state: &AppState,
    server_id: Uuid,
) -> Result<ContainerList, ApiError> {
    let link = agents::reply::connected(state, server_id)?;
    match link
        .request(AgentRequest::Containers, REQUEST_TIMEOUT)
        .await
    {
        Ok(AgentReply::Error {
            code: AgentError::NoDocker,
            message,
        }) => {
            tracing::debug!(%server_id, %message, "no Docker on the server");
            Ok(ContainerList {
                docker: false,
                containers: Vec::new(),
                live: false,
                own_compose: None,
            })
        }
        result => match agents::reply::answer(result)? {
            AgentReply::Containers { containers, live } => Ok(ContainerList {
                docker: true,
                containers,
                live,
                own_compose: state.own_compose(server_id),
            }),
            other => Err(agents::reply::unexpected(other)),
        },
    }
}

/// Starts, stops or restarts a container; then how it is.
async fn run(
    link: &AgentLink,
    container: String,
    action: ContainerAction,
) -> Result<ContainerInfo, ApiError> {
    let request = AgentRequest::Container { container, action };
    match link.request(request, ACTION_TIMEOUT).await {
        Ok(AgentReply::Error {
            code: AgentError::NotFound,
            ..
        }) => Err(ApiError::code(StatusCode::NOT_FOUND, "container_not_found")),
        result => match agents::reply::answer(result)? {
            AgentReply::Container { container } => Ok(container),
            other => Err(agents::reply::unexpected(other)),
        },
    }
}

/// The containers Compose started from the project's folder (`path`,
/// normalized), plus, for the built-in project, those of hinoko's own Compose
/// project (`own_compose`).
fn of_project(path: &str, own_compose: Option<&str>, list: ContainerList) -> ContainerList {
    let containers = list
        .containers
        .into_iter()
        .filter(|c| {
            c.working_dir
                .as_deref()
                .and_then(paths::normalize)
                .is_some_and(|dir| dir == path)
                || is_own_compose(own_compose, c.compose_project.as_deref())
        })
        .collect();
    ContainerList { containers, ..list }
}

/// Why a log could not be followed, from the agent's error.
fn end_reason(code: AgentError) -> LogsEnd {
    match code {
        AgentError::NotFound => LogsEnd::NotFound,
        AgentError::NoDocker => LogsEnd::NoDocker,
        AgentError::Busy => LogsEnd::Busy,
        _ => LogsEnd::Failed,
    }
}

/// Stops the log on the agent when its follower is done, however it ends.
struct Following {
    link: Arc<AgentLink>,
    stream: u64,
}

impl Drop for Following {
    fn drop(&mut self) {
        self.link.close_logs(self.stream);
    }
}

/// Asks the agent to follow the log (`request` for a stream id), then relays
/// its lines to the browser, until `signed_out` resolves at the latest.
async fn follow(
    mut socket: WebSocket,
    link: Option<Arc<AgentLink>>,
    request: impl FnOnce(u64) -> AgentRequest,
    signed_out: impl Future<Output = ()>,
) {
    tokio::pin!(signed_out);
    let Some(link) = link else {
        return end(socket, LogsEnd::ServerOffline).await;
    };
    let Some((stream, mut feed)) = link.open_logs() else {
        return end(socket, LogsEnd::Busy).await;
    };
    let _following = Following {
        link: link.clone(),
        stream,
    };
    let reply = tokio::select! {
        reply = link.request(request(stream), REQUEST_TIMEOUT) => reply,
        () = left(&mut socket) => return,
        () = &mut signed_out => return end(socket, LogsEnd::SignedOut).await,
    };
    match reply {
        Ok(AgentReply::Following) => {}
        Ok(AgentReply::Error { code, message }) => {
            tracing::debug!(%message, "cannot follow a container log");
            return end(socket, end_reason(code)).await;
        }
        Err(RequestError::Disconnected) => return end(socket, LogsEnd::ServerOffline).await,
        Ok(_) | Err(RequestError::TimedOut) => return end(socket, LogsEnd::Failed).await,
    }
    if !send(&mut socket, &ContainerLogEvent::Started).await {
        return;
    }
    loop {
        tokio::select! {
            item = feed.recv() => match item {
                Some(LogFeed::Lines { lines, dropped }) => {
                    if !send(&mut socket, &ContainerLogEvent::Lines { lines, dropped }).await {
                        return;
                    }
                }
                Some(LogFeed::Ended(reason)) => return end(socket, reason).await,
                // The agent disconnected.
                None => return end(socket, LogsEnd::ServerOffline).await,
            },
            () = left(&mut socket) => return,
            () = &mut signed_out => return end(socket, LogsEnd::SignedOut).await,
        }
    }
}

/// Resolves once the browser closed the socket (it sends nothing else).
async fn left(socket: &mut WebSocket) {
    while let Some(Ok(message)) = socket.recv().await {
        if matches!(message, Message::Close(_)) {
            return;
        }
    }
}

async fn send(socket: &mut WebSocket, event: &ContainerLogEvent) -> bool {
    let Ok(json) = serde_json::to_string(event) else {
        return false;
    };
    socket.send(Message::Text(json.into())).await.is_ok()
}

async fn end(mut socket: WebSocket, reason: LogsEnd) {
    if send(&mut socket, &ContainerLogEvent::Ended { reason }).await {
        let _ = socket.send(Message::Close(None)).await;
    }
}

#[cfg(test)]
pub(crate) mod tests;
