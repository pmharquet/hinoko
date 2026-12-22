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
pub(crate) mod tests {
    use axum::response::IntoResponse;
    use hinoko_protocol::{ContainerState, HubMessage};
    use sqlx::PgPool;
    use tokio::sync::mpsc;

    use super::*;

    pub(crate) fn container(name: &str, working_dir: Option<&str>) -> ContainerInfo {
        ContainerInfo {
            id: format!("{name}-id"),
            name: name.into(),
            image: "busybox".into(),
            state: ContainerState::Running,
            health: None,
            exit_code: None,
            ports: Vec::new(),
            compose_project: None,
            compose_service: None,
            working_dir: working_dir.map(Into::into),
            restart_count: 0,
            created_at: Timestamp::UNIX_EPOCH,
            started_at: None,
            finished_at: None,
        }
    }

    /// A state where server `server_id` has an agent answering with `answer`;
    /// the requests it got are sent to the returned receiver.
    pub(crate) fn with_agent(
        db: PgPool,
        server_id: Uuid,
        answer: impl Fn(&AgentRequest) -> AgentReply + Send + 'static,
    ) -> (AppState, mpsc::UnboundedReceiver<AgentRequest>) {
        let state = AppState::new(db, false);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        state.attach_agent(server_id, link.clone());
        let (seen_tx, seen) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(message) = rx.recv().await {
                if let HubMessage::Request { id, request } = message {
                    let reply = answer(&request);
                    let _ = seen_tx.send(request);
                    link.resolve(id, reply);
                }
            }
        });
        (state, seen)
    }

    /// No database: the journal fails at once (it never fails the action).
    fn lazy_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://invalid@127.0.0.1:1/none")
            .unwrap()
    }

    fn user() -> Extension<CurrentUser> {
        Extension(CurrentUser {
            id: Uuid::new_v4(),
            username: "ada".into(),
            role: hinoko_protocol::AccountRole::Admin,
            preferences: hinoko_protocol::Preferences::default(),
            session_id: Uuid::new_v4(),
        })
    }

    #[test]
    fn tells_a_restart_loop_once_in_a_while() {
        let journal = RestartJournal::default();
        let (server, start) = (Uuid::new_v4(), Instant::now());
        assert_eq!(journal.admit(server, "api", 1, start), Some(1));
        for minute in 1..60 {
            let at = start + Duration::from_secs(minute * 60);
            assert_eq!(journal.admit(server, "api", 1, at), None);
        }
        // Another container, or the same name on another server, has its own pace.
        assert_eq!(journal.admit(server, "db", 2, start), Some(2));
        assert_eq!(journal.admit(Uuid::new_v4(), "api", 1, start), Some(1));
        // After the quiet time: the restarts held back come with the new one.
        assert_eq!(journal.admit(server, "api", 1, start + QUIET), Some(60));
        assert_eq!(journal.admit(server, "api", 1, start + QUIET), None);
    }

    fn status(err: ApiError) -> StatusCode {
        err.into_response().status()
    }

    #[test]
    fn refuses_a_log_since_out_of_range_in_utc() {
        let query = |since: &str| {
            let uri = format!("/logs?since={since}").parse().unwrap();
            Query::<LogsQuery>::try_from_uri(&uri).map(|Query(q)| q.since)
        };
        assert_eq!(
            query("2026-12-14T22:15:00%2B01:00").unwrap(),
            Some("2026-12-14T21:15:00Z".parse().unwrap())
        );
        // In year 9999 in its own offset, past it in UTC: a 400, not a panic.
        let refused = query("9999-12-31T23:30:00-01:00").unwrap_err();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn a_project_has_the_containers_started_from_its_folder() {
        let list = ContainerList {
            docker: true,
            containers: vec![
                container("app-web-1", Some("/srv/app")),
                container("app-db-1", Some("/srv/app/")),
                container("other-1", Some("/srv/app2")),
                container("sub-1", Some("/srv/app/deploy")),
                container("desktop-1", Some("D:\\srv\\app")),
                container("plain", None),
            ],
            live: true,
            own_compose: None,
        };
        let own = of_project("/srv/app", None, list);
        let names: Vec<_> = own.containers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["app-web-1", "app-db-1"]);
        assert!(own.docker && own.live);
    }

    #[test]
    fn the_builtin_project_also_has_its_compose_project() {
        let in_project = |name: &str, dir: &str, project: &str| {
            let mut c = container(name, Some(dir));
            c.compose_project = Some(project.into());
            c
        };
        let list = || ContainerList {
            docker: true,
            containers: vec![
                in_project("hinoko-hub-1", "D:\\hinoko", "hinoko"),
                in_project("hinoko-web-1", "/srv/hinoko-dev", "hinoko"),
                in_project("blog-1", "/srv/blog", "blog"),
                container("plain", None),
            ],
            live: false,
            own_compose: Some("hinoko".into()),
        };
        let names = |own: Option<&str>| -> Vec<String> {
            of_project("/srv/hinoko-dev", own, list())
                .containers
                .into_iter()
                .map(|c| c.name)
                .collect()
        };
        // Built-in project: working dir match or Compose project match.
        assert_eq!(names(Some("hinoko")), ["hinoko-hub-1", "hinoko-web-1"]);
        // Another project sharing that Compose project name gets no extra
        // container (it passes no own Compose project), only its folder's.
        assert_eq!(names(None), ["hinoko-web-1"]);
        let other = of_project("/srv/blog", None, list());
        assert_eq!(other.containers.len(), 1);
        // Without a recorded name, nothing matches by Compose project.
        assert!(!is_own_compose(None, Some("hinoko")));
        assert!(!is_own_compose(Some("hinoko"), None));
        assert!(is_own_compose(Some("hinoko"), Some("hinoko")));
    }

    #[tokio::test]
    async fn lists_containers_or_says_there_is_no_docker() {
        let id = Uuid::new_v4();
        let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Containers {
            containers: vec![container("web", None)],
            live: true,
        });
        let Json(found) = list(State(state), Path(id)).await.unwrap();
        assert!(found.docker && found.live);
        assert_eq!(found.containers.len(), 1);

        // An older agent, or one that cannot follow Docker's events.
        let reply: AgentReply =
            serde_json::from_str(r#"{"kind":"containers","containers":[]}"#).unwrap();
        let (state, _) = with_agent(lazy_pool(), id, move |_| reply.clone());
        let Json(polled) = list(State(state), Path(id)).await.unwrap();
        assert!(polled.docker && !polled.live);

        let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Error {
            code: AgentError::NoDocker,
            message: "no socket".into(),
        });
        let Json(none) = list(State(state.clone()), Path(id)).await.unwrap();
        assert!(!none.docker && none.containers.is_empty());

        let offline = list(State(state), Path(Uuid::new_v4())).await.unwrap_err();
        assert_eq!(status(offline), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn acts_on_valid_containers_only() {
        let id = Uuid::new_v4();
        let (state, mut seen) = with_agent(lazy_pool(), id, |request| match request {
            AgentRequest::Container { container, .. } if container == "web" => {
                AgentReply::Container {
                    container: super::tests::container("web", None),
                }
            }
            _ => AgentReply::Error {
                code: AgentError::NotFound,
                message: "No such container".into(),
            },
        });
        let path = |name: &str| Path((id, name.to_owned(), ContainerAction::Restart));
        let Json(web) = act(State(state.clone()), user(), path("web"))
            .await
            .unwrap();
        assert_eq!(web.name, "web");
        assert!(matches!(
            seen.recv().await,
            Some(AgentRequest::Container {
                action: ContainerAction::Restart,
                ..
            })
        ));
        let missing = act(State(state.clone()), user(), path("gone"))
            .await
            .unwrap_err();
        assert_eq!(status(missing), StatusCode::NOT_FOUND);
        // Refused before reaching the agent.
        let invalid = act(State(state), user(), path("../images"))
            .await
            .unwrap_err();
        assert_eq!(status(invalid), StatusCode::NOT_FOUND);
        seen.recv().await.unwrap();
        assert!(seen.try_recv().is_err());
    }

    /// The error code of a refusal.
    fn refusal(err: &ApiError) -> String {
        let debug = format!("{err:?}");
        debug.split('"').nth(1).unwrap_or_default().to_owned()
    }

    /// The server's agent measures, deletes and prunes.
    fn can_use_tools(state: &AppState, server_id: Uuid) {
        let can = crate::proxy::Capabilities {
            container_tools: true,
            ..Default::default()
        };
        crate::proxy::announced(state, server_id, can);
    }

    #[tokio::test]
    async fn measures_containers_on_agents_that_can() {
        let id = Uuid::new_v4();
        let measured = ContainerStats {
            id: "web-id".into(),
            name: "web".into(),
            cpu: Some(12.5),
            memory: 1 << 20,
            memory_limit: 1 << 30,
        };
        let reply = measured.clone();
        let (state, mut seen) = with_agent(lazy_pool(), id, move |_| AgentReply::ContainerStats {
            stats: vec![reply.clone()],
        });
        // An older agent is not asked.
        let outdated = stats(State(state.clone()), Path(id)).await.unwrap_err();
        assert_eq!(refusal(&outdated), "agent_outdated");
        assert_eq!(status(outdated), StatusCode::CONFLICT);
        assert!(seen.try_recv().is_err());

        can_use_tools(&state, id);
        let Json(found) = stats(State(state.clone()), Path(id)).await.unwrap();
        assert_eq!(found, [measured]);
        assert!(matches!(
            seen.recv().await,
            Some(AgentRequest::ContainerStats)
        ));
        let offline = stats(State(state), Path(Uuid::new_v4())).await.unwrap_err();
        assert_eq!(refusal(&offline), "server_offline");

        let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Error {
            code: AgentError::NoDocker,
            message: "no socket".into(),
        });
        can_use_tools(&state, id);
        let Json(none) = stats(State(state), Path(id)).await.unwrap();
        assert!(none.is_empty());
    }

    #[tokio::test]
    async fn deletes_stopped_containers_but_not_hinoko_s_own() {
        let id = Uuid::new_v4();
        let stopped = |name: &str, compose: Option<&str>| {
            let mut c = container(name, None);
            c.state = ContainerState::Exited;
            c.compose_project = compose.map(Into::into);
            c
        };
        let containers = vec![
            container("web", None),
            stopped("job", None),
            stopped("raced", None),
            stopped("hinoko-hub-1", Some("hinoko")),
        ];
        let (state, mut seen) = with_agent(lazy_pool(), id, move |request| match request {
            AgentRequest::Containers => AgentReply::Containers {
                containers: containers.clone(),
                live: true,
            },
            AgentRequest::RemoveContainer { container } if container == "raced-id" => {
                AgentReply::Error {
                    code: AgentError::ContainerRunning,
                    message: "raced is running".into(),
                }
            }
            AgentRequest::RemoveContainer { .. } => AgentReply::Deleted,
            _ => AgentReply::Following,
        });
        state.set_own_compose(id, Some("hinoko".into()));
        let delete = |name: &str| remove(State(state.clone()), user(), Path((id, name.to_owned())));

        assert_eq!(refusal(&delete("job").await.unwrap_err()), "agent_outdated");
        can_use_tools(&state, id);
        assert_eq!(delete("job").await.unwrap(), StatusCode::NO_CONTENT);
        let mut removed = Vec::new();
        while let Ok(request) = seen.try_recv() {
            if let AgentRequest::RemoveContainer { container } = request {
                removed.push(container);
            }
        }
        assert_eq!(removed, ["job-id"], "by id, once");

        for (name, code) in [
            ("web", "container_running"),
            ("raced", "container_running"),
            ("hinoko-hub-1", "own_container"),
            ("gone", "container_not_found"),
            ("../images", "container_not_found"),
        ] {
            let refused = delete(name).await.unwrap_err();
            assert_eq!(refusal(&refused), code, "{name}");
        }
        // Only `raced` reached the agent, which found it running by then.
        let mut asked = Vec::new();
        while let Ok(request) = seen.try_recv() {
            if let AgentRequest::RemoveContainer { container } = request {
                asked.push(container);
            }
        }
        assert_eq!(asked, ["raced-id"]);
    }

    #[tokio::test]
    async fn prunes_images_on_agents_that_can() {
        let id = Uuid::new_v4();
        let (state, mut seen) = with_agent(lazy_pool(), id, |_| AgentReply::ImagesPruned {
            pruned: PrunedImages { space: 42 << 20 },
        });
        let outdated = prune_images(State(state.clone()), user(), Path(id))
            .await
            .unwrap_err();
        assert_eq!(refusal(&outdated), "agent_outdated");
        can_use_tools(&state, id);
        let Json(pruned) = prune_images(State(state), user(), Path(id)).await.unwrap();
        assert_eq!(pruned.space, 42 << 20);
        assert!(matches!(seen.recv().await, Some(AgentRequest::PruneImages)));

        let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Error {
            code: AgentError::Docker,
            message: "409 Conflict: a prune operation is already running".into(),
        });
        can_use_tools(&state, id);
        let failed = prune_images(State(state), user(), Path(id))
            .await
            .unwrap_err();
        assert_eq!(refusal(&failed), "docker_failed");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn journals_deletions_and_prunes(db: PgPool) {
        let server_id = crate::projects::tests::server(&db).await;
        let app = Uuid::new_v4();
        sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', '/srv/app', 'ready')")
            .bind(app)
            .bind(server_id)
            .execute(&db)
            .await
            .unwrap();
        let mut job = container("app-job-1", Some("/srv/app"));
        job.state = ContainerState::Exited;
        let (state, _) = with_agent(db.clone(), server_id, move |request| match request {
            AgentRequest::Containers => AgentReply::Containers {
                containers: vec![job.clone()],
                live: true,
            },
            AgentRequest::PruneImages => AgentReply::ImagesPruned {
                pruned: PrunedImages { space: 1_048_576 },
            },
            _ => AgentReply::Deleted,
        });
        can_use_tools(&state, server_id);
        let Extension(ada) = user();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')")
            .bind(ada.id)
            .execute(&db)
            .await
            .unwrap();
        remove(
            State(state.clone()),
            Extension(ada.clone()),
            Path((server_id, "app-job-1".into())),
        )
        .await
        .unwrap();
        let Json(pruned) = prune_images(State(state), Extension(ada), Path(server_id))
            .await
            .unwrap();
        assert_eq!(pruned.space, 1_048_576);
        let entries: Vec<(String, Option<Uuid>, Option<String>, serde_json::Value)> =
            sqlx::query_as("SELECT kind, project_id, username, details FROM activity ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            entries,
            [
                (
                    "container_deleted".to_owned(),
                    Some(app),
                    Some("ada".to_owned()),
                    serde_json::json!({"container": "app-job-1"})
                ),
                (
                    "images_pruned".to_owned(),
                    None,
                    Some("ada".to_owned()),
                    serde_json::json!({"size": "1048576"})
                ),
            ]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn attributes_own_compose_containers_to_the_builtin_project(db: PgPool) {
        let server_id = crate::projects::tests::server(&db).await;
        let (builtin, other) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, path, is_builtin) in [
            (builtin, "/srv/hinoko-dev", true),
            (other, "/srv/blog", false),
        ] {
            sqlx::query("INSERT INTO projects (id, server_id, name, path, state, builtin) VALUES ($1, $2, $3, $3, 'ready', $4)")
                .bind(id)
                .bind(server_id)
                .bind(path)
                .bind(is_builtin)
                .execute(&db)
                .await
                .unwrap();
        }
        let state = AppState::new(db, false);
        let at = |dir: Option<&'static str>, compose: Option<&'static str>| {
            project_at(&state, server_id, dir, compose)
        };
        // Not told yet by the local agent: only the folder counts.
        assert_eq!(at(Some("/home/dev/hinoko"), Some("hinoko")).await, None);
        state.set_own_compose(server_id, Some("hinoko".into()));
        assert_eq!(
            at(Some("/home/dev/hinoko"), Some("hinoko")).await,
            Some(builtin)
        );
        assert_eq!(at(None, Some("hinoko")).await, Some(builtin));
        // The folder wins; another Compose project is not hinoko's.
        assert_eq!(at(Some("/srv/blog"), Some("hinoko")).await, Some(other));
        assert_eq!(at(Some("/home/dev/blog"), Some("blog")).await, None);
        state.set_own_compose(server_id, None);
        assert_eq!(at(None, Some("hinoko")).await, None);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn restarts_the_containers_of_a_project(db: PgPool) {
        let containers = vec![
            container("app-web-1", Some("/srv/app")),
            container("app-db-1", Some("/srv/app")),
            container("other-1", Some("/srv/other")),
        ];
        let server_id = crate::projects::tests::server(&db).await;
        let (state, mut seen) = with_agent(db.clone(), server_id, move |request| match request {
            AgentRequest::Containers => AgentReply::Containers {
                containers: containers.clone(),
                live: true,
            },
            AgentRequest::Container { container, .. } => AgentReply::Container {
                container: super::tests::container(container.trim_end_matches("-id"), None),
            },
            _ => AgentReply::Following,
        });
        let project = |path: &str| {
            let (db, path) = (db.clone(), path.to_owned());
            async move {
                let id = Uuid::new_v4();
                sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, $3, $3, 'ready')")
                    .bind(id)
                    .bind(server_id)
                    .bind(&path)
                    .execute(&db)
                    .await
                    .unwrap();
                id
            }
        };
        let app = project("/srv/app").await;
        let Json(own) = project_containers(State(state.clone()), Path(app))
            .await
            .unwrap();
        assert_eq!(own.containers.len(), 2);

        let Extension(ada) = user();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')")
            .bind(ada.id)
            .execute(&db)
            .await
            .unwrap();
        let Json(restarted) =
            restart_project(State(state.clone()), Extension(ada.clone()), Path(app))
                .await
                .unwrap();
        let names: Vec<_> = restarted
            .containers
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, ["app-db-1", "app-web-1"]);
        let mut restarts = Vec::new();
        while let Ok(request) = seen.try_recv() {
            if let AgentRequest::Container { container, action } = request {
                assert_eq!(action, ContainerAction::Restart);
                restarts.push(container);
            }
        }
        restarts.sort();
        assert_eq!(restarts, ["app-db-1-id", "app-web-1-id"]);

        let empty = project("/srv/empty").await;
        let refused = restart_project(State(state.clone()), Extension(ada), Path(empty))
            .await
            .unwrap_err();
        assert_eq!(status(refused), StatusCode::CONFLICT);

        // One entry for the click, about the project, by its user.
        let entries: Vec<(String, Option<Uuid>, Option<String>, String)> = sqlx::query_as(
            "SELECT kind, project_id, username, details->>'container' FROM activity ORDER BY id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            entries,
            [(
                "container_restarted".to_owned(),
                Some(app),
                Some("ada".to_owned()),
                "app-db-1, app-web-1".to_owned()
            )]
        );

        // Docker's own restarts: told, then held back while it keeps restarting.
        let crash = || AutoRestart {
            container: "app-web-1".into(),
            working_dir: Some("/srv/app".into()),
            compose_project: None,
            count: 1,
        };
        auto_restarted(&state, server_id, vec![crash()]).await;
        auto_restarted(&state, server_id, vec![crash(), crash()]).await;
        let auto: Vec<(Option<Uuid>, Option<String>, String)> = sqlx::query_as(
            "SELECT project_id, username, details->>'count' FROM activity WHERE kind = 'container_auto_restarted'",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(auto, [(Some(app), None, "1".to_owned())]);
    }

    /// A user with a session: its id and its cookie's token.
    async fn signed_in(db: &PgPool) -> (Uuid, String) {
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', 'x', 'admin')")
            .bind(user)
            .execute(db)
            .await
            .unwrap();
        let token = auth::create_session(db, user, None).await.unwrap();
        let session = sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1")
            .bind(user)
            .fetch_one(db)
            .await
            .unwrap();
        (session, token)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn refuses_logs_to_other_origins(db: PgPool) {
        use axum::{body::Body, http::Request, http::header};
        use tower::ServiceExt;

        let state = AppState::new(db.clone(), false);
        let hub: Router = Router::new()
            .nest("/api", crate::api::router(state.clone()))
            .with_state(state);
        let (_, token) = signed_in(&db).await;
        let status = |origin: Option<&'static str>| {
            let (hub, token) = (hub.clone(), token.clone());
            async move {
                let uri = format!("/api/servers/{}/containers/web/logs", Uuid::new_v4());
                let mut req = Request::get(uri)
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

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_followed_log_ends_with_its_session(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let _listener = crate::accounts::revocations::listen_through(&state.revocations, &db).await;
        let (session, _) = signed_in(&db).await;
        let ended = auth::session_ended(&state, session);
        tokio::pin!(ended);
        let still = tokio::time::timeout(Duration::from_secs(4), &mut ended);
        assert!(still.await.is_err(), "a signed-in session keeps the log");
        sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(session)
            .execute(&db)
            .await
            .unwrap();
        // Told at once, well before any check of the database.
        let gone = tokio::time::timeout(Duration::from_secs(1), &mut ended);
        assert!(gone.await.is_ok(), "signing out ends the log");
    }
}
