//! Projects: folders on the servers, usually git repositories, inspected and
//! cloned by their agents.
//!
//! The hub stores which folders are projects and what their agent last
//! reported; reading the server's files and running git is the agent's job,
//! through requests over its WebSocket (`AgentLink::request`). A plain folder,
//! without git, has no versions: the git routes refuse it.

pub mod databases;
pub mod deployments;

use std::time::Duration;

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, CheckoutTarget, CloneProject, CommitInfo,
    DeployCommands, DirListing, FolderInfo, HubMessage, LiveEvent, NewProject, ProjectKind,
    ProjectReport, ProjectState, ProjectSummary, ProjectTrack, RemoteRefs, RenameProject, RepoInfo,
    Timestamp, WatchedProject, paths,
};
use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::CurrentUser,
    backups,
    state::{AgentLink, AppState, RequestError},
};

/// Longest wait for a quick request (listing, inspecting, log).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for a clone; a bit more than the agent's own limit.
const CLONE_TIMEOUT: Duration = Duration::from_secs(31 * 60);
/// Commits shown on a project's page.
const LOG_LIMIT: u32 = 30;
const MAX_NAME: usize = 100;
/// Most deployment commands per project, and longest one, in characters.
const MAX_COMMANDS: usize = 30;
const MAX_COMMAND: usize = 2_000;
/// What the built-in hinoko project deploys with: Compose pulls the images (the
/// release's from GHCR, nothing for an install built from source), then a
/// detached container recreates the agent and hub, outliving them (also in
/// migration 0026; 0010 holds the earlier version, which built the images).
const SELF_UPDATE: [&str; 3] = [
    "docker compose pull",
    "docker rm -f hinoko-self-update >/dev/null 2>&1 || true",
    r#"docker run -d --name hinoko-self-update -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" docker:cli compose up -d --remove-orphans"#,
];
/// Longest tag pattern, in characters.
const MAX_PATTERN: usize = 100;
/// Longest wait for a fetch or a checkout (the agent gives git 60 s per network step).
const NETWORK_TIMEOUT: Duration = Duration::from_secs(150);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects", get(list).post(add))
        .route("/projects/clone", axum::routing::post(clone))
        .route("/projects/{id}", get(get_one).patch(rename).delete(remove))
        .route("/projects/{id}/commits", get(commits))
        .route("/projects/{id}/refs", get(remote_refs))
        .route("/projects/{id}/track", axum::routing::put(set_track))
        .route("/projects/{id}/fetch", axum::routing::post(fetch))
        .route("/projects/{id}/checkout", axum::routing::post(checkout))
        .route("/projects/{id}/commands", axum::routing::put(set_commands))
        .route("/servers/{id}/files", get(files))
}

// ---------------------------------------------------------------- routes

async fn list(State(state): State<AppState>) -> Result<Json<Vec<ProjectSummary>>, ApiError> {
    Ok(Json(list_projects(&state.db).await?))
}

async fn get_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProjectSummary>, ApiError> {
    get_project(&state.db, id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Adds a folder already on the server: a git repository, or a plain folder.
async fn add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NewProject>,
) -> Result<(StatusCode, Json<ProjectSummary>), ApiError> {
    let name = valid_name(&body.name)?;
    let path = paths::normalize(&body.path)
        .ok_or_else(|| ApiError::code(StatusCode::BAD_REQUEST, "invalid_path"))?;
    let link = connected(&state, body.server_id)?;
    let folders = state.proxies.capabilities(body.server_id).folders;
    let (repo, folder) = inspect_folder(&link, folders, &path).await?;
    let project = insert_row(
        &state.db,
        body.server_id,
        &name,
        &path,
        ProjectState::Ready,
        repo.as_ref(),
        folder.as_ref(),
    )
    .await?;
    state.publish(LiveEvent::ProjectUpdated {
        project: project.clone(),
    });
    activity::record(&state, project_added(&project, user.id)).await;
    refresh_watch(&state, body.server_id).await;
    Ok((StatusCode::CREATED, Json(project)))
}

/// The repository at `path`, or else the plain folder, when the agent reports
/// those (`folders`); an older agent is asked for a repository only.
async fn inspect_folder(
    link: &AgentLink,
    folders: bool,
    path: &str,
) -> Result<(Option<RepoInfo>, Option<FolderInfo>), ApiError> {
    let path = path.to_owned();
    if !folders {
        return match ask(link, AgentRequest::InspectRepo { path }, REQUEST_TIMEOUT).await? {
            AgentReply::Repo { repo: Some(repo) } => Ok((Some(repo), None)),
            AgentReply::Repo { repo: None } => {
                Err(ApiError::code(StatusCode::CONFLICT, "folder_unsupported"))
            }
            other => Err(unexpected(other)),
        };
    }
    let root = path == "/";
    match ask(link, AgentRequest::InspectFolder { path }, REQUEST_TIMEOUT).await? {
        AgentReply::Folder {
            repo: Some(repo), ..
        } => Ok((Some(repo), None)),
        // The whole server: backing it up, restoring or deploying it would touch
        // everything. A repository there is still a project, as it always was.
        AgentReply::Folder {
            folder: Some(_), ..
        } if root => Err(ApiError::code(StatusCode::BAD_REQUEST, "root_folder")),
        AgentReply::Folder {
            folder: Some(folder),
            ..
        } => Ok((None, Some(folder))),
        AgentReply::Folder { .. } => Err(ApiError::code(StatusCode::NOT_FOUND, "not_found")),
        other => Err(unexpected(other)),
    }
}

/// Clones a repository into a new folder; the project shows as cloning until
/// the agent is done.
async fn clone(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<CloneProject>,
) -> Result<(StatusCode, Json<ProjectSummary>), ApiError> {
    let name = valid_name(&body.name)?;
    if !paths::is_folder_name(&name) {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_name"));
    }
    let url = body.url.trim().to_owned();
    if !paths::is_clone_url(&url) {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_url"));
    }
    let parent = paths::normalize(&body.parent)
        .ok_or_else(|| ApiError::code(StatusCode::BAD_REQUEST, "invalid_path"))?;
    let link = connected(&state, body.server_id)?;
    // Fail fast, before the project exists, on a missing parent, a taken name,
    // or a parent another user can change, where the agent clones nothing.
    match ask(
        &link,
        AgentRequest::ListDir {
            path: parent.clone(),
        },
        REQUEST_TIMEOUT,
    )
    .await?
    {
        AgentReply::Dir { listing } if listing.entries.iter().any(|e| e.name == name) => {
            return Err(ApiError::code(StatusCode::CONFLICT, "path_exists"));
        }
        AgentReply::Dir { listing } if listing.shared => {
            return Err(ApiError::code(StatusCode::BAD_REQUEST, "shared_folder"));
        }
        AgentReply::Dir { .. } => {}
        other => return Err(unexpected(other)),
    }
    let path = paths::join(&parent, &name);
    let project = insert_project(
        &state.db,
        body.server_id,
        &name,
        &path,
        ProjectState::Cloning,
        None,
    )
    .await?;
    state.publish(LiveEvent::ProjectUpdated {
        project: project.clone(),
    });

    activity::record(
        &state,
        project_added(&project, user.id).detail("url", paths::strip_credentials(&url)),
    )
    .await;
    let (task_state, id, server_id) = (state.clone(), project.id, body.server_id);
    tokio::spawn(async move {
        let result = match link
            .request(AgentRequest::Clone { url, path }, CLONE_TIMEOUT)
            .await
        {
            Ok(AgentReply::Repo { repo: Some(repo) }) => Ok(repo),
            Ok(AgentReply::Error { message, .. }) => Err(message),
            Ok(_) => Err("unexpected answer from the agent".to_owned()),
            Err(RequestError::Disconnected) => {
                Err("the agent disconnected during the clone".to_owned())
            }
            Err(RequestError::TimedOut) => Err("the clone took too long".to_owned()),
        };
        if let Err(message) = &result {
            tracing::warn!(project = %id, %message, "clone failed");
        }
        match finish_clone(&task_state.db, id, result).await {
            Ok(Some(project)) => task_state.publish(LiveEvent::ProjectUpdated { project }),
            // Removed while cloning.
            Ok(None) => {}
            Err(err) => tracing::error!(%err, "cannot save clone result"),
        }
        refresh_watch(&task_state, server_id).await;
    });
    Ok((StatusCode::ACCEPTED, Json(project)))
}

/// Changes the name shown in hinoko; the folder on the server is not touched.
async fn rename(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<RenameProject>,
) -> Result<Json<ProjectSummary>, ApiError> {
    let name = valid_name(&body.name)?;
    let before = get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let project = rename_project(&state.db, id, &name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.publish(LiveEvent::ProjectUpdated {
        project: project.clone(),
    });
    if before.name != project.name {
        let renamed = Entry::new(ActivityKind::ProjectRenamed)
            .server(project.server_id)
            .project(project.id)
            .user(user.id)
            .detail("from", &before.name)
            .detail("to", &project.name);
        activity::record(&state, renamed).await;
    }
    Ok(Json(project))
}

/// Stops tracking a project; its files stay on the server. Its apps stay,
/// with no project: the members who signed in to them through it are signed
/// out of them.
async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut tx = state.db.begin().await?;
    let apps: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM oidc_apps WHERE project_id = $1")
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
    let removed: Option<(Uuid, String)> = sqlx::query_as(
        "DELETE FROM projects WHERE id = $1 AND NOT builtin RETURNING server_id, name",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((server_id, name)) = removed else {
        return Err(match get_project(&state.db, id).await? {
            Some(_) => ApiError::code(StatusCode::CONFLICT, "builtin_project"),
            None => ApiError::not_found(),
        });
    };
    let lost = crate::oidc::revoke_lost(&mut tx, &apps).await?;
    tx.commit().await?;
    crate::oidc::logout::notify(&state, lost);
    state.publish(LiveEvent::ProjectRemoved { project_id: id });
    let entry = Entry::new(ActivityKind::ProjectRemoved)
        .server(server_id)
        .project_named(id, &name)
        .user(user.id);
    activity::record(&state, entry).await;
    refresh_watch(&state, server_id).await;
    // Its domains went with it, and their routes; its AI workspaces too,
    // whose containers and folders the agent removes.
    crate::proxy::sync(&state, server_id, false).await;
    crate::workspaces::sync_in_background(&state, server_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn commits(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<CommitInfo>>, ApiError> {
    let project = git_project(&state.db, id).await?;
    let link = connected(&state, project.server_id)?;
    match ask(
        &link,
        AgentRequest::Log {
            path: project.path,
            limit: LOG_LIMIT,
        },
        REQUEST_TIMEOUT,
    )
    .await?
    {
        AgentReply::Log { commits } => Ok(Json(commits)),
        other => Err(unexpected(other)),
    }
}

/// The branches and tags of the project's remote, to pick from.
async fn remote_refs(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<RemoteRefs>, ApiError> {
    let project = git_project(&state.db, id).await?;
    let link = connected(&state, project.server_id)?;
    match ask(
        &link,
        AgentRequest::Refs { path: project.path },
        NETWORK_TIMEOUT,
    )
    .await?
    {
        AgentReply::Refs { refs } => Ok(Json(refs)),
        other => Err(unexpected(other)),
    }
}

/// Follows the checked-out branch, or the releases matching a pattern.
async fn set_track(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(track): Json<ProjectTrack>,
) -> Result<Json<ProjectSummary>, ApiError> {
    let track = valid_track(track)?;
    let project = save_track(&state.db, id, &track)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.publish(LiveEvent::ProjectUpdated {
        project: project.clone(),
    });
    let changed = Entry::new(ActivityKind::ProjectTrackChanged)
        .server(project.server_id)
        .project(project.id)
        .user(user.id)
        .detail("track", track_label(&project.track));
    activity::record(&state, changed).await;
    // The agent rescans at once with the new rule (latest release).
    refresh_watch(&state, project.server_id).await;
    Ok(Json(project))
}

/// Sets what deploying the project runs.
async fn set_commands(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<DeployCommands>,
) -> Result<Json<ProjectSummary>, ApiError> {
    let commands = valid_commands(body.commands)?;
    let project = save_commands(&state.db, id, &commands)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.publish(LiveEvent::ProjectUpdated {
        project: project.clone(),
    });
    Ok(Json(project))
}

/// Fetches from the remote now, rather than at the next periodic fetch.
async fn fetch(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProjectSummary>, ApiError> {
    let project = git_project(&state.db, id).await?;
    let request = AgentRequest::Fetch {
        path: project.path.clone(),
        project: id,
        track: project.track.clone(),
    };
    on_repo(&state, project, request).await
}

/// Switches the project to a branch or a release.
async fn checkout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(target): Json<CheckoutTarget>,
) -> Result<Json<ProjectSummary>, ApiError> {
    let project = git_project(&state.db, id).await?;
    if backups::restoring(&state.db, id).await? {
        return Err(ApiError::code(StatusCode::CONFLICT, "restore_running"));
    }
    let (CheckoutTarget::Branch { name: to } | CheckoutTarget::Tag { name: to }) = &target;
    let to = to.clone();
    let from = version_label(project.repo.as_ref());
    let request = AgentRequest::Checkout {
        path: project.path.clone(),
        project: id,
        target,
        track: project.track.clone(),
    };
    let server_id = project.server_id;
    let updated = on_repo(&state, project, request).await?;
    if from.as_deref() != Some(to.as_str()) {
        let entry = Entry::new(ActivityKind::ProjectVersionChanged)
            .server(server_id)
            .project(id)
            .user(user.id)
            .detail_opt("from", from)
            .detail("to", to);
        activity::record(&state, entry).await;
    }
    Ok(updated)
}

/// A project that is a git repository: a plain folder has no commits, remote
/// or versions.
async fn git_project(db: &PgPool, id: Uuid) -> Result<ProjectSummary, ApiError> {
    let project = get_project(db, id).await?.ok_or_else(ApiError::not_found)?;
    if project.kind == ProjectKind::Folder {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "not_a_repository"));
    }
    Ok(project)
}

/// The entry for a project added to hinoko.
fn project_added(project: &ProjectSummary, user: Uuid) -> Entry {
    Entry::new(ActivityKind::ProjectAdded)
        .server(project.server_id)
        .project(project.id)
        .user(user)
        .detail("path", &project.path)
}

/// The release checked out, else the branch.
fn version_label(repo: Option<&RepoInfo>) -> Option<String> {
    let repo = repo?;
    repo.tag.clone().or_else(|| repo.branch.clone())
}

/// `branch`, or the pattern of the releases followed.
fn track_label(track: &ProjectTrack) -> String {
    match track {
        ProjectTrack::Branch => "branch".to_owned(),
        ProjectTrack::Release { pattern, .. } => pattern.clone(),
    }
}

/// Sends a request answered with the repository, stores and publishes it.
async fn on_repo(
    state: &AppState,
    project: ProjectSummary,
    request: AgentRequest,
) -> Result<Json<ProjectSummary>, ApiError> {
    let link = connected(state, project.server_id)?;
    let repo = match ask(&link, request, NETWORK_TIMEOUT).await? {
        AgentReply::Repo { repo } => repo,
        other => return Err(unexpected(other)),
    };
    let report = ProjectReport {
        id: project.id,
        repo,
        folder: None,
    };
    let folders = state.proxies.capabilities(project.server_id).folders;
    if let Some(updated) = apply_report(&state.db, project.server_id, report, folders).await? {
        state.publish(LiveEvent::ProjectUpdated {
            project: updated.clone(),
        });
        return Ok(Json(updated));
    }
    Ok(Json(project))
}

#[derive(Deserialize)]
struct FilesQuery {
    path: Option<String>,
}

/// The folders inside `path` on the server, for the file browser.
async fn files(
    State(state): State<AppState>,
    Path(server_id): Path<Uuid>,
    Query(q): Query<FilesQuery>,
) -> Result<Json<DirListing>, ApiError> {
    let path = paths::normalize(q.path.as_deref().unwrap_or("/"))
        .ok_or_else(|| ApiError::code(StatusCode::BAD_REQUEST, "invalid_path"))?;
    let link = connected(&state, server_id)?;
    match ask(&link, AgentRequest::ListDir { path }, REQUEST_TIMEOUT).await? {
        AgentReply::Dir { listing } => Ok(Json(listing)),
        other => Err(unexpected(other)),
    }
}

// ---------------------------------------------------------------- agents

pub fn connected(state: &AppState, server_id: Uuid) -> Result<std::sync::Arc<AgentLink>, ApiError> {
    state
        .agent(server_id)
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "server_offline"))
}

/// Sends a request; an agent error becomes the matching API error.
async fn ask(
    link: &AgentLink,
    request: AgentRequest,
    timeout: Duration,
) -> Result<AgentReply, ApiError> {
    answer(link.request(request, timeout).await)
}

/// An agent's answer, its error becoming the matching API error.
pub fn answer(result: Result<AgentReply, RequestError>) -> Result<AgentReply, ApiError> {
    match result {
        Ok(AgentReply::Error { code, message }) => Err(agent_error(code, message)),
        Ok(reply) => Ok(reply),
        Err(RequestError::Disconnected) => {
            Err(ApiError::code(StatusCode::CONFLICT, "server_offline"))
        }
        Err(RequestError::TimedOut) => Err(ApiError::code(StatusCode::GATEWAY_TIMEOUT, "timeout")),
    }
}

fn agent_error(code: AgentError, message: String) -> ApiError {
    let (status, code) = match code {
        AgentError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        AgentError::NoScanner => (StatusCode::CONFLICT, "scanner_missing"),
        AgentError::DatabasesOff => (StatusCode::CONFLICT, "databases_off"),
        AgentError::NotADirectory => (StatusCode::BAD_REQUEST, "not_a_directory"),
        AgentError::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
        AgentError::AlreadyExists => (StatusCode::CONFLICT, "path_exists"),
        AgentError::InvalidPath => (StatusCode::BAD_REQUEST, "invalid_path"),
        AgentError::InvalidUrl => (StatusCode::BAD_REQUEST, "invalid_url"),
        AgentError::NotARepository => (StatusCode::BAD_REQUEST, "not_a_repository"),
        AgentError::UnsafeRepository => (StatusCode::CONFLICT, "unsafe_repository"),
        AgentError::Dirty => (StatusCode::CONFLICT, "dirty"),
        AgentError::UnknownRef => (StatusCode::NOT_FOUND, "unknown_ref"),
        AgentError::Git => {
            return ApiError::code(StatusCode::BAD_GATEWAY, "git_failed").with_detail(message);
        }
        AgentError::NoDocker => (StatusCode::CONFLICT, "no_docker"),
        AgentError::Docker => {
            return ApiError::code(StatusCode::BAD_GATEWAY, "docker_failed").with_detail(message);
        }
        AgentError::Busy => (StatusCode::TOO_MANY_REQUESTS, "too_many_logs"),
        AgentError::ContainerRunning => (StatusCode::CONFLICT, "container_running"),
        AgentError::DeployRunning => (StatusCode::CONFLICT, "deploy_running"),
        AgentError::NoWorkspace => (StatusCode::NOT_FOUND, "workspace_missing"),
        AgentError::WorkspaceStopped => (StatusCode::CONFLICT, "workspace_stopped"),
        AgentError::NothingToCommit => (StatusCode::CONFLICT, "nothing_to_commit"),
        AgentError::PushRejected => {
            return ApiError::code(StatusCode::CONFLICT, "push_rejected").with_detail(message);
        }
        AgentError::Other => {
            tracing::warn!(%message, "agent request failed");
            (StatusCode::BAD_GATEWAY, "agent_failed")
        }
    };
    ApiError::code(status, code)
}

pub fn unexpected(reply: AgentReply) -> ApiError {
    ApiError::internal(format!("unexpected agent reply: {reply:?}"))
}

fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.contains('\0') {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_name"));
    }
    Ok(name.to_owned())
}

/// Trimmed commands, none empty; single lines of a sensible length.
fn valid_commands(commands: Vec<String>) -> Result<Vec<String>, ApiError> {
    let invalid = || ApiError::code(StatusCode::BAD_REQUEST, "invalid_commands");
    if commands.len() > MAX_COMMANDS {
        return Err(invalid());
    }
    commands
        .into_iter()
        .map(|c| c.trim().to_owned())
        .filter(|c| !c.is_empty())
        .map(|c| {
            let ok = c.chars().count() <= MAX_COMMAND
                && !c.chars().any(|ch| ch.is_control() && ch != '\t');
            if ok { Ok(c) } else { Err(invalid()) }
        })
        .collect()
}

fn valid_track(track: ProjectTrack) -> Result<ProjectTrack, ApiError> {
    match track {
        ProjectTrack::Branch => Ok(ProjectTrack::Branch),
        ProjectTrack::Release {
            pattern,
            stable_only,
        } => {
            let pattern = pattern.trim().to_owned();
            if pattern.is_empty()
                || pattern.chars().count() > MAX_PATTERN
                || pattern.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_pattern"));
            }
            Ok(ProjectTrack::Release {
                pattern,
                stable_only,
            })
        }
    }
}

/// How the built-in hinoko project starts: stable releases, like the install docs.
fn builtin_track() -> ProjectTrack {
    ProjectTrack::Release {
        pattern: "v*".into(),
        stable_only: true,
    }
}

/// Registers hinoko's own checkout, reported by the agent running from it.
pub async fn register_builtin(state: &AppState, server_id: Uuid, path: &str) {
    let Some(path) = paths::normalize(path) else {
        tracing::warn!(%path, "ignoring an invalid hinoko install path");
        return;
    };
    match ensure_builtin(&state.db, server_id, &path).await {
        Ok(Some(project)) => {
            tracing::info!(%path, "hinoko project registered");
            state.publish(LiveEvent::ProjectUpdated { project });
        }
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot register the hinoko project"),
    }
}

/// Tells the server's agent which projects to scan.
pub async fn refresh_watch(state: &AppState, server_id: Uuid) {
    let Some(link) = state.agent(server_id) else {
        return;
    };
    match watched(&state.db, server_id).await {
        Ok(projects) => link.send(HubMessage::Watch { projects }),
        Err(err) => tracing::warn!(%err, "cannot load watched projects"),
    }
}

/// Stores an agent's scan and publishes the projects whose state changed.
pub async fn apply_reports(state: &AppState, server_id: Uuid, reports: Vec<ProjectReport>) {
    let folders = state.proxies.capabilities(server_id).folders;
    for report in reports {
        match apply_report(&state.db, server_id, report, folders).await {
            Ok(Some(project)) => state.publish(LiveEvent::ProjectUpdated { project }),
            Ok(None) => {}
            Err(err) => tracing::warn!(%err, "cannot store project report"),
        }
    }
}

/// Dates the agent's last look at the projects it checked and found
/// unchanged, which it does not report.
pub async fn mark_checked(state: &AppState, server_id: Uuid, checked: &[Uuid]) {
    if checked.is_empty() {
        return;
    }
    if let Err(err) = touch_checked(&state.db, server_id, checked).await {
        tracing::warn!(%err, "cannot date the projects checked");
    }
}

// ---------------------------------------------------------------- database

#[derive(FromRow)]
struct ProjectRow {
    id: Uuid,
    server_id: Uuid,
    name: String,
    path: String,
    state: String,
    error: Option<String>,
    found: bool,
    repo: Option<String>,
    folder: Option<String>,
    checked_at: Option<Timestamp>,
    created_at: Timestamp,
    track: Option<String>,
    builtin: bool,
    commands: Vec<String>,
}

fn parse_track(track: Option<&str>) -> ProjectTrack {
    track
        .and_then(|t| serde_json::from_str(t).ok())
        .unwrap_or_default()
}

impl ProjectRow {
    fn into_summary(self) -> ProjectSummary {
        let folder: Option<FolderInfo> = self.folder.and_then(|f| serde_json::from_str(&f).ok());
        ProjectSummary {
            id: self.id,
            server_id: self.server_id,
            name: self.name,
            path: self.path,
            state: ProjectState::parse(&self.state).unwrap_or(ProjectState::Ready),
            error: self.error,
            found: self.found,
            repo: self.repo.and_then(|r| serde_json::from_str(&r).ok()),
            kind: if folder.is_some() {
                ProjectKind::Folder
            } else {
                ProjectKind::Git
            },
            folder,
            checked_at: self.checked_at,
            created_at: self.created_at,
            track: parse_track(self.track.as_deref()),
            builtin: self.builtin,
            commands: self.commands,
        }
    }
}

/// The columns read into a `ProjectRow`.
macro_rules! columns {
    () => {
        "id, server_id, name, path, state, error, found, repo::text AS repo, folder::text AS folder, checked_at, created_at, track::text AS track, builtin, deploy_commands AS commands"
    };
}

macro_rules! select {
    ($rest:literal) => {
        concat!("SELECT ", columns!(), " FROM projects ", $rest)
    };
}

fn repo_json(repo: Option<&RepoInfo>) -> Option<String> {
    repo.and_then(|r| serde_json::to_string(r).ok())
}

fn folder_json(folder: Option<&FolderInfo>) -> Option<String> {
    folder.and_then(|f| serde_json::to_string(f).ok())
}

pub(crate) async fn list_projects(db: &PgPool) -> sqlx::Result<Vec<ProjectSummary>> {
    let rows: Vec<ProjectRow> = sqlx::query_as(select!("ORDER BY lower(name), id"))
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(ProjectRow::into_summary).collect())
}

async fn rename_project(db: &PgPool, id: Uuid, name: &str) -> sqlx::Result<Option<ProjectSummary>> {
    let updated = sqlx::query("UPDATE projects SET name = $2 WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(db)
        .await?;
    if updated.rows_affected() == 0 {
        return Ok(None);
    }
    get_project(db, id).await
}

async fn save_track(
    db: &PgPool,
    id: Uuid,
    track: &ProjectTrack,
) -> sqlx::Result<Option<ProjectSummary>> {
    // The default is stored as NULL, like projects added before tracking existed.
    let json = match track {
        ProjectTrack::Branch => None,
        release => serde_json::to_string(release).ok(),
    };
    let row: Option<ProjectRow> = sqlx::query_as(concat!(
        "UPDATE projects SET track = $2::jsonb WHERE id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(json)
    .fetch_optional(db)
    .await?;
    Ok(row.map(ProjectRow::into_summary))
}

async fn save_commands(
    db: &PgPool,
    id: Uuid,
    commands: &[String],
) -> sqlx::Result<Option<ProjectSummary>> {
    let row: Option<ProjectRow> = sqlx::query_as(concat!(
        "UPDATE projects SET deploy_commands = $2 WHERE id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(commands)
    .fetch_optional(db)
    .await?;
    Ok(row.map(ProjectRow::into_summary))
}

pub async fn get_project(db: &PgPool, id: Uuid) -> sqlx::Result<Option<ProjectSummary>> {
    let row: Option<ProjectRow> = sqlx::query_as(select!("WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(ProjectRow::into_summary))
}

async fn insert_project(
    db: &PgPool,
    server_id: Uuid,
    name: &str,
    path: &str,
    state: ProjectState,
    repo: Option<&RepoInfo>,
) -> Result<ProjectSummary, ApiError> {
    insert_row(db, server_id, name, path, state, repo, None).await
}

/// A new project, with the repository or the plain folder found at its path.
async fn insert_row(
    db: &PgPool,
    server_id: Uuid,
    name: &str,
    path: &str,
    state: ProjectState,
    repo: Option<&RepoInfo>,
    folder: Option<&FolderInfo>,
) -> Result<ProjectSummary, ApiError> {
    let checked_at = (repo.is_some() || folder.is_some()).then(Timestamp::now);
    let row: Result<ProjectRow, sqlx::Error> = sqlx::query_as(concat!(
        r"
        INSERT INTO projects (id, server_id, name, path, state, repo, folder, checked_at)
        VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8)
        RETURNING ",
        columns!()
    ))
    .bind(Uuid::new_v4())
    .bind(server_id)
    .bind(name)
    .bind(path)
    .bind(state.as_str())
    .bind(repo_json(repo))
    .bind(folder_json(folder))
    .bind(checked_at)
    .fetch_one(db)
    .await;
    match row {
        Ok(row) => Ok(row.into_summary()),
        Err(sqlx::Error::Database(err)) if err.is_unique_violation() => {
            Err(ApiError::code(StatusCode::CONFLICT, "already_added"))
        }
        // The server row is gone (it cannot be while its agent is connected, but still).
        Err(sqlx::Error::Database(err)) if err.is_foreign_key_violation() => {
            Err(ApiError::not_found())
        }
        Err(err) => Err(err.into()),
    }
}

/// Saves how a clone ended; `None` when the project was removed meanwhile.
async fn finish_clone(
    db: &PgPool,
    id: Uuid,
    result: Result<RepoInfo, String>,
) -> sqlx::Result<Option<ProjectSummary>> {
    let (state, error, repo) = match &result {
        Ok(repo) => (ProjectState::Ready, None, Some(repo)),
        Err(message) => (ProjectState::Failed, Some(message.as_str()), None),
    };
    let row: Option<ProjectRow> = sqlx::query_as(concat!(
        r"
        UPDATE projects
        SET state = $2, error = $3, repo = $4::jsonb, found = $5, checked_at = now()
        WHERE id = $1
        RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(state.as_str())
    .bind(error)
    .bind(repo_json(repo))
    .bind(result.is_ok())
    .fetch_optional(db)
    .await?;
    Ok(row.map(ProjectRow::into_summary))
}

/// Makes the project at `path` on `server_id` the built-in one, adding it when
/// needed; returns it when something changed. A project already there (added
/// by hand) is kept as it is; an earlier built-in one elsewhere becomes a plain
/// project, which can then be removed.
async fn ensure_builtin(
    db: &PgPool,
    server_id: Uuid,
    path: &str,
) -> sqlx::Result<Option<ProjectSummary>> {
    let mut tx = db.begin().await?;
    let current: Option<(Uuid, String)> =
        sqlx::query_as("SELECT server_id, path FROM projects WHERE builtin FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await?;
    if current
        .as_ref()
        .is_some_and(|(s, p)| *s == server_id && p == path)
    {
        return Ok(None);
    }
    sqlx::query("UPDATE projects SET builtin = false WHERE builtin")
        .execute(&mut *tx)
        .await?;
    let adopted: Option<ProjectRow> = sqlx::query_as(concat!(
        r"
        UPDATE projects
        SET builtin = true,
            deploy_commands = CASE WHEN deploy_commands = '{}' THEN $3 ELSE deploy_commands END
        WHERE server_id = $1 AND path = $2
        RETURNING ",
        columns!()
    ))
    .bind(server_id)
    .bind(path)
    .bind(SELF_UPDATE)
    .fetch_optional(&mut *tx)
    .await?;
    let row = match adopted {
        Some(row) => row,
        None => {
            sqlx::query_as(concat!(
                r"
                INSERT INTO projects (id, server_id, name, path, state, track, builtin, deploy_commands)
                VALUES ($1, $2, 'hinoko', $3, 'ready', $4::jsonb, true, $5)
                RETURNING ",
                columns!()
            ))
            .bind(Uuid::new_v4())
            .bind(server_id)
            .bind(path)
            .bind(serde_json::to_string(&builtin_track()).ok())
            .bind(SELF_UPDATE)
            .fetch_one(&mut *tx)
            .await?
        }
    };
    tx.commit().await?;
    Ok(Some(row.into_summary()))
}

/// The projects a server's agent scans: all but those being cloned.
async fn watched(db: &PgPool, server_id: Uuid) -> sqlx::Result<Vec<WatchedProject>> {
    let rows: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT id, path, track::text FROM projects WHERE server_id = $1 AND state <> 'cloning'",
    )
    .bind(server_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, path, track)| WatchedProject {
            id,
            path,
            track: parse_track(track.as_deref()),
        })
        .collect())
}

/// Stores one scan result; returns the project when something visible changed.
/// The report says what the project is now: a repository, a plain folder (only
/// from an agent that reports `folders`), or missing.
async fn apply_report(
    db: &PgPool,
    server_id: Uuid,
    report: ProjectReport,
    folders: bool,
) -> sqlx::Result<Option<ProjectSummary>> {
    // Only the reporting server's projects; never one being cloned.
    let current: Option<ProjectRow> = sqlx::query_as(select!(
        "WHERE id = $1 AND server_id = $2 AND state <> 'cloning'"
    ))
    .bind(report.id)
    .bind(server_id)
    .fetch_optional(db)
    .await?;
    let Some(current) = current.map(ProjectRow::into_summary) else {
        return Ok(None);
    };
    // An agent that does not report plain folders cannot tell one from a
    // missing folder: a plain folder stays as last known.
    let unseen = !folders && current.kind == ProjectKind::Folder && report.repo.is_none();
    // A failed clone that is there after all (the agent finished it after a
    // disconnection) becomes a project like any other; a plain folder left
    // there does not.
    let failed = current.state == ProjectState::Failed;
    let folder = report.folder.filter(|_| !failed);
    let found = report.repo.is_some() || folder.is_some();
    let recovered = failed && report.repo.is_some();
    // Each report decides the kind; while missing, the last known repository
    // or folder stays on display.
    let (repo, folder) = if found {
        (report.repo, folder)
    } else {
        (current.repo.clone(), current.folder.clone())
    };
    let changed = recovered
        || current.found != found
        || (found && (current.repo != repo || current.folder != folder));
    if unseen || !changed {
        sqlx::query("UPDATE projects SET checked_at = now() WHERE id = $1")
            .bind(report.id)
            .execute(db)
            .await?;
        return Ok(None);
    }
    let (state, error) = if recovered {
        (ProjectState::Ready, None)
    } else {
        (current.state, current.error.as_deref())
    };
    let row: ProjectRow = sqlx::query_as(concat!(
        r"
        UPDATE projects
        SET found = $2, repo = $3::jsonb, folder = $6::jsonb, state = $4, error = $5, checked_at = now()
        WHERE id = $1
        RETURNING ",
        columns!()
    ))
    .bind(report.id)
    .bind(found)
    .bind(repo_json(repo.as_ref()))
    .bind(state.as_str())
    .bind(error)
    .bind(folder_json(folder.as_ref()))
    .fetch_one(db)
    .await?;
    Ok(Some(row.into_summary()))
}

/// Sets `checked_at` of the reporting server's `projects`, but those being
/// cloned, in one query.
async fn touch_checked(db: &PgPool, server_id: Uuid, projects: &[Uuid]) -> sqlx::Result<u64> {
    let res = sqlx::query(
        "UPDATE projects SET checked_at = now() WHERE server_id = $1 AND id = ANY($2) AND state <> 'cloning'",
    )
    .bind(server_id)
    .bind(projects)
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

/// At start, clones cut short by a hub restart are marked as failed.
pub async fn fail_interrupted_clones(db: &PgPool) -> sqlx::Result<u64> {
    let res = sqlx::query(
        "UPDATE projects SET state = 'failed', error = 'interrupted by a hub restart' WHERE state = 'cloning'",
    )
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use axum::response::IntoResponse;
    use hinoko_protocol::AgentHello;

    use super::*;

    pub(crate) fn user() -> CurrentUser {
        CurrentUser {
            id: Uuid::new_v4(),
            username: "ada".into(),
            role: hinoko_protocol::AccountRole::Admin,
            preferences: Default::default(),
            session_id: Uuid::new_v4(),
        }
    }

    pub(crate) async fn server(db: &PgPool) -> Uuid {
        let hello = AgentHello {
            name: "web".into(),
            hostname: "web".into(),
            os: "Linux".into(),
            ip: None,
            cpu_cores: 2,
            memory_total: 1,
            disk_total: 1,
            agent_version: "0.1.0".into(),
            install_dir: None,
            compose_project: None,
            local_key: None,
            gate: false,
            tunnel: false,
            containers: false,
            folders: false,
            access_log: false,
            headers: false,
            container_tools: false,
            gate_tokens: false,
            limits: false,
            security: false,
            redirects: false,
            backup_files: false,
            vulnerabilities: false,
            one_off_scans: false,
            traffic: false,
            network_on_demand: false,
            bans: false,
            terminal: true,
            workspaces: false,
            databases: None,
        };
        crate::db::upsert_server(db, "web", &hello).await.unwrap()
    }

    fn repo(summary: &str, dirty: bool) -> RepoInfo {
        RepoInfo {
            branch: Some("main".into()),
            head: Some(CommitInfo {
                sha: "abc".into(),
                summary: summary.into(),
                author: "Ada".into(),
                at: Timestamp::from_unix_seconds(1_800_000_000).unwrap(),
            }),
            remote_url: None,
            dirty,
            stack: Some("Rust".into()),
            behind: None,
            tag: None,
            latest: None,
            fetched_at: None,
            fetch_error: None,
        }
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn reports_update_projects_only_when_they_change(db: PgPool) {
        let server_id = server(&db).await;
        let r = repo("feat: a", false);
        let project = insert_project(
            &db,
            server_id,
            "app",
            "/srv/app",
            ProjectState::Ready,
            Some(&r),
        )
        .await
        .unwrap();
        assert_eq!(project.repo.as_ref(), Some(&r));
        let again = insert_project(
            &db,
            server_id,
            "app 2",
            "/srv/app",
            ProjectState::Ready,
            None,
        )
        .await;
        assert!(again.is_err(), "same path twice");

        let report = |repo| ProjectReport {
            id: project.id,
            repo,
            folder: None,
        };
        assert!(
            apply_report(&db, server_id, report(Some(r.clone())), true)
                .await
                .unwrap()
                .is_none()
        );
        let changed = apply_report(&db, server_id, report(Some(repo("feat: a", true))), true)
            .await
            .unwrap()
            .expect("dirty is a change");
        assert!(changed.repo.unwrap().dirty);

        // Missing: the last known repository stays.
        let missing = apply_report(&db, server_id, report(None), true)
            .await
            .unwrap()
            .unwrap();
        assert!(!missing.found);
        assert!(missing.repo.is_some());

        // Another server cannot report on it.
        let other = Uuid::new_v4();
        assert!(
            apply_report(&db, other, report(Some(r)), true)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn dates_projects_reported_or_checked_unchanged(db: PgPool) {
        let server_id = server(&db).await;
        let r = repo("feat: a", false);
        let mut ids = Vec::new();
        for (name, state) in [
            ("a", ProjectState::Ready),
            ("b", ProjectState::Ready),
            ("c", ProjectState::Cloning),
        ] {
            let path = format!("/srv/{name}");
            let project = insert_project(&db, server_id, name, &path, state, Some(&r))
                .await
                .unwrap();
            ids.push(project.id);
        }
        let long_ago = Timestamp::from_unix_seconds(1_700_000_000).unwrap();
        sqlx::query("UPDATE projects SET checked_at = $1")
            .bind(long_ago)
            .execute(&db)
            .await
            .unwrap();
        let checked = |id| {
            let db = db.clone();
            async move { get_project(&db, id).await.unwrap().unwrap().checked_at }
        };

        // A report on one project leaves the others as they were.
        let report = ProjectReport {
            id: ids[0],
            repo: Some(repo("feat: a", true)),
            folder: None,
        };
        assert!(
            apply_report(&db, server_id, report, true)
                .await
                .unwrap()
                .is_some()
        );
        assert!(checked(ids[0]).await > Some(long_ago));
        assert_eq!(checked(ids[1]).await, Some(long_ago));

        // Checked unchanged: dated in one query, never one being cloned, and
        // only by its own server.
        assert_eq!(touch_checked(&db, Uuid::new_v4(), &ids).await.unwrap(), 0);
        assert_eq!(checked(ids[1]).await, Some(long_ago));
        assert_eq!(touch_checked(&db, server_id, &ids[1..]).await.unwrap(), 1);
        assert!(checked(ids[1]).await > Some(long_ago));
        assert_eq!(checked(ids[2]).await, Some(long_ago));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn stores_how_a_project_follows_its_remote(db: PgPool) {
        let server_id = server(&db).await;
        let project = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
            .await
            .unwrap();
        assert_eq!(project.track, ProjectTrack::Branch);
        let release = ProjectTrack::Release {
            pattern: "v*".into(),
            stable_only: true,
        };
        let saved = save_track(&db, project.id, &release)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.track, release);
        assert_eq!(watched(&db, server_id).await.unwrap()[0].track, release);
        let back = save_track(&db, project.id, &ProjectTrack::Branch)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(back.track, ProjectTrack::Branch);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn registers_the_builtin_project_once(db: PgPool) {
        let server_id = server(&db).await;
        let added = ensure_builtin(&db, server_id, "/opt/hinoko")
            .await
            .unwrap()
            .unwrap();
        assert!(added.builtin);
        assert_eq!(added.commands, SELF_UPDATE);
        assert_eq!(
            (added.name.as_str(), &added.track),
            ("hinoko", &builtin_track())
        );
        // Every reconnection reports it again: nothing changes.
        assert!(
            ensure_builtin(&db, server_id, "/opt/hinoko")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(list_projects(&db).await.unwrap().len(), 1);

        // Moved: the new folder is the built-in project, the old one a plain project.
        let mine = insert_project(
            &db,
            server_id,
            "mine",
            "/srv/hinoko",
            ProjectState::Ready,
            None,
        )
        .await
        .unwrap();
        let adopted = ensure_builtin(&db, server_id, "/srv/hinoko")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (adopted.id, adopted.name.as_str(), adopted.builtin),
            (mine.id, "mine", true)
        );
        let old = get_project(&db, added.id).await.unwrap().unwrap();
        assert!(!old.builtin);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn migration_0026_replaces_only_the_untouched_defaults(db: PgPool) {
        let server_id = server(&db).await;
        let old_default = [
            "docker rm -f hinoko-self-update >/dev/null 2>&1 || true",
            r#"docker run -d --name hinoko-self-update -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" docker:cli compose up -d --build --remove-orphans"#,
        ];
        let builtin = ensure_builtin(&db, server_id, "/opt/hinoko")
            .await
            .unwrap()
            .unwrap();
        let plain = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
            .await
            .unwrap();
        let set = |id: Uuid, commands: Vec<String>| {
            let db = db.clone();
            async move {
                sqlx::query("UPDATE projects SET deploy_commands = $2 WHERE id = $1")
                    .bind(id)
                    .bind(commands)
                    .execute(&db)
                    .await
                    .unwrap();
            }
        };
        let commands = |id: Uuid| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, Vec<String>>(
                    "SELECT deploy_commands FROM projects WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        let migrate = || async {
            sqlx::raw_sql(include_str!(
                "../migrations/0026_self_update_pulls_images.sql"
            ))
            .execute(&db)
            .await
            .unwrap();
        };

        // The stored 0010 default moves to the new commands...
        set(builtin.id, old_default.map(String::from).to_vec()).await;
        // ...an old default on a plain project, and an edited one, stay.
        set(plain.id, old_default.map(String::from).to_vec()).await;
        migrate().await;
        assert_eq!(commands(builtin.id).await, SELF_UPDATE);
        assert_eq!(commands(plain.id).await, old_default);

        let edited = vec!["make deploy".to_owned()];
        set(builtin.id, edited.clone()).await;
        migrate().await;
        assert_eq!(commands(builtin.id).await, edited);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_builtin_project(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db.clone(), false);
        let hinoko = ensure_builtin(&db, server_id, "/opt/hinoko")
            .await
            .unwrap()
            .unwrap();
        let refused = remove(State(state.clone()), Extension(user()), Path(hinoko.id))
            .await
            .unwrap_err();
        assert_eq!(refused.into_response().status(), StatusCode::CONFLICT);
        assert!(get_project(&db, hinoko.id).await.unwrap().is_some());
        let other = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
            .await
            .unwrap();
        assert_eq!(
            remove(State(state), Extension(user()), Path(other.id))
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn a_repository_others_can_change_has_its_own_error() {
        let refused = |code| {
            answer(Ok(AgentReply::Error {
                code,
                message: "another user can change the repository".into(),
            }))
            .unwrap_err()
        };
        let status = refused(AgentError::UnsafeRepository)
            .into_response()
            .status();
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            code(refused(AgentError::UnsafeRepository)).await,
            "unsafe_repository"
        );
        assert_eq!(
            code(refused(AgentError::NotARepository)).await,
            "not_a_repository"
        );
    }

    #[test]
    fn validates_commands() {
        let ok = valid_commands(vec![
            "  npm ci ".into(),
            String::new(),
            "npm run build".into(),
        ]);
        assert_eq!(ok.unwrap(), ["npm ci", "npm run build"]);
        assert!(valid_commands(vec!["a\nb".into()]).is_err());
        assert!(valid_commands(vec!["x".repeat(MAX_COMMAND + 1)]).is_err());
        assert!(valid_commands(vec!["ls".into(); MAX_COMMANDS + 1]).is_err());
    }

    #[test]
    fn validates_tag_patterns() {
        let release = |p: &str| ProjectTrack::Release {
            pattern: p.into(),
            stable_only: false,
        };
        assert_eq!(valid_track(release(" v* ")).unwrap(), release("v*"));
        assert!(valid_track(release("")).is_err());
        assert!(valid_track(release("v 1")).is_err());
        assert!(valid_track(release(&"x".repeat(MAX_PATTERN + 1))).is_err());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn renames_only_the_display_name(db: PgPool) {
        let server_id = server(&db).await;
        let project = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
            .await
            .unwrap();
        let renamed = rename_project(&db, project.id, "Front office")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(renamed.name, "Front office");
        assert_eq!(renamed.path, "/srv/app");
        assert!(
            rename_project(&db, Uuid::new_v4(), "x")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn clones_end_ready_or_failed(db: PgPool) {
        let server_id = server(&db).await;
        let a = insert_project(&db, server_id, "a", "/srv/a", ProjectState::Cloning, None)
            .await
            .unwrap();
        // Reports never touch a project being cloned, and it is not watched.
        let report = ProjectReport {
            id: a.id,
            repo: None,
            folder: None,
        };
        assert!(
            apply_report(&db, server_id, report, true)
                .await
                .unwrap()
                .is_none()
        );
        assert!(watched(&db, server_id).await.unwrap().is_empty());

        let ready = finish_clone(&db, a.id, Ok(repo("init", false)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.state, ProjectState::Ready);
        assert!(ready.found);

        let b = insert_project(&db, server_id, "b", "/srv/b", ProjectState::Cloning, None)
            .await
            .unwrap();
        let failed = finish_clone(&db, b.id, Err("fatal: nope".into()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(failed.state, ProjectState::Failed);
        assert_eq!(failed.error.as_deref(), Some("fatal: nope"));

        // The repository shows up after all: the project recovers.
        let report = ProjectReport {
            id: b.id,
            repo: Some(repo("init", false)),
            folder: None,
        };
        let recovered = apply_report(&db, server_id, report, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.state, ProjectState::Ready);
        assert_eq!(recovered.error, None);

        let c = insert_project(&db, server_id, "c", "/srv/c", ProjectState::Cloning, None)
            .await
            .unwrap();
        assert_eq!(fail_interrupted_clones(&db).await.unwrap(), 1);
        assert_eq!(
            get_project(&db, c.id).await.unwrap().unwrap().state,
            ProjectState::Failed
        );
    }

    /// A parent folder another user can change is refused before the project
    /// exists, and nothing is cloned there.
    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn clones_only_into_a_folder_no_other_user_can_change(db: PgPool) {
        let server_id = server(&db).await;
        let (state, seen) = with_agent(&db, server_id, true, |request| match request {
            AgentRequest::ListDir { path } => Some(AgentReply::Dir {
                listing: DirListing {
                    path: path.clone(),
                    parent: Some("/".into()),
                    repo: false,
                    entries: Vec::new(),
                    truncated: false,
                    shared: path == "/srv/shared",
                },
            }),
            AgentRequest::Clone { .. } => Some(AgentReply::Repo {
                repo: Some(repo("init", false)),
            }),
            _ => None,
        })
        .await;
        let clone_into = |parent: &str| {
            Json(CloneProject {
                server_id,
                url: "https://example.com/app.git".into(),
                parent: parent.into(),
                name: "app".into(),
            })
        };
        let projects = || {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM projects WHERE server_id = $1")
                .bind(server_id)
                .fetch_one(&db)
        };

        let refused = clone(
            State(state.clone()),
            Extension(user()),
            clone_into("/srv/shared"),
        )
        .await
        .unwrap_err();
        assert_eq!(code(refused).await, "shared_folder");
        assert_eq!(projects().await.unwrap(), 0);
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|r| matches!(r, AgentRequest::ListDir { .. })),
            "{seen:?}"
        );

        let (status, Json(project)) =
            clone(State(state.clone()), Extension(user()), clone_into("/srv"))
                .await
                .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            (project.state, project.path.as_str()),
            (ProjectState::Cloning, "/srv/app")
        );
        assert_eq!(projects().await.unwrap(), 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn switches_no_version_during_a_restore(db: PgPool) {
        let server_id = server(&db).await;
        let main = repo("init", false);
        let app = insert_project(
            &db,
            server_id,
            "app",
            "/srv/app",
            ProjectState::Ready,
            Some(&main),
        )
        .await
        .unwrap();
        let (state, seen) = with_agent(&db, server_id, true, |request| match request {
            AgentRequest::Checkout { .. } => Some(AgentReply::Repo {
                repo: Some(repo("next", false)),
            }),
            _ => None,
        })
        .await;
        let switch = || {
            let target = CheckoutTarget::Branch {
                name: "next".into(),
            };
            checkout(
                State(state.clone()),
                Extension(user()),
                Path(app.id),
                Json(target),
            )
        };

        sqlx::query(
            "INSERT INTO backups (id, project_id, status, trigger, restore_status) \
             VALUES ($1, $2, 'succeeded', 'manual', 'running')",
        )
        .bind(Uuid::new_v4())
        .bind(app.id)
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(code(switch().await.unwrap_err()).await, "restore_running");
        assert!(seen.lock().unwrap().is_empty(), "{seen:?}");

        sqlx::query("UPDATE backups SET restore_status = 'succeeded'")
            .execute(&db)
            .await
            .unwrap();
        let Json(switched) = switch().await.unwrap();
        assert_eq!(switched.repo.unwrap().head.unwrap().summary, "next");
    }

    fn folder(stack: &str) -> FolderInfo {
        FolderInfo {
            stack: Some(stack.into()),
        }
    }

    /// The code of a refused request (`{"error": code}`).
    pub(crate) async fn code(err: ApiError) -> String {
        let body = err.into_response().into_body();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        json["error"].as_str().unwrap().to_owned()
    }

    /// A state where `server_id` has a connected agent, reporting plain folders
    /// or not, that answers with `answer` (`None`: no answer); returns the
    /// requests it answered.
    async fn with_agent(
        db: &PgPool,
        server_id: Uuid,
        folders: bool,
        answer: impl Fn(&AgentRequest) -> Option<AgentReply> + Send + 'static,
    ) -> (AppState, Arc<Mutex<Vec<AgentRequest>>>) {
        let state = AppState::new(db.clone(), false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        state.attach_agent(server_id, link.clone());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answered = seen.clone();
        tokio::spawn(async move {
            while let Some(message) = rx.recv().await {
                if let HubMessage::Request { id, request } = message
                    && let Some(reply) = answer(&request)
                {
                    answered.lock().unwrap().push(request);
                    link.resolve(id, reply);
                }
            }
        });
        let can = crate::proxy::Capabilities {
            folders,
            ..Default::default()
        };
        crate::proxy::connected(&state, server_id, can).await;
        (state, seen)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn adds_plain_folders_and_never_fetches_them(db: PgPool) {
        let server_id = server(&db).await;
        let (state, seen) = with_agent(&db, server_id, true, |request| match request {
            AgentRequest::InspectFolder { path } if path == "/srv/repo" => {
                Some(AgentReply::Folder {
                    repo: Some(repo("init", false)),
                    folder: None,
                })
            }
            AgentRequest::InspectFolder { .. } => Some(AgentReply::Folder {
                repo: None,
                folder: Some(folder("Docker")),
            }),
            AgentRequest::Proxy { .. } => None,
            _ => Some(AgentReply::Error {
                code: AgentError::Other,
                message: "not for a plain folder".into(),
            }),
        })
        .await;
        let new = |path: &str| {
            Json(NewProject {
                server_id,
                path: path.into(),
                name: "site".into(),
            })
        };

        let (status, Json(site)) = add(State(state.clone()), Extension(user()), new("/srv/site"))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            (site.kind, &site.folder, &site.repo, site.found),
            (ProjectKind::Folder, &Some(folder("Docker")), &None, true)
        );
        let (_, Json(git)) = add(State(state.clone()), Extension(user()), new("/srv/repo"))
            .await
            .unwrap();
        assert_eq!((git.kind, git.folder), (ProjectKind::Git, None));
        // The whole server is not a project folder.
        let root = add(State(state.clone()), Extension(user()), new("/"))
            .await
            .unwrap_err();
        assert_eq!(code(root).await, "root_folder");

        // Nothing of git for a plain folder, and nothing asked of its agent.
        let id = || Path(site.id);
        let main = Json(CheckoutTarget::Branch {
            name: "main".into(),
        });
        let refused = [
            commits(State(state.clone()), id()).await.err(),
            remote_refs(State(state.clone()), id()).await.err(),
            fetch(State(state.clone()), id()).await.err(),
            checkout(State(state.clone()), Extension(user()), id(), main)
                .await
                .err(),
        ];
        for err in refused {
            assert_eq!(code(err.unwrap()).await, "not_a_repository");
        }
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|r| matches!(r, AgentRequest::InspectFolder { .. })),
            "{seen:?}"
        );

        // An agent that does not report plain folders finds repositories only.
        let (older, _) = with_agent(&db, server_id, false, |request| match request {
            AgentRequest::InspectRepo { .. } => Some(AgentReply::Repo { repo: None }),
            _ => None,
        })
        .await;
        let unsupported = add(State(older), Extension(user()), new("/srv/other"))
            .await
            .unwrap_err();
        assert_eq!(code(unsupported).await, "folder_unsupported");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn switches_kind_and_keeps_its_settings(db: PgPool) {
        let server_id = server(&db).await;
        let php = Some(folder("PHP"));
        let site = insert_row(
            &db,
            server_id,
            "site",
            "/srv/site",
            ProjectState::Ready,
            None,
            php.as_ref(),
        )
        .await
        .unwrap();
        assert_eq!((site.kind, site.found), (ProjectKind::Folder, true));
        let commands = vec!["docker compose up -d".to_owned()];
        save_commands(&db, site.id, &commands).await.unwrap();
        sqlx::query("UPDATE projects SET gate_enabled = true WHERE id = $1")
            .bind(site.id)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO domains (id, project_id, hostname) VALUES ($1, $2, 'site.example.com')",
        )
        .bind(Uuid::new_v4())
        .bind(site.id)
        .execute(&db)
        .await
        .unwrap();
        let report = |repo, folder| ProjectReport {
            id: site.id,
            repo,
            folder,
        };
        let apply = |report, folders| apply_report(&db, server_id, report, folders);

        assert!(
            apply(report(None, php.clone()), true)
                .await
                .unwrap()
                .is_none()
        );
        // `git init`, then `.git` removed.
        let git = apply(report(Some(repo("init", false)), None), true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((git.kind, &git.folder), (ProjectKind::Git, &None));
        let plain = apply(report(None, php.clone()), true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((plain.kind, &plain.repo), (ProjectKind::Folder, &None));
        // Gone: missing, the folder it was still on display; then back.
        let missing = apply(report(None, None), true).await.unwrap().unwrap();
        assert_eq!(
            (missing.kind, missing.found, &missing.folder),
            (ProjectKind::Folder, false, &php)
        );
        assert!(
            apply(report(None, php.clone()), true)
                .await
                .unwrap()
                .unwrap()
                .found
        );

        // An older agent cannot see a plain folder: it stays as it was, until
        // a repository shows up there.
        assert!(apply(report(None, None), false).await.unwrap().is_none());
        assert!(get_project(&db, site.id).await.unwrap().unwrap().found);
        let git = apply(report(Some(repo("init", false)), None), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(git.kind, ProjectKind::Git);

        // Its settings are keyed by the project, whatever its kind.
        let kept: (Vec<String>, bool, i64) = sqlx::query_as(
            "SELECT deploy_commands, gate_enabled, (SELECT count(*) FROM domains WHERE project_id = $1) FROM projects WHERE id = $1",
        )
        .bind(site.id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(kept, (commands, true, 1));
        assert_eq!(watched(&db, server_id).await.unwrap().len(), 1);

        // A plain folder left where a clone failed does not make it a project.
        let failed = insert_project(&db, server_id, "b", "/srv/b", ProjectState::Cloning, None)
            .await
            .unwrap();
        finish_clone(&db, failed.id, Err("fatal: nope".into()))
            .await
            .unwrap();
        let leftover = ProjectReport {
            id: failed.id,
            repo: None,
            folder: php,
        };
        assert!(
            apply_report(&db, server_id, leftover, true)
                .await
                .unwrap()
                .is_none()
        );
    }
}
