//! AI workspaces (#317): a clone of a project's repository in a container of
//! its own on the project's server, where an AI agent works, driven from
//! hinoko's terminal. The agent makes them and runs their git; the hub keeps
//! what they are, sends the whole spec at each start, and caps how many run
//! on a server.
//!
//! Every route is for administrators. A workspace that uses its owner's
//! subscription tokens is started and opened by that account alone: a
//! subscription is never shared between accounts. API keys, tokens and push
//! credentials are sealed (`credentials`) and never sent back.
//!
//! A workspace with no terminal open for `HINOKO_WORKSPACE_IDLE_MINUTES`
//! stops. When an agent connects, it removes the containers of the
//! workspaces the hub doesn't know, and says which of the others run.
//!
//! A workspace's folder goes only on a removal naming it. Deleting a
//! workspace, its project or its server queues its removal in the same
//! transaction (`ai_workspace_deletions`, by trigger), with whether its
//! folder goes; the agent gets it at once or when it connects, and the row
//! goes once it says it is done.

pub mod credentials;
pub mod presets;

use std::{
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State, WebSocketUpgrade},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, AiWorkspace, AiWorkspaceState, GitAuthor,
    MAX_COMMIT_MESSAGE, NewAiWorkspace, ProjectKind, ProjectSummary, Timestamp,
    WORKSPACE_BRANCH_PREFIX, WorkspaceCommitInput, WorkspaceDiff, WorkspaceLimits,
    WorkspaceSession, WorkspaceSpec, WorkspaceStatus, is_branch_name, paths, workspace_container,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::{self, CurrentUser},
    projects::{self, unexpected},
    state::{AgentLink, AppState, RequestError},
    terminal,
};

/// The image of the built-in presets, tagged with the hub's version.
pub const HARNESS_IMAGE: &str = "ghcr.io/pmharquet/hinoko-harness";
/// Workspaces made or running at once on one server, by default.
pub const DEFAULT_MAX_ACTIVE: usize = 4;
/// How long a workspace runs without a terminal, by default.
pub const DEFAULT_IDLE_MINUTES: u64 = 120;
const MAX_ACTIVE: RangeInclusive<usize> = 1..=100;
/// A week.
const MAX_IDLE_MINUTES: u64 = 7 * 24 * 60;
/// What a workspace may ask of its server, as the agent bounds it.
const CPUS: RangeInclusive<u32> = 100..=64_000;
const MEMORY_MB: RangeInclusive<u32> = 256..=262_144;
const PIDS: RangeInclusive<u32> = 64..=65_536;
const DEFAULT_LIMITS: WorkspaceLimits = WorkspaceLimits {
    millicpus: 2_000,
    memory_mb: 4_096,
    pids: 1_024,
};
/// Longest workspace name, the branch's after `ai/`.
const MAX_NAME: usize = 64;
const MAX_AUTHOR: usize = 200;
/// A bit more than the agent's own limits: an image pull and a clone.
const CREATE_TIMEOUT: Duration = Duration::from_secs(61 * 60);
/// A start may pull the image again.
const START_TIMEOUT: Duration = Duration::from_secs(31 * 60);
const GIT_TIMEOUT: Duration = Duration::from_secs(90);
const PUSH_TIMEOUT: Duration = Duration::from_secs(6 * 60);
const QUICK_TIMEOUT: Duration = Duration::from_secs(60);
/// Deleting a clone's files may take a while.
const REMOVE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How often idle workspaces are looked for.
const IDLE_CHECK: Duration = Duration::from_secs(60);

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/projects/{id}/workspaces", get(list).post(create))
        .route("/workspaces/{id}", get(get_one).delete(remove))
        .route("/workspaces/{id}/start", post(start))
        .route("/workspaces/{id}/stop", post(stop))
        .route("/workspaces/{id}/status", get(status))
        .route("/workspaces/{id}/diff", get(diff))
        .route("/workspaces/{id}/commit", post(commit))
        .route("/workspaces/{id}/push", post(push))
        // Like the server's terminal: from the hub's own pages, while the hub
        // offers terminals.
        .route(
            "/workspaces/{id}/terminal",
            get(open_terminal)
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth::require_same_origin,
                ))
                .layer(middleware::from_fn_with_state(
                    state,
                    terminal::require_enabled,
                )),
        )
        .merge(presets::router())
        .merge(credentials::router())
}

// ---------------------------------------------------------------- live state

/// What the hub knows of workspaces besides the database: those being made,
/// the terminals open on each, and the limits it keeps them to.
pub struct Live {
    /// Workspaces made or running at once on one server.
    pub max_active: usize,
    /// How long one runs without a terminal; none: as long as it likes.
    pub idle: Option<Duration>,
    /// The image of the built-in presets.
    pub image: String,
    terminals: Mutex<HashMap<Uuid, usize>>,
    creating: Mutex<HashSet<Uuid>>,
    /// One lock per server: its syncs run one at a time.
    syncing: Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
    /// The syncs started in the background and not finished yet.
    background: std::sync::atomic::AtomicUsize,
    background_done: tokio::sync::Notify,
}

impl Default for Live {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_ACTIVE,
            Some(Duration::from_secs(DEFAULT_IDLE_MINUTES * 60)),
            None,
        )
    }
}

impl Live {
    pub fn new(max_active: usize, idle: Option<Duration>, image: Option<String>) -> Self {
        Self {
            max_active,
            idle,
            image: image
                .unwrap_or_else(|| format!("{HARNESS_IMAGE}:v{}", env!("CARGO_PKG_VERSION"))),
            terminals: Mutex::default(),
            creating: Mutex::default(),
            syncing: Mutex::default(),
            background: Default::default(),
            background_done: Default::default(),
        }
    }

    fn sync_lock(&self, server_id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        self.syncing
            .lock()
            .expect("workspace syncs lock poisoned")
            .entry(server_id)
            .or_default()
            .clone()
    }

    /// Waits until every sync started with `sync_in_background` is done.
    #[cfg(test)]
    pub async fn settled(&self) {
        loop {
            let done = self.background_done.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            if self.background.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                return;
            }
            done.await;
        }
    }

    /// From `HINOKO_WORKSPACE_MAX_ACTIVE`, `HINOKO_WORKSPACE_IDLE_MINUTES`
    /// and `HINOKO_WORKSPACE_IMAGE`.
    pub fn from_env() -> anyhow::Result<Self> {
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        Self::from_settings(
            &var("HINOKO_WORKSPACE_MAX_ACTIVE"),
            &var("HINOKO_WORKSPACE_IDLE_MINUTES"),
            &var("HINOKO_WORKSPACE_IMAGE"),
        )
    }

    /// The settings as written; empty keeps the default.
    pub fn from_settings(
        max_active: &str,
        idle_minutes: &str,
        image: &str,
    ) -> anyhow::Result<Self> {
        let max_active = match max_active.trim() {
            "" => DEFAULT_MAX_ACTIVE,
            value => value
                .parse()
                .ok()
                .filter(|n| MAX_ACTIVE.contains(n))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "HINOKO_WORKSPACE_MAX_ACTIVE must be a number from {} to {}, got {value:?}",
                        MAX_ACTIVE.start(),
                        MAX_ACTIVE.end()
                    )
                })?,
        };
        let minutes = match idle_minutes.trim() {
            "" => DEFAULT_IDLE_MINUTES,
            value => value
                .parse()
                .ok()
                .filter(|n| *n <= MAX_IDLE_MINUTES)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "HINOKO_WORKSPACE_IDLE_MINUTES must be a number of minutes up to \
                         {MAX_IDLE_MINUTES}, or 0 to never stop them, got {value:?}"
                    )
                })?,
        };
        let image = match image.trim() {
            "" => None,
            value if presets::is_image(value) => Some(value.to_owned()),
            value => anyhow::bail!("HINOKO_WORKSPACE_IMAGE is not an image: {value:?}"),
        };
        let idle = (minutes > 0).then(|| Duration::from_secs(minutes * 60));
        Ok(Self::new(max_active, idle, image))
    }

    fn has_terminal(&self, id: Uuid) -> bool {
        self.terminals
            .lock()
            .expect("workspace terminals lock poisoned")
            .contains_key(&id)
    }

    /// Counts a terminal open on `id` until the guard is dropped.
    fn terminal_opened(self: &Arc<Self>, id: Uuid) -> TerminalOpen {
        *self
            .terminals
            .lock()
            .expect("workspace terminals lock poisoned")
            .entry(id)
            .or_default() += 1;
        TerminalOpen {
            live: self.clone(),
            id,
        }
    }

    fn is_creating(&self, id: Uuid) -> bool {
        self.creating
            .lock()
            .expect("workspace creations lock poisoned")
            .contains(&id)
    }

    /// Marks `id` as being made until the guard is dropped.
    fn creating(self: &Arc<Self>, id: Uuid) -> Creating {
        self.creating
            .lock()
            .expect("workspace creations lock poisoned")
            .insert(id);
        Creating {
            live: self.clone(),
            id,
        }
    }
}

struct TerminalOpen {
    live: Arc<Live>,
    id: Uuid,
}

impl Drop for TerminalOpen {
    fn drop(&mut self) {
        let mut open = self
            .live
            .terminals
            .lock()
            .expect("workspace terminals lock poisoned");
        if let Some(count) = open.get_mut(&self.id) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.id);
            }
        }
    }
}

struct Creating {
    live: Arc<Live>,
    id: Uuid,
}

impl Drop for Creating {
    fn drop(&mut self) {
        self.live
            .creating
            .lock()
            .expect("workspace creations lock poisoned")
            .remove(&self.id);
    }
}

// ---------------------------------------------------------------- database

/// A workspace as stored, with its server and the names of its keys.
#[derive(Debug, Clone, FromRow)]
struct Row {
    id: Uuid,
    project_id: Uuid,
    server_id: Uuid,
    name: String,
    preset_id: Option<Uuid>,
    preset_name: String,
    image: Option<String>,
    command: String,
    token_vars: Vec<String>,
    state_dirs: Vec<String>,
    url: String,
    base: Option<String>,
    owner_id: Option<Uuid>,
    owner: Option<String>,
    use_tokens: bool,
    millicpus: i32,
    memory_mb: i32,
    pids: i32,
    docker_socket: bool,
    author_name: String,
    author_email: String,
    state: String,
    error: Option<String>,
    spec_hash: Option<Vec<u8>>,
    used_at: Timestamp,
    created_at: Timestamp,
    keys: Vec<String>,
}

macro_rules! select {
    ($rest:literal) => {
        concat!(
            "SELECT w.id, w.project_id, p.server_id, w.name, w.preset_id, w.preset_name, w.image, \
             w.command, w.token_vars, w.state_dirs, w.url, w.base, w.owner_id, u.username AS owner, \
             w.use_tokens, w.millicpus, w.memory_mb, w.pids, w.docker_socket, w.author_name, \
             w.author_email, w.state, w.error, w.spec_hash, w.used_at, w.created_at, \
             ARRAY(SELECT k.name FROM ai_workspace_keys k WHERE k.workspace_id = w.id \
             ORDER BY k.name) AS keys \
             FROM ai_workspaces w JOIN projects p ON p.id = w.project_id \
             LEFT JOIN users u ON u.id = w.owner_id ",
            $rest
        )
    };
}

impl Row {
    fn state(&self) -> AiWorkspaceState {
        AiWorkspaceState::parse(&self.state).unwrap_or(AiWorkspaceState::Failed)
    }

    fn branch(&self) -> String {
        format!("{WORKSPACE_BRANCH_PREFIX}{}", self.name)
    }

    fn limits(&self) -> WorkspaceLimits {
        let bounded = |value: i32, bounds: &RangeInclusive<u32>| {
            u32::try_from(value)
                .unwrap_or(*bounds.start())
                .clamp(*bounds.start(), *bounds.end())
        };
        WorkspaceLimits {
            millicpus: bounded(self.millicpus, &CPUS),
            memory_mb: bounded(self.memory_mb, &MEMORY_MB),
            pids: bounded(self.pids, &PIDS),
        }
    }

    fn api(&self) -> AiWorkspace {
        AiWorkspace {
            id: self.id,
            project_id: self.project_id,
            name: self.name.clone(),
            branch: self.branch(),
            base: self.base.clone(),
            preset_id: self.preset_id,
            preset_name: self.preset_name.clone(),
            owner_id: self.owner_id,
            owner: self.owner.clone(),
            use_tokens: self.use_tokens,
            state: self.state(),
            error: self.error.clone(),
            keys: self.keys.clone(),
            limits: self.limits(),
            docker_socket: self.docker_socket,
            author_name: self.author_name.clone(),
            author_email: self.author_email.clone(),
            created_at: self.created_at,
            used_at: self.used_at,
        }
    }
}

async fn find(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Row>> {
    sqlx::query_as(select!("WHERE w.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

async fn load(db: &PgPool, id: Uuid) -> Result<Row, ApiError> {
    find(db, id).await?.ok_or_else(ApiError::not_found)
}

async fn set_state(
    db: &PgPool,
    id: Uuid,
    state: AiWorkspaceState,
    spec_hash: Option<&[u8]>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE ai_workspaces SET state = $2, spec_hash = COALESCE($3, spec_hash), \
         used_at = CASE WHEN $2 = 'running' THEN now() ELSE used_at END WHERE id = $1",
    )
    .bind(id)
    .bind(state.as_str())
    .bind(spec_hash)
    .execute(db)
    .await?;
    Ok(())
}

/// Dates the workspace's last use: its idle delay starts over.
async fn touch(db: &PgPool, id: Uuid) {
    if let Err(err) = sqlx::query("UPDATE ai_workspaces SET used_at = now() WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
    {
        tracing::warn!(%err, "cannot date a workspace's use");
    }
}

/// Holds the server's workspace count until the transaction ends.
async fn lock_server(tx: &mut PgConnection, server_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ai_workspaces'), hashtext($1::text))")
        .bind(server_id)
        .execute(tx)
        .await?;
    Ok(())
}

/// Workspaces made or running on the server.
async fn active_on(tx: &mut PgConnection, server_id: Uuid) -> sqlx::Result<usize> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ai_workspaces w JOIN projects p ON p.id = w.project_id \
         WHERE p.server_id = $1 AND w.state IN ('creating', 'running')",
    )
    .bind(server_id)
    .fetch_one(tx)
    .await?;
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

fn too_many() -> ApiError {
    ApiError::code(StatusCode::CONFLICT, "too_many_workspaces")
}

// ---------------------------------------------------------------- checks

fn invalid(code: &'static str) -> ApiError {
    ApiError::code(StatusCode::BAD_REQUEST, code)
}

/// A workspace name: its branch is `ai/<name>`.
fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    let plain = !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.starts_with(['.', '-'])
        && is_branch_name(&format!("{WORKSPACE_BRANCH_PREFIX}{name}"));
    if plain {
        Ok(name.to_owned())
    } else {
        Err(invalid("invalid_name"))
    }
}

fn valid_limits(limits: WorkspaceLimits) -> Result<WorkspaceLimits, ApiError> {
    let within = CPUS.contains(&limits.millicpus)
        && MEMORY_MB.contains(&limits.memory_mb)
        && PIDS.contains(&limits.pids);
    if within {
        Ok(limits)
    } else {
        Err(invalid("invalid_limits"))
    }
}

/// The address the workspace clones: the project's remote, without
/// credentials.
fn clone_url(project: &ProjectSummary) -> Result<String, ApiError> {
    if project.kind == ProjectKind::Folder {
        return Err(invalid("not_a_repository"));
    }
    let url = project
        .repo
        .as_ref()
        .and_then(|repo| repo.remote_url.clone())
        .ok_or_else(|| invalid("no_remote"))?;
    if !paths::is_clone_url(&url) || paths::strip_credentials(&url) != url {
        return Err(invalid("invalid_url"));
    }
    Ok(url)
}

/// Who the commits are by: what the browser sent, else the account's name
/// and email.
async fn author(
    db: &PgPool,
    user: &CurrentUser,
    name: Option<String>,
    email: Option<String>,
) -> Result<GitAuthor, ApiError> {
    let given =
        |value: Option<String>| value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let name = given(name).unwrap_or_else(|| user.username.clone());
    let email = match given(email) {
        Some(email) => email,
        None => sqlx::query_scalar::<_, Option<String>>("SELECT email FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_optional(db)
            .await?
            .flatten()
            .ok_or_else(|| invalid("author_required"))?,
    };
    let plain = |value: &str| {
        value.chars().count() <= MAX_AUTHOR
            && !value
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>'))
    };
    let email_ok = plain(&email)
        && !email.chars().any(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty());
    if plain(&name) && email_ok {
        Ok(GitAuthor { name, email })
    } else {
        Err(invalid("invalid_author"))
    }
}

/// A workspace that uses its owner's subscription is the owner's alone to
/// start and open.
fn check_owner(row: &Row, user: &CurrentUser) -> Result<(), ApiError> {
    if row.use_tokens && row.owner_id.is_some_and(|owner| owner != user.id) {
        return Err(ApiError::code(StatusCode::FORBIDDEN, "workspace_not_yours"));
    }
    Ok(())
}

/// A workspace whose clone and container are there.
fn check_made(row: &Row) -> Result<(), ApiError> {
    match row.state() {
        AiWorkspaceState::Creating => {
            Err(ApiError::code(StatusCode::CONFLICT, "workspace_creating"))
        }
        AiWorkspaceState::Failed => Err(ApiError::code(StatusCode::CONFLICT, "workspace_failed")),
        AiWorkspaceState::Running | AiWorkspaceState::Stopped => Ok(()),
    }
}

/// The connection to the server's agent, when it runs workspaces.
fn agent_for(state: &AppState, server_id: Uuid) -> Result<Arc<AgentLink>, ApiError> {
    let link = projects::connected(state, server_id)?;
    if !state.proxies.capabilities(server_id).workspaces {
        return Err(ApiError::code(
            StatusCode::CONFLICT,
            "workspaces_unavailable",
        ));
    }
    Ok(link)
}

async fn ask(
    link: &AgentLink,
    request: AgentRequest,
    timeout: Duration,
) -> Result<AgentReply, ApiError> {
    projects::answer(link.request(request, timeout).await)
}

// ---------------------------------------------------------------- spec

/// What the agent makes the workspace's container from, secrets opened.
async fn spec(state: &AppState, row: &Row) -> Result<WorkspaceSpec, ApiError> {
    let mut env = credentials::workspace_keys(&state.db, row.id).await?;
    if row.use_tokens
        && let Some(owner) = row.owner_id
    {
        for token in credentials::account_tokens(&state.db, owner).await? {
            // A key of the workspace by the same name wins.
            if row.token_vars.contains(&token.name) && !env.iter().any(|v| v.name == token.name) {
                env.push(token);
            }
        }
    }
    Ok(WorkspaceSpec {
        image: row
            .image
            .clone()
            .unwrap_or_else(|| state.workspaces.image.clone()),
        command: row.command.clone(),
        url: row.url.clone(),
        base: row.base.clone(),
        branch: row.branch(),
        env,
        git: credentials::push_credential(&state.db, row.project_id).await?,
        author: Some(GitAuthor {
            name: row.author_name.clone(),
            email: row.author_email.clone(),
        }),
        state_dirs: row.state_dirs.clone(),
        limits: row.limits(),
        docker_socket: row.docker_socket,
    })
}

/// Tells one spec from another: a new one makes the container again.
fn fingerprint(spec: &WorkspaceSpec) -> Vec<u8> {
    Sha256::digest(serde_json::to_vec(spec).unwrap_or_default()).to_vec()
}

fn entry(kind: ActivityKind, row: &Row) -> Entry {
    Entry::new(kind)
        .server(row.server_id)
        .project(row.project_id)
        .detail("name", &row.name)
}

// ---------------------------------------------------------------- routes

async fn list(
    State(state): State<AppState>,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Vec<AiWorkspace>>, ApiError> {
    projects::get_project(&state.db, project_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let rows: Vec<Row> = sqlx::query_as(select!(
        "WHERE w.project_id = $1 ORDER BY w.created_at, w.name"
    ))
    .bind(project_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.iter().map(Row::api).collect()))
}

async fn get_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AiWorkspace>, ApiError> {
    Ok(Json(load(&state.db, id).await?.api()))
}

/// Makes a workspace: answered at once, while the agent clones in the
/// background (`creating`, then `running` or `failed`).
async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_id): Path<Uuid>,
    Json(body): Json<NewAiWorkspace>,
) -> Result<(StatusCode, Json<AiWorkspace>), ApiError> {
    let name = valid_name(&body.name)?;
    let base = body
        .base
        .map(|base| base.trim().to_owned())
        .filter(|base| !base.is_empty());
    if base.as_deref().is_some_and(|base| !is_branch_name(base)) {
        return Err(invalid("invalid_base"));
    }
    let limits = valid_limits(body.limits.unwrap_or(DEFAULT_LIMITS))?;
    let keys = credentials::valid_keys(body.keys)?;
    let project = projects::get_project(&state.db, project_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let url = clone_url(&project)?;
    let link = agent_for(&state, project.server_id)?;
    let preset = presets::find(&state.db, body.preset_id)
        .await?
        .ok_or_else(|| ApiError::code(StatusCode::NOT_FOUND, "preset_not_found"))?;
    let author = author(&state.db, &user, body.author_name, body.author_email).await?;

    let id = Uuid::new_v4();
    let creating = state.workspaces.creating(id);
    let mut tx = state.db.begin().await?;
    lock_server(&mut tx, project.server_id).await?;
    if active_on(&mut tx, project.server_id).await? >= state.workspaces.max_active {
        return Err(too_many());
    }
    let inserted = sqlx::query(
        "INSERT INTO ai_workspaces (id, project_id, name, preset_id, preset_name, image, command, \
         token_vars, state_dirs, url, base, owner_id, use_tokens, millicpus, memory_mb, pids, \
         docker_socket, author_name, author_email) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19) \
         ON CONFLICT (project_id, name) DO NOTHING",
    )
    .bind(id)
    .bind(project_id)
    .bind(&name)
    .bind(preset.id)
    .bind(&preset.name)
    .bind(&preset.image)
    .bind(&preset.command)
    .bind(&preset.token_vars)
    .bind(&preset.state_dirs)
    .bind(&url)
    .bind(&base)
    .bind(user.id)
    .bind(body.use_tokens)
    .bind(i32::try_from(limits.millicpus).unwrap_or(i32::MAX))
    .bind(i32::try_from(limits.memory_mb).unwrap_or(i32::MAX))
    .bind(i32::try_from(limits.pids).unwrap_or(i32::MAX))
    .bind(body.docker_socket)
    .bind(&author.name)
    .bind(&author.email)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::code(StatusCode::CONFLICT, "workspace_exists"));
    }
    credentials::insert_keys(&mut tx, id, &keys).await?;
    tx.commit().await?;

    let row = load(&state.db, id).await?;
    let spec = match spec(&state, &row).await {
        Ok(spec) => spec,
        Err(err) => {
            let _ = sqlx::query("DELETE FROM ai_workspaces WHERE id = $1")
                .bind(id)
                .execute(&state.db)
                .await;
            return Err(err);
        }
    };
    let created = entry(ActivityKind::AiWorkspaceCreated, &row)
        .user(user.id)
        .detail("preset", &row.preset_name)
        .detail("branch", row.branch());
    activity::record(&state, created).await;
    let task_state = state.clone();
    let server_id = project.server_id;
    tokio::spawn(async move {
        finish_create(&task_state, &link, id, spec).await;
        drop(creating);
        // Deleted while it was being made: its removal waited until now.
        let removed = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM ai_workspace_deletions WHERE workspace_id = $1)",
        )
        .bind(id)
        .fetch_one(&task_state.db)
        .await;
        if matches!(removed, Ok(true)) {
            sync(task_state, server_id).await;
        }
    });
    Ok((StatusCode::ACCEPTED, Json(row.api())))
}

/// Has the agent make the workspace, then stores how it went.
async fn finish_create(state: &AppState, link: &AgentLink, id: Uuid, spec: WorkspaceSpec) {
    let hash = fingerprint(&spec);
    let request = AgentRequest::CreateWorkspace {
        workspace: id,
        spec: Box::new(spec),
    };
    let error = match link.request(request, CREATE_TIMEOUT).await {
        Ok(AgentReply::Workspace { workspace }) => {
            let made = if workspace.running {
                AiWorkspaceState::Running
            } else {
                AiWorkspaceState::Stopped
            };
            let saved = sqlx::query(
                "UPDATE ai_workspaces SET state = $2, spec_hash = $3, error = NULL, used_at = now() \
                 WHERE id = $1 AND state = 'creating'",
            )
            .bind(id)
            .bind(made.as_str())
            .bind(&hash)
            .execute(&state.db)
            .await;
            if let Err(err) = saved {
                tracing::error!(%err, "cannot save a workspace made");
            }
            return;
        }
        Ok(AgentReply::Error { message, .. }) => message,
        Ok(other) => format!("unexpected agent reply: {other:?}"),
        Err(RequestError::TimedOut) => "the agent did not answer in time".to_owned(),
        Err(RequestError::Disconnected) => "the server went offline".to_owned(),
    };
    tracing::warn!(workspace = %id, %error, "a workspace could not be made");
    let saved = sqlx::query(
        "UPDATE ai_workspaces SET state = 'failed', error = $2 WHERE id = $1 AND state = 'creating'",
    )
    .bind(id)
    .bind(error)
    .execute(&state.db)
    .await;
    if let Err(err) = saved {
        tracing::error!(%err, "cannot save a workspace's failure");
    }
}

/// Starts the workspace's container, made again when its spec changed (a
/// key, a token, the push credential, the hub's image).
async fn start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<AiWorkspace>, ApiError> {
    let row = load(&state.db, id).await?;
    check_owner(&row, &user)?;
    check_made(&row)?;
    let link = agent_for(&state, row.server_id)?;
    let spec = spec(&state, &row).await?;
    let hash = fingerprint(&spec);
    let was_stopped = row.state() == AiWorkspaceState::Stopped;
    if was_stopped {
        // Counted as running from now: two starts at once can't pass the cap.
        // Used from now too, or the idle stop could stop it while it starts.
        let mut tx = state.db.begin().await?;
        lock_server(&mut tx, row.server_id).await?;
        if active_on(&mut tx, row.server_id).await? >= state.workspaces.max_active {
            return Err(too_many());
        }
        sqlx::query(
            "UPDATE ai_workspaces SET state = 'running', used_at = now() \
             WHERE id = $1 AND state = 'stopped'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    let outdated = row.spec_hash.as_deref().is_some_and(|made| made != hash);
    // Whether the agent may have started the container without the hub
    // hearing: a request lost or timed out says nothing about it.
    let mut unsure = false;
    let started = async {
        if was_stopped && outdated {
            // Its container only: the clone and the kept folders stay.
            let request = AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files: false,
            };
            ask(&link, request, REMOVE_TIMEOUT).await?;
        }
        let request = AgentRequest::StartWorkspace {
            workspace: id,
            spec: Box::new(spec),
        };
        let reply = link.request(request, START_TIMEOUT).await;
        // The agent's own answer is final: it did not start it.
        unsure = !matches!(reply, Ok(AgentReply::Error { .. }));
        match projects::answer(reply)? {
            AgentReply::Workspace { workspace } => Ok(workspace.running),
            other => Err(unexpected(other)),
        }
    }
    .await;
    match started {
        Ok(running) => {
            let now = if running {
                AiWorkspaceState::Running
            } else {
                AiWorkspaceState::Stopped
            };
            // A running container keeps the spec it was made from.
            let made_from = (was_stopped || !outdated).then_some(hash.as_slice());
            set_state(&state.db, id, now, made_from).await?;
        }
        Err(err) => {
            // It stays counted and idle-stopped when it may be running: the
            // next sync with the agent, or the idle stop, settles it.
            if was_stopped && !unsure {
                set_state(&state.db, id, AiWorkspaceState::Stopped, None).await?;
            }
            return Err(err);
        }
    }
    if was_stopped {
        activity::record(
            &state,
            entry(ActivityKind::AiWorkspaceStarted, &row).user(user.id),
        )
        .await;
    }
    Ok(Json(load(&state.db, id).await?.api()))
}

async fn stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<AiWorkspace>, ApiError> {
    let row = load(&state.db, id).await?;
    check_made(&row)?;
    let link = agent_for(&state, row.server_id)?;
    match ask(
        &link,
        AgentRequest::StopWorkspace { workspace: id },
        QUICK_TIMEOUT,
    )
    .await?
    {
        AgentReply::Workspace { .. } => {}
        other => return Err(unexpected(other)),
    }
    set_state(&state.db, id, AiWorkspaceState::Stopped, None).await?;
    if row.state() == AiWorkspaceState::Running {
        activity::record(
            &state,
            entry(ActivityKind::AiWorkspaceStopped, &row).user(user.id),
        )
        .await;
    }
    Ok(Json(load(&state.db, id).await?.api()))
}

#[derive(Deserialize)]
struct RemoveQuery {
    /// Deletes the clone and the kept folders on the server too.
    #[serde(default)]
    delete_files: bool,
}

/// Removes the workspace and its container; its folder too when asked. An
/// offline server's container goes when its agent connects again, its
/// folder kept; its folder can only be deleted while it is online.
async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Query(query): Query<RemoveQuery>,
) -> Result<StatusCode, ApiError> {
    let row = load(&state.db, id).await?;
    if row.state() == AiWorkspaceState::Creating {
        return Err(ApiError::code(StatusCode::CONFLICT, "workspace_creating"));
    }
    let done = match state.agent(row.server_id) {
        Some(link) if state.proxies.capabilities(row.server_id).workspaces => {
            let request = AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files: query.delete_files,
            };
            match link.request(request, REMOVE_TIMEOUT).await {
                Ok(
                    AgentReply::Deleted
                    | AgentReply::Error {
                        code: AgentError::NoWorkspace,
                        ..
                    },
                ) => {}
                other => {
                    projects::answer(other)?;
                }
            }
            true
        }
        // An agent without workspaces has none of them.
        Some(_) => true,
        None if query.delete_files => {
            return Err(ApiError::code(StatusCode::CONFLICT, "server_offline"));
        }
        None => false,
    };
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM ai_workspaces WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // The deletion queued its removal on the server, files included. Done
    // already, or its container alone when the agent connects again.
    if done {
        forget_done(&mut *tx, &[id]).await?;
    } else {
        sqlx::query(
            "UPDATE ai_workspace_deletions SET delete_files = false WHERE workspace_id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let removed = entry(ActivityKind::AiWorkspaceRemoved, &row)
        .user(user.id)
        .detail("files_deleted", query.delete_files);
    activity::record(&state, removed).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn status(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceStatus>, ApiError> {
    let row = load(&state.db, id).await?;
    check_made(&row)?;
    let link = agent_for(&state, row.server_id)?;
    match ask(
        &link,
        AgentRequest::WorkspaceStatus { workspace: id },
        GIT_TIMEOUT,
    )
    .await?
    {
        AgentReply::WorkspaceStatus { status } => Ok(Json(status)),
        other => Err(unexpected(other)),
    }
}

async fn diff(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceDiff>, ApiError> {
    let row = load(&state.db, id).await?;
    check_made(&row)?;
    let link = agent_for(&state, row.server_id)?;
    match ask(
        &link,
        AgentRequest::WorkspaceDiff { workspace: id },
        GIT_TIMEOUT,
    )
    .await?
    {
        AgentReply::WorkspaceDiff { diff } => Ok(Json(diff)),
        other => Err(unexpected(other)),
    }
}

/// Commits every change of the clone, as the workspace's author.
async fn commit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<WorkspaceCommitInput>,
) -> Result<Json<WorkspaceStatus>, ApiError> {
    let message = body.message.trim();
    if message.is_empty() || message.len() > MAX_COMMIT_MESSAGE || message.contains('\0') {
        return Err(invalid("invalid_message"));
    }
    let row = load(&state.db, id).await?;
    check_made(&row)?;
    let link = agent_for(&state, row.server_id)?;
    let request = AgentRequest::WorkspaceCommit {
        workspace: id,
        message: message.to_owned(),
    };
    let status = match ask(&link, request, GIT_TIMEOUT).await? {
        AgentReply::WorkspaceStatus { status } => status,
        other => return Err(unexpected(other)),
    };
    touch(&state.db, id).await;
    let head = status.head.as_ref();
    let committed = entry(ActivityKind::AiWorkspaceCommitted, &row)
        .user(user.id)
        .detail_opt(
            "commit",
            head.map(|h| h.sha.chars().take(12).collect::<String>()),
        )
        .detail_opt("summary", head.map(|h| h.summary.clone()));
    activity::record(&state, committed).await;
    Ok(Json(status))
}

/// Pushes the workspace's branch to the same name on its remote, never
/// forced.
async fn push(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceStatus>, ApiError> {
    let row = load(&state.db, id).await?;
    check_made(&row)?;
    let link = agent_for(&state, row.server_id)?;
    let request = AgentRequest::WorkspacePush {
        workspace: id,
        branch: row.branch(),
    };
    let status = match ask(&link, request, PUSH_TIMEOUT).await? {
        AgentReply::WorkspaceStatus { status } => status,
        other => return Err(unexpected(other)),
    };
    touch(&state.db, id).await;
    let pushed = entry(ActivityKind::AiWorkspacePushed, &row)
        .user(user.id)
        .detail("branch", row.branch());
    activity::record(&state, pushed).await;
    Ok(Json(status))
}

#[derive(Deserialize)]
struct Opening {
    session: WorkspaceSession,
    cols: Option<u16>,
    rows: Option<u16>,
}

/// A terminal attached to the workspace's agent or shell session, through
/// the server's terminal relay: its tmux session outlives it.
async fn open_terminal(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Query(opening): Query<Opening>,
    ws: WebSocketUpgrade,
) -> Response {
    let shell = match terminal_shell(&state.db, &user, id, opening.session).await {
        Ok(shell) => shell,
        Err(err) => return err.into_response(),
    };
    let size = terminal::clamp(opening.cols.unwrap_or(80), opening.rows.unwrap_or(24));
    ws.max_message_size(terminal::MAX_MESSAGE)
        .max_frame_size(terminal::MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            let open = state.workspaces.terminal_opened(id);
            touch(&state.db, id).await;
            terminal::relay(socket, state.clone(), shell, user, size).await;
            drop(open);
            touch(&state.db, id).await;
        })
}

/// Where a terminal on the workspace runs: its session in its container,
/// while it runs, for whoever may open it.
async fn terminal_shell(
    db: &PgPool,
    user: &CurrentUser,
    id: Uuid,
    session: WorkspaceSession,
) -> Result<terminal::Shell, ApiError> {
    let row = load(db, id).await?;
    check_owner(&row, user)?;
    if row.state() != AiWorkspaceState::Running {
        return Err(ApiError::code(StatusCode::CONFLICT, "workspace_stopped"));
    }
    Ok(terminal::Shell {
        server_id: row.server_id,
        container: Some(workspace_container(id)),
        attach: Some(session),
        project: Some(row.project_id),
    })
}

// ---------------------------------------------------------------- background

/// Stops the workspaces that ran without a terminal for the idle delay.
pub async fn run(state: AppState) {
    let Some(idle) = state.workspaces.idle else {
        return;
    };
    let mut tick = tokio::time::interval(IDLE_CHECK);
    loop {
        tick.tick().await;
        if let Err(err) = stop_idle(&state, idle).await {
            tracing::warn!(%err, "cannot look for idle workspaces");
        }
    }
}

async fn stop_idle(state: &AppState, idle: Duration) -> sqlx::Result<()> {
    let rows: Vec<Row> = sqlx::query_as(select!(
        "WHERE w.state = 'running' AND w.used_at < now() - make_interval(secs => $1)"
    ))
    .bind(idle.as_secs_f64())
    .fetch_all(&state.db)
    .await?;
    for row in rows {
        if state.workspaces.has_terminal(row.id) {
            continue;
        }
        let Some(link) = state
            .agent(row.server_id)
            .filter(|_| state.proxies.capabilities(row.server_id).workspaces)
        else {
            continue;
        };
        let request = AgentRequest::StopWorkspace { workspace: row.id };
        match link.request(request, QUICK_TIMEOUT).await {
            Ok(
                AgentReply::Workspace { .. }
                | AgentReply::Error {
                    code: AgentError::NoWorkspace,
                    ..
                },
            ) => {
                set_state(&state.db, row.id, AiWorkspaceState::Stopped, None).await?;
                tracing::info!(workspace = %row.id, "idle workspace stopped");
                let stopped = entry(ActivityKind::AiWorkspaceStopped, &row).detail("idle", true);
                activity::record(state, stopped).await;
            }
            other => tracing::warn!(workspace = %row.id, ?other, "cannot stop an idle workspace"),
        }
    }
    Ok(())
}

/// Has the agent remove each workspace of `removals`, its folder too when
/// asked, and returns those it removed. A few at a time.
async fn take_down(link: &AgentLink, removals: Vec<(Uuid, bool)>) -> Vec<Uuid> {
    use futures_util::StreamExt;

    futures_util::stream::iter(removals)
        .map(|(id, delete_files)| async move {
            let request = AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files,
            };
            match link.request(request, REMOVE_TIMEOUT).await {
                Ok(
                    AgentReply::Deleted
                    | AgentReply::Error {
                        code: AgentError::NoWorkspace,
                        ..
                    },
                ) => Some(id),
                other => {
                    tracing::warn!(workspace = %id, ?other, "cannot remove a workspace on its server");
                    None
                }
            }
        })
        .buffer_unordered(4)
        .filter_map(std::future::ready)
        .collect()
        .await
}

/// Forgets the deletions the agent did (`ai_workspace_deletions`): those
/// `clear` did too, once the server's own deletion queued them.
pub async fn forget_done(db: impl sqlx::PgExecutor<'_>, done: &[Uuid]) -> sqlx::Result<()> {
    if !done.is_empty() {
        sqlx::query("DELETE FROM ai_workspace_deletions WHERE workspace_id = ANY($1)")
            .bind(done)
            .execute(db)
            .await?;
    }
    Ok(())
}

/// Sends the agent the removals of the workspaces the hub deleted, queued
/// in `ai_workspace_deletions` with whether their folders go, and forgets
/// those it did. The others are sent again at its next connection. A server
/// removed while offline and added again under its name gets its own.
async fn deliver(state: &AppState, link: &AgentLink, server_id: Uuid) -> sqlx::Result<()> {
    let queued: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT d.workspace_id, d.delete_files FROM ai_workspace_deletions d \
         WHERE d.server_id = $1 \
            OR (d.server_name = (SELECT name FROM servers WHERE id = $1) \
                AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.id = d.server_id)) \
         ORDER BY d.created_at",
    )
    .bind(server_id)
    .fetch_all(&state.db)
    .await?;
    // One still being made waits until it is made: sent before, its removal
    // could reach the agent first and find nothing to delete.
    let queued: Vec<_> = queued
        .into_iter()
        .filter(|(id, _)| !state.workspaces.is_creating(*id))
        .collect();
    if queued.is_empty() {
        return Ok(());
    }
    let done = take_down(link, queued).await;
    forget_done(&state.db, &done).await
}

/// Removes the workspaces of a server about to be forgotten, folders
/// included, while its agent is online, and returns those it removed. The
/// server's deletion queues the others, sent if the server is added again.
pub async fn clear(state: &AppState, server_id: Uuid) -> Vec<Uuid> {
    if !state.proxies.capabilities(server_id).workspaces {
        return Vec::new();
    }
    let Some(link) = state.agent(server_id) else {
        return Vec::new();
    };
    if let Err(err) = deliver(state, &link, server_id).await {
        tracing::warn!(%err, %server_id, "cannot remove the server's deleted workspaces");
    }
    let known: Vec<Uuid> = match sqlx::query_scalar(
        "SELECT w.id FROM ai_workspaces w JOIN projects p ON p.id = w.project_id \
         WHERE p.server_id = $1",
    )
    .bind(server_id)
    .fetch_all(&state.db)
    .await
    {
        Ok(known) => known,
        Err(err) => {
            tracing::warn!(%err, %server_id, "cannot list the server's workspaces");
            return Vec::new();
        }
    };
    // One being made holds its lock on the agent until it is made, maybe an
    // hour: the agent removes it then, while the server's removal goes on.
    // It stays queued in case the agent never gets to it.
    let (making, known): (Vec<Uuid>, Vec<Uuid>) = known
        .into_iter()
        .partition(|id| state.workspaces.is_creating(*id));
    for id in making {
        let link = link.clone();
        tokio::spawn(async move {
            let request = AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files: true,
            };
            let _ = link.request(request, REMOVE_TIMEOUT).await;
        });
    }
    take_down(&link, known.into_iter().map(|id| (id, true)).collect()).await
}

/// Sends the server's agent the removals of the workspaces the hub deleted,
/// and tells it which workspaces the hub knows, so it removes the containers
/// of the others, and takes in which of them run. Run when the agent
/// connects, and when a project's workspaces went with it.
pub async fn sync(state: AppState, server_id: Uuid) {
    // One sync of a server at a time: two at once would both read the same
    // queued removals and send each of them twice. The lock is held for the
    // agent's answers only, each bounded by its timeout, and other servers
    // have their own.
    let lock = state.workspaces.sync_lock(server_id);
    let _turn = lock.lock().await;
    if !state.proxies.capabilities(server_id).workspaces {
        return;
    }
    let Some(link) = state.agent(server_id) else {
        return;
    };
    // The removals first: the keep list removes the same containers, and
    // Docker refuses to remove a container while another removal of it
    // runs, which would leave the folder until the next connection.
    if let Err(err) = deliver(&state, &link, server_id).await {
        tracing::warn!(%err, %server_id, "cannot remove the server's deleted workspaces");
    }
    if let Err(err) = sync_with(&state, &link, server_id).await {
        tracing::warn!(%err, %server_id, "cannot sync the server's workspaces");
    }
}

/// Starts `sync` in the background, counted so tests can wait for it.
pub fn sync_in_background(state: &AppState, server_id: Uuid) {
    use std::sync::atomic::Ordering;
    struct Done(Arc<Live>);
    impl Drop for Done {
        fn drop(&mut self) {
            if self.0.background.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.0.background_done.notify_waiters();
            }
        }
    }
    state.workspaces.background.fetch_add(1, Ordering::SeqCst);
    let done = Done(state.workspaces.clone());
    let state = state.clone();
    tokio::spawn(async move {
        let _done = done;
        sync(state, server_id).await;
    });
}

async fn sync_with(state: &AppState, link: &Arc<AgentLink>, server_id: Uuid) -> anyhow::Result<()> {
    let known: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT w.id, w.state FROM ai_workspaces w JOIN projects p ON p.id = w.project_id \
         WHERE p.server_id = $1",
    )
    .bind(server_id)
    .fetch_all(&state.db)
    .await?;
    // A failed workspace keeps no container. One whose agent dropped while
    // making it may get one still: the agent goes on, then the removal,
    // which waits for it, takes the container away. Its files stay until
    // it is removed.
    let failed = |stored: &str| AiWorkspaceState::parse(stored) == Some(AiWorkspaceState::Failed);
    for (id, _) in known.iter().filter(|(_, stored)| failed(stored)) {
        let link = link.clone();
        let request = AgentRequest::RemoveWorkspace {
            workspace: *id,
            delete_files: false,
        };
        tokio::spawn(async move {
            if let Err(err) = link.request(request, CREATE_TIMEOUT).await {
                tracing::warn!(?err, "cannot remove a failed workspace's container");
            }
        });
    }
    let keep = known
        .iter()
        .filter(|(_, stored)| !failed(stored))
        .map(|(id, _)| *id)
        .collect();
    let found = match link
        .request(AgentRequest::Workspaces { keep }, QUICK_TIMEOUT)
        .await
    {
        Ok(AgentReply::Workspaces { workspaces }) => workspaces,
        Ok(other) => anyhow::bail!("unexpected agent reply: {other:?}"),
        Err(err) => anyhow::bail!("no answer: {err:?}"),
    };
    for (id, stored) in known {
        let info = found.iter().find(|info| info.id == id);
        let now = match (AiWorkspaceState::parse(&stored), info) {
            (Some(AiWorkspaceState::Failed), _) => continue,
            (Some(AiWorkspaceState::Creating), _) if state.workspaces.is_creating(id) => continue,
            // Made by a hub that stopped before hearing back.
            (Some(AiWorkspaceState::Creating), None) => {
                sqlx::query(
                    "UPDATE ai_workspaces SET state = 'failed', error = $2 \
                     WHERE id = $1 AND state = 'creating'",
                )
                .bind(id)
                .bind("the hub restarted while the workspace was being made")
                .execute(&state.db)
                .await?;
                continue;
            }
            (_, Some(info)) if info.running => AiWorkspaceState::Running,
            _ => AiWorkspaceState::Stopped,
        };
        sqlx::query("UPDATE ai_workspaces SET state = $2 WHERE id = $1 AND state <> 'failed'")
            .bind(id)
            .bind(now.as_str())
            .execute(&state.db)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
