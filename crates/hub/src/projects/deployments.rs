//! Deployments: switching a project to a branch or release, then running its
//! commands on its server, with the output kept and streamed live.

use std::time::Duration;

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, CheckoutTarget, DeploymentError,
    DeploymentLog, DeploymentStatus, DeploymentSummary, LiveEvent, MAX_DEPLOYMENT_LOG, ProjectKind,
    ProjectReport, ProjectState, ProjectSummary, StartDeployment, Timestamp,
};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    agents::{link::RequestError, reply::connected},
    backups,
    http::error::ApiError,
    projects,
    state::AppState,
};

/// Deployments kept per project, newest first.
const KEPT: i64 = 20;
/// Deployments listed across all projects.
pub(crate) const LATEST: i64 = 50;
/// Stored once after the output that fits, when more came: it takes the log
/// past `MAX_DEPLOYMENT_LOG`, which output alone never is, and so marks it cut.
pub(crate) const TRUNCATED: &str = "\n[output truncated]\n";
// Output is cut at most 3 bytes (part of a character) short of the cap.
const _: () = assert!(TRUNCATED.len() > 3);
/// Longest wait for a switch of version (fetch included).
const CHECKOUT_TIMEOUT: Duration = Duration::from_secs(150);

macro_rules! select {
    ($rest:literal) => {
        concat!(
            r"
            SELECT d.id, d.project_id, d.status, d.target, u.username AS started_by,
                   d.started_at, d.finished_at, d.error, d.failed_command, d.exit_code
            FROM deployments d LEFT JOIN users u ON u.id = d.started_by ",
            $rest
        )
    };
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects/{id}/deploy", post(start))
        .route("/deployments", get(latest))
        .route("/projects/{id}/deployments", get(list))
        .route("/deployments/{id}/log", get(log))
}

pub(crate) async fn start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<StartDeployment>,
) -> Result<(StatusCode, Json<DeploymentSummary>), ApiError> {
    let project = projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if project.state != ProjectState::Ready || !project.found {
        return Err(ApiError::code(StatusCode::CONFLICT, "project_unavailable"));
    }
    // A plain folder has no versions to switch to: only its commands run.
    if body.target.is_some() && project.kind == ProjectKind::Folder {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "not_a_repository"));
    }
    if body.target.is_none() && project.commands.is_empty() {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "nothing_to_deploy"));
    }
    connected(&state, project.server_id)?;
    if backups::restoring(&state.db, project.id).await? {
        return Err(ApiError::code(StatusCode::CONFLICT, "restore_running"));
    }
    let target = body.target.as_ref().map(|t| match t {
        CheckoutTarget::Branch { name } | CheckoutTarget::Tag { name } => name.clone(),
    });
    let deployment = insert(&state.db, project.id, target.as_deref(), user.id)
        .await?
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "deploy_running"))?;
    state.publish(LiveEvent::DeploymentUpdated {
        deployment: deployment.clone(),
    });
    let started = entry(ActivityKind::DeploymentStarted, &project, &deployment).user(user.id);
    activity::record(&state, started).await;
    tokio::spawn(run(
        state.clone(),
        project,
        body.target,
        deployment.id,
        user.id,
    ));
    Ok((StatusCode::ACCEPTED, Json(deployment)))
}

async fn list(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<DeploymentSummary>>, ApiError> {
    Ok(Json(recent(&state.db, Some(&[id]), KEPT).await?))
}

/// The latest deployments of every project, newest first.
async fn latest(State(state): State<AppState>) -> Result<Json<Vec<DeploymentSummary>>, ApiError> {
    Ok(Json(recent(&state.db, None, LATEST).await?))
}

/// The `limit` latest deployments of `projects`, or of every project with
/// `None`, newest first; at most `LATEST`.
pub(crate) async fn recent(
    db: &PgPool,
    projects: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<DeploymentSummary>> {
    let rows: Vec<DeploymentRow> = sqlx::query_as(select!(
        "WHERE ($1::uuid[] IS NULL OR d.project_id = ANY($1))
         ORDER BY d.started_at DESC LIMIT $2"
    ))
    .bind(projects)
    .bind(limit.min(LATEST))
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(DeploymentRow::into_summary).collect())
}

async fn log(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DeploymentLog>, ApiError> {
    let log: Option<String> = sqlx::query_scalar("SELECT log FROM deployments WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    Ok(Json(stored_log(log.ok_or_else(ApiError::not_found)?)))
}

/// A stored log as the web reads it: its output, and whether it was cut.
fn stored_log(mut log: String) -> DeploymentLog {
    let truncated = log.len() > MAX_DEPLOYMENT_LOG;
    if let Some(output) = log.strip_suffix(TRUNCATED).filter(|_| truncated) {
        log.truncate(output.len());
    }
    DeploymentLog { log, truncated }
}

/// What a deployment ended with.
struct Outcome {
    error: Option<DeploymentError>,
    failed_command: Option<u32>,
    exit_code: Option<i32>,
}

impl Outcome {
    fn failed(error: DeploymentError) -> Self {
        Self {
            error: Some(error),
            failed_command: None,
            exit_code: None,
        }
    }
}

/// The journal entry about a deployment of `project`.
fn entry(kind: ActivityKind, project: &ProjectSummary, deployment: &DeploymentSummary) -> Entry {
    Entry::new(kind)
        .server(project.server_id)
        .project(project.id)
        .detail_opt("target", deployment.target.as_ref())
}

/// Carries a deployment out, in the background.
async fn run(
    state: AppState,
    project: ProjectSummary,
    target: Option<CheckoutTarget>,
    id: Uuid,
    user: Uuid,
) {
    let outcome = steps(&state, &project, target, id).await;
    match finish(&state.db, id, &outcome).await {
        Ok(Some(deployment)) => {
            state.publish(LiveEvent::DeploymentUpdated {
                deployment: deployment.clone(),
            });
            let kind = match deployment.status {
                DeploymentStatus::Succeeded => ActivityKind::DeploymentSucceeded,
                _ => ActivityKind::DeploymentFailed,
            };
            let ended = entry(kind, &project, &deployment)
                .user(user)
                .detail_opt("error", deployment.error.as_ref().map(name));
            activity::record(&state, ended).await;
        }
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot store the end of a deployment"),
    }
}

async fn steps(
    state: &AppState,
    project: &ProjectSummary,
    target: Option<CheckoutTarget>,
    id: Uuid,
) -> Outcome {
    let Some(link) = state.agent(project.server_id) else {
        return Outcome::failed(DeploymentError::ServerOffline);
    };
    if let Some(target) = target {
        let line = match &target {
            CheckoutTarget::Branch { name } => {
                format!("$ git switch {name} && git merge --ff-only\n")
            }
            CheckoutTarget::Tag { name } => format!("$ git checkout {name}\n"),
        };
        append(state, project.server_id, id, &line).await;
        let request = AgentRequest::Checkout {
            path: project.path.clone(),
            project: project.id,
            target,
            track: project.track.clone(),
        };
        match link.request(request, CHECKOUT_TIMEOUT).await {
            Ok(AgentReply::Repo { repo }) => {
                let report = ProjectReport {
                    id: project.id,
                    repo,
                    folder: None,
                };
                projects::apply_reports(state, project.server_id, vec![report]).await;
            }
            Ok(AgentReply::Error { code, message }) => {
                append(state, project.server_id, id, &format!("{message}\n")).await;
                return Outcome::failed(refusal(code, DeploymentError::CheckoutFailed));
            }
            Ok(_) => return Outcome::failed(DeploymentError::AgentFailed),
            Err(err) => return Outcome::failed(request_error(err)),
        }
    }
    if project.commands.is_empty() {
        return Outcome::success();
    }
    let request = AgentRequest::Deploy {
        deployment: id,
        path: project.path.clone(),
        commands: project.commands.clone(),
    };
    // Each command may take the agent's own limit; a little more for the rest.
    let count = u32::try_from(project.commands.len()).unwrap_or(u32::MAX);
    let timeout = deploy_timeout(count);
    match link.request(request, timeout).await {
        Ok(AgentReply::Deployed { failed: None }) => Outcome::success(),
        Ok(AgentReply::Deployed {
            failed: Some(failure),
        }) => Outcome {
            error: Some(DeploymentError::CommandFailed),
            failed_command: Some(failure.command),
            exit_code: failure.exit_code,
        },
        Ok(AgentReply::Error { code, message }) => {
            append(state, project.server_id, id, &format!("{message}\n")).await;
            Outcome::failed(refusal(code, DeploymentError::AgentFailed))
        }
        Ok(_) => Outcome::failed(DeploymentError::AgentFailed),
        Err(err) => Outcome::failed(request_error(err)),
    }
}

impl Outcome {
    /// Everything went through.
    fn success() -> Self {
        Self {
            error: None,
            failed_command: None,
            exit_code: None,
        }
    }
}

fn deploy_timeout(commands: u32) -> Duration {
    // Mirrors the agent's limit per command (30 min).
    Duration::from_secs(30 * 60) * commands + Duration::from_secs(60)
}

/// What the agent's `code` ends a deployment with: `step`, the error of the
/// step it refused, unless it has its own.
fn refusal(code: AgentError, step: DeploymentError) -> DeploymentError {
    match code {
        AgentError::DeployRunning => DeploymentError::DeployRunning,
        _ => step,
    }
}

fn request_error(err: RequestError) -> DeploymentError {
    match err {
        RequestError::Disconnected => DeploymentError::ServerOffline,
        RequestError::TimedOut => DeploymentError::TimedOut,
    }
}

/// Adds output to a running deployment of one of `server_id`'s projects, up
/// to `MAX_DEPLOYMENT_LOG`, and streams what was kept to the web UI.
pub async fn append(state: &AppState, server_id: Uuid, deployment: Uuid, text: &str) {
    if text.is_empty() {
        return;
    }
    match store(&state.db, server_id, deployment, text).await {
        Ok(Some((project_id, kept))) => state.publish(LiveEvent::DeploymentLog {
            deployment_id: deployment,
            project_id,
            text: kept.text.to_owned(),
            truncated: kept.truncated,
        }),
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot store deployment output"),
    }
}

/// What a log keeps of new output.
#[derive(Debug, PartialEq, Eq)]
struct Kept<'a> {
    text: &'a str,
    /// Some of it did not fit: the log is cut here.
    truncated: bool,
}

/// What a log of `length` bytes keeps of `text`: as many whole characters as
/// fit; none once it was cut.
fn keep(length: usize, text: &str) -> Option<Kept<'_>> {
    let room = MAX_DEPLOYMENT_LOG.checked_sub(length)?;
    if text.len() <= room {
        return Some(Kept {
            text,
            truncated: false,
        });
    }
    let mut end = room;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(Kept {
        text: &text[..end],
        truncated: true,
    })
}

/// Stores what the deployment's log keeps of `text`; its project and that part.
async fn store<'a>(
    db: &PgPool,
    server_id: Uuid,
    deployment: Uuid,
    text: &'a str,
) -> sqlx::Result<Option<(Uuid, Kept<'a>)>> {
    let mut tx = db.begin().await?;
    let row: Option<(Uuid, i32)> = sqlx::query_as(
        r"
        SELECT d.project_id, octet_length(d.log)
        FROM deployments d JOIN projects p ON p.id = d.project_id
        WHERE d.id = $1 AND p.server_id = $2 AND d.status = 'running'
        FOR UPDATE OF d",
    )
    .bind(deployment)
    .bind(server_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((project_id, length)) = row else {
        return Ok(None);
    };
    let Some(kept) = keep(usize::try_from(length).unwrap_or(usize::MAX), text) else {
        return Ok(None);
    };
    sqlx::query("UPDATE deployments SET log = log || $2 || $3 WHERE id = $1")
        .bind(deployment)
        .bind(kept.text)
        .bind(if kept.truncated { TRUNCATED } else { "" })
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some((project_id, kept)))
}

/// Whether a deployment of the project is running.
pub async fn running(db: &PgPool, project_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments WHERE project_id = $1 AND status = 'running')",
    )
    .bind(project_id)
    .fetch_one(db)
    .await
}

/// Marks the deployments that were running when the hub stopped as failed.
pub async fn interrupt_running(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE deployments SET status = 'failed', error = 'interrupted', finished_at = now() WHERE status = 'running'",
    )
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- database

#[derive(FromRow)]
struct DeploymentRow {
    id: Uuid,
    project_id: Uuid,
    status: String,
    target: Option<String>,
    started_by: Option<String>,
    started_at: Timestamp,
    finished_at: Option<Timestamp>,
    error: Option<String>,
    failed_command: Option<i32>,
    exit_code: Option<i32>,
}

impl DeploymentRow {
    fn into_summary(self) -> DeploymentSummary {
        DeploymentSummary {
            id: self.id,
            project_id: self.project_id,
            status: parse(&self.status).unwrap_or(DeploymentStatus::Failed),
            target: self.target,
            started_by: self.started_by,
            started_at: self.started_at,
            finished_at: self.finished_at,
            error: self.error.as_deref().and_then(parse),
            failed_command: self.failed_command.and_then(|c| u32::try_from(c).ok()),
            exit_code: self.exit_code,
        }
    }
}

/// A snake_case enum from its stored name.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

pub(crate) fn name<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A new running deployment; none while another one runs for the project.
async fn insert(
    db: &PgPool,
    project_id: Uuid,
    target: Option<&str>,
    user_id: Uuid,
) -> sqlx::Result<Option<DeploymentSummary>> {
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO deployments (id, project_id, status, target, started_by) VALUES ($1, $2, 'running', $3, $4)",
    )
    .bind(id)
    .bind(project_id)
    .bind(target)
    .bind(user_id)
    .execute(db)
    .await;
    match inserted {
        Err(sqlx::Error::Database(err)) if err.is_unique_violation() => return Ok(None),
        other => other?,
    };
    // Only the latest few are kept.
    sqlx::query(
        r"
        DELETE FROM deployments WHERE project_id = $1 AND id NOT IN (
            SELECT id FROM deployments WHERE project_id = $1 ORDER BY started_at DESC LIMIT $2
        )",
    )
    .bind(project_id)
    .bind(KEPT)
    .execute(db)
    .await?;
    get_deployment(db, id).await
}

pub(crate) async fn get_deployment(
    db: &PgPool,
    id: Uuid,
) -> sqlx::Result<Option<DeploymentSummary>> {
    let row: Option<DeploymentRow> = sqlx::query_as(select!("WHERE d.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(DeploymentRow::into_summary))
}

async fn finish(
    db: &PgPool,
    id: Uuid,
    outcome: &Outcome,
) -> sqlx::Result<Option<DeploymentSummary>> {
    let status = if outcome.error.is_some() {
        DeploymentStatus::Failed
    } else {
        DeploymentStatus::Succeeded
    };
    sqlx::query(
        r"
        UPDATE deployments
        SET status = $2, error = $3, failed_command = $4, exit_code = $5, finished_at = now(),
            commit_sha = (SELECT repo->'head'->>'sha' FROM projects WHERE id = project_id)
        WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(name(&status))
    .bind(outcome.error.as_ref().map(name))
    .bind(outcome.failed_command.and_then(|c| i32::try_from(c).ok()))
    .bind(outcome.exit_code)
    .execute(db)
    .await?;
    get_deployment(db, id).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hinoko_protocol::{HubMessage, ProjectState};

    use super::*;
    use crate::agents::link::AgentLink;

    async fn project(db: &PgPool) -> (Uuid, Uuid) {
        let server_id = projects::tests::server(db).await;
        let project_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', '/srv/app', $3)",
        )
        .bind(project_id)
        .bind(server_id)
        .bind(ProjectState::Ready.as_str())
        .execute(db)
        .await
        .unwrap();
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')")
            .bind(user_id)
            .execute(db)
            .await
            .unwrap();
        (project_id, user_id)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn runs_one_deployment_at_a_time(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        let first = insert(&db, project_id, Some("v1.0.0"), user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.status, DeploymentStatus::Running);
        assert_eq!(first.started_by.as_deref(), Some("ada"));
        assert!(
            insert(&db, project_id, None, user_id)
                .await
                .unwrap()
                .is_none()
        );

        let failed = Outcome {
            error: Some(DeploymentError::CommandFailed),
            failed_command: Some(1),
            exit_code: Some(2),
        };
        let done = finish(&db, first.id, &failed).await.unwrap().unwrap();
        assert_eq!(
            (done.status, done.error, done.failed_command, done.exit_code),
            (
                DeploymentStatus::Failed,
                Some(DeploymentError::CommandFailed),
                Some(1),
                Some(2)
            )
        );
        assert!(done.finished_at.is_some());
        assert!(
            insert(&db, project_id, None, user_id)
                .await
                .unwrap()
                .is_some()
        );

        let state = AppState::new(db.clone(), false);
        let Json(all) = latest(State(state)).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].id, first.id);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_latest_deployments(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        for _ in 0..KEPT + 3 {
            let d = insert(&db, project_id, None, user_id)
                .await
                .unwrap()
                .unwrap();
            finish(&db, d.id, &Outcome::success()).await.unwrap();
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM deployments")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, KEPT);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn interrupts_what_ran_before_a_restart(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        let d = insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .unwrap();
        interrupt_running(&db).await.unwrap();
        let d = get_deployment(&db, d.id).await.unwrap().unwrap();
        assert_eq!(
            (d.status, d.error),
            (DeploymentStatus::Failed, Some(DeploymentError::Interrupted))
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn appends_output_of_the_server_s_own_running_deployments(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        let server_id: Uuid = sqlx::query_scalar("SELECT server_id FROM projects")
            .fetch_one(&db)
            .await
            .unwrap();
        let state = AppState::new(db.clone(), false);
        let d = insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .unwrap();
        append(&state, server_id, d.id, "$ ls\n").await;
        append(&state, Uuid::new_v4(), d.id, "intruder\n").await;
        finish(&db, d.id, &Outcome::success()).await.unwrap();
        append(&state, server_id, d.id, "late\n").await;
        let log: String = sqlx::query_scalar("SELECT log FROM deployments")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(log, "$ ls\n");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn stops_the_log_at_its_cap_and_says_so_once(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        let server_id: Uuid = sqlx::query_scalar("SELECT server_id FROM projects")
            .fetch_one(&db)
            .await
            .unwrap();
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let d = insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .unwrap();
        let start = "a".repeat(MAX_DEPLOYMENT_LOG - 10);
        append(&state, server_id, d.id, &start).await;
        append(&state, server_id, d.id, "0123456789+past the cap\n").await;
        append(&state, server_id, d.id, "more\n").await;
        append(&state, server_id, d.id, "$ next command\n").await;

        // Stored up to the cap, then the notice, once.
        let stored: String = sqlx::query_scalar("SELECT log FROM deployments")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(stored, format!("{start}0123456789{TRUNCATED}"));
        let Json(log) = super::log(State(state.clone()), Path(d.id)).await.unwrap();
        assert!(log.truncated);
        assert_eq!(log.log, format!("{start}0123456789"));
        assert_eq!(log.log.len(), MAX_DEPLOYMENT_LOG);

        // Streamed: what was kept, cut at the end, then nothing.
        let mut events = Vec::new();
        while let Ok(LiveEvent::DeploymentLog {
            text, truncated, ..
        }) = live.try_recv().map(|m| m.event.clone())
        {
            events.push((text.len(), truncated));
        }
        assert_eq!(events, [(start.len(), false), (10, true)]);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn reads_a_whole_log_as_not_truncated(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        let d = insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .unwrap();
        // Full to the byte, nothing refused: not cut.
        let full = "a".repeat(MAX_DEPLOYMENT_LOG);
        sqlx::query("UPDATE deployments SET log = $1")
            .bind(&full)
            .execute(&db)
            .await
            .unwrap();
        let state = AppState::new(db.clone(), false);
        let Json(log) = super::log(State(state), Path(d.id)).await.unwrap();
        assert!(!log.truncated);
        assert_eq!(log.log, full);
    }

    #[test]
    fn keeps_whole_characters_that_fit() {
        let fits = Kept {
            text: "abc",
            truncated: false,
        };
        assert_eq!(keep(MAX_DEPLOYMENT_LOG - 3, "abc"), Some(fits));
        // "é" is two bytes: it does not fit in the last one.
        assert_eq!(
            keep(MAX_DEPLOYMENT_LOG - 2, "aé"),
            Some(Kept {
                text: "a",
                truncated: true
            })
        );
        assert_eq!(
            keep(MAX_DEPLOYMENT_LOG, "a"),
            Some(Kept {
                text: "",
                truncated: true
            })
        );
        // Past the cap, the notice is there already: nothing more.
        assert_eq!(keep(MAX_DEPLOYMENT_LOG + TRUNCATED.len(), "a"), None);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn plain_folders_deploy_their_commands_only(db: PgPool) {
        let (project_id, _) = project(&db).await;
        sqlx::query(
            r#"UPDATE projects SET folder = '{"stack":null}', deploy_commands = '{ls}' WHERE id = $1"#,
        )
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();
        let state = AppState::new(db.clone(), false);
        let deploy = |target| {
            start(
                State(state.clone()),
                Extension(projects::tests::user()),
                Path(project_id),
                Json(StartDeployment { target }),
            )
        };
        let tag = CheckoutTarget::Tag { name: "v1".into() };
        let refused = deploy(Some(tag)).await.unwrap_err();
        assert_eq!(projects::tests::code(refused).await, "not_a_repository");
        // Its commands alone get as far as its server, offline here.
        let offline = deploy(None).await.unwrap_err();
        assert_eq!(projects::tests::code(offline).await, "server_offline");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn says_when_an_earlier_deployment_still_runs(db: PgPool) {
        let (project_id, user_id) = project(&db).await;
        sqlx::query("UPDATE projects SET deploy_commands = '{ls}' WHERE id = $1")
            .bind(project_id)
            .execute(&db)
            .await
            .unwrap();
        let project = projects::get_project(&db, project_id)
            .await
            .unwrap()
            .unwrap();
        let state = AppState::new(db.clone(), false);
        // An agent whose folder is taken: it refuses to switch and to deploy.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        state.attach_agent(project.server_id, link.clone());
        tokio::spawn(async move {
            while let Some(HubMessage::Request { id, .. }) = rx.recv().await {
                let refused = AgentReply::Error {
                    code: AgentError::DeployRunning,
                    message: "still runs".into(),
                };
                link.resolve(id, refused);
            }
        });
        let deployment = insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .unwrap();
        for target in [Some(CheckoutTarget::Tag { name: "v1".into() }), None] {
            let outcome = steps(&state, &project, target, deployment.id).await;
            assert_eq!(outcome.error, Some(DeploymentError::DeployRunning));
        }
        let log: String = sqlx::query_scalar("SELECT log FROM deployments WHERE id = $1")
            .bind(deployment.id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(log, "$ git checkout v1\nstill runs\nstill runs\n");
    }

    #[test]
    fn stores_enums_by_name() {
        assert_eq!(name(&DeploymentStatus::Succeeded), "succeeded");
        assert_eq!(name(&DeploymentError::CommandFailed), "command_failed");
        assert_eq!(
            parse::<DeploymentError>("server_offline"),
            Some(DeploymentError::ServerOffline)
        );
        assert_eq!(parse::<DeploymentStatus>("bogus"), None);
    }
}
