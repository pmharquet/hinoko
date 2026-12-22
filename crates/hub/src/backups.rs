//! Project backups: archives of a project's folder, and of its Docker volumes,
//! written on its server by the agent; putting one back; and the schedule
//! that takes them on its own and keeps the newest.
//!
//! One backup or restore runs at a time per project (a unique index). Like
//! deployments, they are carried out in the background and followed live; one
//! cut short by the agent disconnecting fails, and so does one the hub was
//! running when it stopped.

pub mod downloads;
pub mod hub;

use std::time::Duration;

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post, put},
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, BackupError, BackupFrequency,
    BackupSchedule, BackupScheduleUpdate, BackupStatus, BackupStep, BackupSummary, BackupTrigger,
    FolderOnly, LiveEvent, ProjectState, ProjectSummary, RestoreBackup, RestoreSummary, Timestamp,
};
use sqlx::{FromRow, PgPool};
use time::{Time, UtcDateTime};
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    agents::{
        link::{AgentLink, RequestError},
        reply::connected,
    },
    http::error::ApiError,
    projects::{
        self,
        deployments::{self, name, parse},
    },
    state::AppState,
};

/// Longest wait for a backup or a restore.
pub(crate) const RUN_TIMEOUT: Duration = Duration::from_secs(6 * 3_600);
/// Longest wait for an archive to be deleted.
const DELETE_TIMEOUT: Duration = Duration::from_secs(60);
/// Failed backups kept per project, the newest (they hold no file).
pub(crate) const FAILED_KEPT: i64 = 10;
/// Most backups listed.
const LISTED: i64 = 2_000;
/// Most scheduled backups a project keeps.
pub(crate) const MAX_KEEP: u32 = 100;
/// How often the scheduler looks for due backups.
pub(crate) const SCHEDULER_EVERY: Duration = Duration::from_secs(60);
/// Longest message of the agent kept, in characters.
const MAX_DETAIL: usize = 2_000;

macro_rules! select {
    ($rest:literal) => {
        concat!(
            r"
            SELECT b.id, b.project_id, b.status, b.trigger, u.username AS started_by,
                   b.started_at, b.finished_at, b.location, b.size, b.volumes, b.folder_only,
                   b.error, b.detail, b.restore_status, r.username AS restored_by,
                   b.restore_started_at, b.restore_finished_at, b.restore_error, b.restore_detail
            FROM backups b
            LEFT JOIN users u ON u.id = b.started_by
            LEFT JOIN users r ON r.id = b.restored_by ",
            $rest
        )
    };
}

macro_rules! schedule_columns {
    () => {
        "project_id, frequency, at_minute, weekday, keep, due_at"
    };
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/backups", get(list))
        .route("/backups/schedules", get(schedules))
        .route("/backups/{id}", delete(remove))
        .route("/backups/{id}/restore", post(restore))
        .route("/projects/{id}/backups", post(start))
        .route("/projects/{id}/backup-schedule", put(set_schedule))
}

// ---------------------------------------------------------------- routes

/// Every project's backups, newest first.
async fn list(State(state): State<AppState>) -> Result<Json<Vec<BackupSummary>>, ApiError> {
    let rows: Vec<BackupRow> = sqlx::query_as(select!("ORDER BY b.started_at DESC LIMIT $1"))
        .bind(LISTED)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter().map(BackupRow::into_summary).collect(),
    ))
}

/// Backs the project up now.
pub(crate) async fn start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<BackupSummary>), ApiError> {
    let project = projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if project.state != ProjectState::Ready || !project.found {
        return Err(ApiError::code(StatusCode::CONFLICT, "project_unavailable"));
    }
    connected(&state, project.server_id)?;
    let backup = insert(&state.db, project.id, BackupTrigger::Manual, Some(user.id))
        .await?
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "backup_running"))?;
    state.publish(LiveEvent::BackupUpdated {
        backup: backup.clone(),
    });
    tokio::spawn(run(state.clone(), project, backup.id, Some(user.id)));
    Ok((StatusCode::ACCEPTED, Json(backup)))
}

/// Puts the project's folder (and volumes) back as they are in the backup.
async fn restore(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<RestoreBackup>,
) -> Result<(StatusCode, Json<BackupSummary>), ApiError> {
    let backup = get_backup(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if backup.status != BackupStatus::Succeeded || backup.location.is_none() {
        return Err(ApiError::code(StatusCode::CONFLICT, "backup_unavailable"));
    }
    let project = projects::get_project(&state.db, backup.project_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if body.confirm.trim() != project.name {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "confirmation_mismatch",
        ));
    }
    // A folder gone missing is what a restore is for: only a clone in progress is refused.
    if project.state != ProjectState::Ready {
        return Err(ApiError::code(StatusCode::CONFLICT, "project_unavailable"));
    }
    connected(&state, project.server_id)?;
    if deployments::running(&state.db, project.id).await? {
        return Err(ApiError::code(StatusCode::CONFLICT, "deploy_running"));
    }
    let backup = match start_restore(&state.db, id, user.id).await? {
        Marked::Done(backup) => *backup,
        Marked::Busy => return Err(ApiError::code(StatusCode::CONFLICT, "backup_running")),
        Marked::Gone => return Err(ApiError::not_found()),
    };
    state.publish(LiveEvent::BackupUpdated {
        backup: backup.clone(),
    });
    tokio::spawn(run_restore(state.clone(), project, backup.clone(), user.id));
    Ok((StatusCode::ACCEPTED, Json(backup)))
}

/// Deletes the archive from the server, then forgets the backup.
async fn remove(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let backup = get_backup(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if busy(&backup) {
        return Err(ApiError::code(StatusCode::CONFLICT, "backup_running"));
    }
    if let Some(location) = &backup.location {
        let project = projects::get_project(&state.db, backup.project_id)
            .await?
            .ok_or_else(ApiError::not_found)?;
        let link = connected(&state, project.server_id)?;
        delete_archive(&link, location)
            .await
            .map_err(Deletion::into_api)?;
    }
    match delete_row(&state.db, id).await? {
        Some(project_id) => {
            state.publish(LiveEvent::BackupRemoved {
                backup_id: id,
                project_id,
            });
            Ok(StatusCode::NO_CONTENT)
        }
        // Restored meanwhile: the file is gone, the row is kept until it ends.
        None => Err(ApiError::code(StatusCode::CONFLICT, "backup_running")),
    }
}

/// Every project's schedule; projects without one are not backed up on their own.
async fn schedules(State(state): State<AppState>) -> Result<Json<Vec<BackupSchedule>>, ApiError> {
    let rows: Vec<ScheduleRow> = sqlx::query_as(concat!(
        "SELECT ",
        schedule_columns!(),
        " FROM backup_schedules"
    ))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter().map(ScheduleRow::into_schedule).collect(),
    ))
}

async fn set_schedule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<BackupScheduleUpdate>,
) -> Result<Json<BackupSchedule>, ApiError> {
    if body.minute >= 24 * 60 || body.weekday > 6 || body.keep == 0 || body.keep > MAX_KEEP {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_schedule"));
    }
    projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let plan = Plan {
        frequency: body.frequency,
        minute: body.minute,
        weekday: body.weekday,
    };
    let schedule = save_schedule(
        &state.db,
        id,
        &plan,
        body.keep,
        next_run(&plan, Timestamp::now()),
    )
    .await?;
    state.publish(LiveEvent::BackupScheduleUpdated {
        schedule: schedule.clone(),
    });
    Ok(Json(schedule))
}

// ---------------------------------------------------------------- running

/// What the agent wrote.
struct Archived {
    location: String,
    size: u64,
    volumes: Vec<String>,
    folder_only: Option<FolderOnly>,
    detail: Option<String>,
}

pub(crate) type Failure = (BackupError, Option<String>);

/// Takes a backup, in the background, then keeps the newest scheduled ones.
async fn run(state: AppState, project: ProjectSummary, id: Uuid, user: Option<Uuid>) {
    let result = take(&state, &project, id).await;
    match finish(&state.db, id, &result).await {
        Ok(Some(backup)) => {
            state.publish(LiveEvent::BackupUpdated {
                backup: backup.clone(),
            });
            let kind = match backup.status {
                BackupStatus::Succeeded => ActivityKind::BackupSucceeded,
                _ => ActivityKind::BackupFailed,
            };
            let mut ended = Entry::new(kind)
                .server(project.server_id)
                .project(project.id)
                .detail("trigger", name(&backup.trigger))
                .detail_opt("size", backup.size)
                .detail_opt("error", backup.error.as_ref().map(name));
            if let Some(user) = user {
                ended = ended.user(user);
            }
            activity::record(&state, ended).await;
            if backup.status == BackupStatus::Succeeded
                && backup.trigger == BackupTrigger::Scheduled
            {
                prune_scheduled(&state, &project).await;
            }
        }
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot store the end of a backup"),
    }
    prune_failed(&state, project.id).await;
}

async fn take(state: &AppState, project: &ProjectSummary, id: Uuid) -> Result<Archived, Failure> {
    let Some(link) = state.agent(project.server_id) else {
        return Err((BackupError::ServerOffline, None));
    };
    let request = AgentRequest::Backup {
        backup: id,
        project: project.id,
        path: project.path.clone(),
        // hinoko's own volumes hold the hub's database: never put back under it.
        stack: !project.builtin,
    };
    match link.request(request, RUN_TIMEOUT).await {
        Ok(AgentReply::BackedUp {
            archive,
            size,
            volumes,
            folder_only,
            detail,
        }) => Ok(Archived {
            location: archive,
            size,
            volumes,
            folder_only,
            detail,
        }),
        Ok(AgentReply::Error { message, .. }) => Err((BackupError::AgentFailed, Some(message))),
        Ok(_) => Err((BackupError::AgentFailed, None)),
        Err(err) => Err((request_error(err), None)),
    }
}

/// Restores a backup, in the background.
async fn run_restore(state: AppState, project: ProjectSummary, backup: BackupSummary, user: Uuid) {
    let result = put_back(&state, &project, &backup).await;
    match finish_restore(&state.db, backup.id, result.as_ref().err()).await {
        Ok(Some(backup)) => {
            state.publish(LiveEvent::BackupUpdated {
                backup: backup.clone(),
            });
            let failure = backup.restore.as_ref().and_then(|r| r.error);
            let kind = match failure {
                None => ActivityKind::BackupRestored,
                Some(_) => ActivityKind::BackupRestoreFailed,
            };
            let entry = Entry::new(kind)
                .server(project.server_id)
                .project(project.id)
                .user(user)
                .detail(
                    "backup_at",
                    backup
                        .started_at
                        .truncate(time::Duration::SECOND)
                        .to_string(),
                )
                .detail_opt("error", failure.as_ref().map(name));
            activity::record(&state, entry).await;
        }
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot store the end of a restore"),
    }
    // The agent reports on the folder now rather than at its next scan.
    projects::refresh_watch(&state, project.server_id).await;
}

async fn put_back(
    state: &AppState,
    project: &ProjectSummary,
    backup: &BackupSummary,
) -> Result<(), Failure> {
    let (Some(link), Some(archive)) = (state.agent(project.server_id), &backup.location) else {
        return Err((BackupError::ServerOffline, None));
    };
    let request = AgentRequest::Restore {
        backup: backup.id,
        path: project.path.clone(),
        archive: archive.clone(),
        stack: !project.builtin,
    };
    match link.request(request, RUN_TIMEOUT).await {
        Ok(AgentReply::Restored) => Ok(()),
        Ok(AgentReply::Error { code, message }) => {
            let error = match code {
                AgentError::DeployRunning => BackupError::DeployRunning,
                _ => BackupError::AgentFailed,
            };
            Err((error, Some(message)))
        }
        Ok(_) => Err((BackupError::AgentFailed, None)),
        Err(err) => Err((request_error(err), None)),
    }
}

pub(crate) fn request_error(err: RequestError) -> BackupError {
    match err {
        RequestError::Disconnected => BackupError::ServerOffline,
        RequestError::TimedOut => BackupError::TimedOut,
    }
}

/// Why an archive could not be deleted.
pub(crate) enum Deletion {
    Offline,
    TimedOut,
    Failed(String),
}

impl Deletion {
    /// The answer to a deletion asked from the web.
    pub(crate) fn into_api(self) -> ApiError {
        match self {
            Self::Offline => ApiError::code(StatusCode::CONFLICT, "server_offline"),
            Self::TimedOut => ApiError::code(StatusCode::GATEWAY_TIMEOUT, "timeout"),
            Self::Failed(message) => {
                ApiError::code(StatusCode::BAD_GATEWAY, "agent_failed").with_detail(message)
            }
        }
    }

    /// What went wrong, for the hub's log.
    pub(crate) fn message(self) -> String {
        match self {
            Self::Failed(message) => message,
            Self::Offline => "the server went offline".to_owned(),
            Self::TimedOut => "the server took too long".to_owned(),
        }
    }
}

/// Deletes an archive on its server; one already gone counts as deleted.
pub(crate) async fn delete_archive(link: &AgentLink, location: &str) -> Result<(), Deletion> {
    let request = AgentRequest::DeleteBackup {
        archive: location.to_owned(),
    };
    match link.request(request, DELETE_TIMEOUT).await {
        Ok(AgentReply::Deleted)
        | Ok(AgentReply::Error {
            code: AgentError::NotFound,
            ..
        }) => Ok(()),
        Ok(AgentReply::Error { message, .. }) => Err(Deletion::Failed(message)),
        Ok(other) => Err(Deletion::Failed(format!("unexpected answer: {other:?}"))),
        Err(RequestError::Disconnected) => Err(Deletion::Offline),
        Err(RequestError::TimedOut) => Err(Deletion::TimedOut),
    }
}

/// Deletes the project's scheduled backups beyond the newest it keeps.
async fn prune_scheduled(state: &AppState, project: &ProjectSummary) {
    let old = match superseded(&state.db, project.id).await {
        Ok(old) => old,
        Err(err) => return tracing::warn!(%err, "cannot list old backups"),
    };
    let Some(link) = state.agent(project.server_id) else {
        return;
    };
    for (id, location) in old {
        if let Err(err) = delete_archive(&link, &location).await {
            let message = err.message();
            tracing::warn!(%location, %message, "cannot delete an old backup");
            continue;
        }
        match delete_row(&state.db, id).await {
            Ok(Some(project_id)) => state.publish(LiveEvent::BackupRemoved {
                backup_id: id,
                project_id,
            }),
            Ok(None) => {}
            Err(err) => tracing::warn!(%err, "cannot forget an old backup"),
        }
    }
}

/// Forgets the project's failed backups beyond the newest few.
async fn prune_failed(state: &AppState, project_id: Uuid) {
    match delete_old_failures(&state.db, project_id).await {
        Ok(ids) => {
            for backup_id in ids {
                state.publish(LiveEvent::BackupRemoved {
                    backup_id,
                    project_id,
                });
            }
        }
        Err(err) => tracing::warn!(%err, "cannot forget old failed backups"),
    }
}

/// Relays where a running backup or restore of one of `server_id`'s projects stands.
pub async fn progress(
    state: &AppState,
    server_id: Uuid,
    backup: Uuid,
    step: BackupStep,
    done: u64,
    total: u64,
) {
    let project: Result<Option<Uuid>, _> = sqlx::query_scalar(
        r"
        SELECT b.project_id FROM backups b JOIN projects p ON p.id = b.project_id
        WHERE b.id = $1 AND p.server_id = $2 AND (b.status = 'running' OR b.restore_status = 'running')",
    )
    .bind(backup)
    .bind(server_id)
    .fetch_optional(&state.db)
    .await;
    match project {
        Ok(Some(project_id)) => state.publish(LiveEvent::BackupProgress {
            backup_id: backup,
            project_id,
            step,
            done,
            total,
        }),
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot check a backup's progress"),
    }
}

// ---------------------------------------------------------------- schedule

/// When backups are due, apart from how many are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plan {
    pub frequency: BackupFrequency,
    pub minute: u16,
    pub weekday: u8,
}

/// The first time `plan` falls strictly after `after`.
pub(crate) fn next_run(plan: &Plan, after: Timestamp) -> Option<Timestamp> {
    let (hour, minute) = (plan.minute / 60, plan.minute % 60);
    let at = Time::from_hms(u8::try_from(hour).ok()?, u8::try_from(minute).ok()?, 0).ok()?;
    let today = Timestamp::from(UtcDateTime::new(after.date(), at));
    let day = time::Duration::days(1);
    match plan.frequency {
        BackupFrequency::Off => None,
        BackupFrequency::Daily => Some(if today > after { today } else { today + day }),
        BackupFrequency::Weekly => {
            let current = i64::from(after.date().weekday().number_days_from_monday());
            let ahead = (i64::from(plan.weekday) - current).rem_euclid(7);
            let at = today + day * i32::try_from(ahead).unwrap_or(0);
            Some(if at > after { at } else { at + day * 7 })
        }
    }
}

/// Looks for due backups every minute, and takes them.
pub async fn run_scheduler(state: AppState) {
    let mut tick = tokio::time::interval(SCHEDULER_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if let Err(err) = run_due(&state, Timestamp::now()).await {
            tracing::warn!(%err, "cannot run scheduled backups");
        }
    }
}

/// Starts the backups due at `now`. One whose server is offline (or whose
/// folder is missing, or which is busy) stays due: it runs once, as soon as
/// it can, then on schedule again.
async fn run_due(state: &AppState, now: Timestamp) -> sqlx::Result<()> {
    let due: Vec<ScheduleRow> = sqlx::query_as(concat!(
        "SELECT ",
        schedule_columns!(),
        " FROM backup_schedules WHERE frequency <> 'off' AND due_at <= $1"
    ))
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    for row in due {
        let Some(project) = projects::get_project(&state.db, row.project_id).await? else {
            continue;
        };
        let ready = project.state == ProjectState::Ready && project.found;
        if !ready || state.agent(project.server_id).is_none() {
            continue;
        }
        let Some(backup) = insert(&state.db, project.id, BackupTrigger::Scheduled, None).await?
        else {
            continue;
        };
        let schedule = row.into_schedule();
        let plan = Plan {
            frequency: schedule.frequency,
            minute: schedule.minute,
            weekday: schedule.weekday,
        };
        let next = next_run(&plan, now);
        sqlx::query("UPDATE backup_schedules SET due_at = $2 WHERE project_id = $1")
            .bind(project.id)
            .bind(next)
            .execute(&state.db)
            .await?;
        state.publish(LiveEvent::BackupScheduleUpdated {
            schedule: BackupSchedule {
                next_run: next,
                ..schedule
            },
        });
        state.publish(LiveEvent::BackupUpdated {
            backup: backup.clone(),
        });
        tokio::spawn(run(state.clone(), project, backup.id, None));
    }
    Ok(())
}

// ---------------------------------------------------------------- database

#[derive(FromRow)]
struct BackupRow {
    id: Uuid,
    project_id: Uuid,
    status: String,
    trigger: String,
    started_by: Option<String>,
    started_at: Timestamp,
    finished_at: Option<Timestamp>,
    location: Option<String>,
    size: Option<i64>,
    volumes: Vec<String>,
    folder_only: Option<String>,
    error: Option<String>,
    detail: Option<String>,
    restore_status: Option<String>,
    restored_by: Option<String>,
    restore_started_at: Option<Timestamp>,
    restore_finished_at: Option<Timestamp>,
    restore_error: Option<String>,
    restore_detail: Option<String>,
}

impl BackupRow {
    fn into_summary(self) -> BackupSummary {
        let restore = match (self.restore_status, self.restore_started_at) {
            (Some(status), Some(started_at)) => Some(RestoreSummary {
                status: parse(&status).unwrap_or(BackupStatus::Failed),
                started_by: self.restored_by,
                started_at,
                finished_at: self.restore_finished_at,
                error: self.restore_error.as_deref().and_then(parse),
                detail: self.restore_detail,
            }),
            _ => None,
        };
        BackupSummary {
            id: self.id,
            project_id: self.project_id,
            status: parse(&self.status).unwrap_or(BackupStatus::Failed),
            trigger: parse(&self.trigger).unwrap_or(BackupTrigger::Manual),
            started_by: self.started_by,
            started_at: self.started_at,
            finished_at: self.finished_at,
            location: self.location,
            size: self.size.and_then(|s| u64::try_from(s).ok()),
            volumes: self.volumes,
            folder_only: self.folder_only.as_deref().and_then(parse),
            error: self.error.as_deref().and_then(parse),
            detail: self.detail,
            restore,
        }
    }
}

/// A backup or a restore of it is running.
fn busy(backup: &BackupSummary) -> bool {
    backup.status == BackupStatus::Running
        || backup
            .restore
            .as_ref()
            .is_some_and(|r| r.status == BackupStatus::Running)
}

/// Whether a restore of the project is running: deploying it or switching its
/// version meanwhile is refused.
pub async fn restoring(db: &PgPool, project_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM backups WHERE project_id = $1 AND restore_status = 'running')",
    )
    .bind(project_id)
    .fetch_one(db)
    .await
}

pub(crate) async fn get_backup(db: &PgPool, id: Uuid) -> sqlx::Result<Option<BackupSummary>> {
    let row: Option<BackupRow> = sqlx::query_as(select!("WHERE b.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(BackupRow::into_summary))
}

/// A new running backup; none while a backup or restore of the project runs.
async fn insert(
    db: &PgPool,
    project_id: Uuid,
    trigger: BackupTrigger,
    user_id: Option<Uuid>,
) -> sqlx::Result<Option<BackupSummary>> {
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO backups (id, project_id, status, trigger, started_by) VALUES ($1, $2, 'running', $3, $4)",
    )
    .bind(id)
    .bind(project_id)
    .bind(name(&trigger))
    .bind(user_id)
    .execute(db)
    .await;
    match inserted {
        Err(sqlx::Error::Database(err)) if err.is_unique_violation() => return Ok(None),
        other => other?,
    };
    get_backup(db, id).await
}

pub(crate) fn clip(text: Option<String>) -> Option<String> {
    text.map(|t| t.chars().take(MAX_DETAIL).collect())
}

async fn finish(
    db: &PgPool,
    id: Uuid,
    result: &Result<Archived, Failure>,
) -> sqlx::Result<Option<BackupSummary>> {
    let query = sqlx::query(
        r"
        UPDATE backups
        SET status = $2, location = $3, size = $4, volumes = $5, folder_only = $6,
            error = $7, detail = $8, finished_at = now()
        WHERE id = $1 AND status = 'running'",
    )
    .bind(id);
    let query = match result {
        Ok(done) => query
            .bind(name(&BackupStatus::Succeeded))
            .bind(&done.location)
            .bind(i64::try_from(done.size).ok())
            .bind(&done.volumes)
            .bind(done.folder_only.as_ref().map(name))
            .bind(None::<String>)
            .bind(clip(done.detail.clone())),
        Err((error, detail)) => query
            .bind(name(&BackupStatus::Failed))
            .bind(None::<String>)
            .bind(None::<i64>)
            .bind(Vec::<String>::new())
            .bind(None::<String>)
            .bind(name(error))
            .bind(clip(detail.clone())),
    };
    query.execute(db).await?;
    get_backup(db, id).await
}

/// How marking a restore as started went.
enum Marked {
    Done(Box<BackupSummary>),
    /// Another backup or restore of the project runs.
    Busy,
    /// No such succeeded backup any more.
    Gone,
}

async fn start_restore(db: &PgPool, id: Uuid, user_id: Uuid) -> sqlx::Result<Marked> {
    let updated = sqlx::query(
        r"
        UPDATE backups
        SET restore_status = 'running', restored_by = $2, restore_started_at = now(),
            restore_finished_at = NULL, restore_error = NULL, restore_detail = NULL
        WHERE id = $1 AND status = 'succeeded' AND restore_status IS DISTINCT FROM 'running'",
    )
    .bind(id)
    .bind(user_id)
    .execute(db)
    .await;
    match updated {
        Err(sqlx::Error::Database(err)) if err.is_unique_violation() => Ok(Marked::Busy),
        Err(err) => Err(err),
        // Already being restored, or not a backup to restore.
        Ok(done) if done.rows_affected() == 0 => Ok(match get_backup(db, id).await? {
            Some(backup) if busy(&backup) => Marked::Busy,
            _ => Marked::Gone,
        }),
        Ok(_) => Ok(get_backup(db, id)
            .await?
            .map_or(Marked::Gone, |b| Marked::Done(Box::new(b)))),
    }
}

async fn finish_restore(
    db: &PgPool,
    id: Uuid,
    failure: Option<&Failure>,
) -> sqlx::Result<Option<BackupSummary>> {
    let status = match failure {
        None => BackupStatus::Succeeded,
        Some(_) => BackupStatus::Failed,
    };
    sqlx::query(
        r"
        UPDATE backups
        SET restore_status = $2, restore_error = $3, restore_detail = $4, restore_finished_at = now()
        WHERE id = $1 AND restore_status = 'running'",
    )
    .bind(id)
    .bind(name(&status))
    .bind(failure.map(|(error, _)| name(error)))
    .bind(clip(failure.and_then(|(_, detail)| detail.clone())))
    .execute(db)
    .await?;
    get_backup(db, id).await
}

/// Forgets a backup that is not running; its project when it did.
async fn delete_row(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        r"
        DELETE FROM backups
        WHERE id = $1 AND status <> 'running' AND restore_status IS DISTINCT FROM 'running'
        RETURNING project_id",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

/// The project's scheduled backups beyond the newest it keeps: id and file.
async fn superseded(db: &PgPool, project_id: Uuid) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        r"
        SELECT id, location FROM backups
        WHERE project_id = $1 AND trigger = 'scheduled' AND status = 'succeeded'
          AND location IS NOT NULL AND restore_status IS DISTINCT FROM 'running'
        ORDER BY started_at DESC
        -- Without a schedule (never the case after a scheduled backup), none.
        OFFSET COALESCE((SELECT keep FROM backup_schedules WHERE project_id = $1), 2147483647)",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

async fn delete_old_failures(db: &PgPool, project_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        r"
        DELETE FROM backups
        WHERE project_id = $1 AND status = 'failed' AND restore_status IS DISTINCT FROM 'running'
          AND id NOT IN (
            SELECT id FROM backups WHERE project_id = $1 AND status = 'failed'
            ORDER BY started_at DESC LIMIT $2
          )
        RETURNING id",
    )
    .bind(project_id)
    .bind(FAILED_KEPT)
    .fetch_all(db)
    .await
}

/// Marks the backups and restores that were running when the hub stopped as failed.
pub async fn interrupt_running(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE backups SET status = 'failed', error = 'interrupted', finished_at = now() WHERE status = 'running'",
    )
    .execute(db)
    .await?;
    sqlx::query(
        r"
        UPDATE backups SET restore_status = 'failed', restore_error = 'interrupted', restore_finished_at = now()
        WHERE restore_status = 'running'",
    )
    .execute(db)
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct ScheduleRow {
    project_id: Uuid,
    frequency: String,
    at_minute: i32,
    weekday: i32,
    keep: i32,
    due_at: Option<Timestamp>,
}

impl ScheduleRow {
    fn into_schedule(self) -> BackupSchedule {
        let frequency = parse(&self.frequency).unwrap_or(BackupFrequency::Off);
        BackupSchedule {
            project_id: self.project_id,
            frequency,
            minute: u16::try_from(self.at_minute).unwrap_or(0),
            weekday: u8::try_from(self.weekday).unwrap_or(0),
            keep: u32::try_from(self.keep).unwrap_or(1),
            next_run: self.due_at.filter(|_| frequency != BackupFrequency::Off),
        }
    }
}

async fn save_schedule(
    db: &PgPool,
    project_id: Uuid,
    plan: &Plan,
    keep: u32,
    due_at: Option<Timestamp>,
) -> sqlx::Result<BackupSchedule> {
    let row: ScheduleRow = sqlx::query_as(concat!(
        r"
        INSERT INTO backup_schedules (project_id, frequency, at_minute, weekday, keep, due_at, on_since)
        VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $2 = 'off' THEN NULL ELSE now() END)
        ON CONFLICT (project_id) DO UPDATE
        SET frequency = $2, at_minute = $3, weekday = $4, keep = $5, due_at = $6,
            -- Turned on now, or still on since then.
            on_since = CASE WHEN $2 = 'off' THEN NULL
                            ELSE COALESCE(backup_schedules.on_since, now()) END
        RETURNING ",
        schedule_columns!()
    ))
    .bind(project_id)
    .bind(name(&plan.frequency))
    .bind(i32::from(plan.minute))
    .bind(i32::from(plan.weekday))
    .bind(i32::try_from(keep).unwrap_or(i32::MAX))
    .bind(due_at)
    .fetch_one(db)
    .await?;
    Ok(row.into_schedule())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hinoko_protocol::HubMessage;
    use tokio::sync::mpsc;

    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn plan(frequency: BackupFrequency, minute: u16, weekday: u8) -> Plan {
        Plan {
            frequency,
            minute,
            weekday,
        }
    }

    #[test]
    fn plans_daily_runs() {
        let daily = plan(BackupFrequency::Daily, 3 * 60 + 30, 0);
        // 2026-12-12 is a Saturday.
        assert_eq!(
            next_run(&daily, at("2026-12-12T01:00:00Z")),
            Some(at("2026-12-12T03:30:00Z"))
        );
        assert_eq!(
            next_run(&daily, at("2026-12-12T03:30:00Z")),
            Some(at("2026-12-13T03:30:00Z"))
        );
        assert_eq!(
            next_run(&daily, at("2026-12-31T23:59:00Z")),
            Some(at("2027-01-01T03:30:00Z"))
        );
        assert_eq!(
            next_run(
                &plan(BackupFrequency::Off, 0, 0),
                at("2026-12-12T01:00:00Z")
            ),
            None
        );
    }

    #[test]
    fn plans_weekly_runs() {
        let monday = plan(BackupFrequency::Weekly, 2 * 60, 0);
        assert_eq!(
            next_run(&monday, at("2026-12-12T10:00:00Z")),
            Some(at("2026-12-14T02:00:00Z"))
        );
        // On the day, before and after the time.
        assert_eq!(
            next_run(&monday, at("2026-12-14T01:59:00Z")),
            Some(at("2026-12-14T02:00:00Z"))
        );
        assert_eq!(
            next_run(&monday, at("2026-12-14T02:00:00Z")),
            Some(at("2026-12-21T02:00:00Z"))
        );
        let sunday = plan(BackupFrequency::Weekly, 23 * 60, 6);
        assert_eq!(
            next_run(&sunday, at("2026-12-12T10:00:00Z")),
            Some(at("2026-12-13T23:00:00Z"))
        );
    }

    async fn project(db: &PgPool) -> (Uuid, Uuid, Uuid) {
        let server_id = projects::tests::server(db).await;
        let project_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state, found) VALUES ($1, $2, 'app', '/srv/app', 'ready', true)",
        )
        .bind(project_id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')")
            .bind(user_id)
            .execute(db)
            .await
            .unwrap();
        (project_id, server_id, user_id)
    }

    fn archived(location: &str) -> Result<Archived, Failure> {
        Ok(Archived {
            location: location.into(),
            size: 42,
            volumes: vec!["app_db".into()],
            folder_only: None,
            detail: None,
        })
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn runs_one_backup_or_restore_at_a_time(db: PgPool) {
        let (project_id, _, user_id) = project(&db).await;
        let first = insert(&db, project_id, BackupTrigger::Manual, Some(user_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.status, BackupStatus::Running);
        assert_eq!(first.started_by.as_deref(), Some("ada"));
        assert!(
            insert(&db, project_id, BackupTrigger::Scheduled, None)
                .await
                .unwrap()
                .is_none()
        );
        let done = finish(&db, first.id, &archived("/var/backups/hinoko/p/a.tar.gz"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (done.status, done.size, done.volumes.as_slice()),
            (
                BackupStatus::Succeeded,
                Some(42),
                ["app_db".to_owned()].as_slice()
            )
        );

        let Marked::Done(restoring) = start_restore(&db, first.id, user_id).await.unwrap() else {
            panic!("restore refused");
        };
        assert!(busy(&restoring));
        assert!(restoring_project(&db, project_id).await);
        // Neither a backup nor another restore meanwhile.
        assert!(
            insert(&db, project_id, BackupTrigger::Manual, None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            start_restore(&db, first.id, user_id).await.unwrap(),
            Marked::Busy
        ));
        assert_eq!(delete_row(&db, first.id).await.unwrap(), None);

        let failure = (BackupError::AgentFailed, Some("disk full".to_owned()));
        let ended = finish_restore(&db, first.id, Some(&failure))
            .await
            .unwrap()
            .unwrap();
        let restore = ended.restore.unwrap();
        assert_eq!(
            (restore.status, restore.error, restore.detail.as_deref()),
            (
                BackupStatus::Failed,
                Some(BackupError::AgentFailed),
                Some("disk full")
            )
        );
        assert!(!restoring_project(&db, project_id).await);
        assert!(
            insert(&db, project_id, BackupTrigger::Manual, None)
                .await
                .unwrap()
                .is_some()
        );
    }

    async fn restoring_project(db: &PgPool, project_id: Uuid) -> bool {
        restoring(db, project_id).await.unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn restores_only_succeeded_backups(db: PgPool) {
        let (project_id, _, user_id) = project(&db).await;
        let backup = insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        // Still being written.
        assert!(matches!(
            start_restore(&db, backup.id, user_id).await.unwrap(),
            Marked::Busy
        ));
        finish(&db, backup.id, &Err((BackupError::ServerOffline, None)))
            .await
            .unwrap();
        assert!(matches!(
            start_restore(&db, backup.id, user_id).await.unwrap(),
            Marked::Gone
        ));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn interrupts_what_ran_before_a_restart(db: PgPool) {
        let (project_id, _, user_id) = project(&db).await;
        let other = {
            let (id, ..) = project_on_new_server(&db).await;
            id
        };
        let backup = insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        let restored = insert(&db, other, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        finish(
            &db,
            restored.id,
            &archived("/var/backups/hinoko/p/b.tar.gz"),
        )
        .await
        .unwrap();
        start_restore(&db, restored.id, user_id).await.unwrap();
        interrupt_running(&db).await.unwrap();
        let backup = get_backup(&db, backup.id).await.unwrap().unwrap();
        assert_eq!(
            (backup.status, backup.error),
            (BackupStatus::Failed, Some(BackupError::Interrupted))
        );
        let restore = get_backup(&db, restored.id)
            .await
            .unwrap()
            .unwrap()
            .restore
            .unwrap();
        assert_eq!(
            (restore.status, restore.error),
            (BackupStatus::Failed, Some(BackupError::Interrupted))
        );
    }

    async fn project_on_new_server(db: &PgPool) -> (Uuid, Uuid) {
        let server_id: Uuid = sqlx::query_scalar("SELECT id FROM servers LIMIT 1")
            .fetch_one(db)
            .await
            .unwrap();
        let project_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state, found) VALUES ($1, $2, 'other', '/srv/other', 'ready', true)",
        )
        .bind(project_id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
        (project_id, server_id)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn forgets_old_failures(db: PgPool) {
        let (project_id, ..) = project(&db).await;
        for _ in 0..FAILED_KEPT + 3 {
            let b = insert(&db, project_id, BackupTrigger::Manual, None)
                .await
                .unwrap()
                .unwrap();
            finish(&db, b.id, &Err((BackupError::TimedOut, None)))
                .await
                .unwrap();
        }
        assert_eq!(delete_old_failures(&db, project_id).await.unwrap().len(), 3);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM backups")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, FAILED_KEPT);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn says_when_a_deployment_still_runs(db: PgPool) {
        let (project_id, server_id, user_id) = project(&db).await;
        let backup = insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        let archived = archived("/var/backups/hinoko/x/1.tar.gz");
        let backup = finish(&db, backup.id, &archived).await.unwrap().unwrap();
        let project = projects::get_project(&db, project_id)
            .await
            .unwrap()
            .unwrap();
        let state = AppState::new(db.clone(), false);
        // An agent whose folder is taken by a deployment the hub lost.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        state.attach_agent(server_id, link.clone());
        tokio::spawn(async move {
            while let Some(HubMessage::Request { id, .. }) = rx.recv().await {
                let refused = AgentReply::Error {
                    code: AgentError::DeployRunning,
                    message: "still runs".into(),
                };
                link.resolve(id, refused);
            }
        });
        let Marked::Done(backup) = start_restore(&db, backup.id, user_id).await.unwrap() else {
            panic!("the restore did not start");
        };
        run_restore(state, project, *backup.clone(), user_id).await;
        let backup = get_backup(&db, backup.id).await.unwrap().unwrap();
        let restore = backup.restore.unwrap();
        assert_eq!(restore.status, BackupStatus::Failed);
        assert_eq!(restore.error, Some(BackupError::DeployRunning));
        assert_eq!(restore.detail.as_deref(), Some("still runs"));
    }

    /// An agent that backs up and deletes on request; records what it deleted.
    fn fake_agent(state: &AppState, server_id: Uuid) -> Arc<Mutex<Vec<String>>> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        state.attach_agent(server_id, link.clone());
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let seen = deleted.clone();
        tokio::spawn(async move {
            while let Some(HubMessage::Request { id, request }) = rx.recv().await {
                let reply = match request {
                    AgentRequest::Backup {
                        backup, project, ..
                    } => AgentReply::BackedUp {
                        archive: format!("/var/backups/hinoko/{project}/{backup}.tar.gz"),
                        size: 7,
                        volumes: Vec::new(),
                        folder_only: Some(FolderOnly::NoDocker),
                        detail: None,
                    },
                    AgentRequest::DeleteBackup { archive } => {
                        seen.lock().unwrap().push(archive);
                        AgentReply::Deleted
                    }
                    _ => AgentReply::Error {
                        code: AgentError::Other,
                        message: "unexpected".into(),
                    },
                };
                link.resolve(id, reply);
            }
        });
        deleted
    }

    async fn wait_until_idle(db: &PgPool) {
        for _ in 0..200 {
            let running: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM backups WHERE status = 'running')",
            )
            .fetch_one(db)
            .await
            .unwrap();
            if !running {
                // Let the pruning after it end too.
                tokio::time::sleep(Duration::from_millis(100)).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the backup never ended");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn runs_due_backups_once_and_keeps_the_newest(db: PgPool) {
        let (project_id, server_id, _) = project(&db).await;
        let state = AppState::new(db.clone(), false);
        let daily = plan(BackupFrequency::Daily, 3 * 60, 0);
        // Due since yesterday: the server was offline.
        save_schedule(&db, project_id, &daily, 2, Some(at("2026-12-11T03:00:00Z")))
            .await
            .unwrap();
        let now = at("2026-12-12T10:00:00Z");
        run_due(&state, now).await.unwrap();
        let count = || async {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM backups")
                .fetch_one(&db)
                .await
                .unwrap()
        };
        assert_eq!(count().await, 0, "the server is offline: still due");

        let deleted = fake_agent(&state, server_id);
        // A manual backup is never pruned.
        let manual = insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        finish(
            &db,
            manual.id,
            &archived("/var/backups/hinoko/p/manual.tar.gz"),
        )
        .await
        .unwrap();
        run_due(&state, now).await.unwrap();
        wait_until_idle(&db).await;
        assert_eq!(count().await, 2);
        let due: Option<Timestamp> = sqlx::query_scalar("SELECT due_at FROM backup_schedules")
            .fetch_one(&db)
            .await
            .unwrap();
        // Caught up once, then on schedule again.
        assert_eq!(due, Some(at("2026-12-13T03:00:00Z")));
        run_due(&state, now).await.unwrap();
        assert_eq!(count().await, 2);

        // Two more scheduled runs: only the newest two scheduled ones stay.
        let mut first: Option<String> = None;
        for day in ["2026-12-13T03:00:00Z", "2026-12-14T03:00:00Z"] {
            if first.is_none() {
                first =
                    sqlx::query_scalar("SELECT location FROM backups WHERE trigger = 'scheduled'")
                        .fetch_one(&db)
                        .await
                        .unwrap();
            }
            run_due(&state, at(day)).await.unwrap();
            wait_until_idle(&db).await;
        }
        // Pruning follows the backup, in its task: wait for the row to go.
        let mut kept: Vec<(String, String)> = Vec::new();
        for _ in 0..250 {
            kept = sqlx::query_as("SELECT trigger, status FROM backups ORDER BY started_at")
                .fetch_all(&db)
                .await
                .unwrap();
            if kept.iter().filter(|(t, _)| t == "scheduled").count() <= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            kept.iter().filter(|(t, _)| t == "scheduled").count(),
            2,
            "{kept:?}"
        );
        assert!(kept.iter().any(|(t, _)| t == "manual"));
        assert_eq!(*deleted.lock().unwrap(), vec![first.unwrap()]);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn relays_progress_of_the_server_s_own_backups(db: PgPool) {
        let (project_id, server_id, _) = project(&db).await;
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let backup = insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        progress(&state, Uuid::new_v4(), backup.id, BackupStep::Folder, 1, 2).await;
        progress(&state, server_id, backup.id, BackupStep::Folder, 2, 4).await;
        match &live.try_recv().unwrap().event {
            LiveEvent::BackupProgress { done, total, .. } => assert_eq!((*done, *total), (2, 4)),
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(live.try_recv().is_err());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_when_a_schedule_was_turned_on(db: PgPool) {
        let (project_id, _, _) = project(&db).await;
        let on_since = || async {
            sqlx::query_scalar::<_, Option<Timestamp>>(
                "SELECT on_since FROM backup_schedules WHERE project_id = $1",
            )
            .bind(project_id)
            .fetch_one(&db)
            .await
            .unwrap()
        };
        let daily = plan(BackupFrequency::Daily, 180, 0);
        save_schedule(&db, project_id, &daily, 7, None)
            .await
            .unwrap();
        let first = on_since().await.expect("on since now");
        let weekly = plan(BackupFrequency::Weekly, 180, 2);
        save_schedule(&db, project_id, &weekly, 7, None)
            .await
            .unwrap();
        assert_eq!(on_since().await, Some(first), "still on");
        let off = plan(BackupFrequency::Off, 180, 0);
        save_schedule(&db, project_id, &off, 7, None).await.unwrap();
        assert_eq!(on_since().await, None);
        save_schedule(&db, project_id, &daily, 7, None)
            .await
            .unwrap();
        assert!(on_since().await.is_some_and(|t| t >= first));
    }

    #[test]
    fn stores_enums_by_name() {
        assert_eq!(name(&BackupTrigger::Scheduled), "scheduled");
        assert_eq!(name(&FolderOnly::ComposeFailed), "compose_failed");
        assert_eq!(
            parse::<BackupFrequency>("weekly"),
            Some(BackupFrequency::Weekly)
        );
    }
}
