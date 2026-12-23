//! Backups of the hub's own database: a custom-format `pg_dump`, run by the
//! hub's own agent in the database's container and read back with
//! `pg_restore --list`, kept in that agent's backup folder (`hub/`) on the
//! hub's machine; on demand, or on a schedule that keeps the newest.
//!
//! One runs at a time (a unique index). Like project backups, they run in the
//! background; one cut short by the agent disconnecting fails, and so does one
//! the hub was running when it stopped. A dump that fails or does not read
//! back leaves no file, so it never takes the place of a good one: only
//! succeeded scheduled backups count towards the number kept.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use hinoko_protocol::{
    ActivityKind, AgentReply, AgentRequest, BackupError, BackupFrequency, BackupScheduleUpdate,
    BackupStatus, BackupTrigger, HubBackupSchedule, HubBackupSummary, LiveEvent, Timestamp,
};
use sqlx::{FromRow, PgPool, postgres::PgConnectOptions};
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    backups::{
        self, Deletion, FAILED_KEPT, Failure, MAX_KEEP, Plan, RUN_TIMEOUT, SCHEDULER_EVERY, clip,
        next_run, request_error,
    },
    http::error::ApiError,
    projects::deployments::{name, parse},
    state::AppState,
};

/// Most backups listed.
const LISTED: i64 = 1_000;
/// The schedule the hub has until one is saved: backups by hand only.
const NO_SCHEDULE: HubBackupSchedule = HubBackupSchedule {
    frequency: BackupFrequency::Off,
    minute: 3 * 60,
    weekday: 0,
    keep: 7,
    next_run: None,
};

macro_rules! select {
    ($rest:literal) => {
        concat!(
            r"
            SELECT b.id, b.server_id, b.status, b.trigger, u.username AS started_by,
                   b.started_at, b.finished_at, b.location, b.size, b.error, b.detail
            FROM hub_backups b
            LEFT JOIN users u ON u.id = b.started_by ",
            $rest
        )
    };
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/hub-backups", get(list).post(start))
        .route("/hub-backups/schedule", get(schedule).put(set_schedule))
        .route("/hub-backups/{id}", delete(remove))
}

// ---------------------------------------------------------------- routes

/// The hub's backups, newest first.
async fn list(State(state): State<AppState>) -> Result<Json<Vec<HubBackupSummary>>, ApiError> {
    let rows: Vec<HubBackupRow> = sqlx::query_as(select!("ORDER BY b.started_at DESC LIMIT $1"))
        .bind(LISTED)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter().map(HubBackupRow::into_summary).collect(),
    ))
}

/// Backs the hub's database up now.
async fn start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<(StatusCode, Json<HubBackupSummary>), ApiError> {
    let server_id = hub_agent(&state)?;
    let backup = insert(&state.db, server_id, BackupTrigger::Manual, Some(user.id))
        .await?
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "hub_backup_running"))?;
    state.publish(LiveEvent::HubBackupUpdated {
        backup: backup.clone(),
    });
    tokio::spawn(run(state.clone(), backup.id, server_id, Some(user.id)));
    Ok((StatusCode::ACCEPTED, Json(backup)))
}

/// Deletes the dump from the hub's machine, then forgets the backup.
async fn remove(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let backup = get_backup(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if backup.status == BackupStatus::Running {
        return Err(ApiError::code(StatusCode::CONFLICT, "hub_backup_running"));
    }
    // With its server removed from hinoko, the file is out of reach: forgotten only.
    if let (Some(location), Some(server_id)) = (&backup.location, backup.server_id) {
        let link = state
            .agent(server_id)
            .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "server_offline"))?;
        backups::delete_archive(&link, location)
            .await
            .map_err(Deletion::into_api)?;
    }
    if delete_row(&state.db, id).await? {
        state.publish(LiveEvent::HubBackupRemoved { backup_id: id });
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn schedule(State(state): State<AppState>) -> Result<Json<HubBackupSchedule>, ApiError> {
    Ok(Json(load_schedule(&state.db).await?))
}

async fn set_schedule(
    State(state): State<AppState>,
    Json(body): Json<BackupScheduleUpdate>,
) -> Result<Json<HubBackupSchedule>, ApiError> {
    if body.minute >= 24 * 60 || body.weekday > 6 || body.keep == 0 || body.keep > MAX_KEEP {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_schedule"));
    }
    let plan = Plan {
        frequency: body.frequency,
        minute: body.minute,
        weekday: body.weekday,
    };
    let schedule = save_schedule(
        &state.db,
        &plan,
        body.keep,
        next_run(&plan, Timestamp::now()),
    )
    .await?;
    state.publish(LiveEvent::HubBackupScheduleUpdated {
        schedule: schedule.clone(),
    });
    Ok(Json(schedule))
}

/// The server of the hub's own agent, when it can dump the database.
fn hub_agent(state: &AppState) -> Result<Uuid, ApiError> {
    let server_id = state
        .hub_server()
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "no_hub_agent"))?;
    if !state.proxies.capabilities(server_id).backup_files {
        return Err(ApiError::code(StatusCode::CONFLICT, "agent_outdated"));
    }
    Ok(server_id)
}

// ---------------------------------------------------------------- running

/// The database to dump, as the hub connects to it: the host is the Compose
/// service of its container.
struct Target {
    service: String,
    user: String,
    database: String,
}

impl Target {
    fn of(options: &PgConnectOptions) -> Self {
        let user = options.get_username().to_owned();
        Self {
            service: options.get_host().to_owned(),
            // Postgres's own default: the database named after the role.
            database: options.get_database().unwrap_or(&user).to_owned(),
            user,
        }
    }
}

/// Takes a backup, in the background, then keeps the newest scheduled ones.
async fn run(state: AppState, id: Uuid, server_id: Uuid, user: Option<Uuid>) {
    let result = take(&state, id, server_id).await;
    match finish(&state.db, id, &result).await {
        Ok(Some(backup)) => {
            state.publish(LiveEvent::HubBackupUpdated {
                backup: backup.clone(),
            });
            let kind = match backup.status {
                BackupStatus::Succeeded => ActivityKind::HubBackupSucceeded,
                _ => ActivityKind::HubBackupFailed,
            };
            let mut ended = Entry::new(kind)
                .server(server_id)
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
                prune_scheduled(&state).await;
            }
        }
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, "cannot store the end of a hub backup"),
    }
    prune_failed(&state).await;
}

async fn take(state: &AppState, id: Uuid, server_id: Uuid) -> Result<(String, u64), Failure> {
    let Some(link) = state.agent(server_id) else {
        return Err((BackupError::ServerOffline, None));
    };
    let target = Target::of(&state.db.connect_options());
    let request = AgentRequest::DumpHub {
        backup: id,
        service: target.service,
        user: target.user,
        database: target.database,
    };
    match link.request(request, RUN_TIMEOUT).await {
        Ok(AgentReply::Dumped { archive, size }) => Ok((archive, size)),
        Ok(AgentReply::Error { message, .. }) => Err((BackupError::AgentFailed, Some(message))),
        Ok(_) => Err((BackupError::AgentFailed, None)),
        Err(err) => Err((request_error(err), None)),
    }
}

/// Deletes the scheduled backups beyond the newest kept.
async fn prune_scheduled(state: &AppState) {
    let old = match superseded(&state.db).await {
        Ok(old) => old,
        Err(err) => return tracing::warn!(%err, "cannot list old hub backups"),
    };
    for (id, server_id, location) in old {
        let Some(link) = state.agent(server_id) else {
            continue;
        };
        if let Err(err) = backups::delete_archive(&link, &location).await {
            let message = err.message();
            tracing::warn!(%location, %message, "cannot delete an old hub backup");
            continue;
        }
        match delete_row(&state.db, id).await {
            Ok(true) => state.publish(LiveEvent::HubBackupRemoved { backup_id: id }),
            Ok(false) => {}
            Err(err) => tracing::warn!(%err, "cannot forget an old hub backup"),
        }
    }
}

/// Forgets the failed backups beyond the newest few.
async fn prune_failed(state: &AppState) {
    match delete_old_failures(&state.db).await {
        Ok(ids) => {
            for backup_id in ids {
                state.publish(LiveEvent::HubBackupRemoved { backup_id });
            }
        }
        Err(err) => tracing::warn!(%err, "cannot forget old failed hub backups"),
    }
}

// ---------------------------------------------------------------- schedule

/// Looks for a due backup every minute, and takes it.
pub async fn run_scheduler(state: AppState) {
    let mut tick = tokio::time::interval(SCHEDULER_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if let Err(err) = run_due(&state, Timestamp::now()).await {
            tracing::warn!(%err, "cannot run the hub's scheduled backup");
        }
    }
}

/// Starts the backup due at `now`. One due while the hub's agent is offline,
/// too old, or busy with another one stays due: it runs once, as soon as it
/// can, then on schedule again.
async fn run_due(state: &AppState, now: Timestamp) -> sqlx::Result<()> {
    let due: Option<ScheduleRow> = sqlx::query_as(
        "SELECT frequency, at_minute, weekday, keep, due_at FROM hub_backup_schedule WHERE frequency <> 'off' AND due_at <= $1",
    )
    .bind(now)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = due else {
        return Ok(());
    };
    let Ok(server_id) = hub_agent(state) else {
        return Ok(());
    };
    let Some(backup) = insert(&state.db, server_id, BackupTrigger::Scheduled, None).await? else {
        return Ok(());
    };
    let schedule = row.into_schedule();
    let plan = Plan {
        frequency: schedule.frequency,
        minute: schedule.minute,
        weekday: schedule.weekday,
    };
    let next = next_run(&plan, now);
    sqlx::query("UPDATE hub_backup_schedule SET due_at = $1")
        .bind(next)
        .execute(&state.db)
        .await?;
    state.publish(LiveEvent::HubBackupScheduleUpdated {
        schedule: HubBackupSchedule {
            next_run: next,
            ..schedule
        },
    });
    state.publish(LiveEvent::HubBackupUpdated {
        backup: backup.clone(),
    });
    tokio::spawn(run(state.clone(), backup.id, server_id, None));
    Ok(())
}

// ---------------------------------------------------------------- database

#[derive(FromRow)]
struct HubBackupRow {
    id: Uuid,
    server_id: Option<Uuid>,
    status: String,
    trigger: String,
    started_by: Option<String>,
    started_at: Timestamp,
    finished_at: Option<Timestamp>,
    location: Option<String>,
    size: Option<i64>,
    error: Option<String>,
    detail: Option<String>,
}

impl HubBackupRow {
    fn into_summary(self) -> HubBackupSummary {
        HubBackupSummary {
            id: self.id,
            status: parse(&self.status).unwrap_or(BackupStatus::Failed),
            trigger: parse(&self.trigger).unwrap_or(BackupTrigger::Manual),
            started_by: self.started_by,
            started_at: self.started_at,
            finished_at: self.finished_at,
            server_id: self.server_id,
            location: self.location,
            size: self.size.and_then(|s| u64::try_from(s).ok()),
            error: self.error.as_deref().and_then(parse),
            detail: self.detail,
        }
    }
}

pub(crate) async fn get_backup(db: &PgPool, id: Uuid) -> sqlx::Result<Option<HubBackupSummary>> {
    let row: Option<HubBackupRow> = sqlx::query_as(select!("WHERE b.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(HubBackupRow::into_summary))
}

/// A new running backup; none while another one runs.
async fn insert(
    db: &PgPool,
    server_id: Uuid,
    trigger: BackupTrigger,
    user_id: Option<Uuid>,
) -> sqlx::Result<Option<HubBackupSummary>> {
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO hub_backups (id, server_id, status, trigger, started_by) VALUES ($1, $2, 'running', $3, $4)",
    )
    .bind(id)
    .bind(server_id)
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

async fn finish(
    db: &PgPool,
    id: Uuid,
    result: &Result<(String, u64), Failure>,
) -> sqlx::Result<Option<HubBackupSummary>> {
    let query = sqlx::query(
        r"
        UPDATE hub_backups
        SET status = $2, location = $3, size = $4, error = $5, detail = $6, finished_at = now()
        WHERE id = $1 AND status = 'running'",
    )
    .bind(id);
    let query = match result {
        Ok((location, size)) => query
            .bind(name(&BackupStatus::Succeeded))
            .bind(location)
            .bind(i64::try_from(*size).ok())
            .bind(None::<String>)
            .bind(None::<String>),
        Err((error, detail)) => query
            .bind(name(&BackupStatus::Failed))
            .bind(None::<String>)
            .bind(None::<i64>)
            .bind(name(error))
            .bind(clip(detail.clone())),
    };
    query.execute(db).await?;
    get_backup(db, id).await
}

/// Forgets a backup that is not running; whether it did.
async fn delete_row(db: &PgPool, id: Uuid) -> sqlx::Result<bool> {
    let deleted = sqlx::query("DELETE FROM hub_backups WHERE id = $1 AND status <> 'running'")
        .bind(id)
        .execute(db)
        .await?;
    Ok(deleted.rows_affected() > 0)
}

/// The scheduled backups beyond the newest kept, on a server still known:
/// id, server and file.
async fn superseded(db: &PgPool) -> sqlx::Result<Vec<(Uuid, Uuid, String)>> {
    sqlx::query_as(
        r"
        SELECT id, server_id, location FROM (
            SELECT id, server_id, location FROM hub_backups
            WHERE trigger = 'scheduled' AND status = 'succeeded' AND location IS NOT NULL
            ORDER BY started_at DESC
            OFFSET COALESCE((SELECT keep FROM hub_backup_schedule), 2147483647)
        ) old
        WHERE server_id IS NOT NULL",
    )
    .fetch_all(db)
    .await
}

async fn delete_old_failures(db: &PgPool) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        r"
        DELETE FROM hub_backups
        WHERE status = 'failed'
          AND id NOT IN (
            SELECT id FROM hub_backups WHERE status = 'failed'
            ORDER BY started_at DESC LIMIT $1
          )
        RETURNING id",
    )
    .bind(FAILED_KEPT)
    .fetch_all(db)
    .await
}

/// Marks the backups that were running when the hub stopped as failed.
pub async fn interrupt_running(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE hub_backups SET status = 'failed', error = 'interrupted', finished_at = now() WHERE status = 'running'",
    )
    .execute(db)
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct ScheduleRow {
    frequency: String,
    at_minute: i32,
    weekday: i32,
    keep: i32,
    due_at: Option<Timestamp>,
}

impl ScheduleRow {
    fn into_schedule(self) -> HubBackupSchedule {
        let frequency = parse(&self.frequency).unwrap_or(BackupFrequency::Off);
        HubBackupSchedule {
            frequency,
            minute: u16::try_from(self.at_minute).unwrap_or(0),
            weekday: u8::try_from(self.weekday).unwrap_or(0),
            keep: u32::try_from(self.keep).unwrap_or(1),
            next_run: self.due_at.filter(|_| frequency != BackupFrequency::Off),
        }
    }
}

async fn load_schedule(db: &PgPool) -> sqlx::Result<HubBackupSchedule> {
    let row: Option<ScheduleRow> = sqlx::query_as(
        "SELECT frequency, at_minute, weekday, keep, due_at FROM hub_backup_schedule",
    )
    .fetch_optional(db)
    .await?;
    Ok(row.map_or(NO_SCHEDULE, ScheduleRow::into_schedule))
}

async fn save_schedule(
    db: &PgPool,
    plan: &Plan,
    keep: u32,
    due_at: Option<Timestamp>,
) -> sqlx::Result<HubBackupSchedule> {
    let row: ScheduleRow = sqlx::query_as(
        r"
        INSERT INTO hub_backup_schedule (id, frequency, at_minute, weekday, keep, due_at)
        VALUES (true, $1, $2, $3, $4, $5)
        ON CONFLICT (id) DO UPDATE
        SET frequency = $1, at_minute = $2, weekday = $3, keep = $4, due_at = $5
        RETURNING frequency, at_minute, weekday, keep, due_at",
    )
    .bind(name(&plan.frequency))
    .bind(i32::from(plan.minute))
    .bind(i32::from(plan.weekday))
    .bind(i32::try_from(keep).unwrap_or(i32::MAX))
    .bind(due_at)
    .fetch_one(db)
    .await?;
    Ok(row.into_schedule())
}

/// The database a `DATABASE_URL` names, for tests.
#[cfg(test)]
fn target(url: &str) -> Target {
    use std::str::FromStr;
    Target::of(&PgConnectOptions::from_str(url).unwrap())
}

#[cfg(test)]
mod tests;
