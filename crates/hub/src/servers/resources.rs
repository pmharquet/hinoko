//! What a server's charts don't show (`/api/servers/{id}/resources`): its
//! inodes and Docker's disk use, as its agent last reported them every hour
//! (`disk_reports`), the processes its kernel killed for lack of memory
//! (`oom_kills`, kept as long as the metrics), and when its disk is full at
//! the trend of the last 7 days (`forecast`).
//!
//! The alerts drawn from them are here too: a disk full within
//! `FILLING_OPENS`, an out-of-memory kill within `OOM_WINDOW`, and CPU time
//! stolen by the hypervisor over `STEAL_WINDOW`.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use hinoko_protocol::{
    AlertKind, DiskForecast, DiskReport, DockerDiskUsage, OomKill, SAMPLE_INTERVAL_SECS,
    ServerResources, ServerSummary, Timestamp,
};
use sqlx::{FromRow, PgPool, types::Json as Jsonb};
use time::Duration;
use uuid::Uuid;

use crate::{
    alerts::Condition,
    http::error::ApiError,
    servers::{
        db,
        forecast::{self, Trend},
    },
    state::AppState,
};

/// How long the out-of-memory kills of a server are listed.
const KILLS_LISTED: Duration = Duration::days(7);
/// Most out-of-memory kills listed.
const MOST_KILLS: i64 = 50;
/// How long a disk's trend is kept before it is drawn again.
const TREND_KEPT: Duration = Duration::minutes(15);
/// A disk full within this opens an alert…
const FILLING_OPENS: Duration = Duration::days(7);
/// …which holds until it is full later than this…
const FILLING_HOLDS: Duration = Duration::days(8);
/// …as told by a server whose last sample is not older than this.
const FILLING_FRESH: Duration = Duration::hours(1);
/// An out-of-memory kill keeps its alert open this long.
const OOM_WINDOW: Duration = Duration::hours(1);
/// The CPU time stolen is averaged over this long…
const STEAL_WINDOW: Duration = Duration::minutes(15);
/// …from at least this many samples, half of what the window holds.
const STEAL_SAMPLES: i64 = STEAL_WINDOW.whole_seconds() / SAMPLE_INTERVAL_SECS.cast_signed() / 2;
/// Its alert opens above this share of the CPU time…
const STEAL_OPENS: f64 = 10.0;
/// …and holds above this one.
const STEAL_HOLDS: f64 = 5.0;

pub fn router() -> Router<AppState> {
    Router::new().route("/servers/{id}/resources", get(get_one))
}

async fn get_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerResources>, ApiError> {
    let Some(server) = db::get_server(&state.db, id, state.is_online(id)).await? else {
        return Err(ApiError::not_found());
    };
    let now = Timestamp::now();
    Ok(Json(ServerResources {
        server_id: id,
        disk: stored_disk(&state.db, id).await?,
        forecast: forecast_of(&state, &server, now).await?,
        oom_kills: kills_since(&state.db, id, state.server_date(id, now) - KILLS_LISTED).await?,
    }))
}

// ---------------------------------------------------------------- disk reports

/// Keeps what the agent of `server_id` found, replacing its last report
/// unless that one is newer.
pub async fn disk_reported(db: &PgPool, server_id: Uuid, report: &DiskReport) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO disk_reports (server_id, checked_at, inodes_used, inodes_total, docker) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (server_id) DO UPDATE \
         SET checked_at = EXCLUDED.checked_at, inodes_used = EXCLUDED.inodes_used, \
             inodes_total = EXCLUDED.inodes_total, docker = EXCLUDED.docker \
         WHERE disk_reports.checked_at <= EXCLUDED.checked_at",
    )
    .bind(server_id)
    .bind(report.checked_at)
    .bind(report.inodes_used.map(to_i64))
    .bind(report.inodes_total.map(to_i64))
    .bind(report.docker.map(Jsonb))
    .execute(db)
    .await?;
    Ok(())
}

async fn stored_disk(db: &PgPool, server_id: Uuid) -> sqlx::Result<Option<DiskReport>> {
    #[derive(FromRow)]
    struct Row {
        checked_at: Timestamp,
        inodes_used: Option<i64>,
        inodes_total: Option<i64>,
        docker: Option<Jsonb<DockerDiskUsage>>,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT checked_at, inodes_used, inodes_total, docker FROM disk_reports WHERE server_id = $1",
    )
    .bind(server_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| DiskReport {
        checked_at: r.checked_at,
        inodes_used: r.inodes_used.and_then(|v| u64::try_from(v).ok()),
        inodes_total: r.inodes_total.and_then(|v| u64::try_from(v).ok()),
        docker: r.docker.map(|d| d.0),
    }))
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

// ---------------------------------------------------------------- out-of-memory kills

/// Keeps the kills the agent of `server_id` told of.
pub async fn oom_killed(db: &PgPool, server_id: Uuid, kills: &[OomKill]) -> sqlx::Result<()> {
    if kills.is_empty() {
        return Ok(());
    }
    let at: Vec<Timestamp> = kills.iter().map(|k| k.at).collect();
    let process: Vec<Option<&str>> = kills.iter().map(|k| k.process.as_deref()).collect();
    let pid: Vec<Option<i32>> = kills
        .iter()
        .map(|k| k.pid.and_then(|p| i32::try_from(p).ok()))
        .collect();
    let container: Vec<Option<&str>> = kills.iter().map(|k| k.container.as_deref()).collect();
    sqlx::query(
        "INSERT INTO oom_kills (server_id, at, process, pid, container) \
         SELECT $1, * FROM UNNEST($2::timestamptz[], $3::text[], $4::int4[], $5::text[])",
    )
    .bind(server_id)
    .bind(at)
    .bind(process)
    .bind(pid)
    .bind(container)
    .execute(db)
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct KillRow {
    at: Timestamp,
    process: Option<String>,
    pid: Option<i32>,
    container: Option<String>,
}

impl From<KillRow> for OomKill {
    fn from(r: KillRow) -> Self {
        Self {
            at: r.at,
            process: r.process,
            pid: r.pid.and_then(|p| u32::try_from(p).ok()),
            container: r.container,
        }
    }
}

/// The kills on the server since `since` on its own clock, the newest first.
///
/// Those dated past its present are listed too: they are the last ones of a
/// server whose clock was just set back.
async fn kills_since(db: &PgPool, server_id: Uuid, since: Timestamp) -> sqlx::Result<Vec<OomKill>> {
    let rows: Vec<KillRow> = sqlx::query_as(
        "SELECT at, process, pid, container FROM oom_kills \
         WHERE server_id = $1 AND at >= $2 ORDER BY at DESC, id DESC LIMIT $3",
    )
    .bind(server_id)
    .bind(since)
    .bind(MOST_KILLS)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(OomKill::from).collect())
}

/// Deletes the kills older than `before`, with the metrics.
pub async fn prune_kills(db: &PgPool, before: Timestamp) -> sqlx::Result<u64> {
    let done = sqlx::query("DELETE FROM oom_kills WHERE at < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

// ---------------------------------------------------------------- forecast

/// The trend of each server's disk, drawn at most every `TREND_KEPT`: it
/// reads a week of samples.
#[derive(Default)]
pub struct Trends {
    drawn: Mutex<HashMap<Uuid, (Timestamp, Trend)>>,
}

impl Trends {
    fn kept(&self, server_id: Uuid, now: Timestamp) -> Option<Trend> {
        let drawn = self.drawn.lock().expect("trends lock poisoned");
        drawn
            .get(&server_id)
            .filter(|(at, _)| now - *at < TREND_KEPT)
            .map(|(_, trend)| *trend)
    }

    fn keep(&self, server_id: Uuid, now: Timestamp, trend: Trend) {
        let mut drawn = self.drawn.lock().expect("trends lock poisoned");
        drawn.retain(|_, (at, _)| now - *at < TREND_KEPT);
        drawn.insert(server_id, (now, trend));
    }
}

/// The disk use of the server since the `forecast::LOOK_BACK` before `until`,
/// on its own clock, but not what is dated ahead of `now`: an hourly average.
async fn disk_use(
    db: &PgPool,
    server_id: Uuid,
    until: Timestamp,
    now: Timestamp,
) -> sqlx::Result<Vec<(Timestamp, f64)>> {
    let since = until - forecast::LOOK_BACK;
    sqlx::query_as(
        "SELECT date_bin('1 hour', ts, $2) AS hour, avg(disk_used)::float8 \
         FROM metrics WHERE server_id = $1 AND ts >= $2 AND ts <= $3 \
         GROUP BY hour ORDER BY hour",
    )
    .bind(server_id)
    .bind(since)
    .bind(now)
    .fetch_all(db)
    .await
}

/// When the server's disk is full, from what it holds now. A trend drawn
/// before the server told its clock is not kept: no alert reads it.
async fn forecast_of(
    state: &AppState,
    server: &ServerSummary,
    now: Timestamp,
) -> sqlx::Result<DiskForecast> {
    let Some(latest) = &server.latest else {
        return Ok(DiskForecast::TooEarly);
    };
    let trend = match state.trends.kept(server.id, now) {
        Some(trend) => trend,
        None => {
            let clock = state.sample_time(server.id, now);
            let until = clock.unwrap_or(now);
            let trend = forecast::trend(&disk_use(&state.db, server.id, until, now).await?);
            if clock.is_some() {
                state.trends.keep(server.id, now, trend);
            }
            trend
        }
    };
    Ok(forecast::disk(
        trend,
        latest.disk_used,
        server.disk_total,
        now,
    ))
}

// ---------------------------------------------------------------- alerts

fn of_server(kind: AlertKind, server_id: Uuid, name: String) -> Condition {
    Condition {
        kind,
        subject_id: server_id,
        server: Some((server_id, name)),
        project: None,
        domain: None,
        details: BTreeMap::new(),
        opens: true,
    }
}

fn detail(mut condition: Condition, key: &str, value: impl ToString) -> Condition {
    condition.details.insert(key.to_owned(), value.to_string());
    condition
}

/// Servers whose disk is full within `FILLING_OPENS` at its trend (`days`:
/// the days left, rounded, at least 1). An open alert holds until
/// `FILLING_HOLDS`, and while there are too few samples to draw the trend.
/// So it does while none comes in: the trend of the old ones changes as they
/// leave the window, which says nothing of the disk. How old a sample is, the
/// clock that dates it tells (`AppState::sample_time`): until it is known, no
/// sample counts as recent.
pub async fn disks_filling(
    state: &AppState,
    servers: &[ServerSummary],
    now: Timestamp,
) -> sqlx::Result<Vec<Condition>> {
    let mut found = Vec::new();
    for server in servers {
        let sample = server.latest.as_ref().filter(|_| server.online);
        let fresh = sample
            .zip(state.sample_time(server.id, now))
            .is_some_and(|(s, clock)| clock - s.ts < FILLING_FRESH);
        let forecast = if fresh && server.disk_total > 0 {
            forecast_of(state, server, now).await?
        } else {
            DiskForecast::TooEarly
        };
        found.extend(match forecast {
            DiskForecast::Filling { full_at, .. } => filling(server, full_at - now),
            DiskForecast::Steady => None,
            DiskForecast::TooEarly => {
                let name = server.name.clone();
                Some(of_server(AlertKind::DiskFilling, server.id, name).unknown())
            }
        });
    }
    Ok(found)
}

fn filling(server: &ServerSummary, left: Duration) -> Option<Condition> {
    if left >= FILLING_HOLDS {
        return None;
    }
    let days = (left.whole_seconds() + 43_200) / 86_400;
    Some(Condition {
        opens: left < FILLING_OPENS,
        ..detail(
            of_server(AlertKind::DiskFilling, server.id, server.name.clone()),
            "days",
            days.max(1),
        )
    })
}

/// Servers whose kernel killed a process for lack of memory within
/// `OOM_WINDOW`: how many (`count`), and the last one (`at`, its `process`
/// and `container` when known).
///
/// The window is the last one on the server's own clock, which dates its
/// kills. Until its first sample tells that clock, an open alert holds.
pub async fn oom_kills(state: &AppState, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    #[derive(FromRow)]
    struct Row {
        server_id: Uuid,
        name: String,
        count: i64,
        /// When the last one was; none while the server's clock is unknown.
        at: Option<Timestamp>,
        process: Option<String>,
        container: Option<String>,
    }
    let (known, behind) = state.clocks_behind();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT ON (s.id) s.id AS server_id, s.name, \
                count(k.id) OVER (PARTITION BY s.id) AS count, k.at, k.process, k.container \
         FROM servers s \
         LEFT JOIN UNNEST($2::uuid[], $3::float8[]) AS clock (id, behind) ON clock.id = s.id \
         LEFT JOIN oom_kills k ON k.server_id = s.id \
             AND k.at >= $1::timestamptz - make_interval(secs => clock.behind) \
         WHERE k.id IS NOT NULL OR clock.behind IS NULL \
         ORDER BY s.id, k.at DESC, k.id DESC",
    )
    .bind(now - OOM_WINDOW)
    .bind(known)
    .bind(behind)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let mut condition = of_server(AlertKind::OomKill, r.server_id, r.name);
            let Some(at) = r.at else {
                return condition.unknown();
            };
            condition = detail(condition, "count", r.count);
            condition = detail(condition, "at", crate::alerts::timestamp(at));
            if let Some(process) = r.process {
                condition = detail(condition, "process", process);
            }
            if let Some(container) = r.container {
                condition = detail(condition, "container", container);
            }
            condition
        })
        .collect())
}

/// Servers whose hypervisor took more than `STEAL_OPENS` percent of their
/// CPU time on average over `STEAL_WINDOW` (`percent`, a whole number).
/// An open alert holds above `STEAL_HOLDS`, below `STEAL_SAMPLES` samples, and
/// while the server is offline: the average changes as samples get too old.
///
/// The window is the last one on the server's own clock, which dates its
/// samples, or on the hub's for a server ahead (`AppState::dates_behind`).
/// Until its first sample tells that clock, none is read.
pub async fn cpu_stolen(state: &AppState, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    let (known, behind) = state.dates_behind();
    let rows: Vec<(Uuid, String, Option<f64>, i64)> = sqlx::query_as(
        "SELECT s.id, s.name, m.steal, m.samples FROM servers s \
         LEFT JOIN UNNEST($2::uuid[], $3::float8[]) AS clock (id, behind) ON clock.id = s.id \
         CROSS JOIN LATERAL ( \
             SELECT avg(steal)::float8 AS steal, count(steal) AS samples \
             FROM metrics WHERE server_id = s.id AND ts <= $4 \
                 AND ts >= $1::timestamptz - make_interval(secs => clock.behind) \
         ) m",
    )
    .bind(now - STEAL_WINDOW)
    .bind(known)
    .bind(behind)
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, name, steal, samples)| {
            stolen(id, name, steal.filter(|_| state.is_online(id)), samples)
        })
        .collect())
}

fn stolen(server_id: Uuid, name: String, steal: Option<f64>, samples: i64) -> Option<Condition> {
    let condition = of_server(AlertKind::CpuSteal, server_id, name);
    let Some(steal) = steal.filter(|_| samples >= STEAL_SAMPLES) else {
        return Some(condition.unknown());
    };
    (steal > STEAL_HOLDS).then(|| Condition {
        opens: steal > STEAL_OPENS,
        ..detail(condition, "percent", format!("{:.0}", steal.floor()))
    })
}

#[cfg(test)]
mod tests;
