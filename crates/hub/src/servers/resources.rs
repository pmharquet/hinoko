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
        oom_kills: kills_since(&state.db, id, now - KILLS_LISTED).await?,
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

/// The kills on the server since `since`, the newest first.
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

/// The disk use of the server over `forecast::LOOK_BACK`, an hourly average.
async fn disk_use(
    db: &PgPool,
    server_id: Uuid,
    now: Timestamp,
) -> sqlx::Result<Vec<(Timestamp, f64)>> {
    let since = now - forecast::LOOK_BACK;
    sqlx::query_as(
        "SELECT date_bin('1 hour', ts, $2) AS hour, avg(disk_used)::float8 \
         FROM metrics WHERE server_id = $1 AND ts >= $2 \
         GROUP BY hour ORDER BY hour",
    )
    .bind(server_id)
    .bind(since)
    .fetch_all(db)
    .await
}

/// When the server's disk is full, from what it holds now.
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
            let trend = forecast::trend(&disk_use(&state.db, server.id, now).await?);
            state.trends.keep(server.id, now, trend);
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
/// leave the window, which says nothing of the disk.
pub async fn disks_filling(
    state: &AppState,
    servers: &[ServerSummary],
    now: Timestamp,
) -> sqlx::Result<Vec<Condition>> {
    let mut found = Vec::new();
    for server in servers {
        let sample = server.latest.as_ref().filter(|_| server.online);
        let fresh = sample.is_some_and(|s| now - s.ts < FILLING_FRESH);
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
pub async fn oom_kills(db: &PgPool, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    #[derive(FromRow)]
    struct Row {
        server_id: Uuid,
        name: String,
        count: i64,
        #[sqlx(flatten)]
        last: KillRow,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT ON (k.server_id) k.server_id, s.name, \
                count(*) OVER (PARTITION BY k.server_id) AS count, \
                k.at, k.process, k.pid, k.container \
         FROM oom_kills k JOIN servers s ON s.id = k.server_id \
         WHERE k.at >= $1 \
         ORDER BY k.server_id, k.at DESC, k.id DESC",
    )
    .bind(now - OOM_WINDOW)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let mut condition = of_server(AlertKind::OomKill, r.server_id, r.name);
            condition = detail(condition, "count", r.count);
            condition = detail(condition, "at", crate::alerts::timestamp(r.last.at));
            if let Some(process) = r.last.process {
                condition = detail(condition, "process", process);
            }
            if let Some(container) = r.last.container {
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
pub async fn cpu_stolen(state: &AppState, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    let rows: Vec<(Uuid, String, Option<f64>, i64)> = sqlx::query_as(
        "SELECT s.id, s.name, m.steal, m.samples FROM servers s \
         CROSS JOIN LATERAL ( \
             SELECT avg(steal)::float8 AS steal, count(steal) AS samples \
             FROM metrics WHERE server_id = s.id AND ts >= $1 \
         ) m",
    )
    .bind(now - STEAL_WINDOW)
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
mod tests {
    use hinoko_protocol::MetricSample;

    use super::*;

    fn server(disk_used: u64, disk_total: u64) -> ServerSummary {
        ServerSummary {
            id: Uuid::new_v4(),
            name: "web-01".into(),
            hostname: "web-01".into(),
            os: "Linux".into(),
            ip: None,
            cpu_cores: 2,
            memory_total: 1,
            disk_total,
            agent_version: "0.3.0".into(),
            online: true,
            last_seen: Timestamp::now(),
            latest: Some(MetricSample {
                disk_used,
                ..MetricSample::default()
            }),
            tunnel_up: None,
            terminal: true,
            workspaces: false,
        }
    }

    #[test]
    fn a_disk_full_within_a_week_opens_an_alert() {
        let s = server(1, 2);
        let soon = filling(&s, Duration::hours(36)).unwrap();
        assert!(soon.opens);
        assert_eq!(soon.kind, AlertKind::DiskFilling);
        assert_eq!(soon.details["days"], "2");
        assert_eq!(
            filling(&s, Duration::minutes(5)).unwrap().details["days"],
            "1"
        );
        // Between 7 and 8 days, an open alert holds; none opens.
        let between = filling(&s, Duration::hours(7 * 24 + 12)).unwrap();
        assert!(!between.opens);
        assert!(filling(&s, Duration::days(9)).is_none());
    }

    #[test]
    fn steal_opens_when_sustained() {
        let id = Uuid::new_v4();
        let full = STEAL_SAMPLES * 2;
        let steal = |percent, samples| stolen(id, "a".into(), percent, samples);
        let high = steal(Some(23.7), full).unwrap();
        assert!(high.opens);
        assert_eq!(high.details["percent"], "23");
        // Above the level that holds an alert, below the one that opens it.
        assert!(!steal(Some(7.0), full).unwrap().opens);
        assert!(steal(Some(4.0), full).is_none());
        // Too few samples, from a server just connected or gone: an open
        // alert stays as it is, whatever they say.
        for (percent, samples) in [
            (Some(50.0), STEAL_SAMPLES - 1),
            (Some(0.0), STEAL_SAMPLES - 1),
            (None, 0),
        ] {
            let unknown = steal(percent, samples).unwrap();
            assert!(!unknown.opens && unknown.details.is_empty());
        }
    }

    async fn named_server(db: &PgPool) -> Uuid {
        crate::projects::tests::server(db).await
    }

    fn kill(at: Timestamp, process: Option<&str>, container: Option<&str>) -> OomKill {
        OomKill {
            at,
            process: process.map(Into::into),
            pid: Some(4242),
            container: container.map(Into::into),
        }
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn kills_are_listed_and_open_an_alert_for_an_hour(db: PgPool) {
        let id = named_server(&db).await;
        let now = Timestamp::now();
        let kills = [
            kill(now - Duration::hours(3), Some("java"), None),
            kill(now - Duration::minutes(20), None, Some("shop-web-1")),
            kill(
                now - Duration::minutes(5),
                Some("python3"),
                Some("shop-web-1"),
            ),
        ];
        oom_killed(&db, id, &kills).await.unwrap();
        oom_killed(&db, id, &[]).await.unwrap();

        let listed = kills_since(&db, id, now - KILLS_LISTED).await.unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].process.as_deref(), Some("python3"));
        assert_eq!(listed[0].pid, Some(4242));
        assert_eq!(listed[2].process.as_deref(), Some("java"));

        let found = oom_kills(&db, now).await.unwrap();
        assert_eq!(found.len(), 1);
        let condition = &found[0];
        assert_eq!(condition.subject_id, id);
        assert_eq!(condition.details["count"], "2");
        assert_eq!(condition.details["process"], "python3");
        assert_eq!(condition.details["container"], "shop-web-1");

        // An hour after the last one, the alert resolves.
        assert!(
            oom_kills(&db, now + Duration::minutes(66))
                .await
                .unwrap()
                .is_empty()
        );

        assert_eq!(prune_kills(&db, now - Duration::hours(1)).await.unwrap(), 1);
        assert_eq!(
            kills_since(&db, id, now - KILLS_LISTED)
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_newest_disk_report(db: PgPool) {
        let id = named_server(&db).await;
        // To the microsecond, as Postgres keeps it.
        let now = Timestamp::now().truncate(Duration::MICROSECOND);
        let report = |at: Timestamp, inodes: u64| DiskReport {
            checked_at: at,
            inodes_used: Some(inodes),
            inodes_total: Some(1_000),
            docker: Some(DockerDiskUsage::default()),
        };
        assert_eq!(stored_disk(&db, id).await.unwrap(), None);
        disk_reported(&db, id, &report(now, 10)).await.unwrap();
        disk_reported(&db, id, &report(now - Duration::hours(1), 5))
            .await
            .unwrap();
        assert_eq!(stored_disk(&db, id).await.unwrap(), Some(report(now, 10)));
        let without = DiskReport {
            docker: None,
            inodes_used: None,
            ..report(now + Duration::hours(1), 0)
        };
        disk_reported(&db, id, &without).await.unwrap();
        assert_eq!(stored_disk(&db, id).await.unwrap(), Some(without));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn forecasts_from_a_week_of_samples(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        sqlx::query("UPDATE servers SET disk_total = 100000000000 WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let now = Timestamp::now();
        // Every 10 minutes for 3 days, 2 GB a day up to 90 GB.
        for step in 0..=(3 * 24 * 6) {
            let at = now - Duration::minutes(10 * (3 * 24 * 6 - step));
            let used = 84_000_000_000 + step * 2_000_000_000 / (24 * 6);
            let sample = MetricSample {
                ts: at,
                disk_used: u64::try_from(used).unwrap(),
                ..MetricSample::default()
            };
            db::insert_sample(&db, id, &sample).await.unwrap();
        }
        let server = db::get_server(&db, id, true).await.unwrap().unwrap();
        let forecast = forecast_of(&state, &server, now).await.unwrap();
        let DiskForecast::Filling { full_at, per_day } = forecast else {
            panic!("filling: {forecast:?}");
        };
        // 10 GB left at 2 GB a day.
        assert!((per_day as f64 - 2e9).abs() < 2e7, "{per_day}");
        let days = (full_at - now).whole_hours() as f64 / 24.0;
        assert!((days - 5.0).abs() < 0.1, "{days}");

        let conditions = disks_filling(&state, &[server], now).await.unwrap();
        assert_eq!(conditions.len(), 1);
        assert!(conditions[0].opens);
        assert_eq!(conditions[0].details["days"], "5");

        // Gone for a week: no sample left to draw the trend from.
        let server = db::get_server(&db, id, false).await.unwrap().unwrap();
        let conditions = disks_filling(&state, &[server], now + Duration::days(8))
            .await
            .unwrap();
        assert_eq!(conditions.len(), 1);
        assert_eq!(conditions[0].subject_id, id);
        assert!(!conditions[0].opens && conditions[0].details.is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_filling_disk_is_not_told_steady_by_samples_getting_old(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        sqlx::query("UPDATE servers SET disk_total = 100000000000 WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let now = Timestamp::now();
        // Every hour for a week: 5 GB a day up to 85 GB, then flat for 2 days.
        for hour in 0..=(7 * 24) {
            let sample = MetricSample {
                ts: now - Duration::hours(7 * 24 - hour),
                disk_used: 60_000_000_000 + hour.min(5 * 24).cast_unsigned() * 5_000_000_000 / 24,
                ..MetricSample::default()
            };
            db::insert_sample(&db, id, &sample).await.unwrap();
        }
        let found = async |online, now| {
            let server = db::get_server(&db, id, online).await.unwrap().unwrap();
            disks_filling(&state, &[server], now).await.unwrap()
        };
        assert!(found(true, now).await[0].opens);

        // Gone, then back without a sample yet: the growth leaves the window
        // day after day, the last samples are flat.
        for (online, days) in [(false, 1), (false, 4), (false, 5), (true, 5)] {
            let kept = found(online, now + Duration::days(days)).await;
            assert_eq!(kept.len(), 1, "{days} days after, online: {online}");
            assert!(!kept[0].opens && kept[0].details.is_empty());
        }

        // Its first sample tells that the disk stopped filling up.
        let back = now + Duration::days(5);
        let sample = MetricSample {
            ts: back,
            disk_used: 85_000_000_000,
            ..MetricSample::default()
        };
        db::insert_sample(&db, id, &sample).await.unwrap();
        assert!(found(true, back).await.is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn steal_is_averaged_over_the_window(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        state.set_online(id, true);
        let now = Timestamp::now();
        let samples = STEAL_WINDOW.whole_seconds() / SAMPLE_INTERVAL_SECS.cast_signed();
        for i in 0..samples {
            let sample = MetricSample {
                ts: now - Duration::seconds(i * SAMPLE_INTERVAL_SECS.cast_signed()),
                steal: Some(if i % 2 == 0 { 30.0 } else { 0.0 }),
                ..MetricSample::default()
            };
            db::insert_sample(&db, id, &sample).await.unwrap();
        }
        let found = cpu_stolen(&state, now).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].details["percent"], "15");

        // Its agent stopped: nothing says the CPU time is back, with half of
        // the window's samples left or none.
        state.set_online(id, false);
        for gone in [5, 10, 60] {
            let found = cpu_stolen(&state, now + Duration::minutes(gone))
                .await
                .unwrap();
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].subject_id, id);
            assert!(!found[0].opens && found[0].details.is_empty());
        }
    }
}
