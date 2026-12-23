//! What each project uses on a server (`GET /api/servers/{id}/usage`) and
//! what each container of a project used (`GET /api/projects/{id}/usage`).
//!
//! Agents report what every running container used each minute
//! (`usage_reports` and `container_usage`, kept as long as the metrics) and,
//! every hour, the disk each project takes (`project_disk`, replaced at each
//! report). A container's project is told when its report comes, as for the
//! containers list: the project whose folder Compose started it from, else
//! the built-in project for hinoko's own Compose project. Any other container
//! is one of the "other" containers. The "system" is what the server's own
//! figures count beyond every container, worked out from `metrics` over the
//! same slots.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use hinoko_protocol::{
    ContainerPoint, GroupDisk, GroupUse, MetricRange, ProjectDiskReport, ProjectUsage, ServerUsage,
    Timestamp, USAGE_INTERVAL_SECS, UsageGroup, UsageGroupKind, UsagePoint, UsageReport, paths,
};
use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use time::Duration;
use uuid::Uuid;

use crate::{http::error::ApiError, servers::db, state::AppState};

/// Slots of a period when the web asks for none.
const DEFAULT_BUCKETS: u32 = 60;
/// Most slots of a period: each holds two reports at least, so that none is
/// left empty by the reports' small delays.
const MIN_SLOT_SECS: i64 = 2 * USAGE_INTERVAL_SECS.cast_signed();
/// The last report tells the current use while this recent.
const CURRENT_WITHIN: Duration = Duration::seconds(3 * USAGE_INTERVAL_SECS.cast_signed());

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/servers/{id}/usage", get(server_usage))
        .route("/projects/{id}/usage", get(project_usage))
}

// ---------------------------------------------------------------- reports

/// A server's projects, to tell which one a container belongs to.
pub(crate) struct Owners {
    /// By their normalized path.
    by_path: HashMap<String, Uuid>,
    ids: HashSet<Uuid>,
    builtin: Option<Uuid>,
    /// The Compose project of hinoko's own containers on the server.
    own_compose: Option<String>,
}

impl Owners {
    async fn load(state: &AppState, server_id: Uuid) -> sqlx::Result<Self> {
        let projects: Vec<(Uuid, String, bool)> =
            sqlx::query_as("SELECT id, path, builtin FROM projects WHERE server_id = $1")
                .bind(server_id)
                .fetch_all(&state.db)
                .await?;
        Ok(Self::new(projects, state.own_compose(server_id)))
    }

    fn new(projects: Vec<(Uuid, String, bool)>, own_compose: Option<String>) -> Self {
        let mut owners = Self {
            by_path: HashMap::new(),
            ids: HashSet::new(),
            builtin: None,
            own_compose,
        };
        for (id, path, builtin) in projects {
            if let Some(path) = paths::normalize(&path) {
                owners.by_path.insert(path, id);
            }
            owners.ids.insert(id);
            if builtin {
                owners.builtin = Some(id);
            }
        }
        owners
    }

    /// The project of a container Compose started from `working_dir`, as
    /// part of `compose_project`; none for the other containers.
    fn of(&self, working_dir: Option<&str>, compose_project: Option<&str>) -> Option<Uuid> {
        working_dir
            .and_then(paths::normalize)
            .and_then(|dir| self.by_path.get(&dir).copied())
            .or_else(|| match (&self.own_compose, compose_project) {
                (Some(own), Some(name)) if own == name => self.builtin,
                _ => None,
            })
    }
}

/// Keeps what the running containers of `server_id` used, each with its project.
pub async fn reported(state: &AppState, server_id: Uuid, report: UsageReport) -> sqlx::Result<()> {
    let owners = Owners::load(state, server_id).await?;
    let containers = report.containers;
    let projects: Vec<Option<Uuid>> = containers
        .iter()
        .map(|c| owners.of(c.working_dir.as_deref(), c.compose_project.as_deref()))
        .collect();
    let column = |f: fn(&hinoko_protocol::ContainerUsage) -> u64| -> Vec<i64> {
        containers.iter().map(|c| to_i64(f(c))).collect()
    };
    let traffic = |f: fn(&hinoko_protocol::Traffic) -> u64| -> Vec<Option<i64>> {
        containers
            .iter()
            .map(|c| c.net.as_ref().map(|n| to_i64(f(n))))
            .collect()
    };
    sqlx::query(
        r"
        WITH report AS (
            INSERT INTO usage_reports (server_id, ts) VALUES ($1, $2)
            ON CONFLICT DO NOTHING
            RETURNING server_id
        )
        INSERT INTO container_usage (server_id, ts, container, project_id, cpu, memory,
                                     net_rx, net_tx, block_read, block_write)
        SELECT $1, $2, u.container, u.project_id, u.cpu / GREATEST(s.cpu_cores, 1), u.memory,
               u.net_rx, u.net_tx, u.block_read, u.block_write
        FROM UNNEST($3::text[], $4::uuid[], $5::real[], $6::int8[], $7::int8[], $8::int8[],
                    $9::int8[], $10::int8[])
             AS u (container, project_id, cpu, memory, net_rx, net_tx, block_read, block_write)
        JOIN servers s ON s.id = $1
        WHERE EXISTS (SELECT 1 FROM report)
        ON CONFLICT DO NOTHING
        ",
    )
    .bind(server_id)
    .bind(report.at)
    .bind(
        containers
            .iter()
            .map(|c| c.name.clone())
            .collect::<Vec<_>>(),
    )
    .bind(projects)
    .bind(containers.iter().map(|c| c.cpu).collect::<Vec<_>>())
    .bind(column(|c| c.memory))
    .bind(traffic(|n| n.rx))
    .bind(traffic(|n| n.tx))
    .bind(column(|c| c.block_read))
    .bind(column(|c| c.block_write))
    .execute(&state.db)
    .await?;
    Ok(())
}

/// What a project, or the other containers, take on disk.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DiskRow {
    folder: Option<u64>,
    images: Option<u64>,
    volumes: Option<u64>,
}

/// Keeps the disk the projects of `server_id` take, replacing its last report.
pub async fn disk_reported(
    state: &AppState,
    server_id: Uuid,
    report: ProjectDiskReport,
) -> sqlx::Result<()> {
    let owners = Owners::load(state, server_id).await?;
    let rows = disk_rows(&owners, &report);
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM project_disk WHERE server_id = $1")
        .bind(server_id)
        .execute(&mut *tx)
        .await?;
    let size = |f: fn(&DiskRow) -> Option<u64>| -> Vec<Option<i64>> {
        rows.values().map(|r| f(r).map(to_i64)).collect()
    };
    sqlx::query(
        "INSERT INTO project_disk (server_id, project_id, checked_at, folder, images, volumes) \
         SELECT $1, u.project_id, $2, u.folder, u.images, u.volumes \
         FROM UNNEST($3::uuid[], $4::int8[], $5::int8[], $6::int8[]) \
              AS u (project_id, folder, images, volumes)",
    )
    .bind(server_id)
    .bind(report.checked_at)
    .bind(rows.keys().copied().collect::<Vec<_>>())
    .bind(size(|r| r.folder))
    .bind(size(|r| r.images))
    .bind(size(|r| r.volumes))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// What each project of the report takes, by project; none for the other
/// containers' images and volumes.
fn disk_rows(owners: &Owners, report: &ProjectDiskReport) -> BTreeMap<Option<Uuid>, DiskRow> {
    let mut rows: BTreeMap<Option<Uuid>, DiskRow> = BTreeMap::new();
    for folder in &report.folders {
        // Only the reporting server's projects.
        if owners.ids.contains(&folder.project) {
            rows.entry(Some(folder.project)).or_default().folder = folder.size;
        }
    }
    if let Some(groups) = &report.docker {
        rows.entry(None).or_default();
        for group in groups {
            let project = owners.of(
                group.working_dir.as_deref(),
                group.compose_project.as_deref(),
            );
            let row = rows.entry(project).or_default();
            row.images = Some(row.images.unwrap_or(0).saturating_add(group.images));
            row.volumes = Some(row.volumes.unwrap_or(0).saturating_add(group.volumes));
        }
        for row in rows.values_mut() {
            row.images.get_or_insert(0);
            row.volumes.get_or_insert(0);
        }
    }
    rows
}

/// Forgets the reports older than `before`.
pub async fn prune(db: &PgPool, before: Timestamp) -> sqlx::Result<u64> {
    let containers = sqlx::query("DELETE FROM container_usage WHERE ts < $1")
        .bind(before)
        .execute(db)
        .await?;
    let reports = sqlx::query("DELETE FROM usage_reports WHERE ts < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(containers.rows_affected() + reports.rows_affected())
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or_default()
}

// ---------------------------------------------------------------- answers

#[derive(Deserialize)]
struct UsageQuery {
    range: Option<MetricRange>,
    buckets: Option<u32>,
}

/// A period ending now, cut in equal slots, on the clock that dates the
/// reports (`AppState::sample_date`). What is dated past its end is left out.
struct Period {
    since: Timestamp,
    until: Timestamp,
    /// Length of a slot, in seconds.
    step: f64,
}

impl Period {
    fn new(query: &UsageQuery, now: Timestamp) -> Self {
        let span = query.range.unwrap_or(MetricRange::Day).seconds();
        let most = u32::try_from(span / MIN_SLOT_SECS).unwrap_or(u32::MAX);
        let buckets = query
            .buckets
            .unwrap_or(DEFAULT_BUCKETS)
            .clamp(1, 500)
            .min(most);
        #[allow(clippy::cast_precision_loss)]
        let step = span as f64 / f64::from(buckets.max(1));
        Self {
            since: now - Duration::seconds(span),
            until: now,
            step,
        }
    }
}

/// Where each group goes in an answer: the server's projects in their
/// order, then the other containers, then the system.
struct Layout {
    index: HashMap<Uuid, usize>,
    len: usize,
}

impl Layout {
    fn new(projects: impl IntoIterator<Item = Uuid>) -> Self {
        let index: HashMap<_, _> = projects
            .into_iter()
            .enumerate()
            .map(|(i, id)| (id, i))
            .collect();
        let len = index.len() + 2;
        Self { index, len }
    }

    fn other(&self) -> usize {
        self.len - 2
    }

    fn system(&self) -> usize {
        self.len - 1
    }

    /// A project's place; the other containers' for none, or a project no
    /// longer on the server.
    fn of(&self, project: Option<Uuid>) -> usize {
        project
            .and_then(|p| self.index.get(&p).copied())
            .unwrap_or_else(|| self.other())
    }
}

/// What the server's own figures count beyond its groups' `parts`: the
/// system's share, never below zero.
fn remainder(total: f64, parts: &[f64]) -> f64 {
    (total - parts.iter().sum::<f64>()).max(0.0)
}

/// The server's own figures, averaged.
#[derive(Debug, Default, Clone, Copy, FromRow)]
struct Totals {
    cpu: Option<f64>,
    memory: Option<f64>,
    net_rx: Option<f64>,
    net_tx: Option<f64>,
}

/// A slot's average use by a project (none: the other containers).
#[derive(Debug, FromRow)]
struct GroupSlot {
    bucket: Timestamp,
    project_id: Option<Uuid>,
    cpu: f64,
    memory: f64,
}

/// What a container used at a report.
#[derive(Debug, FromRow)]
struct ContainerRow {
    container: String,
    project_id: Option<Uuid>,
    cpu: f32,
    memory: i64,
    net_rx: Option<i64>,
    net_tx: Option<i64>,
    block_read: i64,
    block_write: i64,
}

/// The disk a project, or the other containers, take.
#[derive(Debug, FromRow)]
struct StoredDisk {
    project_id: Option<Uuid>,
    checked_at: Timestamp,
    folder: Option<i64>,
    images: Option<i64>,
    volumes: Option<i64>,
}

async fn server_usage(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<ServerUsage>, ApiError> {
    let Some(server) = db::get_server(&state.db, id, state.is_online(id)).await? else {
        return Err(ApiError::not_found());
    };
    let now = Timestamp::now();
    let period = Period::new(&query, state.sample_date(id, now));
    let projects: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, name FROM projects WHERE server_id = $1 ORDER BY lower(name), id",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let layout = Layout::new(projects.iter().map(|p| p.0));

    let slots = group_slots(&state.db, id, &period).await?;
    let totals = server_slots(&state.db, id, &period).await?;
    let points = points(&layout, &slots, &totals);

    // The server's clock dates its reports. While it is unknown, the hub's does.
    let clock = state.sample_time(id, now).unwrap_or(now);
    let current_at: Option<Timestamp> = sqlx::query_scalar(
        "SELECT max(ts) FROM usage_reports WHERE server_id = $1 AND ts >= $2 AND ts <= $3",
    )
    .bind(id)
    .bind(clock - CURRENT_WITHIN)
    .bind(now)
    .fetch_one(&state.db)
    .await?;
    let current = match current_at {
        Some(at) => {
            let containers = containers_at(&state.db, id, at).await?;
            let totals = server_at(&state.db, id, at).await?;
            current_use(&layout, &containers, totals)
                .into_iter()
                .map(Some)
                .collect()
        }
        None => vec![None; layout.len],
    };

    let stored: Vec<StoredDisk> = sqlx::query_as(
        "SELECT project_id, checked_at, folder, images, volumes FROM project_disk WHERE server_id = $1",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let disk_checked_at = stored.iter().map(|d| d.checked_at).max();
    let disk = group_disks(&layout, &stored, server.latest.map(|s| s.disk_used));

    let kinds = projects
        .into_iter()
        .map(|(id, name)| UsageGroupKind::Project { id, name })
        .chain([UsageGroupKind::Other, UsageGroupKind::System]);
    let groups = kinds
        .zip(current)
        .zip(disk)
        .map(|((group, current), disk)| UsageGroup {
            group,
            current,
            disk,
        })
        .collect();
    Ok(Json(ServerUsage {
        server_id: id,
        groups,
        until: period.until,
        points,
        current_at,
        disk_checked_at,
    }))
}

/// What each project, and the other containers, used on average in each
/// slot of the period with a report.
async fn group_slots(
    db: &PgPool,
    server_id: Uuid,
    period: &Period,
) -> sqlx::Result<Vec<GroupSlot>> {
    sqlx::query_as(
        r"
        WITH reports AS (
            SELECT date_bin(make_interval(secs => $2), ts, $3) AS bucket, count(*)::float8 AS n
            FROM usage_reports
            WHERE server_id = $1 AND ts >= $3 AND ts <= $4
            GROUP BY bucket
        )
        SELECT r.bucket, c.project_id,
               coalesce(sum(c.cpu), 0)::float8 / r.n AS cpu,
               coalesce(sum(c.memory), 0)::float8 / r.n AS memory
        FROM reports r
        LEFT JOIN container_usage c
               ON c.server_id = $1 AND c.ts >= $3 AND c.ts <= $4
              AND date_bin(make_interval(secs => $2), c.ts, $3) = r.bucket
        GROUP BY r.bucket, c.project_id, r.n
        ORDER BY r.bucket
        ",
    )
    .bind(server_id)
    .bind(period.step)
    .bind(period.since)
    .bind(period.until)
    .fetch_all(db)
    .await
}

/// The server's own CPU and memory, averaged in each slot of the period.
async fn server_slots(
    db: &PgPool,
    server_id: Uuid,
    period: &Period,
) -> sqlx::Result<HashMap<Timestamp, Totals>> {
    #[derive(FromRow)]
    struct Row {
        bucket: Timestamp,
        #[sqlx(flatten)]
        totals: Totals,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r"
        SELECT date_bin(make_interval(secs => $2), ts, $3) AS bucket,
               avg(cpu)::float8 AS cpu, avg(mem_used)::float8 AS memory,
               avg(net_rx)::float8 AS net_rx, avg(net_tx)::float8 AS net_tx
        FROM metrics
        WHERE server_id = $1 AND ts >= $3 AND ts <= $4
        GROUP BY bucket
        ",
    )
    .bind(server_id)
    .bind(period.step)
    .bind(period.since)
    .bind(period.until)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|r| (r.bucket, r.totals)).collect())
}

/// The containers of the server's report at `at`, by name.
async fn containers_at(
    db: &PgPool,
    server_id: Uuid,
    at: Timestamp,
) -> sqlx::Result<Vec<ContainerRow>> {
    sqlx::query_as(
        "SELECT container, project_id, cpu, memory, net_rx, net_tx, block_read, block_write \
         FROM container_usage WHERE server_id = $1 AND ts = $2 ORDER BY container",
    )
    .bind(server_id)
    .bind(at)
    .fetch_all(db)
    .await
}

/// The server's own figures over the minute the report at `at` measured.
async fn server_at(db: &PgPool, server_id: Uuid, at: Timestamp) -> sqlx::Result<Totals> {
    sqlx::query_as(
        "SELECT avg(cpu)::float8 AS cpu, avg(mem_used)::float8 AS memory, \
                avg(net_rx)::float8 AS net_rx, avg(net_tx)::float8 AS net_tx \
         FROM metrics WHERE server_id = $1 AND ts > $2 - make_interval(secs => $3) AND ts <= $2",
    )
    .bind(server_id)
    .bind(at)
    .bind(USAGE_INTERVAL_SECS.cast_signed())
    .fetch_one(db)
    .await
}

/// Each slot's use by group, the system being what the server's figures
/// count beyond the containers.
fn points(
    layout: &Layout,
    slots: &[GroupSlot],
    totals: &HashMap<Timestamp, Totals>,
) -> Vec<UsagePoint> {
    let mut points: BTreeMap<Timestamp, UsagePoint> = BTreeMap::new();
    for slot in slots {
        let point = points.entry(slot.bucket).or_insert_with(|| UsagePoint {
            ts: slot.bucket,
            cpu: vec![0.0; layout.len],
            memory: vec![0.0; layout.len],
        });
        let i = layout.of(slot.project_id);
        point.cpu[i] += slot.cpu;
        point.memory[i] += slot.memory;
    }
    let system = layout.system();
    for point in points.values_mut() {
        let total = totals.get(&point.ts).copied().unwrap_or_default();
        point.cpu[system] = total
            .cpu
            .map_or(0.0, |t| remainder(t, &point.cpu[..system]));
        point.memory[system] = total
            .memory
            .map_or(0.0, |t| remainder(t, &point.memory[..system]));
    }
    points.into_values().collect()
}

/// What each group uses at a report, from its containers and the server's
/// own figures.
fn current_use(layout: &Layout, containers: &[ContainerRow], totals: Totals) -> Vec<GroupUse> {
    let system = layout.system();
    let mut groups: Vec<GroupUse> = (0..layout.len)
        .map(|i| GroupUse {
            cpu: 0.0,
            memory: 0,
            net_rx: 0,
            net_tx: 0,
            block_read: (i != system).then_some(0),
            block_write: (i != system).then_some(0),
            shared_network: Vec::new(),
        })
        .collect();
    for container in containers {
        let group = &mut groups[layout.of(container.project_id)];
        group.cpu += f64::from(container.cpu);
        group.memory = group.memory.saturating_add(to_u64(container.memory));
        match (container.net_rx, container.net_tx) {
            (Some(rx), Some(tx)) => {
                group.net_rx = group.net_rx.saturating_add(to_u64(rx));
                group.net_tx = group.net_tx.saturating_add(to_u64(tx));
            }
            _ => group.shared_network.push(container.container.clone()),
        }
        let add = |sum: &mut Option<u64>, v: i64| *sum = sum.map(|s| s.saturating_add(to_u64(v)));
        add(&mut group.block_read, container.block_read);
        add(&mut group.block_write, container.block_write);
    }
    let parts = |f: fn(&GroupUse) -> f64| -> Vec<f64> { groups[..system].iter().map(f).collect() };
    #[allow(clippy::cast_precision_loss)]
    let (cpu, memory, rx, tx) = (
        parts(|g| g.cpu),
        parts(|g| g.memory as f64),
        parts(|g| g.net_rx as f64),
        parts(|g| g.net_tx as f64),
    );
    let rest = |total: Option<f64>, parts: &[f64]| total.map_or(0.0, |t| remainder(t, parts));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes = |v: f64| v.round() as u64;
    let left = &mut groups[system];
    left.cpu = rest(totals.cpu, &cpu);
    left.memory = bytes(rest(totals.memory, &memory));
    left.net_rx = bytes(rest(totals.net_rx, &rx));
    left.net_tx = bytes(rest(totals.net_tx, &tx));
    groups
}

/// The disk each group takes, as last reported; the system's is what the
/// server's disk use counts beyond them. None before the first report.
fn group_disks(
    layout: &Layout,
    stored: &[StoredDisk],
    disk_used: Option<u64>,
) -> Vec<Option<GroupDisk>> {
    let mut disks = vec![None; layout.len];
    if stored.is_empty() {
        return disks;
    }
    for row in stored {
        let i = layout.of(row.project_id);
        let (folder, images, volumes) = (
            row.folder.map(to_u64),
            row.images.map(to_u64),
            row.volumes.map(to_u64),
        );
        let disk: &mut GroupDisk = disks[i].get_or_insert(GroupDisk {
            total: 0,
            folder: None,
            images: None,
            volumes: None,
        });
        let add = |sum: Option<u64>, v: Option<u64>| match (sum, v) {
            (None, None) => None,
            (sum, v) => Some(sum.unwrap_or(0).saturating_add(v.unwrap_or(0))),
        };
        disk.folder = add(disk.folder, folder);
        disk.images = add(disk.images, images);
        disk.volumes = add(disk.volumes, volumes);
        disk.total = [disk.folder, disk.images, disk.volumes]
            .into_iter()
            .flatten()
            .fold(0u64, u64::saturating_add);
    }
    let system = layout.system();
    if let Some(used) = disk_used {
        #[allow(clippy::cast_precision_loss)]
        let parts: Vec<f64> = disks[..system]
            .iter()
            .flatten()
            .map(|d| d.total as f64)
            .collect();
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let total = remainder(used as f64, &parts).round() as u64;
        disks[system] = Some(GroupDisk {
            total,
            folder: None,
            images: None,
            volumes: None,
        });
    }
    disks
}

/// What a container of the project used on average in a slot; no container
/// for a slot when none of the project's ran.
#[derive(Debug, FromRow)]
struct ContainerSlot {
    bucket: Timestamp,
    container: Option<String>,
    cpu: f64,
    memory: f64,
    net: f64,
    /// It had no network of its own.
    shared: Option<bool>,
}

async fn project_usage(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<ProjectUsage>, ApiError> {
    let server_id: Option<Uuid> =
        sqlx::query_scalar("SELECT server_id FROM projects WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let Some(server_id) = server_id else {
        return Err(ApiError::not_found());
    };
    let period = Period::new(&query, state.sample_date(server_id, Timestamp::now()));
    let slots: Vec<ContainerSlot> = sqlx::query_as(
        r"
        WITH reports AS (
            SELECT date_bin(make_interval(secs => $3), ts, $4) AS bucket, count(*)::float8 AS n
            FROM usage_reports
            WHERE server_id = $2 AND ts >= $4 AND ts <= $5
            GROUP BY bucket
        )
        SELECT r.bucket, c.container,
               coalesce(sum(c.cpu), 0)::float8 / r.n AS cpu,
               coalesce(sum(c.memory), 0)::float8 / r.n AS memory,
               coalesce(sum(c.net_rx + c.net_tx), 0)::float8 / r.n AS net,
               bool_and(c.net_rx IS NULL) AS shared
        FROM reports r
        LEFT JOIN container_usage c
               ON c.server_id = $2 AND c.ts >= $4 AND c.ts <= $5 AND c.project_id = $1
              AND date_bin(make_interval(secs => $3), c.ts, $4) = r.bucket
        GROUP BY r.bucket, c.container, r.n
        ORDER BY r.bucket
        ",
    )
    .bind(id)
    .bind(server_id)
    .bind(period.step)
    .bind(period.since)
    .bind(period.until)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(by_container(id, period.until, &slots)))
}

/// The project's use by container, slot by slot.
fn by_container(project_id: Uuid, until: Timestamp, slots: &[ContainerSlot]) -> ProjectUsage {
    let containers: Vec<String> = slots
        .iter()
        .filter_map(|s| s.container.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let index: HashMap<&str, usize> = containers
        .iter()
        .enumerate()
        .map(|(i, c)| (c.as_str(), i))
        .collect();
    // Shared when it never had a network of its own in the period.
    let mut own_network: HashSet<&str> = HashSet::new();
    let mut points: BTreeMap<Timestamp, ContainerPoint> = BTreeMap::new();
    for slot in slots {
        let point = points.entry(slot.bucket).or_insert_with(|| ContainerPoint {
            ts: slot.bucket,
            cpu: vec![0.0; containers.len()],
            memory: vec![0.0; containers.len()],
            net: vec![0.0; containers.len()],
        });
        let Some(name) = slot.container.as_deref() else {
            continue;
        };
        let i = index[name];
        point.cpu[i] = slot.cpu;
        point.memory[i] = slot.memory;
        point.net[i] = slot.net;
        if slot.shared == Some(false) {
            own_network.insert(name);
        }
    }
    let shared_network = containers
        .iter()
        .filter(|c| !own_network.contains(c.as_str()))
        .cloned()
        .collect();
    ProjectUsage {
        project_id,
        containers,
        shared_network,
        until,
        points: points.into_values().collect(),
    }
}

#[cfg(test)]
mod tests;
