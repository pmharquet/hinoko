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
use chrono::{DateTime, TimeDelta, Utc};
use hinoko_protocol::{
    ContainerPoint, GroupDisk, GroupUse, MetricRange, ProjectDiskReport, ProjectUsage, ServerUsage,
    USAGE_INTERVAL_SECS, UsageGroup, UsageGroupKind, UsagePoint, UsageReport, paths,
};
use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{api::ApiError, db, state::AppState};

/// Slots of a period when the web asks for none.
const DEFAULT_BUCKETS: u32 = 60;
/// Most slots of a period: each holds two reports at least, so that none is
/// left empty by the reports' small delays.
const MIN_SLOT_SECS: i64 = 2 * USAGE_INTERVAL_SECS.cast_signed();
/// The last report tells the current use while this recent.
const CURRENT_WITHIN: TimeDelta = TimeDelta::seconds(3 * USAGE_INTERVAL_SECS.cast_signed());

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
pub async fn prune(db: &PgPool, before: DateTime<Utc>) -> sqlx::Result<u64> {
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

/// A period ending now, cut in equal slots.
struct Period {
    since: DateTime<Utc>,
    /// Length of a slot, in seconds.
    step: f64,
}

impl Period {
    fn new(query: &UsageQuery, now: DateTime<Utc>) -> Self {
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
            since: now - TimeDelta::seconds(span),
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
    bucket: DateTime<Utc>,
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
    checked_at: DateTime<Utc>,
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
    let now = Utc::now();
    let period = Period::new(&query, now);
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

    let current_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT max(ts) FROM usage_reports WHERE server_id = $1 AND ts >= $2")
            .bind(id)
            .bind(now - CURRENT_WITHIN)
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
            WHERE server_id = $1 AND ts >= $3
            GROUP BY bucket
        )
        SELECT r.bucket, c.project_id,
               coalesce(sum(c.cpu), 0)::float8 / r.n AS cpu,
               coalesce(sum(c.memory), 0)::float8 / r.n AS memory
        FROM reports r
        LEFT JOIN container_usage c
               ON c.server_id = $1 AND c.ts >= $3
              AND date_bin(make_interval(secs => $2), c.ts, $3) = r.bucket
        GROUP BY r.bucket, c.project_id, r.n
        ORDER BY r.bucket
        ",
    )
    .bind(server_id)
    .bind(period.step)
    .bind(period.since)
    .fetch_all(db)
    .await
}

/// The server's own CPU and memory, averaged in each slot of the period.
async fn server_slots(
    db: &PgPool,
    server_id: Uuid,
    period: &Period,
) -> sqlx::Result<HashMap<DateTime<Utc>, Totals>> {
    #[derive(FromRow)]
    struct Row {
        bucket: DateTime<Utc>,
        #[sqlx(flatten)]
        totals: Totals,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r"
        SELECT date_bin(make_interval(secs => $2), ts, $3) AS bucket,
               avg(cpu)::float8 AS cpu, avg(mem_used)::float8 AS memory,
               avg(net_rx)::float8 AS net_rx, avg(net_tx)::float8 AS net_tx
        FROM metrics
        WHERE server_id = $1 AND ts >= $3
        GROUP BY bucket
        ",
    )
    .bind(server_id)
    .bind(period.step)
    .bind(period.since)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|r| (r.bucket, r.totals)).collect())
}

/// The containers of the server's report at `at`, by name.
async fn containers_at(
    db: &PgPool,
    server_id: Uuid,
    at: DateTime<Utc>,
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
async fn server_at(db: &PgPool, server_id: Uuid, at: DateTime<Utc>) -> sqlx::Result<Totals> {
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
    totals: &HashMap<DateTime<Utc>, Totals>,
) -> Vec<UsagePoint> {
    let mut points: BTreeMap<DateTime<Utc>, UsagePoint> = BTreeMap::new();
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
    bucket: DateTime<Utc>,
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
    let period = Period::new(&query, Utc::now());
    let slots: Vec<ContainerSlot> = sqlx::query_as(
        r"
        WITH reports AS (
            SELECT date_bin(make_interval(secs => $3), ts, $4) AS bucket, count(*)::float8 AS n
            FROM usage_reports
            WHERE server_id = $2 AND ts >= $4
            GROUP BY bucket
        )
        SELECT r.bucket, c.container,
               coalesce(sum(c.cpu), 0)::float8 / r.n AS cpu,
               coalesce(sum(c.memory), 0)::float8 / r.n AS memory,
               coalesce(sum(c.net_rx + c.net_tx), 0)::float8 / r.n AS net,
               bool_and(c.net_rx IS NULL) AS shared
        FROM reports r
        LEFT JOIN container_usage c
               ON c.server_id = $2 AND c.ts >= $4 AND c.project_id = $1
              AND date_bin(make_interval(secs => $3), c.ts, $4) = r.bucket
        GROUP BY r.bucket, c.container, r.n
        ORDER BY r.bucket
        ",
    )
    .bind(id)
    .bind(server_id)
    .bind(period.step)
    .bind(period.since)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(by_container(id, &slots)))
}

/// The project's use by container, slot by slot.
fn by_container(project_id: Uuid, slots: &[ContainerSlot]) -> ProjectUsage {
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
    let mut points: BTreeMap<DateTime<Utc>, ContainerPoint> = BTreeMap::new();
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
        points: points.into_values().collect(),
    }
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::{ComposeDisk, ContainerUsage, FolderSize, MetricSample, Traffic};

    use super::*;

    fn owners() -> (Owners, Uuid, Uuid, Uuid) {
        let (shop, blog, hinoko) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let owners = Owners::new(
            vec![
                (shop, "/srv/shop".into(), false),
                (blog, "/srv/blog/".into(), false),
                (hinoko, "/opt/hinoko".into(), true),
            ],
            Some("hinoko".into()),
        );
        (owners, shop, blog, hinoko)
    }

    #[test]
    fn containers_belong_to_the_project_of_their_folder() {
        let (owners, shop, blog, hinoko) = owners();
        assert_eq!(owners.of(Some("/srv/shop"), Some("shop")), Some(shop));
        assert_eq!(owners.of(Some("/srv/./blog"), Some("anything")), Some(blog));
        // hinoko's own containers, started from another folder.
        assert_eq!(
            owners.of(Some("/home/ops/hinoko"), Some("hinoko")),
            Some(hinoko)
        );
        assert_eq!(owners.of(None, Some("hinoko")), Some(hinoko));
        // Neither: the other containers.
        assert_eq!(owners.of(Some("/srv/other"), Some("other")), None);
        assert_eq!(owners.of(None, None), None);
        let no_own = Owners::new(vec![(shop, "/srv/shop".into(), false)], None);
        assert_eq!(no_own.of(None, Some("hinoko")), None);
    }

    #[test]
    fn disk_goes_to_the_projects_and_the_other_containers() {
        let (owners, shop, blog, hinoko) = owners();
        let stranger = Uuid::new_v4();
        let group = |project: Option<&str>, dir: Option<&str>, images, volumes| ComposeDisk {
            compose_project: project.map(Into::into),
            working_dir: dir.map(Into::into),
            images,
            volumes,
        };
        let report = ProjectDiskReport {
            checked_at: Utc::now(),
            folders: vec![
                FolderSize {
                    project: shop,
                    size: Some(100),
                },
                FolderSize {
                    project: blog,
                    size: None,
                },
                // Not this server's: left out.
                FolderSize {
                    project: stranger,
                    size: Some(1),
                },
            ],
            docker: Some(vec![
                group(Some("shop"), Some("/srv/shop"), 10, 20),
                group(Some("hinoko"), Some("/home/ops/hinoko"), 3, 4),
                group(Some("misc"), Some("/srv/misc"), 1, 2),
                group(None, None, 5, 0),
            ]),
        };
        let rows = disk_rows(&owners, &report);
        let row = |folder, images, volumes| DiskRow {
            folder,
            images,
            volumes,
        };
        assert_eq!(rows[&Some(shop)], row(Some(100), Some(10), Some(20)));
        assert_eq!(rows[&Some(blog)], row(None, Some(0), Some(0)));
        assert_eq!(rows[&Some(hinoko)], row(None, Some(3), Some(4)));
        assert_eq!(rows[&None], row(None, Some(6), Some(2)));
        assert!(!rows.contains_key(&Some(stranger)));

        // Docker out of reach: the folders only.
        let rows = disk_rows(
            &owners,
            &ProjectDiskReport {
                docker: None,
                ..report
            },
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[&Some(shop)], row(Some(100), None, None));
    }

    fn at(minute: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + minute * 60, 0).unwrap()
    }

    #[test]
    fn the_system_is_what_the_server_counts_beyond_its_containers() {
        let (shop, blog) = (Uuid::new_v4(), Uuid::new_v4());
        let layout = Layout::new([shop, blog]);
        let slot = |bucket, project_id, cpu, memory| GroupSlot {
            bucket,
            project_id,
            cpu,
            memory,
        };
        let slots = [
            slot(at(0), Some(shop), 20.0, 1_000.0),
            slot(at(0), None, 5.0, 500.0),
            // A project removed since: the other containers.
            slot(at(0), Some(Uuid::new_v4()), 1.0, 100.0),
            // Containers using more than the server's sample: no system.
            slot(at(2), Some(blog), 50.0, 9_000.0),
            // A report without any container.
            slot(at(4), None, 0.0, 0.0),
        ];
        let totals = HashMap::from([
            (
                at(0),
                Totals {
                    cpu: Some(40.0),
                    memory: Some(4_000.0),
                    ..Totals::default()
                },
            ),
            (
                at(2),
                Totals {
                    cpu: Some(30.0),
                    memory: Some(10_000.0),
                    ..Totals::default()
                },
            ),
            (
                at(4),
                Totals {
                    cpu: Some(3.0),
                    memory: Some(2_000.0),
                    ..Totals::default()
                },
            ),
        ]);
        let points = points(&layout, &slots, &totals);
        assert_eq!(points.len(), 3);
        // shop, blog, other, system: they add up to the server's total.
        assert_eq!(points[0].cpu, vec![20.0, 0.0, 6.0, 14.0]);
        assert_eq!(points[0].memory, vec![1_000.0, 0.0, 600.0, 2_400.0]);
        assert_eq!(points[0].cpu.iter().sum::<f64>(), 40.0);
        assert_eq!(points[1].cpu, vec![0.0, 50.0, 0.0, 0.0]);
        assert_eq!(points[1].memory[3], 1_000.0);
        assert_eq!(points[2].cpu, vec![0.0, 0.0, 0.0, 3.0]);
        assert_eq!(points[2].ts, at(4));

        // No sample of the server's: no system.
        let points = super::points(&layout, &slots[..1], &HashMap::new());
        assert_eq!(points[0].cpu[3], 0.0);
    }

    #[test]
    fn the_current_use_adds_up_to_the_servers() {
        let shop = Uuid::new_v4();
        let layout = Layout::new([shop]);
        let row = |name: &str, project_id, cpu, memory, net: Option<(i64, i64)>| ContainerRow {
            container: name.into(),
            project_id,
            cpu,
            memory,
            net_rx: net.map(|n| n.0),
            net_tx: net.map(|n| n.1),
            block_read: 10,
            block_write: 20,
        };
        let containers = [
            row("shop-db-1", Some(shop), 5.0, 300, Some((100, 10))),
            row("shop-web-1", Some(shop), 10.0, 200, Some((1_000, 2_000))),
            row("monitor", None, 2.5, 100, None),
        ];
        let totals = Totals {
            cpu: Some(25.0),
            memory: Some(1_000.0),
            net_rx: Some(5_000.0),
            net_tx: Some(1_000.0),
        };
        let groups = current_use(&layout, &containers, totals);
        let (shop_use, other, system) = (&groups[0], &groups[1], &groups[2]);
        assert_eq!(shop_use.cpu, 15.0);
        assert_eq!(shop_use.memory, 500);
        assert_eq!((shop_use.net_rx, shop_use.net_tx), (1_100, 2_010));
        assert_eq!(
            (shop_use.block_read, shop_use.block_write),
            (Some(20), Some(40))
        );
        assert!(shop_use.shared_network.is_empty());
        // The host network's traffic is not the container's to count.
        assert_eq!((other.net_rx, other.net_tx), (0, 0));
        assert_eq!(other.shared_network, ["monitor"]);
        assert_eq!(system.cpu, 7.5);
        assert_eq!(system.memory, 400);
        // Sent more than the containers did: the server's is all counted.
        assert_eq!((system.net_rx, system.net_tx), (3_900, 0));
        assert_eq!((system.block_read, system.block_write), (None, None));
        assert_eq!(
            groups.iter().map(|g| g.cpu).sum::<f64>(),
            25.0,
            "the groups add up to the server's CPU"
        );
        assert_eq!(groups.iter().map(|g| g.memory).sum::<u64>(), 1_000);

        // Without the server's figures, the system is left at zero.
        let groups = current_use(&layout, &containers, Totals::default());
        assert_eq!((groups[2].cpu, groups[2].memory), (0.0, 0));
    }

    #[test]
    fn the_system_takes_the_disk_left() {
        let (shop, blog) = (Uuid::new_v4(), Uuid::new_v4());
        let layout = Layout::new([shop, blog]);
        let stored = |project_id, folder, images, volumes| StoredDisk {
            project_id,
            checked_at: at(0),
            folder,
            images,
            volumes,
        };
        let rows = [
            stored(Some(shop), Some(100), Some(10), Some(20)),
            stored(None, None, Some(5), Some(5)),
        ];
        let disks = group_disks(&layout, &rows, Some(1_000));
        assert_eq!(disks[0].unwrap().total, 130);
        assert_eq!(disks[0].unwrap().folder, Some(100));
        // Added after the last report.
        assert_eq!(disks[1], None);
        assert_eq!(disks[2].unwrap().total, 10);
        assert_eq!(disks[2].unwrap().folder, None);
        assert_eq!(
            disks[3],
            Some(GroupDisk {
                total: 860,
                folder: None,
                images: None,
                volumes: None
            })
        );
        assert!(
            group_disks(&layout, &[], Some(1_000))
                .iter()
                .all(Option::is_none)
        );
    }

    #[test]
    fn a_projects_use_comes_by_container() {
        let project = Uuid::new_v4();
        let slot = |bucket, container: Option<&str>, cpu, shared| ContainerSlot {
            bucket,
            container: container.map(Into::into),
            cpu,
            memory: cpu * 10.0,
            net: cpu * 100.0,
            shared,
        };
        let usage = by_container(
            project,
            &[
                slot(at(0), Some("web"), 1.0, Some(false)),
                slot(at(0), Some("cron"), 2.0, Some(true)),
                // Nothing of the project ran.
                slot(at(2), None, 0.0, None),
                slot(at(4), Some("web"), 3.0, Some(false)),
            ],
        );
        assert_eq!(usage.containers, ["cron", "web"]);
        assert_eq!(usage.shared_network, ["cron"]);
        assert_eq!(usage.points.len(), 3);
        assert_eq!(usage.points[0].cpu, vec![2.0, 1.0]);
        assert_eq!(usage.points[1].cpu, vec![0.0, 0.0]);
        assert_eq!(usage.points[2].memory, vec![0.0, 30.0]);
        assert_eq!(usage.points[2].net, vec![0.0, 300.0]);
    }

    #[test]
    fn slots_hold_two_reports_at_least() {
        let now = at(0);
        let period = |range, buckets| {
            Period::new(
                &UsageQuery {
                    range: Some(range),
                    buckets,
                },
                now,
            )
        };
        assert_eq!(period(MetricRange::Hour, Some(60)).step, 120.0);
        assert_eq!(period(MetricRange::Hour, Some(10)).step, 360.0);
        assert_eq!(period(MetricRange::Day, None).step, 1_440.0);
        assert_eq!(period(MetricRange::Week, Some(0)).step, 604_800.0);
        assert_eq!(
            period(MetricRange::Day, None).since,
            now - TimeDelta::days(1)
        );
    }

    // ------------------------------------------------------------ database

    fn container(name: &str, dir: Option<&str>, cpu: f32, net: Option<Traffic>) -> ContainerUsage {
        ContainerUsage {
            name: name.into(),
            compose_project: dir.map(|_| "app".into()),
            working_dir: dir.map(Into::into),
            cpu,
            memory: 1_000,
            net,
            block_read: 1,
            block_write: 2,
        }
    }

    async fn sample(db: &PgPool, server_id: Uuid, ts: DateTime<Utc>, cpu: f32, mem_used: u64) {
        let sample = MetricSample {
            ts,
            cpu,
            mem_used,
            disk_used: 10_000,
            net_rx: 500,
            net_tx: 500,
            ..MetricSample::default()
        };
        db::insert_sample(db, server_id, &sample).await.unwrap();
    }

    async fn project(db: &PgPool, server_id: Uuid, name: &str, path: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, $3, $4, 'ready')",
        )
        .bind(id)
        .bind(server_id)
        .bind(name)
        .bind(path)
        .execute(db)
        .await
        .unwrap();
        id
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn stores_the_reports_and_answers_by_project(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        // 2 cores.
        let server_id = crate::projects::tests::server(&db).await;
        let shop = project(&db, server_id, "shop", "/srv/shop").await;
        let blog = project(&db, server_id, "blog", "/srv/blog").await;
        // Postgres keeps microseconds.
        let now = chrono::SubsecRound::trunc_subsecs(Utc::now(), 6);
        let report = |at, containers| UsageReport { at, containers };
        let traffic = Some(Traffic { rx: 100, tx: 50 });
        for minutes in [2, 1] {
            let at = now - TimeDelta::minutes(minutes);
            sample(&db, server_id, at - TimeDelta::seconds(5), 50.0, 8_000).await;
            sample(&db, server_id, at, 50.0, 8_000).await;
            reported(
                &state,
                server_id,
                report(
                    at,
                    vec![
                        container("shop-web-1", Some("/srv/shop"), 40.0, traffic),
                        container("shop-db-1", Some("/srv/shop/"), 20.0, None),
                        container("stray", None, 10.0, traffic),
                    ],
                ),
            )
            .await
            .unwrap();
        }
        // The same report again changes nothing.
        let again = report(
            now - TimeDelta::minutes(1),
            vec![container("shop-web-1", Some("/srv/shop"), 99.0, traffic)],
        );
        reported(&state, server_id, again).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM container_usage")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(rows, 6);

        disk_reported(
            &state,
            server_id,
            ProjectDiskReport {
                checked_at: now,
                folders: vec![FolderSize {
                    project: shop,
                    size: Some(1_000),
                }],
                docker: Some(vec![ComposeDisk {
                    compose_project: Some("shop".into()),
                    working_dir: Some("/srv/shop".into()),
                    images: 500,
                    volumes: 200,
                }]),
            },
        )
        .await
        .unwrap();

        let query = |range| UsageQuery {
            range: Some(range),
            buckets: Some(30),
        };
        let Json(usage) = server_usage(
            State(state.clone()),
            Path(server_id),
            Query(query(MetricRange::Hour)),
        )
        .await
        .unwrap();
        let kinds: Vec<_> = usage.groups.iter().map(|g| g.group.clone()).collect();
        assert_eq!(
            kinds,
            [
                UsageGroupKind::Project {
                    id: blog,
                    name: "blog".into()
                },
                UsageGroupKind::Project {
                    id: shop,
                    name: "shop".into()
                },
                UsageGroupKind::Other,
                UsageGroupKind::System,
            ]
        );
        assert!(!usage.points.is_empty());
        for point in &usage.points {
            // Per core: shop 30 %, other 5 %, the system the rest of 50 %.
            assert_eq!(point.cpu, vec![0.0, 30.0, 5.0, 15.0], "{point:?}");
            assert_eq!(point.memory, vec![0.0, 2_000.0, 1_000.0, 5_000.0]);
        }
        assert_eq!(usage.current_at, Some(now - TimeDelta::minutes(1)));
        let shop_now = usage.groups[1].current.clone().unwrap();
        assert_eq!((shop_now.cpu, shop_now.memory), (30.0, 2_000));
        assert_eq!((shop_now.net_rx, shop_now.net_tx), (100, 50));
        assert_eq!(shop_now.shared_network, ["shop-db-1"]);
        assert_eq!(usage.groups[0].current.as_ref().unwrap().cpu, 0.0);
        let system = usage.groups[3].current.clone().unwrap();
        assert_eq!((system.cpu, system.memory), (15.0, 5_000));
        assert_eq!((system.net_rx, system.net_tx), (300, 400));

        assert_eq!(
            usage.disk_checked_at.map(|t| t.timestamp()),
            Some(now.timestamp())
        );
        let shop_disk = usage.groups[1].disk.unwrap();
        assert_eq!((shop_disk.total, shop_disk.folder), (1_700, Some(1_000)));
        assert_eq!(usage.groups[0].disk, None);
        assert_eq!(usage.groups[2].disk.unwrap().total, 0);
        assert_eq!(usage.groups[3].disk.unwrap().total, 10_000 - 1_700);

        let Json(project) = project_usage(
            State(state.clone()),
            Path(shop),
            Query(query(MetricRange::Day)),
        )
        .await
        .unwrap();
        assert_eq!(project.containers, ["shop-db-1", "shop-web-1"]);
        assert_eq!(project.shared_network, ["shop-db-1"]);
        let last = project.points.last().unwrap();
        assert_eq!(last.cpu, vec![10.0, 20.0]);
        assert_eq!(last.net, vec![0.0, 150.0]);

        // Removing a project leaves its containers' history to the others.
        sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(shop)
            .execute(&db)
            .await
            .unwrap();
        let Json(usage) = server_usage(
            State(state.clone()),
            Path(server_id),
            Query(query(MetricRange::Hour)),
        )
        .await
        .unwrap();
        assert_eq!(usage.groups.len(), 3);
        assert_eq!(usage.points[0].cpu, vec![0.0, 35.0, 15.0]);

        assert_eq!(prune(&db, now).await.unwrap(), 2 * 3 + 2);
        let missing = project_usage(State(state), Path(shop), Query(query(MetricRange::Day))).await;
        assert!(missing.is_err());
    }
}
