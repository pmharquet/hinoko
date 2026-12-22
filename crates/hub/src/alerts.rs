//! Alerts: conditions the hub watches for (`AlertKind`), each with a severity
//! and a subject (a server, a project or a domain).
//!
//! Every `EVALUATE_EVERY`, each rule says which conditions hold now, then
//! [`reconcile`] opens an alert for a condition that starts and resolves the
//! open alerts whose condition ended. There is one open alert per kind and
//! subject (a unique index). Each change goes to the activity journal, to the
//! web clients and to the notification channels (`notify`).
//!
//! To add a rule: a variant of `AlertKind` (protocol crate) with its
//! severity, a function returning the conditions that hold, one line in
//! [`evaluate`], and its messages (`notify::summary`, `web/src/alerts/kinds.ts`).

pub mod notify;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::Duration,
};

use axum::{Json, Router, extract::State, routing::get};
use hinoko_protocol::{
    ActivityKind, Alert, AlertKind, AlertSeverity, AlertThresholds, BackupFrequency, DomainProblem,
    DomainStatus, DomainSummary, LiveEvent, ProxyPublication, ServerSummary, Timestamp,
};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    alerts::notify::Change,
    domains,
    http::error::ApiError,
    protection::vulnerabilities,
    servers::{checklist, db, resources},
    settings,
    state::AppState,
};

macro_rules! alert_columns {
    () => {
        "id, kind, severity, subject_id, server_id, server_name, project_id, project_name, \
         domain_id, domain, details, opened_at, resolved_at"
    };
}

/// Time between two evaluations of the rules.
const EVALUATE_EVERY: Duration = Duration::from_secs(30);
/// A backup schedule is late once no backup succeeded for this many of its intervals.
const LATE_INTERVALS: i32 = 2;
/// Percentage points a full disk must fall below the threshold for its alert
/// to resolve: a disk hovering at the threshold keeps one alert open.
const DISK_MARGIN: f64 = 2.0;
/// The minutes a domain's share of server errors is measured over.
const ERROR_WINDOW_MINUTES: i64 = 5;
/// Requests a domain must serve over that window for its share of server
/// errors to open an alert: a few requests say too little.
const ERROR_MIN_REQUESTS: u64 = 20;

pub fn router() -> Router<AppState> {
    Router::new().route("/alerts", get(list))
}

/// The open alerts, the most severe first, then the newest.
async fn list(State(state): State<AppState>) -> Result<Json<Vec<Alert>>, ApiError> {
    Ok(Json(open_alerts(&state.db).await?))
}

// ---------------------------------------------------------------- rules

/// A condition that holds now: what its alert is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub kind: AlertKind,
    /// The server, project or domain, by kind: one open alert per kind and subject.
    pub subject_id: Uuid,
    pub server: Option<(Uuid, String)>,
    pub project: Option<(Uuid, String)>,
    pub domain: Option<(Uuid, String)>,
    /// None: an open alert keeps those it has.
    pub details: BTreeMap<String, String>,
    /// Whether it opens an alert. When false, it only keeps an open one: the
    /// hub cannot tell yet whether the condition started, or the condition is
    /// past the level that resolves it but not the one that opens it.
    pub opens: bool,
}

impl Condition {
    fn of_server(kind: AlertKind, server: &ServerSummary) -> Self {
        Self {
            kind,
            subject_id: server.id,
            server: Some((server.id, server.name.clone())),
            project: None,
            domain: None,
            details: BTreeMap::new(),
            opens: true,
        }
    }

    fn of_project(kind: AlertKind, project: &ProjectNames) -> Self {
        Self {
            kind,
            subject_id: project.id,
            server: Some((project.server_id, project.server.clone())),
            project: Some((project.id, project.name.clone())),
            domain: None,
            details: BTreeMap::new(),
            opens: true,
        }
    }

    fn of_domain(kind: AlertKind, domain: &DomainSummary, project: Option<&ProjectNames>) -> Self {
        Self {
            kind,
            subject_id: domain.id,
            server: project.map(|p| (p.server_id, p.server.clone())),
            project: project.map(|p| (p.id, p.name.clone())),
            domain: Some((domain.id, domain.hostname.clone())),
            details: BTreeMap::new(),
            opens: true,
        }
    }

    /// Its data is missing, so the hub cannot tell whether it holds: an open
    /// alert stays as it is until it can, and none opens.
    pub fn unknown(self) -> Self {
        Self {
            details: BTreeMap::new(),
            opens: false,
            ..self
        }
    }

    fn detail(mut self, key: &str, value: impl ToString) -> Self {
        self.details.insert(key.to_owned(), value.to_string());
        self
    }
}

/// What the rules compare against.
#[derive(Debug, Clone, Copy)]
pub struct Inputs {
    pub now: Timestamp,
    /// When the hub started: a server has not been offline for longer than
    /// the hub has been up to see it.
    pub started_at: Timestamp,
    pub thresholds: AlertThresholds,
}

/// A time as alert details hold it: RFC 3339, UTC, to the second.
pub(crate) fn timestamp(at: Timestamp) -> String {
    at.truncate(time::Duration::SECOND).to_string()
}

/// Servers whose agent has been disconnected for longer than the threshold.
/// Until the hub has been up that long, an agent may just not have reconnected
/// yet: an alert open before the restart stays, but none opens.
fn servers_offline(servers: &[ServerSummary], inputs: &Inputs) -> Vec<Condition> {
    let limit = time::Duration::minutes(i64::from(inputs.thresholds.offline_minutes));
    let seen_long_enough = inputs.now - inputs.started_at > limit;
    servers
        .iter()
        .filter(|s| !s.online && inputs.now - s.last_seen > limit)
        .map(|s| Condition {
            opens: seen_long_enough,
            ..Condition::of_server(AlertKind::ServerOffline, s)
                .detail("last_seen", timestamp(s.last_seen))
        })
        .collect()
}

/// Servers whose disk, as last reported, is fuller than the threshold. An
/// open alert holds until the disk falls `DISK_MARGIN` points below it, and
/// while no report is left (the metrics of a server gone for long are pruned).
fn disks_full(servers: &[ServerSummary], inputs: &Inputs) -> Vec<Condition> {
    let threshold = f64::from(inputs.thresholds.disk_percent);
    servers
        .iter()
        .filter_map(|s| {
            let condition = Condition::of_server(AlertKind::DiskFull, s);
            let Some(sample) = s.latest.as_ref().filter(|_| s.disk_total > 0) else {
                return Some(condition.unknown());
            };
            let percent = sample.disk_used as f64 * 100.0 / s.disk_total as f64;
            (percent > threshold - DISK_MARGIN).then(|| Condition {
                opens: percent > threshold,
                ..condition.detail("percent", format!("{:.0}", percent.floor()))
            })
        })
        .collect()
}

/// A project's name, and its server's.
#[derive(Debug, Clone, FromRow)]
struct ProjectNames {
    id: Uuid,
    name: String,
    server_id: Uuid,
    server: String,
}

async fn project_names(db: &PgPool) -> sqlx::Result<HashMap<Uuid, ProjectNames>> {
    let rows: Vec<ProjectNames> = sqlx::query_as(
        "SELECT p.id, p.name, p.server_id, s.name AS server \
         FROM projects p JOIN servers s ON s.id = p.server_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|p| (p.id, p)).collect())
}

/// Domains whose last check found them down.
fn domains_down(
    domains: &[DomainSummary],
    projects: &HashMap<Uuid, ProjectNames>,
) -> Vec<Condition> {
    domains
        .iter()
        .filter(|d| d.status == DomainStatus::Down)
        .map(|d| Condition::of_domain(AlertKind::DomainDown, d, projects.get(&d.project_id)))
        .collect()
}

/// Domains whose certificate, or the origin's behind a CDN, expires soon. An
/// open alert holds while the last check got no certificate (no connection),
/// or none from an origin that the CDN cannot reach either. While the CDN
/// serves, an origin that lets nobody else in never shows its certificate:
/// the alert would not end.
fn certificates_expiring(
    domains: &[DomainSummary],
    projects: &HashMap<Uuid, ProjectNames>,
) -> Vec<Condition> {
    domains
        .iter()
        .filter_map(|d| {
            let edge = d.check.as_ref().and_then(|c| c.certificate.as_ref());
            let origin = d
                .check
                .as_ref()
                .and_then(|c| c.origin.as_ref()?.certificate.as_ref());
            let expiring = [
                edge.filter(|_| d.problems.contains(&DomainProblem::CertExpiring)),
                origin.filter(|_| d.problems.contains(&DomainProblem::OriginCertExpiring)),
            ];
            let unread = edge.is_none()
                || origin.is_none() && d.problems.contains(&DomainProblem::OriginUnreachable);
            let condition =
                Condition::of_domain(AlertKind::CertExpiring, d, projects.get(&d.project_id));
            match expiring.into_iter().flatten().map(|c| c.not_after).min() {
                Some(at) => Some(condition.detail("expires_at", timestamp(at))),
                None => unread.then(|| condition.unknown()),
            }
        })
        .collect()
}

/// Domains that answered more than the threshold's share of their requests
/// with a server error (5xx) over the last `ERROR_WINDOW_MINUTES`, from what
/// their proxy counted (`errors`: domain, requests, errors). Below
/// `ERROR_MIN_REQUESTS`, it only keeps an open alert. So does a domain that
/// its proxy serves but did not count all along (`counted`, by server): the
/// agent is away or just back, or cannot read the proxy's counters.
fn domains_erroring(
    domains: &[DomainSummary],
    projects: &HashMap<Uuid, ProjectNames>,
    errors: &[(Uuid, u64, u64)],
    counted: impl Fn(Uuid) -> bool,
    inputs: &Inputs,
) -> Vec<Condition> {
    let threshold = u64::from(inputs.thresholds.error_percent);
    let served: HashMap<Uuid, (u64, u64)> = errors
        .iter()
        .map(|&(id, requests, errors)| (id, (requests, errors)))
        .collect();
    domains
        .iter()
        .filter_map(|d| {
            let project = projects.get(&d.project_id);
            let condition = Condition::of_domain(AlertKind::DomainErrors, d, project);
            let (requests, errors) = served.get(&d.id).copied().unwrap_or_default();
            let enough = requests >= ERROR_MIN_REQUESTS;
            if errors.saturating_mul(100) > threshold * requests {
                return Some(Condition {
                    opens: enough,
                    ..condition.detail("percent", percent_up(errors, requests))
                });
            }
            let told = enough
                || d.proxy != Some(ProxyPublication::Published)
                || project.is_none_or(|p| counted(p.server_id));
            (!told).then(|| condition.unknown())
        })
        .collect()
}

/// `part` of `total` in percent, to a tenth rounded up: a share above a
/// threshold never reads as the threshold itself.
fn percent_up(part: u64, total: u64) -> String {
    let tenths = part.saturating_mul(1000).div_ceil(total.max(1));
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Projects whose last deployment failed.
async fn deployments_failed(db: &PgPool) -> sqlx::Result<Vec<Condition>> {
    #[derive(FromRow)]
    struct Row {
        deployment_id: Uuid,
        error: Option<String>,
        #[sqlx(flatten)]
        project: ProjectNames,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r"
        SELECT last.deployment_id, last.error, p.id, p.name, p.server_id, s.name AS server
        FROM (
            SELECT DISTINCT ON (project_id) id AS deployment_id, project_id, status, error
            FROM deployments WHERE status <> 'running'
            ORDER BY project_id, started_at DESC
        ) last
        JOIN projects p ON p.id = last.project_id
        JOIN servers s ON s.id = p.server_id
        WHERE last.status = 'failed'",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let mut condition = Condition::of_project(AlertKind::DeploymentFailed, &r.project)
                .detail("deployment_id", r.deployment_id);
            if let Some(error) = r.error {
                condition = condition.detail("error", error);
            }
            condition
        })
        .collect())
}

/// Projects with a backup schedule and no backup succeeded for
/// `LATE_INTERVALS` of its intervals, counted from the last success or, when
/// later, from when the schedule was turned on.
async fn backups_late(db: &PgPool, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    #[derive(FromRow)]
    struct Row {
        frequency: String,
        on_since: Option<Timestamp>,
        last_success: Option<Timestamp>,
        #[sqlx(flatten)]
        project: ProjectNames,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r"
        SELECT bs.frequency, bs.on_since,
               (SELECT max(b.finished_at) FROM backups b
                WHERE b.project_id = bs.project_id AND b.status = 'succeeded') AS last_success,
               p.id, p.name, p.server_id, s.name AS server
        FROM backup_schedules bs
        JOIN projects p ON p.id = bs.project_id
        JOIN servers s ON s.id = p.server_id
        WHERE bs.frequency <> 'off'",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let frequency: BackupFrequency = crate::projects::deployments::parse(&r.frequency)?;
            let interval = match frequency {
                BackupFrequency::Off => return None,
                BackupFrequency::Daily => time::Duration::days(1),
                BackupFrequency::Weekly => time::Duration::days(7),
            };
            let since = r.last_success.max(r.on_since)?;
            if now - since <= interval * LATE_INTERVALS {
                return None;
            }
            let mut condition = Condition::of_project(AlertKind::BackupStale, &r.project)
                .detail("frequency", r.frequency);
            if let Some(at) = r.last_success {
                condition = condition.detail("last_success", timestamp(at));
            }
            Some(condition)
        })
        .collect())
}

/// The value, or none once the failure is logged.
fn logged<T>(result: sqlx::Result<T>, what: &str) -> Option<T> {
    result
        .inspect_err(|err| tracing::warn!(%err, "alerts: cannot read {what}"))
        .ok()
}

/// The conditions each rule finds now, by kind; none for a rule that could
/// not tell, whose alerts stay as they are.
async fn evaluate(state: &AppState, inputs: &Inputs) -> Vec<(AlertKind, Option<Vec<Condition>>)> {
    let servers = logged(
        db::list_servers(&state.db, |id| state.is_online(id)).await,
        "the servers",
    );
    let projects = logged(project_names(&state.db).await, "the projects");
    let domains = logged(domains::list_with_servers(&state.db).await, "the domains")
        .map(|all| all.into_iter().map(|(_, d)| d).collect::<Vec<_>>());
    let (exploited, critical) = match logged(
        vulnerabilities::alerts(&state.db).await,
        "the vulnerabilities",
    ) {
        Some((exploited, critical)) => (Some(exploited), Some(critical)),
        None => (None, None),
    };
    let of_domains =
        |rule: fn(&[DomainSummary], &HashMap<Uuid, ProjectNames>) -> Vec<Condition>| {
            domains
                .as_deref()
                .zip(projects.as_ref())
                .map(|(d, p)| rule(d, p))
        };
    let since = inputs.now - time::Duration::minutes(ERROR_WINDOW_MINUTES);
    let errors = logged(
        domains::history::errors_since(&state.db, since).await,
        "the domains' traffic",
    );
    vec![
        (
            AlertKind::ServerOffline,
            servers.as_deref().map(|s| servers_offline(s, inputs)),
        ),
        (
            AlertKind::DiskFull,
            servers.as_deref().map(|s| disks_full(s, inputs)),
        ),
        (AlertKind::DomainDown, of_domains(domains_down)),
        (AlertKind::CertExpiring, of_domains(certificates_expiring)),
        (
            AlertKind::DeploymentFailed,
            logged(deployments_failed(&state.db).await, "the deployments"),
        ),
        (
            AlertKind::BackupStale,
            logged(backups_late(&state.db, inputs.now).await, "the backups"),
        ),
        (
            AlertKind::SecurityCheckFailed,
            logged(
                checklist::failed_checks(&state.db).await,
                "the security checklists",
            ),
        ),
        (
            AlertKind::DiskFilling,
            match servers.as_deref() {
                Some(servers) => logged(
                    resources::disks_filling(state, servers, inputs.now).await,
                    "the disk forecasts",
                ),
                None => None,
            },
        ),
        (
            AlertKind::OomKill,
            logged(
                resources::oom_kills(&state.db, inputs.now).await,
                "the out-of-memory kills",
            ),
        ),
        (
            AlertKind::CpuSteal,
            logged(
                resources::cpu_stolen(state, inputs.now).await,
                "the CPU steal",
            ),
        ),
        (
            AlertKind::DomainErrors,
            domains
                .as_deref()
                .zip(projects.as_ref())
                .zip(errors.as_deref())
                .map(|((d, p), e)| {
                    let counted = |server_id| state.proxies.counted_since(server_id, since);
                    domains_erroring(d, p, e, counted, inputs)
                }),
        ),
        (AlertKind::VulnerabilityExploited, exploited),
        (AlertKind::VulnerabilityCritical, critical),
        (
            AlertKind::AttackSpike,
            logged(
                crate::protection::attacks::spikes(state, inputs.now).await,
                "the attacks",
            ),
        ),
        (
            AlertKind::ScanOverdue,
            logged(
                vulnerabilities::overdue(&state.db, inputs).await,
                "the vulnerability scans",
            ),
        ),
    ]
}

/// Evaluates the rules every `EVALUATE_EVERY`, and opens or resolves alerts.
pub async fn run(state: AppState) {
    let started_at = Timestamp::now();
    let mut tick = tokio::time::interval(EVALUATE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let thresholds = match settings::load(&state.db).await {
            Ok(settings) => settings.alerts,
            Err(err) => {
                tracing::warn!(%err, "alerts: cannot read the settings");
                continue;
            }
        };
        let inputs = Inputs {
            now: Timestamp::now(),
            started_at,
            thresholds,
        };
        let found = evaluate(&state, &inputs).await;
        if let Err(err) = reconcile(&state, found).await {
            tracing::warn!(%err, "alerts: cannot update the alerts");
        }
    }
}

// ---------------------------------------------------------------- opening and resolving

/// Opens an alert for each condition that has none open (and `opens`),
/// updates the details of those still open, and resolves the open alerts of
/// the kinds evaluated whose condition no longer holds. A kind evaluated as
/// none is left alone.
pub async fn reconcile(
    state: &AppState,
    found: Vec<(AlertKind, Option<Vec<Condition>>)>,
) -> sqlx::Result<()> {
    let mut open: HashMap<(AlertKind, Uuid), AlertRow> = open_rows(&state.db)
        .await?
        .into_iter()
        .filter_map(|row| Some(((AlertKind::parse(&row.kind)?, row.subject_id), row)))
        .collect();
    for (kind, conditions) in found {
        let Some(conditions) = conditions else {
            continue;
        };
        let mut holding = HashSet::new();
        for condition in conditions.into_iter().filter(|c| c.kind == kind) {
            if !holding.insert(condition.subject_id) {
                continue;
            }
            match open.get(&(kind, condition.subject_id)) {
                None if condition.opens => {
                    open_alert(state, &condition).await?;
                }
                None => {}
                Some(row)
                    if !condition.details.is_empty() && row.details.0 != condition.details =>
                {
                    update_details(state, row.id, &condition.details).await?;
                }
                Some(_) => {}
            }
        }
        let ended: Vec<Uuid> = open
            .iter()
            .filter(|((k, subject), _)| *k == kind && !holding.contains(subject))
            .map(|(_, row)| row.id)
            .collect();
        for id in ended {
            resolve_alert(state, id).await?;
        }
        open.retain(|(k, _), _| *k != kind);
    }
    Ok(())
}

/// Opens the condition's alert, unless one is already open, with its
/// notifications queued in the same transaction.
async fn open_alert(state: &AppState, condition: &Condition) -> sqlx::Result<Option<Alert>> {
    let mut tx = state.db.begin().await?;
    let row: Option<AlertRow> = sqlx::query_as(concat!(
        r"
        INSERT INTO alerts (id, kind, severity, subject_id, server_id, server_name,
                            project_id, project_name, domain_id, domain, details)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (kind, subject_id) WHERE resolved_at IS NULL DO NOTHING
        RETURNING ",
        alert_columns!()
    ))
    .bind(Uuid::new_v4())
    .bind(condition.kind.as_str())
    .bind(condition.kind.severity().as_str())
    .bind(condition.subject_id)
    .bind(condition.server.as_ref().map(|s| s.0))
    .bind(condition.server.as_ref().map(|s| &s.1))
    .bind(condition.project.as_ref().map(|p| p.0))
    .bind(condition.project.as_ref().map(|p| &p.1))
    .bind(condition.domain.as_ref().map(|d| d.0))
    .bind(condition.domain.as_ref().map(|d| &d.1))
    .bind(sqlx::types::Json(&condition.details))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(alert) = row.and_then(AlertRow::into_alert) else {
        return Ok(None);
    };
    notify::queue(&mut *tx, &alert, Change::Opened).await?;
    tx.commit().await?;
    announce(state, &alert, ActivityKind::AlertOpened).await;
    // What explains it, before a redeploy or a restart erases it.
    crate::ai::context::keep(state, &alert);
    Ok(Some(alert))
}

/// Resolves an open alert, with its notifications queued in the same transaction.
async fn resolve_alert(state: &AppState, id: Uuid) -> sqlx::Result<Option<Alert>> {
    let mut tx = state.db.begin().await?;
    let row: Option<AlertRow> = sqlx::query_as(concat!(
        "UPDATE alerts SET resolved_at = now() WHERE id = $1 AND resolved_at IS NULL RETURNING ",
        alert_columns!()
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(alert) = row.and_then(AlertRow::into_alert) else {
        return Ok(None);
    };
    notify::queue(&mut *tx, &alert, Change::Resolved).await?;
    tx.commit().await?;
    announce(state, &alert, ActivityKind::AlertResolved).await;
    Ok(Some(alert))
}

/// New details of an open alert (a fuller disk, another failed deployment):
/// shown, not notified.
async fn update_details(
    state: &AppState,
    id: Uuid,
    details: &BTreeMap<String, String>,
) -> sqlx::Result<()> {
    let row: Option<AlertRow> = sqlx::query_as(concat!(
        "UPDATE alerts SET details = $2 WHERE id = $1 AND resolved_at IS NULL RETURNING ",
        alert_columns!()
    ))
    .bind(id)
    .bind(sqlx::types::Json(details))
    .fetch_optional(&state.db)
    .await?;
    if let Some(alert) = row.and_then(AlertRow::into_alert) {
        state.publish(LiveEvent::AlertUpdated { alert });
    }
    Ok(())
}

/// Tells the journal and the web clients.
async fn announce(state: &AppState, alert: &Alert, kind: ActivityKind) {
    activity::record(state, journal_entry(alert, kind)).await;
    state.publish(LiveEvent::AlertUpdated {
        alert: alert.clone(),
    });
}

fn journal_entry(alert: &Alert, kind: ActivityKind) -> Entry {
    let mut entry = Entry::new(kind)
        .detail("alert", alert.kind.as_str())
        .detail("severity", alert.severity.as_str())
        .detail_opt("domain", alert.domain.as_ref());
    if let (Some(id), Some(name)) = (alert.server_id, &alert.server) {
        entry = entry.server_named(id, name);
    }
    if let (Some(id), Some(name)) = (alert.project_id, &alert.project) {
        entry = entry.project_named(id, name);
    }
    for (key, value) in &alert.details {
        entry = entry.detail(key, value);
    }
    entry
}

/// Deletes the alerts resolved before `before`, and what was sent about them.
pub async fn prune(db: &PgPool, before: Timestamp) -> sqlx::Result<u64> {
    let done = sqlx::query("DELETE FROM alerts WHERE resolved_at < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

// ---------------------------------------------------------------- database

#[derive(FromRow)]
pub(crate) struct AlertRow {
    id: Uuid,
    kind: String,
    severity: String,
    subject_id: Uuid,
    server_id: Option<Uuid>,
    server_name: Option<String>,
    project_id: Option<Uuid>,
    project_name: Option<String>,
    domain_id: Option<Uuid>,
    domain: Option<String>,
    details: sqlx::types::Json<BTreeMap<String, String>>,
    opened_at: Timestamp,
    resolved_at: Option<Timestamp>,
}

impl AlertRow {
    /// An alert of a kind this version does not know (written by a newer hub
    /// before a downgrade) is skipped.
    pub(crate) fn into_alert(self) -> Option<Alert> {
        Some(Alert {
            id: self.id,
            kind: AlertKind::parse(&self.kind)?,
            severity: AlertSeverity::parse(&self.severity)?,
            server_id: self.server_id,
            server: self.server_name,
            project_id: self.project_id,
            project: self.project_name,
            domain_id: self.domain_id,
            domain: self.domain,
            details: self.details.0,
            opened_at: self.opened_at,
            resolved_at: self.resolved_at,
        })
    }
}

async fn open_rows(db: &PgPool) -> sqlx::Result<Vec<AlertRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        alert_columns!(),
        " FROM alerts WHERE resolved_at IS NULL"
    ))
    .fetch_all(db)
    .await
}

/// The open alerts, the most severe first, then the newest.
pub async fn open_alerts(db: &PgPool) -> sqlx::Result<Vec<Alert>> {
    let mut alerts: Vec<Alert> = open_rows(db)
        .await?
        .into_iter()
        .filter_map(AlertRow::into_alert)
        .collect();
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.opened_at.cmp(&a.opened_at))
    });
    Ok(alerts)
}

/// An alert by id, open or resolved.
pub(crate) async fn get_alert(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Alert>> {
    let row: Option<AlertRow> = sqlx::query_as(concat!(
        "SELECT ",
        alert_columns!(),
        " FROM alerts WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(AlertRow::into_alert))
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::{CertificateInfo, DomainCheck, MetricSample, OriginCheck};
    use serde_json::json;
    use time::Duration as Span;

    use super::*;
    use crate::{
        alerts::notify::tests::{Mock, alert as some_alert},
        secrets::{self, Column},
    };

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn inputs(now: &str) -> Inputs {
        Inputs {
            now: at(now),
            started_at: at("2026-12-01T00:00:00Z"),
            thresholds: AlertThresholds {
                offline_minutes: 5,
                disk_percent: 90,
                error_percent: 5,
                scan_overdue_days: Some(30),
            },
        }
    }

    fn server(name: &str, online: bool, last_seen: &str, disk_used: Option<u64>) -> ServerSummary {
        ServerSummary {
            id: Uuid::new_v4(),
            name: name.into(),
            hostname: name.into(),
            os: "Linux".into(),
            ip: None,
            cpu_cores: 2,
            memory_total: 1,
            disk_total: 1000,
            agent_version: "0.3.0".into(),
            online,
            last_seen: at(last_seen),
            latest: disk_used.map(|disk_used| MetricSample {
                ts: at(last_seen),
                cpu: 1.0,
                mem_used: 1,
                disk_used,
                net_rx: 0,
                net_tx: 0,
                uptime_secs: 1,
                ..MetricSample::default()
            }),
            tunnel_up: None,
            terminal: true,
            workspaces: false,
        }
    }

    #[test]
    fn a_server_is_offline_past_the_threshold_once_the_hub_saw_it() {
        let servers = [
            server("up", true, "2026-12-14T09:00:00Z", None),
            server("brief", false, "2026-12-14T09:57:00Z", None),
            server("gone", false, "2026-12-14T09:50:00Z", None),
        ];
        let found = servers_offline(&servers, &inputs("2026-12-14T10:00:00Z"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, servers[2].id);
        assert_eq!(found[0].server.as_ref().unwrap().1, "gone");
        assert_eq!(found[0].details["last_seen"], "2026-12-14T09:50:00Z");

        assert!(found[0].opens);

        // The hub just started: it has not seen the server offline for long,
        // so the condition only keeps an alert opened before.
        let mut restarted = inputs("2026-12-14T10:00:00Z");
        restarted.started_at = at("2026-12-14T09:58:00Z");
        let found = servers_offline(&servers, &restarted);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, servers[2].id);
        assert!(!found[0].opens);
    }

    #[test]
    fn a_disk_is_full_above_the_threshold_until_it_falls_below_the_margin() {
        let servers = [
            server("ok", true, "2026-12-14T10:00:00Z", Some(880)),
            server("full", true, "2026-12-14T10:00:00Z", Some(937)),
            server("unknown", true, "2026-12-14T10:00:00Z", None),
            server("hovering", true, "2026-12-14T10:00:00Z", Some(900)),
        ];
        let found = disks_full(&servers, &inputs("2026-12-14T10:00:00Z"));
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].subject_id, servers[1].id);
        assert_eq!(found[0].details["percent"], "93");
        assert!(found[0].opens);
        // No sample to tell from: keeps an open alert as it is.
        assert_eq!(found[1].subject_id, servers[2].id);
        assert!(!found[1].opens && found[1].details.is_empty());
        // At the threshold, within the margin: keeps an open alert only.
        assert_eq!(found[2].subject_id, servers[3].id);
        assert!(!found[2].opens);
    }

    fn certificate(not_after: &str) -> CertificateInfo {
        CertificateInfo {
            issuer: "Let's Encrypt".into(),
            not_before: at("2026-10-01T00:00:00Z"),
            not_after: at(not_after),
            valid: true,
            error: None,
        }
    }

    fn domain(
        project_id: Uuid,
        status: DomainStatus,
        problems: Vec<DomainProblem>,
    ) -> DomainSummary {
        DomainSummary {
            id: Uuid::new_v4(),
            project_id,
            hostname: "shop.example.com".into(),
            primary: true,
            port: None,
            container: None,
            created_at: at("2026-12-01T00:00:00Z"),
            status,
            problems,
            check: Some(DomainCheck {
                checked_at: at("2026-12-14T10:00:00Z"),
                probe: None,
                addresses: vec![],
                points_to_server: Some(true),
                dns_error: None,
                https: None,
                certificate: Some(certificate("2026-12-20T00:00:00Z")),
                port: None,
                cdn: None,
                origin: Some(OriginCheck {
                    addresses: vec![],
                    https: hinoko_protocol::HttpsCheck {
                        status: Some(200),
                        error: None,
                        latency_ms: None,
                    },
                    certificate: Some(certificate("2026-12-18T00:00:00Z")),
                }),
            }),
            overlaps: vec![],
            proxy: None,
            protected: false,
            headers: vec![],
            limits: Default::default(),
            sticky: false,
            redirect: None,
        }
    }

    #[test]
    fn domains_down_or_expiring_keep_their_project() {
        let project = ProjectNames {
            id: Uuid::new_v4(),
            name: "shop".into(),
            server_id: Uuid::new_v4(),
            server: "web".into(),
        };
        let projects = HashMap::from([(project.id, project.clone())]);
        let domains = [
            domain(project.id, DomainStatus::Ok, vec![]),
            domain(
                project.id,
                DomainStatus::Down,
                vec![DomainProblem::ConnectFailed],
            ),
            domain(
                project.id,
                DomainStatus::Attention,
                vec![DomainProblem::CertExpiring],
            ),
            domain(
                project.id,
                DomainStatus::Attention,
                vec![
                    DomainProblem::CertExpiring,
                    DomainProblem::OriginCertExpiring,
                ],
            ),
        ];
        let down = domains_down(&domains, &projects);
        assert_eq!(down.len(), 1);
        assert_eq!(down[0].subject_id, domains[1].id);
        assert_eq!(down[0].project.as_ref().unwrap().1, "shop");
        assert_eq!(down[0].server.as_ref().unwrap().1, "web");
        assert_eq!(down[0].domain.as_ref().unwrap().1, "shop.example.com");

        let expiring = certificates_expiring(&domains, &projects);
        assert_eq!(expiring.len(), 2);
        assert_eq!(expiring[0].details["expires_at"], "2026-12-20T00:00:00Z");
        assert_eq!(
            expiring[1].details["expires_at"], "2026-12-18T00:00:00Z",
            "the first of the two to expire"
        );
    }

    #[test]
    fn a_check_without_a_certificate_keeps_an_expiring_one_s_alert() {
        let mut unread = domain(
            Uuid::new_v4(),
            DomainStatus::Down,
            vec![DomainProblem::ConnectTimeout],
        );
        unread.check.as_mut().unwrap().certificate = None;
        let renewed = domain(unread.project_id, DomainStatus::Ok, vec![]);
        let found = certificates_expiring(&[unread.clone(), renewed], &HashMap::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, unread.id);
        assert!(!found[0].opens && found[0].details.is_empty());
    }

    #[test]
    fn an_origin_without_a_certificate_keeps_its_alert_unless_the_cdn_serves() {
        let project = Uuid::new_v4();
        let unread = |status, problems| {
            let mut domain = domain(project, status, problems);
            let check = domain.check.as_mut().unwrap();
            check.origin.as_mut().unwrap().certificate = None;
            domain
        };
        let domains = [
            // The server is down: the CDN shows its own certificate, and a 52x.
            unread(
                DomainStatus::Down,
                vec![DomainProblem::ServerError, DomainProblem::OriginUnreachable],
            ),
            // A firewall that lets only the CDN in: no later check tells more.
            unread(DomainStatus::Attention, vec![DomainProblem::OriginBlocked]),
            // Its certificate was read and is fine, then the request failed.
            domain(
                project,
                DomainStatus::Down,
                vec![DomainProblem::OriginUnreachable],
            ),
        ];
        let found = certificates_expiring(&domains, &HashMap::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, domains[0].id);
        assert!(!found[0].opens && found[0].details.is_empty());
    }

    fn shop() -> ProjectNames {
        ProjectNames {
            id: Uuid::new_v4(),
            name: "shop".into(),
            server_id: Uuid::new_v4(),
            server: "web".into(),
        }
    }

    #[test]
    fn a_domain_its_proxy_did_not_count_keeps_an_open_alert() {
        let project = shop();
        let projects = HashMap::from([(project.id, project.clone())]);
        let published = |proxy| DomainSummary {
            proxy,
            ..domain(project.id, DomainStatus::Ok, vec![])
        };
        let domains = [
            published(Some(ProxyPublication::Published)),
            published(Some(ProxyPublication::Published)),
            published(Some(ProxyPublication::Published)),
            // The proxy was turned off, or serves it no more: nothing to wait for.
            published(None),
            published(Some(ProxyPublication::NoPort)),
        ];
        // domains[0] served nothing.
        let errors = [
            // The last requests before the agent went away: too few to tell.
            (domains[1].id, 3, 0),
            // Enough to tell it is fine.
            (domains[2].id, 20, 0),
        ];
        let now = inputs("2026-12-14T10:00:00Z");
        let away = domains_erroring(&domains, &projects, &errors, |_| false, &now);
        let kept: Vec<_> = away.iter().map(|c| c.subject_id).collect();
        assert_eq!(kept, [domains[0].id, domains[1].id]);
        assert!(away.iter().all(|c| !c.opens && c.details.is_empty()));

        let counted = |server_id| server_id == project.server_id;
        assert!(domains_erroring(&domains, &projects, &errors, counted, &now).is_empty());
    }

    #[test]
    fn a_domain_answering_server_errors_above_the_threshold_opens_an_alert() {
        let project = shop();
        let projects = HashMap::from([(project.id, project.clone())]);
        let domains: Vec<DomainSummary> = (0..5)
            .map(|_| domain(project.id, DomainStatus::Ok, vec![]))
            .collect();
        let errors = [
            // 10 % of 100: above 5 %.
            (domains[0].id, 100, 10),
            // Exactly 5 %: not above.
            (domains[1].id, 100, 5),
            // Above, but too few requests to tell: only keeps an open alert.
            (domains[2].id, 10, 5),
            // No error.
            (domains[3].id, 500, 0),
            // domains[4] served nothing.
        ];
        let found = domains_erroring(
            &domains,
            &projects,
            &errors,
            |_| true,
            &inputs("2026-12-14T10:00:00Z"),
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, AlertKind::DomainErrors);
        assert_eq!(found[0].subject_id, domains[0].id);
        assert!(found[0].opens);
        assert_eq!(found[0].details["percent"], "10.0");
        assert_eq!(found[0].project.as_ref().unwrap().1, "shop");
        assert_eq!(found[1].subject_id, domains[2].id);
        assert!(!found[1].opens);
        assert_eq!(found[1].details["percent"], "50.0");
    }

    #[test]
    fn rounds_a_share_of_errors_up_to_a_tenth() {
        // 5.4 % reads above a 5 % threshold, and so does 5.01 %.
        assert_eq!(percent_up(54, 1000), "5.4");
        assert_eq!(percent_up(501, 10_000), "5.1");
        assert_eq!(percent_up(1, 3), "33.4");
        assert_eq!(percent_up(20, 20), "100.0");
    }

    fn condition(kind: AlertKind, subject_id: Uuid) -> Condition {
        Condition {
            kind,
            subject_id,
            server: Some((subject_id, "web".into())),
            project: None,
            domain: None,
            details: BTreeMap::new(),
            opens: true,
        }
    }

    async fn rows(db: &PgPool) -> Vec<(String, bool, serde_json::Value)> {
        sqlx::query_as(
            "SELECT kind, resolved_at IS NULL, details FROM alerts ORDER BY opened_at, id",
        )
        .fetch_all(db)
        .await
        .unwrap()
    }

    /// The kinds of the journal's entries, oldest first.
    async fn journal(db: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
            .fetch_all(db)
            .await
            .unwrap()
    }

    async fn deliveries(db: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT event FROM notification_deliveries ORDER BY id")
            .fetch_all(db)
            .await
            .unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn opens_and_resolves_one_alert_per_condition_and_subject(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let mock = Mock::start().await;
        sqlx::query(
            "INSERT INTO notification_channels (id, name, kind, min_severity, url) \
             VALUES ($1, 'ops', 'webhook', 'warning', $2)",
        )
        .bind(Uuid::new_v4())
        .bind(secrets::seal_text(
            Column::ChannelUrl,
            &format!("{}/hook", mock.base),
        ))
        .execute(&db)
        .await
        .unwrap();
        let web = Uuid::new_v4();
        let mut full = condition(AlertKind::DiskFull, web);
        full.details.insert("percent".into(), "93".into());

        // It starts: one alert, told once.
        for _ in 0..2 {
            reconcile(
                &state,
                vec![(AlertKind::DiskFull, Some(vec![full.clone(), full.clone()]))],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            rows(&db).await,
            [("disk_full".into(), true, json!({"percent": "93"}))]
        );
        assert_eq!(journal(&db).await, ["alert_opened"]);
        assert_eq!(deliveries(&db).await, ["opened"]);
        let alert = std::iter::from_fn(|| live.try_recv().ok())
            .find_map(|message| match &message.event {
                LiveEvent::AlertUpdated { alert } => Some(alert.clone()),
                _ => None,
            })
            .expect("a live event");
        assert_eq!(alert.severity, AlertSeverity::Warning);
        assert_eq!(alert.server.as_deref(), Some("web"));
        assert_eq!(
            open_alerts(&db).await.unwrap(),
            std::slice::from_ref(&alert)
        );

        // It changes: the same alert, nothing told.
        full.details.insert("percent".into(), "95".into());
        reconcile(
            &state,
            vec![(AlertKind::DiskFull, Some(vec![full.clone()]))],
        )
        .await
        .unwrap();
        assert_eq!(
            rows(&db).await,
            [("disk_full".into(), true, json!({"percent": "95"}))]
        );
        assert_eq!(deliveries(&db).await, ["opened"]);

        // A rule that could not tell leaves it open.
        reconcile(&state, vec![(AlertKind::DiskFull, None)])
            .await
            .unwrap();
        assert!(rows(&db).await[0].1);

        // It ends: resolved, told once.
        for _ in 0..2 {
            reconcile(&state, vec![(AlertKind::DiskFull, Some(vec![]))])
                .await
                .unwrap();
        }
        assert_eq!(
            rows(&db).await,
            [("disk_full".into(), false, json!({"percent": "95"}))]
        );
        assert_eq!(journal(&db).await, ["alert_opened", "alert_resolved"]);
        assert_eq!(deliveries(&db).await, ["opened", "resolved"]);
        assert!(open_alerts(&db).await.unwrap().is_empty());

        // It starts again: a new alert.
        reconcile(&state, vec![(AlertKind::DiskFull, Some(vec![full]))])
            .await
            .unwrap();
        assert_eq!(rows(&db).await.len(), 2);
        assert_eq!(deliveries(&db).await, ["opened", "resolved", "opened"]);

        // The journal says what it was about.
        let (server, details): (Option<String>, serde_json::Value) =
            sqlx::query_as("SELECT server_name, details FROM activity ORDER BY id DESC LIMIT 1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(server.as_deref(), Some("web"));
        assert_eq!(
            details,
            json!({"alert": "disk_full", "severity": "warning", "percent": "95"})
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_condition_that_cannot_open_keeps_an_open_alert(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let (gone, still) = (Uuid::new_v4(), Uuid::new_v4());
        let offline = |subject, opens| Condition {
            opens,
            ..condition(AlertKind::ServerOffline, subject)
        };
        reconcile(
            &state,
            vec![(AlertKind::ServerOffline, Some(vec![offline(gone, true)]))],
        )
        .await
        .unwrap();

        // The hub restarted: the alert opened before stays, no other opens.
        reconcile(
            &state,
            vec![(
                AlertKind::ServerOffline,
                Some(vec![offline(gone, false), offline(still, false)]),
            )],
        )
        .await
        .unwrap();
        assert_eq!(
            rows(&db).await,
            [("server_offline".into(), true, json!({}))]
        );
        assert_eq!(journal(&db).await, ["alert_opened"]);

        // Nothing to tell from: it stays, with what it last said.
        let stolen = condition(AlertKind::CpuSteal, still).detail("percent", 23);
        for steal in [stolen.clone(), stolen.unknown()] {
            reconcile(&state, vec![(AlertKind::CpuSteal, Some(vec![steal]))])
                .await
                .unwrap();
        }
        assert_eq!(
            rows(&db).await[1],
            ("cpu_steal".into(), true, json!({"percent": "23"}))
        );
        reconcile(&state, vec![(AlertKind::CpuSteal, Some(vec![]))])
            .await
            .unwrap();
        assert!(!rows(&db).await[1].1);

        // The server is back: resolved.
        reconcile(&state, vec![(AlertKind::ServerOffline, Some(vec![]))])
            .await
            .unwrap();
        assert_eq!(
            journal(&db).await,
            [
                "alert_opened",
                "alert_opened",
                "alert_resolved",
                "alert_resolved"
            ]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_channel_gets_only_the_severities_it_asked_for(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        sqlx::query(
            "INSERT INTO notification_channels (id, name, kind, min_severity, url) \
             VALUES ($1, 'pager', 'webhook', 'critical', $2)",
        )
        .bind(Uuid::new_v4())
        .bind(secrets::seal_text(
            Column::ChannelUrl,
            "http://127.0.0.1:9/",
        ))
        .execute(&db)
        .await
        .unwrap();
        let web = Uuid::new_v4();
        reconcile(
            &state,
            vec![
                (
                    AlertKind::DiskFull,
                    Some(vec![condition(AlertKind::DiskFull, web)]),
                ),
                (
                    AlertKind::ServerOffline,
                    Some(vec![condition(AlertKind::ServerOffline, web)]),
                ),
            ],
        )
        .await
        .unwrap();
        assert_eq!(rows(&db).await.len(), 2);
        assert_eq!(deliveries(&db).await, ["opened"]);
        let open = open_alerts(&db).await.unwrap();
        assert_eq!(
            open[0].kind,
            AlertKind::ServerOffline,
            "the most severe first"
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_unique_index_keeps_one_open_alert(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let web = Uuid::new_v4();
        let first = open_alert(&state, &condition(AlertKind::ServerOffline, web))
            .await
            .unwrap();
        let second = open_alert(&state, &condition(AlertKind::ServerOffline, web))
            .await
            .unwrap();
        assert!(first.is_some());
        assert!(second.is_none());
        let id = first.unwrap().id;
        assert!(resolve_alert(&state, id).await.unwrap().is_some());
        assert!(resolve_alert(&state, id).await.unwrap().is_none());
        assert_eq!(journal(&db).await.len(), 2);
    }

    /// A project of server `web`, named `shop`.
    async fn project(db: &PgPool) -> Uuid {
        let server_id = crate::projects::tests::server(db).await;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state, found) \
             VALUES ($1, $2, 'shop', '/srv/shop', 'ready', true)",
        )
        .bind(id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
        id
    }

    async fn deployment(db: &PgPool, project_id: Uuid, status: &str, minutes_ago: i32) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO deployments (id, project_id, status, error, started_at) \
             VALUES ($1, $2, $3, CASE WHEN $3 = 'failed' THEN 'command_failed' END, \
                     now() - make_interval(mins => $4))",
        )
        .bind(id)
        .bind(project_id)
        .bind(status)
        .bind(minutes_ago)
        .execute(db)
        .await
        .unwrap();
        id
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_failed_deployment_holds_until_one_succeeds(db: PgPool) {
        let project_id = project(&db).await;
        assert!(deployments_failed(&db).await.unwrap().is_empty());
        deployment(&db, project_id, "succeeded", 30).await;
        let failed = deployment(&db, project_id, "failed", 20).await;
        let found = deployments_failed(&db).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, project_id);
        assert_eq!(found[0].project.as_ref().unwrap().1, "shop");
        assert_eq!(found[0].server.as_ref().unwrap().1, "web");
        assert_eq!(found[0].details["deployment_id"], failed.to_string());
        assert_eq!(found[0].details["error"], "command_failed");
        // A running one changes nothing; a success ends it.
        deployment(&db, project_id, "running", 1).await;
        assert_eq!(deployments_failed(&db).await.unwrap().len(), 1);
        deployment(&db, project_id, "succeeded", 10).await;
        assert!(deployments_failed(&db).await.unwrap().is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_backup_schedule_is_late_after_two_intervals_without_success(db: PgPool) {
        let project_id = project(&db).await;
        let now = Timestamp::now();
        sqlx::query(
            "INSERT INTO backup_schedules (project_id, frequency, at_minute, keep, on_since) \
             VALUES ($1, 'daily', 180, 7, $2)",
        )
        .bind(project_id)
        .bind(now - Span::hours(47))
        .execute(&db)
        .await
        .unwrap();
        assert!(
            backups_late(&db, now).await.unwrap().is_empty(),
            "on for 47 h"
        );
        let found = backups_late(&db, now + Span::hours(2)).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, project_id);
        assert_eq!(found[0].details["frequency"], "daily");
        assert!(!found[0].details.contains_key("last_success"));

        // A success counts from its end; a failure does not.
        for (status, hours_ago) in [("succeeded", 30), ("failed", 1)] {
            sqlx::query(
                "INSERT INTO backups (id, project_id, status, trigger, finished_at) \
                 VALUES ($1, $2, $3, 'scheduled', $4)",
            )
            .bind(Uuid::new_v4())
            .bind(project_id)
            .bind(status)
            .bind(now - Span::hours(hours_ago))
            .execute(&db)
            .await
            .unwrap();
        }
        assert!(
            backups_late(&db, now + Span::hours(2))
                .await
                .unwrap()
                .is_empty()
        );
        let found = backups_late(&db, now + Span::hours(19)).await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].details.contains_key("last_success"));

        // Turned off: never late.
        sqlx::query("UPDATE backup_schedules SET frequency = 'off'")
            .execute(&db)
            .await
            .unwrap();
        assert!(
            backups_late(&db, now + Span::days(30))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn evaluates_every_rule_against_the_database(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let project_id = project(&db).await;
        deployment(&db, project_id, "failed", 5).await;
        sqlx::query("UPDATE servers SET last_seen = now() - interval '1 hour'")
            .execute(&db)
            .await
            .unwrap();
        let now = Timestamp::now();
        let found = evaluate(
            &state,
            &Inputs {
                now,
                started_at: now - Span::days(1),
                thresholds: AlertThresholds {
                    offline_minutes: 5,
                    disk_percent: 90,
                    error_percent: 5,
                    scan_overdue_days: Some(30),
                },
            },
        )
        .await;
        let kinds: Vec<_> = found.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds, AlertKind::ALL, "every kind has its rule");
        let holding: Vec<_> = found
            .into_iter()
            .flat_map(|(_, c)| c.expect("every rule could tell"))
            .filter(|c| c.opens)
            .map(|c| c.kind)
            .collect();
        assert_eq!(
            holding,
            [AlertKind::ServerOffline, AlertKind::DeploymentFailed]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn prunes_alerts_resolved_long_ago(db: PgPool) {
        let alert = some_alert(AlertKind::ServerOffline);
        crate::alerts::notify::tests::insert_alert(&db, &alert).await;
        sqlx::query("UPDATE alerts SET resolved_at = now() - interval '100 days'")
            .execute(&db)
            .await
            .unwrap();
        let open = some_alert(AlertKind::DiskFull);
        crate::alerts::notify::tests::insert_alert(&db, &open).await;
        assert_eq!(
            prune(&db, Timestamp::now() - Span::days(90)).await.unwrap(),
            1
        );
        assert_eq!(rows(&db).await.len(), 1);
    }

    #[test]
    fn journal_entries_carry_the_alert() {
        let mut alert = some_alert(AlertKind::CertExpiring);
        alert.domain = Some("shop.example.com".into());
        alert
            .details
            .insert("expires_at".into(), "2026-12-20T00:00:00Z".into());
        let entry = journal_entry(&alert, ActivityKind::AlertOpened);
        assert_eq!(entry.details["alert"], "cert_expiring");
        assert_eq!(entry.details["severity"], "warning");
        assert_eq!(entry.details["domain"], "shop.example.com");
        assert_eq!(entry.details["expires_at"], "2026-12-20T00:00:00Z");
        assert_eq!(entry.server.unwrap().name.as_deref(), Some("web"));
    }
}
