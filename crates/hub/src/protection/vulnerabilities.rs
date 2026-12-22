//! `/api/vulnerabilities`: what each server's scanner last found, rated with
//! the feeds of `vuln_feeds`, and scans on demand.
//!
//! Agents say whether their server's scanner runs (`AgentMessage::Scanner`).
//! The hub asks each one with a scanner to scan once it runs, then every
//! night from `NIGHTLY_HOUR` (UTC), or as soon as it comes back when it
//! missed one, or disconnected during it (`MAX_LOST` times in a row at most).
//! An agent sends what a scan found once it ends
//! (`AgentMessage::Vulnerabilities`), which replaces the server's last scan;
//! a location it could not scan keeps what the last scan found there.
//! A location with a vulnerability in CISA's catalog of exploited ones, or a
//! critical one with a fix, opens an alert (`alerts`).
//!
//! On a server without a scanner, **Scan now** runs a one-off scan: its agent
//! scans in a temporary scanner, removed afterwards. A server whose last
//! successful scan is older than the threshold opens **Scan overdue**, unless
//! that alert is off for the workspace or the server.
//!
//! An account can mark a vulnerability of a package as needing no action (a
//! false positive, a flaw that cannot be reached, a risk accepted), at one
//! location of a server or everywhere (`/vulnerabilities/dismissals`). The
//! mark outlives the scans, and the findings it covers open no alert.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Mutex,
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post, put},
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, AlertKind, DismissalReason,
    DismissalRequest, EndOfLife, InstalledSoftware, LiveEvent, LocationVulnerabilities,
    ScanProject, ScanReminderUpdate, ScanRequest, ScannedLocation, ScannerStatus,
    ServerVulnerabilities, Timestamp, VulnDismissal, VulnLocation, VulnSeverity, Vulnerability,
    VulnerabilityOverview, VulnerabilityScan,
};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, types::Json as Jsonb};
use time::{Date, Time, UtcDateTime};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    agents,
    alerts::{self, Condition, Inputs},
    http::error::ApiError,
    protection::vuln_feeds::{self, Cycle},
    state::AppState,
};

/// The hour of the nightly scans, in UTC.
const NIGHTLY_HOUR: Time = time::macros::time!(3:00);
/// How often the hub looks for a scan to ask.
const SCHEDULE_EVERY: Duration = Duration::from_secs(10 * 60);
/// Longest an agent takes to say a scan started.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// Scans in a row the agent may disconnect from before the next one waits
/// for the night: the scan itself may be what brings the agent down.
const MAX_LOST: u32 = 3;
/// Most locations kept of a scan, and findings of a location.
const MAX_LOCATIONS: usize = 1_000;
const MAX_FINDINGS: usize = 5_000;
/// Longest text kept from an agent.
const MAX_TEXT: usize = 500;
/// Longest note of a dismissal.
const MAX_NOTE: usize = 1_000;
/// Vulnerabilities an alert names; it counts the others.
const NAMED_IN_ALERT: usize = 3;
/// Products whose end of life is a distribution's.
const SYSTEMS: &[&str] = &[
    "almalinux",
    "alpine-linux",
    "amazon-linux",
    "centos",
    "debian",
    "fedora",
    "oracle-linux",
    "rhel",
    "rocky-linux",
    "ubuntu",
];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/vulnerabilities", get(overview))
        .route("/vulnerabilities/scan", post(scan_now))
        .route("/vulnerabilities/reminder", put(set_reminder))
        .route("/vulnerabilities/dismissals", post(dismiss))
        .route("/vulnerabilities/dismissals/{id}", delete(reopen))
}

// ---------------------------------------------------------------- scanners

/// What the connected agents say of their scanners, and the scans asked.
#[derive(Default)]
pub struct Scanners {
    servers: Mutex<HashMap<Uuid, Runtime>>,
    /// A scan was stored: the feeds may be due.
    stored: Notify,
}

#[derive(Debug, Clone, Copy, Default)]
struct Runtime {
    status: Option<ScannerStatus>,
    requested_at: Option<Timestamp>,
    /// Scans asked in a row whose findings never came: the agent
    /// disconnected first.
    lost: u32,
}

impl Scanners {
    fn with<T>(&self, server_id: Uuid, f: impl FnOnce(&mut Runtime) -> T) -> T {
        let mut servers = self.servers.lock().expect("scanners lock poisoned");
        f(servers.entry(server_id).or_default())
    }

    /// What the server's agent last said of its scanner; none while offline.
    pub fn status(&self, server_id: Uuid) -> Option<ScannerStatus> {
        self.with(server_id, |r| r.status)
    }

    /// Keeps what the agent said; whether it changed.
    fn set(&self, server_id: Uuid, status: Option<ScannerStatus>) -> bool {
        self.with(server_id, |r| {
            std::mem::replace(&mut r.status, status) != status
        })
    }

    fn requested(&self, server_id: Uuid, at: Timestamp) {
        self.with(server_id, |r| r.requested_at = Some(at));
    }

    fn requested_at(&self, server_id: Uuid) -> Option<Timestamp> {
        self.with(server_id, |r| r.requested_at)
    }

    /// The agent disconnected: nothing is known of its scanner. A scan it was
    /// running is forgotten, so that it is asked again once the agent is back,
    /// unless `MAX_LOST` were lost in a row. Whether something was known.
    fn gone(&self, server_id: Uuid) -> bool {
        self.with(server_id, |r| {
            let status = r.status.take();
            if status.is_some_and(|s| s.scanning) && r.requested_at.is_some() {
                r.lost = r.lost.saturating_add(1);
                if r.lost < MAX_LOST {
                    r.requested_at = None;
                }
            }
            status.is_some()
        })
    }

    /// The agent sent what a scan found.
    fn answered(&self, server_id: Uuid) {
        self.with(server_id, |r| r.lost = 0);
    }

    /// The servers whose scanner runs and does not scan now.
    fn idle(&self) -> Vec<Uuid> {
        let servers = self.servers.lock().expect("scanners lock poisoned");
        servers
            .iter()
            .filter(|(_, r)| r.status.is_some_and(|s| s.available && !s.scanning))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Resolves once a scan is stored.
    pub async fn scan_stored(&self) {
        self.stored.notified().await;
    }
}

/// The agent of `server_id` said how its scanner is: kept, told to the web,
/// and a scan asked when one is due.
pub fn scanner_reported(state: &AppState, server_id: Uuid, status: ScannerStatus) {
    if state.scanners.set(server_id, Some(status)) {
        state.publish(LiveEvent::VulnerabilitiesChanged);
    }
    if status.available && !status.scanning {
        // Not here: the agent's answer comes through the connection whose
        // messages are being read.
        let state = state.clone();
        tokio::spawn(async move { scan_if_due(&state, server_id).await });
    }
}

/// The connection of the agent of `server_id` ended, or a newer one replaced
/// it: nothing is known of its scanner, and the scan it was running is due
/// again. Called before the newer one says how the scanner is.
pub fn disconnected(state: &AppState, server_id: Uuid) {
    if state.scanners.gone(server_id) {
        state.publish(LiveEvent::VulnerabilitiesChanged);
    }
}

/// Asks for the scans that are due, every `SCHEDULE_EVERY`.
pub async fn run_scheduler(state: AppState) {
    let mut tick = tokio::time::interval(SCHEDULE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        for server_id in state.scanners.idle() {
            scan_if_due(&state, server_id).await;
        }
    }
}

async fn scan_if_due(state: &AppState, server_id: Uuid) {
    let received: Option<Timestamp> = match sqlx::query_scalar(
        "SELECT received_at FROM vulnerability_scans WHERE server_id = $1",
    )
    .bind(server_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(received) => received,
        Err(err) => {
            tracing::warn!(%err, "vulnerabilities: cannot read the last scan");
            return;
        }
    };
    let last = received.max(state.scanners.requested_at(server_id));
    if !due(last, Timestamp::now()) {
        return;
    }
    match start_scan(state, server_id, false).await {
        Ok(()) => tracing::info!(%server_id, "vulnerability scan asked"),
        Err(err) => tracing::debug!(%server_id, ?err, "vulnerability scan not asked"),
    }
}

/// Whether a scan is due: none asked or received since the last nightly hour.
fn due(last: Option<Timestamp>, now: Timestamp) -> bool {
    let today = Timestamp::from(UtcDateTime::new(now.date(), NIGHTLY_HOUR));
    let night = if now >= today {
        today
    } else {
        today - time::Duration::days(1)
    };
    last.is_none_or(|last| last < night)
}

/// Asks the server's agent to scan its system, images and projects; in a
/// temporary scanner when none runs and `one_off`, if its agent can.
async fn start_scan(state: &AppState, server_id: Uuid, one_off: bool) -> Result<(), ApiError> {
    let link = agents::reply::connected(state, server_id)?;
    let capabilities = state.proxies.capabilities(server_id);
    if !capabilities.vulnerabilities {
        return Err(ApiError::code(StatusCode::CONFLICT, "scanner_unsupported"));
    }
    let one_off = one_off && capabilities.one_off_scans;
    let rows: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, path FROM projects WHERE server_id = $1 ORDER BY name")
            .bind(server_id)
            .fetch_all(&state.db)
            .await?;
    let projects = rows
        .into_iter()
        .map(|(id, path)| ScanProject { id, path })
        .collect();
    let request = AgentRequest::ScanVulnerabilities {
        projects,
        one_off,
        exploited: vuln_feeds::exploited(&state.db).await?,
    };
    match link.request(request, START_TIMEOUT).await {
        // An older agent says `NotFound`.
        Ok(AgentReply::Error {
            code: AgentError::NoScanner | AgentError::NotFound,
            ..
        }) => {
            disconnected_scanner(state, server_id);
            Err(ApiError::code(StatusCode::CONFLICT, "scanner_missing"))
        }
        result => match agents::reply::answer(result)? {
            AgentReply::ScanStarted => {
                // Only a scan that started counts: a refused one leaves the
                // next one due, as soon as the scanner runs.
                state.scanners.requested(server_id, Timestamp::now());
                // A one-off scan runs without the scanner, unless one runs.
                let available = !one_off
                    || state
                        .scanners
                        .status(server_id)
                        .is_some_and(|s| s.available);
                let status = ScannerStatus {
                    available,
                    scanning: true,
                };
                if state.scanners.set(server_id, Some(status)) {
                    state.publish(LiveEvent::VulnerabilitiesChanged);
                }
                Ok(())
            }
            other => Err(agents::reply::unexpected(other)),
        },
    }
}

/// The scanner stopped since its agent last said: it runs no more.
fn disconnected_scanner(state: &AppState, server_id: Uuid) {
    let status = ScannerStatus::default();
    if state.scanners.status(server_id).is_some() && state.scanners.set(server_id, Some(status)) {
        state.publish(LiveEvent::VulnerabilitiesChanged);
    }
}

// ---------------------------------------------------------------- the API

async fn overview(State(state): State<AppState>) -> Result<Json<VulnerabilityOverview>, ApiError> {
    Ok(Json(read_overview(&state, Timestamp::now().date()).await?))
}

/// Has the server's agent scan now; answers the server's state.
pub(crate) async fn scan_now(
    State(state): State<AppState>,
    Json(body): Json<ScanRequest>,
) -> Result<Json<ServerVulnerabilities>, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)")
        .bind(body.server_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(ApiError::not_found());
    }
    start_scan(&state, body.server_id, body.one_off.unwrap_or(false)).await?;
    server_overview(&state, body.server_id).await
}

/// Turns the **Scan overdue** alert on or off for a server; answers the
/// server's state. Turned back on, it counts from now. Turned off, its open
/// alert resolves at the next evaluation.
async fn set_reminder(
    State(state): State<AppState>,
    Json(body): Json<ScanReminderUpdate>,
) -> Result<Json<ServerVulnerabilities>, ApiError> {
    let found = sqlx::query(
        "UPDATE servers SET scan_reminder_since = CASE WHEN $2 \
             THEN coalesce(scan_reminder_since, now()) END \
         WHERE id = $1",
    )
    .bind(body.server_id)
    .bind(body.enabled)
    .execute(&state.db)
    .await?
    .rows_affected();
    if found == 0 {
        return Err(ApiError::not_found());
    }
    state.publish(LiveEvent::VulnerabilitiesChanged);
    server_overview(&state, body.server_id).await
}

async fn server_overview(
    state: &AppState,
    server_id: Uuid,
) -> Result<Json<ServerVulnerabilities>, ApiError> {
    let overview = read_overview(state, Timestamp::now().date()).await?;
    overview
        .servers
        .into_iter()
        .find(|s| s.server_id == server_id)
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Every server, with its scanner and what its last scan found.
pub async fn read_overview(state: &AppState, today: Date) -> sqlx::Result<VulnerabilityOverview> {
    let db = &state.db;
    let servers: Vec<(Uuid, bool)> =
        sqlx::query_as("SELECT id, scan_reminder_since IS NOT NULL FROM servers ORDER BY name")
            .fetch_all(db)
            .await?;
    let scans: Vec<(Uuid, Timestamp, Option<String>)> =
        sqlx::query_as("SELECT server_id, scanned_at, scanner_version FROM vulnerability_scans")
            .fetch_all(db)
            .await?;
    let scans: HashMap<Uuid, (Timestamp, Option<String>)> = scans
        .into_iter()
        .map(|(id, at, version)| (id, (at, version)))
        .collect();
    let cycles = vuln_feeds::cycles(db).await?;
    let dismissals = Dismissals::read(db).await?;
    let mut findings = findings(db).await?;
    let mut locations: HashMap<Uuid, Vec<LocationVulnerabilities>> = HashMap::new();
    for row in location_rows(db).await? {
        let Some(location) = row.location() else {
            continue;
        };
        let software: Vec<InstalledSoftware> = row.software.0;
        let key = location_key(&location);
        let mut vulnerabilities = findings.remove(&row.id).unwrap_or_default();
        for v in &mut vulnerabilities {
            v.dismissal = dismissals.of(&v.id, &v.package, row.server_id, &key);
        }
        // Dismissed ones last.
        vulnerabilities.sort_by(|a, b| {
            a.dismissal
                .is_some()
                .cmp(&b.dismissal.is_some())
                .then_with(|| {
                    b.exploited_since
                        .is_some()
                        .cmp(&a.exploited_since.is_some())
                })
                .then_with(|| b.severity.cmp(&a.severity))
                .then_with(|| b.epss.unwrap_or(0.0).total_cmp(&a.epss.unwrap_or(0.0)))
                .then_with(|| a.id.cmp(&b.id))
        });
        locations
            .entry(row.server_id)
            .or_default()
            .push(LocationVulnerabilities {
                location,
                error: row.error,
                os: row.os,
                packages: u32::try_from(row.packages).unwrap_or(0),
                files: row.files,
                containers: row.containers,
                end_of_life: past_end_of_life(&software, row.os_end_of_life, &cycles, today),
                vulnerabilities,
                left_out: u32::try_from(row.left_out).unwrap_or(0),
            });
    }
    let servers = servers
        .into_iter()
        .map(|(server_id, reminder)| {
            let scan = scans.get(&server_id);
            let capabilities = state.proxies.capabilities(server_id);
            let supported = state.agent(server_id).is_some() && capabilities.vulnerabilities;
            ServerVulnerabilities {
                server_id,
                supported,
                scanner: state.scanners.status(server_id),
                one_off: supported && capabilities.one_off_scans,
                reminder,
                scanned_at: scan.map(|s| s.0),
                scanner_version: scan.and_then(|s| s.1.clone()),
                locations: locations.remove(&server_id).unwrap_or_default(),
            }
        })
        .collect();
    Ok(VulnerabilityOverview {
        servers,
        feeds: vuln_feeds::statuses(db).await?,
    })
}

/// The software past its end of life: its release cycle ended, or, for the
/// system, the scanner says it gets no fixes anymore.
fn past_end_of_life(
    software: &[InstalledSoftware],
    os_end_of_life: bool,
    cycles: &HashMap<String, Vec<Cycle>>,
    today: Date,
) -> Vec<EndOfLife> {
    let mut ended = Vec::new();
    for item in software {
        let cycle = cycles.get(&item.product).and_then(|cycles| {
            cycles
                .iter()
                .filter(|c| {
                    item.version == c.cycle
                        || item
                            .version
                            .strip_prefix(&c.cycle)
                            .is_some_and(|rest| rest.starts_with('.'))
                })
                .max_by_key(|c| c.cycle.len())
        });
        let system = SYSTEMS.contains(&item.product.as_str());
        let over = match cycle {
            Some(c) => c.ended || c.ends_on.is_some_and(|on| on <= today),
            None => system && os_end_of_life,
        };
        if over || (system && os_end_of_life) {
            ended.push(EndOfLife {
                product: item.product.clone(),
                version: item.version.clone(),
                cycle: cycle.map(|c| c.cycle.clone()),
                ended_on: cycle.and_then(|c| c.ends_on).filter(|on| *on <= today),
            });
        }
    }
    ended
}

// ---------------------------------------------------------------- storing

/// Keeps what the agent of `server_id` found, replacing its last scan, and
/// tells the web clients. A scan older than the one kept changes nothing.
pub async fn scanned(state: &AppState, server_id: Uuid, scan: VulnerabilityScan) {
    state.scanners.answered(server_id);
    match store(&state.db, server_id, scan).await {
        Ok(true) => {
            state.scanners.stored.notify_one();
            state.publish(LiveEvent::VulnerabilitiesChanged);
        }
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "cannot store the vulnerability scan"),
    }
}

/// `text` cut to `MAX_TEXT` characters.
fn clip(text: &str) -> String {
    text.chars().take(MAX_TEXT).collect()
}

/// Whether a scan succeeded, for **Scan overdue**: its system scan did.
fn succeeded(scan: &VulnerabilityScan) -> bool {
    scan.locations
        .iter()
        .any(|l| l.location == VulnLocation::Host && l.error.is_none())
}

async fn store(db: &PgPool, server_id: Uuid, scan: VulnerabilityScan) -> sqlx::Result<bool> {
    let mut tx = db.begin().await?;
    let kept = sqlx::query(
        "INSERT INTO vulnerability_scans \
             (server_id, scanned_at, received_at, scanner_version, succeeded_at) \
         VALUES ($1, $2, now(), $3, CASE WHEN $4 THEN now() END) \
         ON CONFLICT (server_id) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, \
             received_at = EXCLUDED.received_at, scanner_version = EXCLUDED.scanner_version, \
             succeeded_at = coalesce(EXCLUDED.succeeded_at, vulnerability_scans.succeeded_at) \
         WHERE vulnerability_scans.scanned_at < EXCLUDED.scanned_at",
    )
    .bind(server_id)
    .bind(scan.scanned_at)
    .bind(scan.scanner_version.as_deref().map(clip))
    .bind(succeeded(&scan))
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if !kept {
        return Ok(false);
    }
    // The last scan's locations, deleted once this one is in. A location
    // whose scan failed keeps what they found, so its alerts stay open.
    let previous: Vec<(i64, String, Option<String>, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, kind, image, project_id FROM vulnerability_locations WHERE server_id = $1",
    )
    .bind(server_id)
    .fetch_all(&mut *tx)
    .await?;
    let earlier: HashMap<VulnLocation, i64> = previous
        .iter()
        .filter_map(|(id, kind, image, project_id)| {
            Some((location_of(kind, image.as_deref(), *project_id)?, *id))
        })
        .collect();
    let mut locations = scan.locations;
    if let Some(error) = &scan.images_error {
        // The images in use are unknown: the last scan's stay, failed.
        let listed: HashSet<VulnLocation> = locations.iter().map(|l| l.location.clone()).collect();
        let mut images: Vec<&String> = earlier
            .keys()
            .filter_map(|l| match l {
                VulnLocation::Image { image } if !listed.contains(l) => Some(image),
                _ => None,
            })
            .collect();
        images.sort();
        for image in images {
            locations.push(failed(
                VulnLocation::Image {
                    image: image.clone(),
                },
                error,
            ));
        }
    }
    // A project removed since the scan was asked, or another server's, is left out.
    let projects: HashSet<Uuid> =
        sqlx::query_scalar("SELECT id FROM projects WHERE server_id = $1")
            .bind(server_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
    for mut location in locations.into_iter().take(MAX_LOCATIONS) {
        let (kind, image, project_id) = match &location.location {
            VulnLocation::Host => ("host", None, None),
            VulnLocation::Image { image } => ("image", Some(clip(image)), None),
            VulnLocation::Project { project_id } if projects.contains(project_id) => {
                ("project", None, Some(*project_id))
            }
            VulnLocation::Project { .. } => continue,
        };
        let kept_from = location
            .error
            .is_some()
            .then(|| earlier.get(&location.location).copied())
            .flatten();
        if kept_from.is_some() {
            location.findings.clear();
        }
        let id = store_location(&mut tx, server_id, kind, image, project_id, location).await?;
        if let Some(kept_from) = kept_from {
            keep_earlier(&mut tx, id, kept_from).await?;
        }
    }
    let previous: Vec<i64> = previous.into_iter().map(|(id, ..)| id).collect();
    sqlx::query("DELETE FROM vulnerability_locations WHERE id = ANY($1)")
        .bind(&previous)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// A location the agent could not scan, by `error`.
fn failed(location: VulnLocation, error: &str) -> ScannedLocation {
    ScannedLocation {
        location,
        error: Some(error.to_owned()),
        os: None,
        os_end_of_life: false,
        packages: 0,
        files: Vec::new(),
        containers: Vec::new(),
        software: Vec::new(),
        findings: Vec::new(),
        left_out: 0,
    }
}

/// Location `id` failed: it keeps what the earlier scan of the same
/// location read and found, its containers aside when the agent named them.
async fn keep_earlier(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: i64,
    earlier: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE vulnerability_locations n \
         SET os = p.os, os_end_of_life = p.os_end_of_life, packages = p.packages, \
             files = p.files, software = p.software, left_out = p.left_out, \
             containers = CASE WHEN cardinality(n.containers) = 0 THEN p.containers \
                               ELSE n.containers END \
         FROM vulnerability_locations p WHERE n.id = $1 AND p.id = $2",
    )
    .bind(id)
    .bind(earlier)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO vulnerability_findings \
             (location_id, vulnerability, package, installed, fixed, severity, title, file) \
         SELECT $1, vulnerability, package, installed, fixed, severity, title, file \
         FROM vulnerability_findings WHERE location_id = $2",
    )
    .bind(id)
    .bind(earlier)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Stores one location; its id.
async fn store_location(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    server_id: Uuid,
    kind: &str,
    image: Option<String>,
    project_id: Option<Uuid>,
    location: ScannedLocation,
) -> sqlx::Result<i64> {
    let list = |items: &[String]| items.iter().take(MAX_LOCATIONS).map(|i| clip(i)).collect();
    let files: Vec<String> = list(&location.files);
    let containers: Vec<String> = list(&location.containers);
    let software: Vec<InstalledSoftware> = location
        .software
        .iter()
        .take(100)
        .map(|s| InstalledSoftware {
            product: clip(&s.product),
            version: clip(&s.version),
        })
        .collect();
    let findings = &location.findings[..location.findings.len().min(MAX_FINDINGS)];
    let left_out = location.left_out as usize + location.findings.len() - findings.len();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO vulnerability_locations \
             (server_id, kind, image, project_id, error, os, os_end_of_life, packages, files, \
              containers, software, left_out) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id",
    )
    .bind(server_id)
    .bind(kind)
    .bind(image)
    .bind(project_id)
    .bind(location.error.as_deref().map(clip))
    .bind(location.os.as_deref().map(clip))
    .bind(location.os_end_of_life)
    .bind(i32::try_from(location.packages).unwrap_or(i32::MAX))
    .bind(&files)
    .bind(&containers)
    .bind(Jsonb(&software))
    .bind(i32::try_from(left_out).unwrap_or(i32::MAX))
    .fetch_one(&mut **tx)
    .await?;
    if findings.is_empty() {
        return Ok(id);
    }
    let column = |f: fn(&hinoko_protocol::VulnFinding) -> Option<&str>| -> Vec<Option<String>> {
        findings.iter().map(|x| f(x).map(clip)).collect()
    };
    sqlx::query(
        "INSERT INTO vulnerability_findings \
             (location_id, vulnerability, package, installed, fixed, severity, title, file) \
         SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
                                  $7::text[], $8::text[])",
    )
    .bind(id)
    .bind(column(|f| Some(&f.id)))
    .bind(column(|f| Some(&f.package)))
    .bind(column(|f| Some(&f.installed)))
    .bind(column(|f| f.fixed.as_deref()))
    .bind(column(|f| Some(f.severity.as_str())))
    .bind(column(|f| f.title.as_deref()))
    .bind(column(|f| f.file.as_deref()))
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

// ---------------------------------------------------------------- reading

#[derive(sqlx::FromRow)]
struct LocationRow {
    id: i64,
    server_id: Uuid,
    kind: String,
    image: Option<String>,
    project_id: Option<Uuid>,
    error: Option<String>,
    os: Option<String>,
    os_end_of_life: bool,
    packages: i32,
    files: Vec<String>,
    containers: Vec<String>,
    software: Jsonb<Vec<InstalledSoftware>>,
    left_out: i32,
}

impl LocationRow {
    fn location(&self) -> Option<VulnLocation> {
        location_of(&self.kind, self.image.as_deref(), self.project_id)
    }
}

fn location_of(kind: &str, image: Option<&str>, project_id: Option<Uuid>) -> Option<VulnLocation> {
    match kind {
        "host" => Some(VulnLocation::Host),
        "image" => Some(VulnLocation::Image {
            image: image?.to_owned(),
        }),
        "project" => Some(VulnLocation::Project {
            project_id: project_id?,
        }),
        _ => None,
    }
}

async fn location_rows(db: &PgPool) -> sqlx::Result<Vec<LocationRow>> {
    sqlx::query_as(
        "SELECT id, server_id, kind, image, project_id, error, os, os_end_of_life, packages, \
                files, containers, software, left_out \
         FROM vulnerability_locations ORDER BY server_id, id",
    )
    .fetch_all(db)
    .await
}

/// Every finding, rated, by location.
async fn findings(db: &PgPool) -> sqlx::Result<HashMap<i64, Vec<Vulnerability>>> {
    type Row = (
        i64,
        String,
        String,
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<Date>,
        Option<f32>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT f.location_id, f.vulnerability, f.package, f.installed, f.fixed, f.severity, \
                f.title, f.file, k.added_on, e.score \
         FROM vulnerability_findings f \
         LEFT JOIN kev_vulnerabilities k ON k.cve = f.vulnerability \
         LEFT JOIN epss_scores e ON e.cve = f.vulnerability",
    )
    .fetch_all(db)
    .await?;
    let mut by_location: HashMap<i64, Vec<Vulnerability>> = HashMap::new();
    for (location, id, package, installed, fixed, severity, title, file, kev, epss) in rows {
        by_location
            .entry(location)
            .or_default()
            .push(Vulnerability {
                id,
                package,
                installed,
                fixed,
                severity: VulnSeverity::parse(&severity).unwrap_or_default(),
                title,
                file,
                exploited_since: kev,
                epss,
                dismissal: None,
            });
    }
    Ok(by_location)
}

// ---------------------------------------------------------------- dismissals

#[derive(sqlx::FromRow)]
struct DismissalRow {
    id: Uuid,
    vulnerability: String,
    package: String,
    server_id: Option<Uuid>,
    kind: Option<String>,
    image: Option<String>,
    project_id: Option<Uuid>,
    reason: String,
    note: Option<String>,
    by: Option<String>,
    created_at: Timestamp,
}

impl DismissalRow {
    /// The server and location it is for; none for every location.
    fn place(&self) -> Option<(Uuid, VulnLocation)> {
        let location = location_of(
            self.kind.as_deref()?,
            self.image.as_deref(),
            self.project_id,
        )?;
        Some((self.server_id?, location))
    }

    fn view(&self) -> Option<VulnDismissal> {
        Some(VulnDismissal {
            id: self.id,
            reason: DismissalReason::parse(&self.reason)?,
            note: self.note.clone(),
            everywhere: self.server_id.is_none(),
            by: self.by.clone(),
            at: self.created_at,
        })
    }
}

/// The columns of a `DismissalRow`, from `vulnerability_dismissals d` and
/// `users u`.
macro_rules! dismissal_columns {
    () => {
        "d.id, d.vulnerability, d.package, d.server_id, d.kind, d.image, d.project_id, \
         d.reason, d.note, u.username AS by, d.created_at"
    };
}

/// The dismissals, by the findings they cover.
#[derive(Default)]
struct Dismissals {
    /// By vulnerability, package, server and location key.
    at: HashMap<(String, String, Uuid, String), VulnDismissal>,
    /// By vulnerability and package.
    everywhere: HashMap<(String, String), VulnDismissal>,
}

impl Dismissals {
    async fn read(db: &PgPool) -> sqlx::Result<Self> {
        let rows: Vec<DismissalRow> = sqlx::query_as(concat!(
            "SELECT ",
            dismissal_columns!(),
            " FROM vulnerability_dismissals d LEFT JOIN users u ON u.id = d.user_id"
        ))
        .fetch_all(db)
        .await?;
        let mut dismissals = Self::default();
        for row in rows {
            let Some(view) = row.view() else {
                continue;
            };
            if row.server_id.is_none() {
                dismissals
                    .everywhere
                    .insert((row.vulnerability, row.package), view);
            } else if let Some((server_id, location)) = row.place() {
                let key = location_key(&location);
                dismissals
                    .at
                    .insert((row.vulnerability, row.package, server_id, key), view);
            }
        }
        Ok(dismissals)
    }

    /// The dismissal of a finding: the one of its location, else the one of
    /// every location.
    fn of(&self, id: &str, package: &str, server_id: Uuid, key: &str) -> Option<VulnDismissal> {
        let (id, package) = (id.to_owned(), package.to_owned());
        self.at
            .get(&(id.clone(), package.clone(), server_id, key.to_owned()))
            .or_else(|| self.everywhere.get(&(id, package)))
            .cloned()
    }
}

/// Marks a vulnerability of a package as needing no action, at a location or
/// everywhere, replacing the mark already there.
async fn dismiss(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<DismissalRequest>,
) -> Result<StatusCode, ApiError> {
    // As the findings and locations are stored.
    let name = |text: &str| {
        (!text.trim().is_empty() && text.chars().count() <= MAX_TEXT).then(|| text.to_owned())
    };
    let (Some(vulnerability), Some(package)) = (name(&body.vulnerability), name(&body.package))
    else {
        return Err(ApiError::bad_request("invalid finding"));
    };
    let note = body
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned);
    if note.as_ref().is_some_and(|n| n.chars().count() > MAX_NOTE) {
        return Err(ApiError::bad_request("note too long"));
    }
    let (server_id, kind, image, project_id) = match &body.place {
        None => (None, None, None, None),
        Some(place) => {
            let (kind, image, project_id) = match &place.location {
                VulnLocation::Host => ("host", None, None),
                VulnLocation::Image { image } => match name(image) {
                    Some(image) => ("image", Some(image), None),
                    None => return Err(ApiError::bad_request("invalid image")),
                },
                VulnLocation::Project { project_id } => ("project", None, Some(*project_id)),
            };
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1) \
                    AND ($2::uuid IS NULL \
                         OR EXISTS (SELECT 1 FROM projects WHERE id = $2 AND server_id = $1))",
            )
            .bind(place.server_id)
            .bind(project_id)
            .fetch_one(&state.db)
            .await?;
            if !exists {
                return Err(ApiError::not_found());
            }
            (Some(place.server_id), Some(kind), image, project_id)
        }
    };
    sqlx::query(
        "INSERT INTO vulnerability_dismissals \
             (id, vulnerability, package, server_id, kind, image, project_id, reason, note, user_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (vulnerability, package, server_id, kind, image, project_id) DO UPDATE \
         SET reason = excluded.reason, note = excluded.note, user_id = excluded.user_id, \
             created_at = now()",
    )
    .bind(Uuid::new_v4())
    .bind(&vulnerability)
    .bind(&package)
    .bind(server_id)
    .bind(kind)
    .bind(&image)
    .bind(project_id)
    .bind(body.reason.as_str())
    .bind(&note)
    .bind(user.id)
    .execute(&state.db)
    .await?;
    let place = body.place.map(|p| (p.server_id, p.location));
    activity::record(
        &state,
        journal(
            Entry::new(ActivityKind::VulnerabilityDismissed),
            &vulnerability,
            &package,
            place,
        )
        .user(user.id)
        .detail("reason", body.reason.as_str())
        .detail_opt("note", note),
    )
    .await;
    state.publish(LiveEvent::VulnerabilitiesChanged);
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a dismissal: its findings show and alert again.
async fn reopen(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let row: Option<DismissalRow> = sqlx::query_as(concat!(
        "WITH d AS (DELETE FROM vulnerability_dismissals WHERE id = $1 RETURNING *) SELECT ",
        dismissal_columns!(),
        " FROM d LEFT JOIN users u ON u.id = d.user_id"
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::not_found());
    };
    activity::record(
        &state,
        journal(
            Entry::new(ActivityKind::VulnerabilityReopened),
            &row.vulnerability,
            &row.package,
            row.place(),
        )
        .user(user.id),
    )
    .await;
    state.publish(LiveEvent::VulnerabilitiesChanged);
    Ok(StatusCode::NO_CONTENT)
}

/// What the journal says of a dismissal: the finding, and where.
fn journal(
    entry: Entry,
    vulnerability: &str,
    package: &str,
    place: Option<(Uuid, VulnLocation)>,
) -> Entry {
    let entry = entry
        .detail("vulnerability", vulnerability)
        .detail("package", package);
    match place {
        None => entry.detail("everywhere", true),
        Some((server_id, VulnLocation::Host)) => entry.server(server_id).detail("location", "host"),
        Some((server_id, VulnLocation::Image { image })) => entry
            .server(server_id)
            .detail("location", "image")
            .detail("image", image),
        Some((server_id, VulnLocation::Project { project_id })) => entry
            .server(server_id)
            .project(project_id)
            .detail("location", "project"),
    }
}

// ---------------------------------------------------------------- alerts

/// The locations with an exploited vulnerability, and those with a critical
/// one with a fix (but no exploited one): one condition per server and
/// location for each.
pub async fn alerts(db: &PgPool) -> sqlx::Result<(Vec<Condition>, Vec<Condition>)> {
    #[derive(sqlx::FromRow)]
    struct Row {
        server_id: Uuid,
        server: String,
        kind: String,
        image: Option<String>,
        project_id: Option<Uuid>,
        project: Option<String>,
        vulnerability: String,
        exploited: bool,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT l.server_id, s.name AS server, l.kind, l.image, l.project_id, \
                p.name AS project, f.vulnerability, k.cve IS NOT NULL AS exploited \
         FROM vulnerability_findings f \
         JOIN vulnerability_locations l ON l.id = f.location_id \
         JOIN servers s ON s.id = l.server_id \
         LEFT JOIN projects p ON p.id = l.project_id \
         LEFT JOIN kev_vulnerabilities k ON k.cve = f.vulnerability \
         WHERE (k.cve IS NOT NULL OR (f.severity = 'critical' AND f.fixed IS NOT NULL)) \
           AND NOT EXISTS ( \
               SELECT 1 FROM vulnerability_dismissals d \
               WHERE d.vulnerability = f.vulnerability AND d.package = f.package \
                 AND (d.server_id IS NULL OR (d.server_id = l.server_id AND d.kind = l.kind \
                      AND d.image IS NOT DISTINCT FROM l.image \
                      AND d.project_id IS NOT DISTINCT FROM l.project_id))) \
         ORDER BY f.vulnerability",
    )
    .fetch_all(db)
    .await?;
    type Key = (Uuid, String);
    struct Found {
        server: (Uuid, String),
        project: Option<(Uuid, String)>,
        location: VulnLocation,
        exploited: BTreeSet<String>,
        critical: BTreeSet<String>,
    }
    let mut found: BTreeMap<Key, Found> = BTreeMap::new();
    for row in rows {
        let Some(location) = location_of(&row.kind, row.image.as_deref(), row.project_id) else {
            continue;
        };
        let entry = found
            .entry((row.server_id, location_key(&location)))
            .or_insert_with(|| Found {
                server: (row.server_id, row.server.clone()),
                project: row.project_id.zip(row.project.clone()),
                location,
                exploited: BTreeSet::new(),
                critical: BTreeSet::new(),
            });
        if row.exploited {
            entry.exploited.insert(row.vulnerability);
        } else {
            entry.critical.insert(row.vulnerability);
        }
    }
    let mut exploited = Vec::new();
    let mut critical = Vec::new();
    for ((server_id, key), found) in found {
        let condition = |kind: AlertKind, ids: &BTreeSet<String>| {
            let mut details = BTreeMap::from([
                ("count".to_owned(), ids.len().to_string()),
                (
                    "vulnerabilities".to_owned(),
                    ids.iter()
                        .take(NAMED_IN_ALERT)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            ]);
            match &found.location {
                VulnLocation::Host => {
                    details.insert("location".to_owned(), "host".to_owned());
                }
                VulnLocation::Image { image } => {
                    details.insert("location".to_owned(), "image".to_owned());
                    details.insert("image".to_owned(), image.clone());
                }
                VulnLocation::Project { .. } => {
                    details.insert("location".to_owned(), "project".to_owned());
                }
            }
            Condition {
                kind,
                subject_id: subject(server_id, &key),
                server: Some(found.server.clone()),
                project: found.project.clone(),
                domain: None,
                details,
                opens: true,
            }
        };
        if !found.exploited.is_empty() {
            exploited.push(condition(
                AlertKind::VulnerabilityExploited,
                &found.exploited,
            ));
        } else if !found.critical.is_empty() {
            critical.push(condition(AlertKind::VulnerabilityCritical, &found.critical));
        }
    }
    Ok((exploited, critical))
}

/// The servers watched by **Scan overdue** whose last successful scan, or
/// when the alert started watching them, is older than the threshold. None
/// while the alert is off for the workspace.
pub async fn overdue(db: &PgPool, inputs: &Inputs) -> sqlx::Result<Vec<Condition>> {
    let Some(days) = inputs.thresholds.scan_overdue_days else {
        return Ok(Vec::new());
    };
    let rows: Vec<(Uuid, String, Timestamp, Option<Timestamp>)> = sqlx::query_as(
        "SELECT s.id, s.name, s.scan_reminder_since, v.succeeded_at \
         FROM servers s LEFT JOIN vulnerability_scans v ON v.server_id = s.id \
         WHERE s.scan_reminder_since IS NOT NULL",
    )
    .fetch_all(db)
    .await?;
    let limit = time::Duration::days(i64::from(days));
    Ok(rows
        .into_iter()
        // From the last success, or from when the alert started watching.
        .filter(|&(_, _, since, succeeded)| {
            inputs.now - succeeded.map_or(since, |at| at.max(since)) > limit
        })
        .map(|(id, name, _, succeeded)| {
            let mut details = BTreeMap::from([("days".to_owned(), days.to_string())]);
            if let Some(at) = succeeded {
                details.insert("last_success".to_owned(), alerts::timestamp(at));
            }
            Condition {
                kind: AlertKind::ScanOverdue,
                subject_id: id,
                server: Some((id, name)),
                project: None,
                domain: None,
                details,
                opens: true,
            }
        })
        .collect())
}

fn location_key(location: &VulnLocation) -> String {
    match location {
        VulnLocation::Host => "host".to_owned(),
        VulnLocation::Image { image } => format!("image:{image}"),
        VulnLocation::Project { project_id } => format!("project:{project_id}"),
    }
}

/// The subject of a location's alerts: the same at every evaluation.
fn subject(server_id: Uuid, key: &str) -> Uuid {
    let digest = Sha256::new()
        .chain_update(b"vulnerabilities")
        .chain_update(server_id.as_bytes())
        .chain_update(key.as_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// What an alert about vulnerabilities says, in notifications.
pub fn summary(alert: &hinoko_protocol::Alert) -> String {
    let server = alert.server.as_deref().unwrap_or("?");
    let place = match alert.details.get("location").map(String::as_str) {
        Some("image") => format!(
            "image {}",
            alert.details.get("image").map_or("?", String::as_str)
        ),
        Some("project") => format!("project {}", alert.project.as_deref().unwrap_or("?")),
        _ => "the system packages".to_owned(),
    };
    let count: usize = alert
        .details
        .get("count")
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let first = alert
        .details
        .get("vulnerabilities")
        .and_then(|v| v.split(", ").next())
        .unwrap_or("?");
    match (alert.kind, count) {
        (AlertKind::VulnerabilityExploited, 1) => {
            format!("Exploited vulnerability {first} in {place} on {server}")
        }
        (AlertKind::VulnerabilityExploited, _) => {
            format!("{count} exploited vulnerabilities in {place} on {server}")
        }
        (_, 1) => format!("Critical vulnerability {first} with a fix in {place} on {server}"),
        _ => format!("{count} critical vulnerabilities with a fix in {place} on {server}"),
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        alerts::reconcile,
        projects::tests::{server, user},
        proxy,
    };

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[test]
    fn scans_every_night_and_catches_up() {
        // Never scanned: now.
        assert!(due(None, at("2026-12-14T15:00:00Z")));
        // Scanned after last night's hour: not before the next one.
        let last = Some(at("2026-12-14T03:05:00Z"));
        assert!(!due(last, at("2026-12-14T15:00:00Z")));
        assert!(!due(last, at("2026-12-15T02:59:00Z")));
        assert!(due(last, at("2026-12-15T03:00:00Z")));
        // Offline at night: as soon as it comes back.
        assert!(due(
            Some(at("2026-12-12T20:00:00Z")),
            at("2026-12-14T15:00:00Z")
        ));
        // Before the hour, the night that counts is yesterday's.
        assert!(!due(
            Some(at("2026-12-14T03:30:00Z")),
            at("2026-12-15T01:00:00Z")
        ));
        assert!(due(
            Some(at("2026-12-14T02:30:00Z")),
            at("2026-12-15T01:00:00Z")
        ));
    }

    const IDLE: ScannerStatus = ScannerStatus {
        available: true,
        scanning: false,
    };
    const SCANNING: ScannerStatus = ScannerStatus {
        available: true,
        scanning: true,
    };

    #[test]
    fn forgets_a_scan_lost_to_a_disconnection_but_not_forever() {
        let scanners = Scanners::default();
        let id = Uuid::new_v4();
        let asked = at("2026-12-14T03:00:00Z");
        let ask = || {
            scanners.requested(id, asked);
            scanners.set(id, Some(SCANNING));
        };
        for _ in 1..MAX_LOST {
            ask();
            assert!(scanners.gone(id));
            assert_eq!(scanners.status(id), None);
            assert_eq!(scanners.requested_at(id), None);
            // Its agent is back, scanning still or not: nothing more is lost.
            scanners.set(id, Some(SCANNING));
            assert!(scanners.gone(id));
        }
        // One too many: this one counts, so the next waits for the night.
        ask();
        scanners.gone(id);
        assert_eq!(scanners.requested_at(id), Some(asked));

        // A scan that comes through ends the row.
        scanners.answered(id);
        ask();
        scanners.gone(id);
        assert_eq!(scanners.requested_at(id), None);

        // A scan that ended keeps its request.
        ask();
        scanners.set(id, Some(IDLE));
        scanners.gone(id);
        assert_eq!(scanners.requested_at(id), Some(asked));
        assert!(!scanners.gone(id), "nothing was known");
    }

    fn cycle(cycle: &str, ends_on: Option<&str>, ended: bool) -> Cycle {
        Cycle {
            cycle: cycle.into(),
            ends_on: ends_on.map(|d| {
                Date::parse(d, time::macros::format_description!("[year]-[month]-[day]")).unwrap()
            }),
            ended,
        }
    }

    fn software(product: &str, version: &str) -> InstalledSoftware {
        InstalledSoftware {
            product: product.into(),
            version: version.into(),
        }
    }

    #[test]
    fn flags_software_past_its_end_of_life() {
        let cycles = HashMap::from([
            (
                "php".to_owned(),
                vec![
                    cycle("8.1", Some("2025-12-31"), false),
                    cycle("8.4", Some("2028-12-31"), false),
                    cycle("7", None, true),
                    cycle("7.4", Some("2022-11-28"), false),
                ],
            ),
            (
                "debian".to_owned(),
                vec![cycle("12", Some("2028-06-10"), false)],
            ),
        ]);
        let today = time::macros::date!(2026 - 12 - 14);
        let found = past_end_of_life(
            &[
                software("php", "7.4.33"),
                software("php", "8.4.1"),
                software("php", "8.1"),
                software("php", "8.10.1"),
                software("debian", "12.5"),
                software("nodejs", "16"),
            ],
            false,
            &cycles,
            today,
        );
        assert_eq!(
            found,
            vec![
                // The longest cycle counts: 7.4, not 7.
                EndOfLife {
                    product: "php".into(),
                    version: "7.4.33".into(),
                    cycle: Some("7.4".into()),
                    ended_on: Some(time::macros::date!(2022 - 11 - 28)),
                },
                EndOfLife {
                    product: "php".into(),
                    version: "8.1".into(),
                    cycle: Some("8.1".into()),
                    ended_on: Some(time::macros::date!(2025 - 12 - 31)),
                },
            ]
        );
        // The scanner's word counts for a system the feed does not know yet.
        let found = past_end_of_life(
            &[software("debian", "9.13"), software("php", "8.4.1")],
            true,
            &cycles,
            today,
        );
        assert_eq!(
            found,
            vec![EndOfLife {
                product: "debian".into(),
                version: "9.13".into(),
                cycle: None,
                ended_on: None,
            }]
        );
    }

    #[test]
    fn a_location_keeps_its_subject() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(subject(a, "host"), subject(a, "host"));
        assert_ne!(subject(a, "host"), subject(b, "host"));
        assert_ne!(subject(a, "host"), subject(a, "image:nginx:1.25"));
    }

    fn alert(kind: AlertKind, details: &[(&str, &str)]) -> hinoko_protocol::Alert {
        hinoko_protocol::Alert {
            id: Uuid::nil(),
            kind,
            severity: kind.severity(),
            server_id: None,
            server: Some("web".into()),
            project_id: None,
            project: Some("shop".into()),
            domain_id: None,
            domain: None,
            details: details
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            opened_at: Timestamp::now(),
            resolved_at: None,
        }
    }

    #[test]
    fn notifications_say_what_and_where() {
        assert_eq!(
            summary(&alert(
                AlertKind::VulnerabilityExploited,
                &[
                    ("location", "host"),
                    ("count", "1"),
                    ("vulnerabilities", "CVE-2024-3094")
                ]
            )),
            "Exploited vulnerability CVE-2024-3094 in the system packages on web"
        );
        assert_eq!(
            summary(&alert(
                AlertKind::VulnerabilityCritical,
                &[
                    ("location", "image"),
                    ("image", "nginx:1.25"),
                    ("count", "4"),
                    ("vulnerabilities", "CVE-1, CVE-2, CVE-3")
                ]
            )),
            "4 critical vulnerabilities with a fix in image nginx:1.25 on web"
        );
        assert_eq!(
            summary(&alert(
                AlertKind::VulnerabilityCritical,
                &[
                    ("location", "project"),
                    ("count", "1"),
                    ("vulnerabilities", "CVE-1")
                ]
            )),
            "Critical vulnerability CVE-1 with a fix in project shop on web"
        );
    }

    fn finding(
        id: &str,
        severity: VulnSeverity,
        fixed: Option<&str>,
    ) -> hinoko_protocol::VulnFinding {
        hinoko_protocol::VulnFinding {
            id: id.into(),
            package: "pkg".into(),
            installed: "1.0".into(),
            fixed: fixed.map(Into::into),
            severity,
            title: None,
            file: None,
        }
    }

    fn located(
        location: VulnLocation,
        findings: Vec<hinoko_protocol::VulnFinding>,
    ) -> ScannedLocation {
        ScannedLocation {
            location,
            error: None,
            os: Some("debian 12.5".into()),
            os_end_of_life: false,
            packages: 120,
            files: Vec::new(),
            containers: vec!["web-1".into()],
            software: vec![software("php", "7.4.33")],
            findings,
            left_out: 12,
        }
    }

    async fn project(db: &PgPool, server_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state) \
             VALUES ($1, $2, 'shop', '/srv/shop', 'ready')",
        )
        .bind(id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
        id
    }

    async fn call(state: &AppState) -> (StatusCode, serde_json::Value) {
        let app = router()
            .with_state(state.clone())
            .layer(axum::Extension(user()));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/vulnerabilities")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_last_scan_rated_and_alerts_on_it(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let id = server(&db).await;
        let shop = project(&db, id).await;
        let (status, body) = call(&state).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["servers"][0]["scanned_at"], serde_json::Value::Null);
        assert_eq!(body["servers"][0]["supported"], false);
        assert_eq!(body["feeds"].as_array().unwrap().len(), 3);

        let sources = vuln_feeds::tests::fixture_sources().await;
        for feed in hinoko_protocol::VulnFeed::ALL {
            let _ = vuln_feeds::refresh(&db, &sources, feed).await;
        }
        let scan = VulnerabilityScan {
            scanned_at: at("2026-12-14T03:00:00Z"),
            scanner_version: Some("0.77.0".into()),
            images_error: None,
            locations: vec![
                located(
                    VulnLocation::Host,
                    vec![
                        finding("CVE-2023-0001", VulnSeverity::Low, None),
                        finding("CVE-2021-23337", VulnSeverity::High, Some("4.17.21")),
                        finding("CVE-2024-3094", VulnSeverity::Critical, Some("5.6.2")),
                    ],
                ),
                located(
                    VulnLocation::Image {
                        image: "nginx:1.25".into(),
                    },
                    vec![finding(
                        "CVE-2023-0002",
                        VulnSeverity::Critical,
                        Some("1.2"),
                    )],
                ),
                located(
                    VulnLocation::Project { project_id: shop },
                    vec![finding("CVE-2023-0003", VulnSeverity::Critical, None)],
                ),
                // Removed since: left out.
                located(
                    VulnLocation::Project {
                        project_id: Uuid::new_v4(),
                    },
                    vec![],
                ),
            ],
        };
        scanned(&state, id, scan.clone()).await;
        assert!(matches!(
            live.recv().await.unwrap().event,
            LiveEvent::VulnerabilitiesChanged
        ));

        let today = time::macros::date!(2026 - 12 - 14);
        let overview = read_overview(&state, today).await.unwrap();
        let server = &overview.servers[0];
        assert_eq!(server.scanned_at, Some(scan.scanned_at));
        assert_eq!(server.scanner_version.as_deref(), Some("0.77.0"));
        assert_eq!(server.locations.len(), 3);
        let host = &server.locations[0];
        assert_eq!(host.location, VulnLocation::Host);
        assert_eq!(host.packages, 120);
        assert_eq!(host.left_out, 12);
        assert_eq!(host.containers, vec!["web-1".to_owned()]);
        // Exploited first, then by severity.
        let ids: Vec<&str> = host.vulnerabilities.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2024-3094", "CVE-2021-23337", "CVE-2023-0001"]);
        assert_eq!(
            host.vulnerabilities[0].exploited_since,
            Some(time::macros::date!(2024 - 04 - 01))
        );
        assert_eq!(host.vulnerabilities[0].epss, Some(0.84));
        assert_eq!(host.vulnerabilities[1].exploited_since, None);
        assert_eq!(host.vulnerabilities[2].epss, None);
        assert_eq!(
            host.end_of_life,
            vec![EndOfLife {
                product: "php".into(),
                version: "7.4.33".into(),
                cycle: Some("7.4".into()),
                ended_on: Some(time::macros::date!(2022 - 11 - 28)),
            }]
        );
        assert_eq!(
            server.locations[2].location,
            VulnLocation::Project { project_id: shop }
        );

        // An older scan, sent again after a reconnection, changes nothing.
        let mut older = scan.clone();
        older.scanned_at = at("2026-12-13T03:00:00Z");
        older.locations.truncate(1);
        assert!(!store(&db, id, older).await.unwrap());
        assert_eq!(
            read_overview(&state, today).await.unwrap().servers[0]
                .locations
                .len(),
            3
        );

        // The exploited one alerts on the system; the critical one with a
        // fix on the image; the project's has no fix.
        let (exploited, critical) = alerts(&db).await.unwrap();
        assert_eq!(exploited.len(), 1);
        assert_eq!(exploited[0].details["location"], "host");
        assert_eq!(exploited[0].details["vulnerabilities"], "CVE-2024-3094");
        assert_eq!(critical.len(), 1);
        assert_eq!(critical[0].details["image"], "nginx:1.25");
        assert_eq!(critical[0].details["count"], "1");
        reconcile(
            &state,
            vec![
                (AlertKind::VulnerabilityExploited, Some(exploited)),
                (AlertKind::VulnerabilityCritical, Some(critical)),
            ],
        )
        .await
        .unwrap();
        let open: Vec<(String, String)> = sqlx::query_as(
            "SELECT kind, severity FROM alerts WHERE resolved_at IS NULL ORDER BY kind",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            open,
            [
                ("vulnerability_critical".to_owned(), "warning".to_owned()),
                ("vulnerability_exploited".to_owned(), "critical".to_owned())
            ]
        );

        // Fixed at the next scan: the alerts resolve.
        let mut fixed = scan;
        fixed.scanned_at = at("2026-12-15T03:00:00Z");
        fixed.locations.iter_mut().for_each(|l| l.findings.clear());
        assert!(store(&db, id, fixed).await.unwrap());
        let (exploited, critical) = alerts(&db).await.unwrap();
        assert!(exploited.is_empty() && critical.is_empty());
        reconcile(
            &state,
            vec![
                (AlertKind::VulnerabilityExploited, Some(exploited)),
                (AlertKind::VulnerabilityCritical, Some(critical)),
            ],
        )
        .await
        .unwrap();
        let open: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts WHERE resolved_at IS NULL")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(open, 0);

        // Removing the server forgets its scan.
        sqlx::query("DELETE FROM servers WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_locations")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    /// Opens and resolves the vulnerability alerts, as the alerts loop does.
    async fn evaluate(state: &AppState) {
        let (exploited, critical) = alerts(&state.db).await.unwrap();
        reconcile(
            state,
            vec![
                (AlertKind::VulnerabilityExploited, Some(exploited)),
                (AlertKind::VulnerabilityCritical, Some(critical)),
            ],
        )
        .await
        .unwrap();
    }

    async fn alert_ids(db: &PgPool, resolved: bool) -> Vec<Uuid> {
        sqlx::query_scalar("SELECT id FROM alerts WHERE (resolved_at IS NOT NULL) = $1 ORDER BY id")
            .bind(resolved)
            .fetch_all(db)
            .await
            .unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_failed_scan_keeps_what_the_last_one_found(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;
        let sources = vuln_feeds::tests::fixture_sources().await;
        for feed in hinoko_protocol::VulnFeed::ALL {
            let _ = vuln_feeds::refresh(&db, &sources, feed).await;
        }
        let nginx = VulnLocation::Image {
            image: "nginx:1.25".into(),
        };
        let scan = VulnerabilityScan {
            scanned_at: at("2026-12-14T03:00:00Z"),
            scanner_version: Some("0.77.0".into()),
            images_error: None,
            locations: vec![
                located(
                    VulnLocation::Host,
                    vec![finding(
                        "CVE-2024-3094",
                        VulnSeverity::Critical,
                        Some("5.6.2"),
                    )],
                ),
                located(
                    nginx.clone(),
                    vec![finding(
                        "CVE-2023-0002",
                        VulnSeverity::Critical,
                        Some("1.2"),
                    )],
                ),
            ],
        };
        assert!(store(&db, id, scan).await.unwrap());
        evaluate(&state).await;
        let opened = alert_ids(&db, false).await;
        assert_eq!(opened.len(), 2);

        // The next night, Trivy cannot download its database and the images
        // in use cannot be listed.
        let failing = VulnerabilityScan {
            scanned_at: at("2026-12-15T03:00:00Z"),
            scanner_version: None,
            images_error: Some("Docker is not available".into()),
            locations: vec![failed(VulnLocation::Host, "cannot download the database")],
        };
        assert!(store(&db, id, failing.clone()).await.unwrap());
        let today = time::macros::date!(2026 - 12 - 15);
        let check = |overview: VulnerabilityOverview| {
            let locations = &overview.servers[0].locations;
            assert_eq!(locations.len(), 2);
            let host = &locations[0];
            assert_eq!(host.location, VulnLocation::Host);
            assert_eq!(host.error.as_deref(), Some("cannot download the database"));
            assert_eq!(host.os.as_deref(), Some("debian 12.5"));
            assert_eq!(host.packages, 120);
            assert_eq!(host.left_out, 12);
            let ids: Vec<&str> = host.vulnerabilities.iter().map(|v| v.id.as_str()).collect();
            assert_eq!(ids, ["CVE-2024-3094"]);
            let image = &locations[1];
            assert_eq!(image.location, nginx);
            assert_eq!(image.error.as_deref(), Some("Docker is not available"));
            assert_eq!(image.containers, vec!["web-1".to_owned()]);
            let ids: Vec<&str> = image
                .vulnerabilities
                .iter()
                .map(|v| v.id.as_str())
                .collect();
            assert_eq!(ids, ["CVE-2023-0002"]);
        };
        check(read_overview(&state, today).await.unwrap());
        // Their alerts stay open: none resolves, so none opens again.
        evaluate(&state).await;
        assert_eq!(alert_ids(&db, false).await, opened);
        assert!(alert_ids(&db, true).await.is_empty());

        // Failing again keeps them again.
        let mut again = failing;
        again.scanned_at = at("2026-12-16T03:00:00Z");
        assert!(store(&db, id, again).await.unwrap());
        check(read_overview(&state, today).await.unwrap());

        // A scan that works replaces them: the image is no longer in use.
        let working = VulnerabilityScan {
            scanned_at: at("2026-12-17T03:00:00Z"),
            scanner_version: Some("0.77.0".into()),
            images_error: None,
            locations: vec![located(VulnLocation::Host, Vec::new())],
        };
        assert!(store(&db, id, working).await.unwrap());
        let overview = read_overview(&state, today).await.unwrap();
        let locations = &overview.servers[0].locations;
        assert_eq!(locations.len(), 1);
        assert_eq!(locations[0].error, None);
        assert!(locations[0].vulnerabilities.is_empty());
        evaluate(&state).await;
        assert!(alert_ids(&db, false).await.is_empty());
        let findings: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_findings")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(findings, 0);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn scans_on_demand_only_where_a_scanner_can_run(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;
        let app = router()
            .with_state(state.clone())
            .layer(axum::Extension(user()));
        let post = |server_id: Uuid| {
            Request::builder()
                .method("POST")
                .uri("/vulnerabilities/scan")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"server_id":"{server_id}"}}"#)))
                .unwrap()
        };
        let res = app.clone().oneshot(post(Uuid::new_v4())).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        // Offline.
        let res = app.clone().oneshot(post(id)).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);

        // An agent that cannot scan.
        let (tx, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let link = std::sync::Arc::new(crate::agents::link::AgentLink::new(tx));
        state.attach_agent(id, link.clone());
        proxy::announced(&state, id, proxy::Capabilities::default());
        let res = app.clone().oneshot(post(id)).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("scanner_unsupported"));

        // One that can: it is asked, with the server's projects.
        proxy::announced(
            &state,
            id,
            proxy::Capabilities {
                vulnerabilities: true,
                ..proxy::Capabilities::default()
            },
        );
        let shop = project(&db, id).await;

        // Its agent finds no scanner: a scan stays due.
        let refusing = {
            let link = link.clone();
            tokio::spawn(async move {
                let Some(hinoko_protocol::HubMessage::Request { id, .. }) = sent.recv().await
                else {
                    panic!("no request");
                };
                link.resolve(
                    id,
                    AgentReply::Error {
                        code: AgentError::NotFound,
                        message: "no scanner".into(),
                    },
                );
                sent
            })
        };
        let res = app.clone().oneshot(post(id)).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("scanner_missing"));
        sent = refusing.await.unwrap();
        assert_eq!(state.scanners.requested_at(id), None);

        let answering = {
            let link = link.clone();
            tokio::spawn(async move {
                let Some(hinoko_protocol::HubMessage::Request { id, request }) = sent.recv().await
                else {
                    panic!("no request");
                };
                let AgentRequest::ScanVulnerabilities {
                    projects,
                    one_off,
                    exploited,
                } = request
                else {
                    panic!("not a scan: {request:?}");
                };
                assert!(!one_off);
                assert!(exploited.is_empty(), "no catalog yet");
                link.resolve(id, AgentReply::ScanStarted);
                (projects, sent)
            })
        };
        let res = app.clone().oneshot(post(id)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (projects, mut sent) = answering.await.unwrap();
        assert_eq!(
            projects,
            vec![ScanProject {
                id: shop,
                path: "/srv/shop".into()
            }]
        );
        assert_eq!(
            state.scanners.status(id),
            Some(ScannerStatus {
                available: true,
                scanning: true
            })
        );
        assert!(state.scanners.requested_at(id).is_some());

        // No scanner, and an agent that scans in a temporary one: a one-off
        // scan runs, without the scanner. The catalog came meanwhile: the
        // agent is told what is exploited.
        sqlx::query(
            "INSERT INTO kev_vulnerabilities (cve, name, added_on) \
             VALUES ('CVE-2021-0001', 'old', '2021-11-03'), ('CVE-2024-3094', 'xz', '2024-04-01')",
        )
        .execute(&db)
        .await
        .unwrap();
        state.scanners.set(id, Some(ScannerStatus::default()));
        proxy::announced(
            &state,
            id,
            proxy::Capabilities {
                vulnerabilities: true,
                one_off_scans: true,
                ..proxy::Capabilities::default()
            },
        );
        let (status, body) = call(&state).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["servers"][0]["one_off"], true);
        let answering = {
            let link = link.clone();
            tokio::spawn(async move {
                let Some(hinoko_protocol::HubMessage::Request { id, request }) = sent.recv().await
                else {
                    panic!("no request");
                };
                let AgentRequest::ScanVulnerabilities {
                    one_off, exploited, ..
                } = request
                else {
                    panic!("not a scan: {request:?}");
                };
                assert_eq!(exploited, ["CVE-2024-3094", "CVE-2021-0001"]);
                link.resolve(id, AgentReply::ScanStarted);
                one_off
            })
        };
        let one_off = Request::builder()
            .method("POST")
            .uri("/vulnerabilities/scan")
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"server_id":"{id}","one_off":true}}"#
            )))
            .unwrap();
        let res = app.clone().oneshot(one_off).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(answering.await.unwrap());
        assert_eq!(
            state.scanners.status(id),
            Some(ScannerStatus {
                available: false,
                scanning: true
            })
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_scan_lost_to_a_disconnection_is_asked_again(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;
        let found = |scanned_at| VulnerabilityScan {
            scanned_at,
            scanner_version: None,
            locations: vec![located(VulnLocation::Host, Vec::new())],
            images_error: None,
        };
        let earlier = Timestamp::now() - time::Duration::days(2);
        scanned(&state, id, found(earlier)).await;
        sqlx::query("UPDATE vulnerability_scans SET received_at = received_at - INTERVAL '2 days'")
            .execute(&db)
            .await
            .unwrap();
        let last = async || -> (Timestamp, Timestamp) {
            sqlx::query_as("SELECT scanned_at, received_at FROM vulnerability_scans")
                .fetch_one(&db)
                .await
                .unwrap()
        };
        let before = last().await;

        // An agent that starts every scan asked.
        let (tx, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let link = std::sync::Arc::new(crate::agents::link::AgentLink::new(tx));
        state.attach_agent(id, link.clone());
        proxy::announced(
            &state,
            id,
            proxy::Capabilities {
                vulnerabilities: true,
                ..proxy::Capabilities::default()
            },
        );
        tokio::spawn(async move {
            while let Some(message) = sent.recv().await {
                if let hinoko_protocol::HubMessage::Request { id, .. } = message {
                    link.resolve(id, AgentReply::ScanStarted);
                }
            }
        });
        // Whether the agent is asked to scan once it says its scanner is idle.
        let asked = async || {
            state.scanners.set(id, Some(IDLE));
            scan_if_due(&state, id).await;
            state.scanners.status(id) == Some(SCANNING)
        };
        for _ in 0..MAX_LOST {
            assert!(asked().await);
            assert!(!asked().await, "one at a time");
            state.scanners.set(id, Some(SCANNING));
            disconnected(&state, id);
        }
        assert!(!asked().await, "left for the next night");
        assert_eq!(last().await, before, "the last scan keeps its dates");

        // A scan that comes through is not asked again, disconnected or not.
        scanned(&state, id, found(Timestamp::now())).await;
        state.scanners.set(id, Some(SCANNING));
        disconnected(&state, id);
        assert!(!asked().await);
    }

    fn overdue_inputs(scan_overdue_days: Option<u32>) -> Inputs {
        let now = Timestamp::now();
        Inputs {
            now,
            started_at: now - time::Duration::days(1),
            thresholds: hinoko_protocol::AlertThresholds {
                offline_minutes: 5,
                disk_percent: 90,
                error_percent: 5,
                scan_overdue_days,
            },
        }
    }

    /// Opens and resolves **Scan overdue**, as the alerts loop does.
    async fn evaluate_overdue(state: &AppState, scan_overdue_days: Option<u32>) -> Vec<Condition> {
        let found = overdue(&state.db, &overdue_inputs(scan_overdue_days))
            .await
            .unwrap();
        reconcile(state, vec![(AlertKind::ScanOverdue, Some(found.clone()))])
            .await
            .unwrap();
        found
    }

    async fn set_reminder_of(
        state: &AppState,
        server_id: Uuid,
        enabled: bool,
    ) -> serde_json::Value {
        let app = router()
            .with_state(state.clone())
            .layer(axum::Extension(user()));
        let res = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/vulnerabilities/reminder")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"server_id":"{server_id}","enabled":{enabled}}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_scan_is_overdue_until_one_succeeds(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;

        // Watched from when it was added: not overdue yet, even with an old
        // successful scan from before this alert shipped.
        let old = VulnerabilityScan {
            scanned_at: at("2026-01-01T03:00:00Z"),
            scanner_version: None,
            images_error: None,
            locations: vec![located(VulnLocation::Host, Vec::new())],
        };
        assert!(store(&db, id, old).await.unwrap());
        sqlx::query("UPDATE vulnerability_scans SET succeeded_at = now() - interval '300 days'")
            .execute(&db)
            .await
            .unwrap();
        assert!(evaluate_overdue(&state, Some(30)).await.is_empty());

        // 40 days on: overdue, with the last success.
        sqlx::query("UPDATE servers SET scan_reminder_since = now() - interval '40 days'")
            .execute(&db)
            .await
            .unwrap();
        let found = evaluate_overdue(&state, Some(30)).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, id);
        assert_eq!(found[0].details["days"], "30");
        assert!(found[0].details.contains_key("last_success"));
        let opened = alert_ids(&db, false).await;
        assert_eq!(opened.len(), 1);
        // Not before the threshold.
        assert!(evaluate_overdue(&state, Some(60)).await.is_empty());
        assert_eq!(alert_ids(&db, true).await, opened);
        assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);
        let opened = alert_ids(&db, false).await;

        // A failed scan does not resolve it.
        let failing = VulnerabilityScan {
            scanned_at: at("2026-12-15T03:00:00Z"),
            scanner_version: None,
            images_error: Some("cannot start the scanner".into()),
            locations: vec![failed(VulnLocation::Host, "cannot start the scanner")],
        };
        assert!(store(&db, id, failing).await.unwrap());
        assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);
        assert_eq!(alert_ids(&db, false).await, opened);

        // A successful one does.
        let working = VulnerabilityScan {
            scanned_at: at("2026-12-16T03:00:00Z"),
            scanner_version: Some("0.77.0".into()),
            images_error: None,
            locations: vec![located(VulnLocation::Host, Vec::new())],
        };
        assert!(store(&db, id, working).await.unwrap());
        assert!(evaluate_overdue(&state, Some(30)).await.is_empty());
        assert!(alert_ids(&db, false).await.is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_overdue_reminder_turns_off_for_a_server_or_the_workspace(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;
        let never: Uuid = sqlx::query_scalar(
            "INSERT INTO servers (id, name, hostname, os, cpu_cores, memory_total, disk_total, \
                 agent_version, last_seen) \
             VALUES ($1, 'test', 'test', 'Linux', 1, 1, 1, '0.1.0', now()) RETURNING id",
        )
        .bind(Uuid::new_v4())
        .fetch_one(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE servers SET scan_reminder_since = now() - interval '40 days'")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 2);

        // Off for one server: its alert resolves.
        let answer = set_reminder_of(&state, never, false).await;
        assert_eq!(answer["server_id"], never.to_string());
        assert_eq!(answer["reminder"], false);
        let found = evaluate_overdue(&state, Some(30)).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, id);
        let open: Vec<Uuid> =
            sqlx::query_scalar("SELECT subject_id FROM alerts WHERE resolved_at IS NULL")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(open, [id]);
        // Back on: counted from now.
        assert_eq!(set_reminder_of(&state, never, true).await["reminder"], true);
        assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);
        // On again while on: it keeps counting from before.
        set_reminder_of(&state, id, true).await;
        assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);

        // Off for the workspace: every one resolves.
        assert!(evaluate_overdue(&state, None).await.is_empty());
        assert!(alert_ids(&db, false).await.is_empty());
    }

    async fn send(
        state: &AppState,
        user: &CurrentUser,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> StatusCode {
        let app = router()
            .with_state(state.clone())
            .layer(axum::Extension(user.clone()));
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        app.oneshot(request).await.unwrap().status()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn dismissed_findings_stay_marked_and_open_no_alert(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let ada = user();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
        )
        .bind(ada.id)
        .execute(&db)
        .await
        .unwrap();
        let id = server(&db).await;
        let nginx = VulnLocation::Image {
            image: "nginx:1.25".into(),
        };
        let scan = VulnerabilityScan {
            scanned_at: at("2026-12-14T03:00:00Z"),
            scanner_version: None,
            images_error: None,
            locations: vec![
                located(
                    VulnLocation::Host,
                    vec![
                        finding("CVE-2023-0001", VulnSeverity::Critical, Some("1.1")),
                        finding("CVE-2023-0002", VulnSeverity::Critical, Some("1.1")),
                    ],
                ),
                located(
                    nginx.clone(),
                    vec![finding(
                        "CVE-2023-0001",
                        VulnSeverity::Critical,
                        Some("1.1"),
                    )],
                ),
            ],
        };
        assert!(store(&db, id, scan.clone()).await.unwrap());
        let critical_ids = |critical: &[Condition]| -> Vec<String> {
            critical
                .iter()
                .map(|c| c.details["vulnerabilities"].clone())
                .collect()
        };

        // A false positive on the system only.
        let dismissal = serde_json::json!({
            "vulnerability": "CVE-2023-0001",
            "package": "pkg",
            "place": {"server_id": id, "location": {"kind": "host"}},
            "reason": "false_positive",
            "note": "  backported by Debian  ",
        });
        let post = |body| {
            send(
                &state,
                &ada,
                "POST",
                "/vulnerabilities/dismissals",
                Some(body),
            )
        };
        assert_eq!(post(dismissal.clone()).await, StatusCode::NO_CONTENT);
        let (_, critical) = alerts(&db).await.unwrap();
        assert_eq!(critical_ids(&critical), ["CVE-2023-0002", "CVE-2023-0001"]);
        let today = time::macros::date!(2026 - 12 - 14);
        let overview = read_overview(&state, today).await.unwrap();
        let host = &overview.servers[0].locations[0];
        // Dismissed ones last.
        assert_eq!(host.vulnerabilities[0].id, "CVE-2023-0002");
        assert_eq!(host.vulnerabilities[0].dismissal, None);
        let mark = host.vulnerabilities[1].dismissal.clone().unwrap();
        assert_eq!(mark.reason, DismissalReason::FalsePositive);
        assert_eq!(mark.note.as_deref(), Some("backported by Debian"));
        assert_eq!(mark.by.as_deref(), Some("ada"));
        assert!(!mark.everywhere);
        assert_eq!(
            overview.servers[0].locations[1].vulnerabilities[0].dismissal,
            None
        );

        // Marked again: replaced, not added.
        let mut again = dismissal.clone();
        again["reason"] = "accepted_risk".into();
        again["note"] = serde_json::Value::Null;
        assert_eq!(post(again).await, StatusCode::NO_CONTENT);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_dismissals")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, 1);

        // Everywhere: the image's opens no alert either, and the mark
        // outlives the next scan.
        let everywhere = serde_json::json!({
            "vulnerability": "CVE-2023-0001",
            "package": "pkg",
            "place": null,
            "reason": "not_affected",
        });
        assert_eq!(post(everywhere).await, StatusCode::NO_CONTENT);
        let mut next = scan;
        next.scanned_at = at("2026-12-15T03:00:00Z");
        assert!(store(&db, id, next).await.unwrap());
        let (_, critical) = alerts(&db).await.unwrap();
        assert_eq!(critical_ids(&critical), ["CVE-2023-0002"]);
        let overview = read_overview(&state, today).await.unwrap();
        let locations = &overview.servers[0].locations;
        // The location's own mark comes before the one of every location.
        let host_mark = locations[0].vulnerabilities[1].dismissal.clone().unwrap();
        assert_eq!(host_mark.reason, DismissalReason::AcceptedRisk);
        let image_mark = locations[1].vulnerabilities[0].dismissal.clone().unwrap();
        assert!(image_mark.everywhere);

        // Reopened: the image alerts again, and the journal tells both.
        let uri = format!("/vulnerabilities/dismissals/{}", image_mark.id);
        assert_eq!(
            send(&state, &ada, "DELETE", &uri, None).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&state, &ada, "DELETE", &uri, None).await,
            StatusCode::NOT_FOUND
        );
        let (_, critical) = alerts(&db).await.unwrap();
        assert_eq!(critical_ids(&critical), ["CVE-2023-0002", "CVE-2023-0001"]);
        let journal: Vec<(String, Option<Uuid>, serde_json::Value)> =
            sqlx::query_as("SELECT kind, server_id, details FROM activity ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap();
        let kinds: Vec<&str> = journal.iter().map(|j| j.0.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "vulnerability_dismissed",
                "vulnerability_dismissed",
                "vulnerability_dismissed",
                "vulnerability_reopened"
            ]
        );
        assert_eq!(journal[0].1, Some(id));
        assert_eq!(journal[0].2["location"], "host");
        assert_eq!(journal[0].2["note"], "backported by Debian");
        assert_eq!(journal[3].1, None);
        assert_eq!(journal[3].2["everywhere"], "true");

        // Refused: no package, a server that is not there.
        let mut invalid = dismissal.clone();
        invalid["package"] = " ".into();
        assert_eq!(post(invalid).await, StatusCode::BAD_REQUEST);
        let mut elsewhere = dismissal;
        elsewhere["place"]["server_id"] = Uuid::new_v4().to_string().into();
        assert_eq!(post(elsewhere).await, StatusCode::NOT_FOUND);

        // Removing the server forgets its marks.
        sqlx::query("DELETE FROM servers WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_dismissals")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }
}
