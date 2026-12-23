//! The context of an incident: what the hub keeps around an alert when it
//! opens, and around a failed deployment when it is analyzed, so a later
//! redeploy, a recreated container or rotated logs do not erase it. Useful
//! without AI: the alert's page shows it.
//!
//! Each kind looks where its cause may be (`AlertKind::investigated`):
//! - a failed deployment: its output, the commits since the last success,
//!   the project's containers and their logs;
//! - a domain down or answering server errors: its traffic and checks, the
//!   project's containers and the logs of the domain's one first;
//! - an out-of-memory kill: the kills, the server's containers and the logs
//!   of those killed;
//! - a disk full or filling up: the server's metrics, over days for a trend;
//! - a server offline: its metrics and journal until it went.
//!
//! Every kind gets the server's metrics, its out-of-memory kills and the
//! journal of the server and project. Everything is bounded, and redacted
//! before it is kept. Capturing never delays the alert: it runs on the side.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use hinoko_protocol::{
    ActivityEntry, AgentReply, AgentRequest, Alert, AlertKind, CommitInfo, ContainerHealth,
    ContainerInfo, ContainerState, ContextCheck, ContextContainer, ContextDeployment, ContextGap,
    ContextLog, ContextMetric, ContextOomKill, ContextTraffic, DeploymentStatus, IncidentContext,
    LogLine, Timestamp,
};
use sqlx::{FromRow, PgPool};
use tokio::time::Instant;
use uuid::Uuid;

use super::redact::redact;
use crate::{
    activity,
    agents::link::{AgentLink, LogFeed},
    projects::deployments::{TRUNCATED, parse},
    state::AppState,
};

/// Lines kept of each container's log, and containers whose log is kept.
pub const LOG_LINES: u32 = 80;
const LOGS: usize = 3;
/// Longest line kept, in characters.
pub const LINE_CHARS: usize = 500;
/// Lines kept of a deployment's output.
pub const DEPLOYMENT_LINES: usize = 150;
/// Commits read to find the last successful deployment's, and kept when it
/// is not among them.
const COMMITS_READ: u32 = 30;
const LATEST_COMMITS: usize = 10;
/// Containers kept, the project's first.
const CONTAINERS: usize = 30;
/// Entries of the journal kept, and how far back.
pub const EVENTS: usize = 20;
const EVENTS_SPAN: time::Duration = time::Duration::hours(24);
/// The metrics kept: slots over the hour before, or over a week for a disk
/// filling up.
const METRICS_SPAN: time::Duration = time::Duration::hours(1);
const METRICS_SLOTS: i32 = 12;
const TREND_SPAN: time::Duration = time::Duration::days(7);
const TREND_SLOTS: i32 = 28;
/// The domain's traffic over the minutes before, and its last checks.
const TRAFFIC_SPAN: time::Duration = time::Duration::minutes(30);
const CHECKS: i64 = 10;
/// Out-of-memory kills over the hour before.
const OOM_SPAN: time::Duration = time::Duration::hours(1);
const OOM_KILLS: i64 = 10;
/// What happened just after the alert opened still counts.
const AFTER: time::Duration = time::Duration::minutes(5);
/// Contexts kept per alert kind and subject, the newest alerts'.
const KEPT_PER_SUBJECT: i64 = 10;
/// Longest wait for an answer of the agent.
const AGENT_TIMEOUT: Duration = Duration::from_secs(10);
/// A log is read until no line came for this long, or at most `LOG_WAIT`.
const LOG_QUIET: Duration = Duration::from_millis(800);
const LOG_WAIT: Duration = Duration::from_secs(5);

/// What a context is captured for.
#[derive(Debug, Clone)]
pub struct Scope {
    /// None: a failed deployment analyzed on its own.
    pub kind: Option<AlertKind>,
    /// When the alert opened, or the deployment ended.
    pub at: Timestamp,
    pub server_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub domain_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub details: BTreeMap<String, String>,
}

impl Scope {
    pub fn of_alert(alert: &Alert) -> Self {
        Self {
            kind: Some(alert.kind),
            at: alert.opened_at,
            server_id: alert.server_id,
            project_id: alert.project_id,
            domain_id: alert.domain_id,
            deployment_id: alert
                .details
                .get("deployment_id")
                .and_then(|id| id.parse().ok()),
            details: alert.details.clone(),
        }
    }

    fn deploying(&self) -> bool {
        matches!(self.kind, None | Some(AlertKind::DeploymentFailed))
    }

    fn of_domain(&self) -> bool {
        matches!(
            self.kind,
            Some(AlertKind::DomainDown | AlertKind::DomainErrors)
        )
    }
}

/// Keeps the context of an alert that just opened, on the side, then
/// analyzes it when the settings ask for it (`super::auto`).
pub fn keep(state: &AppState, alert: &Alert) {
    if !alert.kind.investigated() {
        return;
    }
    let (state, alert) = (state.clone(), alert.clone());
    tokio::spawn(async move {
        let context = capture(&state, &Scope::of_alert(&alert)).await;
        if let Err(err) = store(&state.db, alert.id, &context).await {
            tracing::warn!(%err, "cannot keep the context of an alert");
            return;
        }
        super::auto::analyze(&state, &alert, &context).await;
    });
}

/// Stores the context of an alert, unless one is kept already, and forgets
/// those of the older alerts of its kind and subject past `KEPT_PER_SUBJECT`:
/// a flapping alert would keep one per opening.
pub async fn store(db: &PgPool, alert_id: Uuid, context: &IncidentContext) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO alert_contexts (alert_id, context) \
         SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM alerts WHERE id = $1) \
         ON CONFLICT (alert_id) DO NOTHING",
    )
    .bind(alert_id)
    .bind(sqlx::types::Json(context))
    .execute(db)
    .await?;
    sqlx::query(
        r"
        DELETE FROM alert_contexts WHERE alert_id IN (
            SELECT c.alert_id FROM alert_contexts c
            JOIN alerts o ON o.id = c.alert_id
            JOIN alerts a ON a.id = $1 AND o.kind = a.kind AND o.subject_id = a.subject_id
            ORDER BY o.opened_at DESC OFFSET $2)",
    )
    .bind(alert_id)
    .bind(KEPT_PER_SUBJECT)
    .execute(db)
    .await?;
    Ok(())
}

/// The context kept for an alert, if any.
pub async fn of_alert(db: &PgPool, alert_id: Uuid) -> sqlx::Result<Option<IncidentContext>> {
    let row: Option<sqlx::types::Json<IncidentContext>> =
        sqlx::query_scalar("SELECT context FROM alert_contexts WHERE alert_id = $1")
            .bind(alert_id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|json| json.0))
}

/// What the hub and the server's agent can tell now about `scope`. What
/// cannot be read is left out, and named in `gaps` when it matters.
pub async fn capture(state: &AppState, scope: &Scope) -> IncidentContext {
    let mut context = IncidentContext {
        captured_at: Timestamp::now(),
        ..IncidentContext::default()
    };
    let db = &state.db;
    let until = scope.at + AFTER;
    // What the server's agent dates is read on its clock.
    let told_until = scope
        .server_id
        .map_or(until, |id| state.server_date(id, until));
    if let Some(server_id) = scope.server_id {
        context.metrics = logged(metrics(state, server_id, scope).await, "metrics");
        context.oom_kills = logged(oom_kills(db, server_id, told_until).await, "kills");
    }
    context.events = logged(
        activity::around(
            db,
            scope.server_id,
            scope.project_id,
            scope.at - EVENTS_SPAN,
            until,
            EVENTS,
        )
        .await,
        "journal",
    )
    .into_iter()
    .map(redacted_entry)
    .collect();
    if let Some(domain_id) = scope.domain_id.filter(|_| scope.of_domain()) {
        context.traffic = logged(traffic(db, domain_id, told_until).await, "traffic");
        context.checks = logged(checks(db, domain_id, until).await, "checks");
    }
    if let Some(id) = scope.deployment_id.filter(|_| scope.deploying()) {
        context.deployment = logged(deployment(db, id).await, "deployment");
    }
    if scope.kind != Some(AlertKind::ServerOffline)
        && let Some(server_id) = scope.server_id
    {
        from_agent(state, server_id, scope, &mut context).await;
    }
    context
}

/// What the server's agent tells: containers, logs and commits.
async fn from_agent(
    state: &AppState,
    server_id: Uuid,
    scope: &Scope,
    context: &mut IncidentContext,
) {
    let Some(link) = state.agent(server_id) else {
        context.gaps.push(ContextGap::ServerOffline);
        return;
    };
    let deploying = scope.deploying() && scope.project_id.is_some();
    if deploying && let Some(project_id) = scope.project_id {
        let last = context
            .deployment
            .as_ref()
            .and_then(|d| d.last_success_commit.clone());
        match commits(&state.db, &link, project_id, last.as_deref()).await {
            Some((commits, since)) => {
                context.commits = commits;
                context.commits_since_success = since;
            }
            None => context.gaps.push(ContextGap::Commits),
        }
    }
    let containers = match link.request(AgentRequest::Containers, AGENT_TIMEOUT).await {
        Ok(AgentReply::Containers { containers, .. }) => containers,
        _ => {
            context.gaps.push(ContextGap::Containers);
            return;
        }
    };
    let mut found = Vec::with_capacity(containers.len());
    for container in containers {
        let project = crate::containers::project_of(state, server_id, &container).await;
        found.push((container, project));
    }
    let own = |project: Option<Uuid>| project.is_some() && project == scope.project_id;
    if deploying || scope.of_domain() {
        found.retain(|(_, project)| own(*project));
    }
    // The project's first, then those in trouble, then by name.
    found.sort_by(|(a, pa), (b, pb)| {
        own(*pb)
            .cmp(&own(*pa))
            .then(trouble(b).cmp(&trouble(a)))
            .then(a.name.cmp(&b.name))
    });
    found.truncate(CONTAINERS);
    let service: Option<String> = match scope.domain_id.filter(|_| scope.of_domain()) {
        Some(id) => sqlx::query_scalar("SELECT container_service FROM domains WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .flatten(),
        None => None,
    };
    let logged = which_logs(scope.kind, service.as_deref(), context, &found);
    context.containers = found
        .iter()
        .map(|(c, project)| context_container(c, *project))
        .collect();
    for (name, project_id) in logged {
        match read_log(&link, &name).await {
            Some(lines) => context.logs.push(ContextLog {
                container: name,
                project_id,
                lines,
            }),
            None => {
                if !context.gaps.contains(&ContextGap::Logs) {
                    context.gaps.push(ContextGap::Logs);
                }
            }
        }
    }
}

/// How badly a container is doing: stopped with an error, restarting,
/// unhealthy.
fn trouble(container: &ContainerInfo) -> u8 {
    let failed = matches!(
        container.state,
        ContainerState::Exited | ContainerState::Dead
    ) && container.exit_code.is_some_and(|code| code != 0);
    u8::from(failed)
        + u8::from(container.state == ContainerState::Restarting)
        + u8::from(container.health == Some(ContainerHealth::Unhealthy))
}

/// The containers whose log to keep: the domain's own service first, those
/// killed for lack of memory, those of a failed deployment's project. A
/// full disk or an offline server keep none.
fn which_logs(
    kind: Option<AlertKind>,
    service: Option<&str>,
    context: &IncidentContext,
    found: &[(ContainerInfo, Option<Uuid>)],
) -> Vec<(String, Option<Uuid>)> {
    let mut names: Vec<(String, Option<Uuid>)> = Vec::new();
    let mut add = |c: &ContainerInfo, project: Option<Uuid>| {
        if names.len() < LOGS && !names.iter().any(|(n, _)| *n == c.name) {
            names.push((c.name.clone(), project));
        }
    };
    match kind {
        Some(AlertKind::DomainDown | AlertKind::DomainErrors) => {
            for (c, project) in found {
                if service.is_some() && c.compose_service.as_deref() == service {
                    add(c, *project);
                }
            }
            for (c, project) in found {
                add(c, *project);
            }
        }
        Some(AlertKind::OomKill) => {
            for kill in context.oom_kills.iter().rev() {
                if let Some((c, project)) = found
                    .iter()
                    .find(|(c, _)| kill.container.as_ref() == Some(&c.name))
                {
                    add(c, *project);
                }
            }
        }
        None | Some(AlertKind::DeploymentFailed) => {
            for (c, project) in found {
                add(c, *project);
            }
        }
        Some(_) => {}
    }
    names
}

fn context_container(c: &ContainerInfo, project_id: Option<Uuid>) -> ContextContainer {
    ContextContainer {
        name: c.name.clone(),
        image: c.image.clone(),
        state: c.state,
        health: c.health,
        exit_code: c.exit_code,
        restart_count: c.restart_count,
        started_at: c.started_at,
        finished_at: c.finished_at,
        project_id,
    }
}

/// Stops following a log once read, however it ends.
struct Stop(Arc<AgentLink>, u64);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.close_logs(self.1);
    }
}

/// The last lines of a container's log, redacted; none when it cannot be
/// read.
async fn read_log(link: &Arc<AgentLink>, container: &str) -> Option<Vec<LogLine>> {
    let (stream, mut feed) = link.open_logs()?;
    let _stop = Stop(link.clone(), stream);
    let request = AgentRequest::FollowLogs {
        stream,
        container: container.to_owned(),
        tail: LOG_LINES,
        since: None,
    };
    match link.request(request, AGENT_TIMEOUT).await {
        Ok(AgentReply::Following) => {}
        _ => return None,
    }
    let mut lines: Vec<LogLine> = Vec::new();
    let deadline = Instant::now() + LOG_WAIT;
    loop {
        let wait = (Instant::now() + LOG_QUIET).min(deadline);
        match tokio::time::timeout_at(wait, feed.recv()).await {
            Ok(Some(LogFeed::Lines { lines: more, .. })) => {
                lines.extend(more);
                if lines.len() >= LOG_LINES as usize {
                    break;
                }
            }
            Ok(Some(LogFeed::Ended(_)) | None) | Err(_) => break,
        }
    }
    let skip = lines.len().saturating_sub(LOG_LINES as usize);
    Some(
        lines
            .into_iter()
            .skip(skip)
            .map(|line| LogLine {
                text: scrub(&line.text),
                ..line
            })
            .collect(),
    )
}

/// The project's commits since `last_success` (exclusive), newest first,
/// and whether it was found; else the latest few.
async fn commits(
    db: &PgPool,
    link: &AgentLink,
    project_id: Uuid,
    last_success: Option<&str>,
) -> Option<(Vec<CommitInfo>, bool)> {
    let path: String = sqlx::query_scalar("SELECT path FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
        .ok()??;
    let request = AgentRequest::Log {
        path,
        limit: COMMITS_READ,
    };
    let Ok(AgentReply::Log { commits }) = link.request(request, AGENT_TIMEOUT).await else {
        return None;
    };
    let (mut commits, since) = since_success(commits, last_success);
    for commit in &mut commits {
        commit.summary = scrub(&commit.summary);
        commit.author = scrub(&commit.author);
    }
    Some((commits, since))
}

/// The commits newer than `last_success`, when it is among them; else the
/// latest `LATEST_COMMITS`.
fn since_success(commits: Vec<CommitInfo>, last_success: Option<&str>) -> (Vec<CommitInfo>, bool) {
    let found = last_success.and_then(|sha| commits.iter().position(|c| c.sha == sha));
    match found {
        Some(end) => (commits.into_iter().take(end).collect(), true),
        None => (commits.into_iter().take(LATEST_COMMITS).collect(), false),
    }
}

/// `text` with its secrets masked, then within `LINE_CHARS` characters.
/// Masked whole: a secret cut by the clipping would no longer match its
/// rule, and part of it would go out.
fn scrub(text: &str) -> String {
    clip(&redact(text))
}

fn address_char(c: char) -> bool {
    c.is_ascii_hexdigit() || matches!(c, '.' | ':')
}

/// `text` within `LINE_CHARS` characters. An address is pseudonymized when
/// the prompt is written, long after this: one the cut falls inside is left
/// out whole, or its first parts would go out unchanged. So is the run of
/// address characters it ends, however long: an address may follow other
/// hex digits (`<trace id>:<address>`), and still be recognized whole.
pub fn clip(text: &str) -> String {
    let Some((end, _)) = text.char_indices().nth(LINE_CHARS) else {
        return text.to_owned();
    };
    let (kept, rest) = text.split_at(end);
    let kept = if rest.chars().next().is_some_and(address_char) {
        kept.trim_end_matches(address_char)
    } else {
        kept
    };
    format!("{kept}…")
}

/// The lines of a deployment's log. A log cut at its cap ends with a line
/// cut short, which a secret may straddle: it is left out, the notice that
/// follows it kept.
fn whole_lines(log: &str) -> Vec<&str> {
    let Some(output) = log.strip_suffix(TRUNCATED) else {
        return log.lines().collect();
    };
    let whole = output.rfind('\n').map_or("", |at| &output[..at]);
    let mut lines: Vec<&str> = whole.lines().collect();
    lines.push(TRUNCATED.trim());
    lines
}

fn redacted_entry(mut entry: ActivityEntry) -> ActivityEntry {
    for value in entry.details.values_mut() {
        *value = scrub(value);
    }
    entry
}

/// A part that could not be read is left out.
fn logged<T: Default>(result: sqlx::Result<T>, what: &str) -> T {
    result
        .inspect_err(|err| tracing::warn!(%err, "incident context: cannot read the {what}"))
        .unwrap_or_default()
}

// ---------------------------------------------------------------- database

/// The failed deployment, its last lines and its project's last success
/// before it.
pub async fn deployment(db: &PgPool, id: Uuid) -> sqlx::Result<Option<ContextDeployment>> {
    #[derive(FromRow)]
    struct Row {
        status: String,
        target: Option<String>,
        started_at: Timestamp,
        finished_at: Option<Timestamp>,
        error: Option<String>,
        exit_code: Option<i32>,
        commit_sha: Option<String>,
        log: String,
        command: Option<String>,
        last_success_at: Option<Timestamp>,
        last_success_commit: Option<String>,
    }
    let row: Option<Row> = sqlx::query_as(
        r"
        SELECT d.status, d.target, d.started_at, d.finished_at, d.error, d.exit_code,
               d.commit_sha, d.log,
               p.deploy_commands[d.failed_command + 1] AS command,
               s.finished_at AS last_success_at, s.commit_sha AS last_success_commit
        FROM deployments d
        JOIN projects p ON p.id = d.project_id
        LEFT JOIN LATERAL (
            SELECT finished_at, commit_sha FROM deployments
            WHERE project_id = d.project_id AND status = 'succeeded' AND started_at < d.started_at
            ORDER BY started_at DESC LIMIT 1
        ) s ON true
        WHERE d.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| {
        let lines = whole_lines(&r.log);
        let skip = lines.len().saturating_sub(DEPLOYMENT_LINES);
        ContextDeployment {
            id,
            status: parse(&r.status).unwrap_or(DeploymentStatus::Failed),
            target: r.target,
            started_at: r.started_at,
            finished_at: r.finished_at,
            error: r.error.as_deref().and_then(parse),
            command: r.command.map(|c| scrub(&c)),
            exit_code: r.exit_code,
            commit: r.commit_sha,
            log: lines[skip..].iter().map(|l| scrub(l)).collect(),
            log_from: u32::try_from(skip + 1).unwrap_or(u32::MAX),
            last_success_at: r.last_success_at,
            last_success_commit: r.last_success_commit,
        }
    }))
}

/// The server's metrics in slots, oldest first: until it went offline for
/// that alert, over a week for a disk filling up.
async fn metrics(
    state: &AppState,
    server_id: Uuid,
    scope: &Scope,
) -> sqlx::Result<Vec<ContextMetric>> {
    let until = match scope.kind {
        Some(AlertKind::ServerOffline) => scope
            .details
            .get("last_seen")
            .and_then(|at| at.parse().ok())
            .unwrap_or(scope.at),
        _ => scope.at,
    } + AFTER;
    let until = state.sample_date(server_id, until);
    let (span, slots) = match scope.kind {
        Some(AlertKind::DiskFilling) => (TREND_SPAN, TREND_SLOTS),
        _ => (METRICS_SPAN, METRICS_SLOTS),
    };
    let slot = (span / slots).as_seconds_f64();
    #[derive(FromRow)]
    struct Row {
        at: Timestamp,
        cpu: f32,
        memory: f32,
        disk: f32,
        swap: Option<f32>,
        load1: Option<f32>,
        iowait: Option<f32>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r"
        SELECT to_timestamp(floor(extract(epoch FROM m.ts) / $4) * $4) AS at,
               avg(m.cpu)::real AS cpu,
               (max(m.mem_used) * 100.0 / GREATEST(s.memory_total, 1))::real AS memory,
               (max(m.disk_used) * 100.0 / GREATEST(s.disk_total, 1))::real AS disk,
               (max(m.swap_used) * 100.0 / NULLIF(max(m.swap_total), 0))::real AS swap,
               avg(m.load1)::real AS load1,
               avg(m.iowait)::real AS iowait
        FROM metrics m JOIN servers s ON s.id = m.server_id
        WHERE m.server_id = $1 AND m.ts >= $2 AND m.ts < $3
        GROUP BY 1, s.memory_total, s.disk_total
        ORDER BY 1",
    )
    .bind(server_id)
    .bind(until - span)
    .bind(until)
    .bind(slot)
    .fetch_all(&state.db)
    .await?;
    let tenth = |v: f32| (v * 10.0).round() / 10.0;
    Ok(rows
        .into_iter()
        .map(|r| ContextMetric {
            at: r.at,
            cpu: tenth(r.cpu),
            memory: tenth(r.memory),
            disk: tenth(r.disk),
            swap: r.swap.map(tenth),
            load1: r.load1.map(|l| (l * 100.0).round() / 100.0),
            iowait: r.iowait.map(tenth),
        })
        .collect())
}

async fn oom_kills(
    db: &PgPool,
    server_id: Uuid,
    until: Timestamp,
) -> sqlx::Result<Vec<ContextOomKill>> {
    let mut kills: Vec<(Timestamp, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT at, process, container FROM oom_kills \
         WHERE server_id = $1 AND at >= $2 AND at < $3 ORDER BY at DESC, id DESC LIMIT $4",
    )
    .bind(server_id)
    .bind(until - AFTER - OOM_SPAN)
    .bind(until)
    .bind(OOM_KILLS)
    .fetch_all(db)
    .await?;
    kills.reverse();
    Ok(kills
        .into_iter()
        .map(|(at, process, container)| ContextOomKill {
            at,
            process,
            container,
        })
        .collect())
}

async fn traffic(
    db: &PgPool,
    domain_id: Uuid,
    until: Timestamp,
) -> sqlx::Result<Vec<ContextTraffic>> {
    let rows: Vec<(Timestamp, i64, i64, i64, Option<f64>)> = sqlx::query_as(
        "SELECT minute, requests, status_4xx, status_5xx, latency_p95_ms FROM domain_traffic \
         WHERE domain_id = $1 AND minute >= $2 AND minute < $3 ORDER BY minute",
    )
    .bind(domain_id)
    .bind(until - AFTER - TRAFFIC_SPAN)
    .bind(until)
    .fetch_all(db)
    .await?;
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    Ok(rows
        .into_iter()
        .map(|(minute, requests, s4, s5, p95)| ContextTraffic {
            minute,
            requests: count(requests),
            status_4xx: count(s4),
            status_5xx: count(s5),
            latency_p95_ms: p95.map(f64::round),
        })
        .collect())
}

async fn checks(db: &PgPool, domain_id: Uuid, until: Timestamp) -> sqlx::Result<Vec<ContextCheck>> {
    let mut rows: Vec<(Timestamp, String, Option<i32>)> = sqlx::query_as(
        "SELECT checked_at, status, latency_ms FROM domain_checks \
         WHERE domain_id = $1 AND checked_at < $2 ORDER BY checked_at DESC LIMIT $3",
    )
    .bind(domain_id)
    .bind(until)
    .bind(CHECKS)
    .fetch_all(db)
    .await?;
    rows.reverse();
    Ok(rows
        .into_iter()
        .filter_map(|(at, status, latency)| {
            Some(ContextCheck {
                at,
                status: parse(&status)?,
                latency_ms: latency.and_then(|l| u32::try_from(l).ok()),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commit(sha: &str) -> CommitInfo {
        CommitInfo {
            sha: sha.into(),
            summary: format!("commit {sha}"),
            author: "Ada".into(),
            at: Timestamp::UNIX_EPOCH,
        }
    }

    #[test]
    fn keeps_the_commits_since_the_last_success() {
        let all: Vec<_> = ["e", "d", "c", "b", "a"].into_iter().map(commit).collect();
        let (since, found) = since_success(all.clone(), Some("c"));
        assert!(found);
        assert_eq!(
            since.iter().map(|c| c.sha.as_str()).collect::<Vec<_>>(),
            ["e", "d"]
        );
        // Not among them, or no success: the latest ones.
        let (latest, found) = since_success(all.clone(), Some("z"));
        assert!(!found);
        assert_eq!(latest.len(), 5);
        let many: Vec<_> = (0..30).map(|i| commit(&i.to_string())).collect();
        assert_eq!(since_success(many, None).0.len(), LATEST_COMMITS);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_contexts_of_the_newest_alerts_of_a_subject(db: PgPool) {
        let (subject, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mut ids = Vec::new();
        // A flapping alert, opened again every minute, and another subject's.
        for (i, about) in (0..13).map(|i| (i, subject)).chain([(0, other)]) {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO alerts (id, kind, severity, subject_id, opened_at, resolved_at) \
                 VALUES ($1, 'domain_down', 'critical', $2, now() - make_interval(mins => $3), \
                         now() - make_interval(mins => $3) + interval '30 seconds')",
            )
            .bind(id)
            .bind(about)
            .bind(20 - i)
            .execute(&db)
            .await
            .unwrap();
            store(&db, id, &IncidentContext::default()).await.unwrap();
            if about == subject {
                ids.push(id);
            }
        }
        let kept: Vec<Uuid> = sqlx::query_scalar(
            "SELECT c.alert_id FROM alert_contexts c JOIN alerts a ON a.id = c.alert_id \
             WHERE a.subject_id = $1 ORDER BY a.opened_at",
        )
        .bind(subject)
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(kept, ids[3..]);
        assert!(of_alert(&db, ids[0]).await.unwrap().is_none());
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM alert_contexts c JOIN alerts a ON a.id = c.alert_id \
             WHERE a.subject_id = $1",
        )
        .bind(other)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(others, 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn holds_what_came_before_the_alert_whatever_the_clock(db: PgPool) {
        use crate::domains::history::{
            store_traffic,
            tests::{domain, served},
        };
        let state = AppState::new(db.clone(), false);
        let (domain_id, server_id) = domain(&db, "shop.example.com").await;
        let minutes = time::Duration::minutes;
        let mut seen = Vec::new();
        // On time, behind the hub's clock, then ahead.
        for behind in [0, 90, -90] {
            let now = Timestamp::now();
            let clock = now - minutes(behind);
            state.set_clock(server_id, clock, now);
            // The hub chooses the date it keeps the samples of a server ahead with.
            let sampled = match behind {
                ..0 => state.sample_date(server_id, now),
                _ => clock,
            };
            // In the hour before the alert, then hours before it.
            for ago in [3, 200] {
                let sample = hinoko_protocol::MetricSample {
                    ts: sampled - minutes(ago),
                    ..Default::default()
                };
                crate::servers::db::insert_sample(&db, server_id, &sample)
                    .await
                    .unwrap();
                let kill = hinoko_protocol::OomKill {
                    at: clock - minutes(ago),
                    process: None,
                    pid: None,
                    container: None,
                };
                crate::servers::resources::oom_killed(&db, server_id, &[kill])
                    .await
                    .unwrap();
                let routes = [served("shop.example.com", 1, 0, 1.0)];
                store_traffic(&db, server_id, clock - minutes(ago), &routes)
                    .await
                    .unwrap();
            }
            let mut scope = Scope {
                kind: Some(AlertKind::DomainErrors),
                at: now,
                server_id: Some(server_id),
                project_id: None,
                domain_id: Some(domain_id),
                deployment_id: None,
                details: BTreeMap::new(),
            };
            let context = capture(&state, &scope).await;
            let counts = [
                context.metrics.len(),
                context.oom_kills.len(),
                context.traffic.len(),
            ];
            // A server gone since is told by the hub's date.
            scope.kind = Some(AlertKind::ServerOffline);
            scope.at = now + minutes(120);
            let gone = crate::alerts::timestamp(now);
            scope.details.insert("last_seen".to_owned(), gone);
            let before = capture(&state, &scope).await.metrics.len();
            seen.push((behind, counts, before));
            for table in [
                "DELETE FROM metrics",
                "DELETE FROM oom_kills",
                "DELETE FROM domain_traffic",
            ] {
                sqlx::query(table).execute(&db).await.unwrap();
            }
        }
        assert_eq!(
            seen,
            [0, 90, -90].map(|behind| (behind, [1, 1, 1], 1)),
            "(minutes behind, metrics, kills and traffic, metrics before it went)"
        );
    }

    /// A made-up GitHub token, put together here and never written whole.
    fn token() -> String {
        ["gh", "p_", &"A1b2".repeat(9)].concat()
    }

    #[test]
    fn clips_long_lines() {
        let long = "x ".repeat(LINE_CHARS);
        assert_eq!(clip(&long).chars().count(), LINE_CHARS + 1);
        assert_eq!(clip("short"), "short");
    }

    #[test]
    fn masks_a_secret_at_the_clip_before_clipping() {
        // The token starts at character 481: 15 of its characters would
        // remain after the cut, too few for any rule.
        let line = format!("{} {}", "x".repeat(480), token());
        let out = scrub(&line);
        assert!(!out.contains(&token()[..8]), "{out}");
        assert!(out.chars().count() <= LINE_CHARS + 1);
    }

    #[test]
    fn leaves_out_an_address_cut_by_the_clip() {
        // The cut falls inside 203.0.113.77: the first octets, which the
        // pseudonyms could no longer recognize, are left out.
        let line = format!("{} 203.0.113.77 done", "x".repeat(LINE_CHARS - 8));
        let out = scrub(&line);
        assert!(!out.contains("203"), "{out}");
        assert!(out.ends_with('…'));
        // So is an IPv6 address.
        let line = format!(
            "{} 2001:db8:85a3::8a2e:370:7334",
            "x".repeat(LINE_CHARS - 10)
        );
        let out = scrub(&line);
        assert!(!out.contains("2001"), "{out}");
        // Followed by its port, it is left out with it.
        let line = format!("{} 203.0.113.77:443", "x".repeat(LINE_CHARS - 15));
        assert!(!scrub(&line).contains("203"));
        // Whole, ending right at the cut, it stays for the pseudonyms.
        let line = format!("{} 203.0.113.77 done", "x".repeat(LINE_CHARS - 13));
        assert!(scrub(&line).ends_with("203.0.113.77…"));
    }

    #[test]
    fn leaves_out_an_address_after_other_hex_digits() {
        // A trace and a span id, then the address: recognized whole, it
        // must not go out in part however long the run before it.
        let head = format!(
            "{} trace={}:{}:",
            "x".repeat(LINE_CHARS - 65),
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7"
        );
        let line = format!("{head}203.0.113.77 done");
        assert_eq!(
            crate::ai::redact::addresses(&line),
            ["203.0.113.77".parse::<std::net::IpAddr>().unwrap()]
        );
        let out = scrub(&line);
        assert!(!out.contains("203.0"), "{out}");
        assert!(out.ends_with("trace=…"), "{out}");
    }

    #[test]
    fn drops_the_line_a_deployment_log_was_cut_in() {
        let cut = format!("first\nsecond\n{}{TRUNCATED}", &token()[..20]);
        let lines = whole_lines(&cut);
        assert_eq!(lines, ["first", "second", "[output truncated]"]);
        assert_eq!(whole_lines("a\nb\n"), ["a", "b"]);
        assert_eq!(
            whole_lines(&format!("part{TRUNCATED}")),
            ["[output truncated]"]
        );
    }
}
