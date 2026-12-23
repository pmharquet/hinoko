//! Actions an analysis may propose, and their application by an
//! administrator: `POST /api/ai/analyses/{id}/actions/{index}`.
//!
//! The hub lists the actions it allows for the alert, each on the alert's
//! own subject: a container of its project or one killed, its project, its
//! server, an address seen in what was sent that attacked its server. The
//! model may only pick from that list by reference (`action-2`): anything
//! else is dropped. Restarting and redeploying are kept only when the
//! evidence shows a failure that may pass by itself, like the steps of the
//! analysis.
//!
//! hinoko never acts on its own. A proposal runs when an administrator
//! applies it, through the route the UI uses for that action and its checks,
//! and only while its alert is open: it expires when the alert resolves.
//! The hub checks again that the target is the alert's subject, runs it once,
//! and journals it. Whether the alert's condition then ended is what the
//! alert rules find (`AiActionOutcome`).

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    net::IpAddr,
    sync::LazyLock,
};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use hinoko_protocol::{
    ActivityKind, AiAction, AiActionOutcome, AiActionRun, AiFindings, AiProposal, Alert, AlertKind,
    CheckoutTarget, ContainerAction, ContainerState, IncidentContext, NewBan, ProjectState,
    ProjectTrack, ScanRequest, StartDeployment, Timestamp, is_container_name, refs,
};
use regex::Regex;
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::{
    analysis::{list, normalize, text},
    json,
    prompt::{Options, Prompt, clean, language_name},
    redact,
};
use crate::{
    accounts::auth::{ClientAddr, CurrentUser},
    activity::{self, Entry},
    alerts, backups, containers,
    http::error::ApiError,
    projects::{self, deployments},
    protection::{bans, vulnerabilities},
    servers::checklist,
    state::AppState,
};

/// Proposals kept per analysis, and containers offered.
const PROPOSALS: usize = 3;
const CONTAINERS: usize = 8;
/// Addresses offered to ban: those seen most in what was sent.
const ADDRESSES: usize = 3;
/// Longest reason kept, in characters.
const WHY_CHARS: usize = 400;
/// How long the hub waits for the alert to end after an action. An
/// out-of-memory kill counts for an hour.
const WATCHED: time::Duration = time::Duration::minutes(15);
const WATCHED_OOM: time::Duration = time::Duration::minutes(70);

pub fn router() -> Router<AppState> {
    Router::new().route("/ai/analyses/{id}/actions/{index}", post(apply))
}

/// An action the hub offers the model, on the alert's subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub action: AiAction,
    /// A container's name, the release to go back to, an address.
    pub target: Option<String>,
}

/// Whether an alert of `kind` may lead to `action`: what may explain it, or
/// end it.
fn allowed(kind: AlertKind, action: AiAction) -> bool {
    use AiAction as A;
    match kind {
        AlertKind::DeploymentFailed => matches!(
            action,
            A::StartContainer
                | A::RestartContainer
                | A::Redeploy
                | A::Rollback
                | A::PruneImages
                | A::Backup
        ),
        AlertKind::DomainDown | AlertKind::DomainErrors => matches!(
            action,
            A::StartContainer
                | A::RestartContainer
                | A::Redeploy
                | A::Rollback
                | A::Backup
                | A::VulnerabilityScan
                | A::SecurityCheck
                | A::BanAddress
        ),
        AlertKind::OomKill => matches!(
            action,
            A::StartContainer
                | A::RestartContainer
                | A::VulnerabilityScan
                | A::SecurityCheck
                | A::BanAddress
        ),
        AlertKind::DiskFull | AlertKind::DiskFilling => action == A::PruneImages,
        // The agent is offline: nothing can run there.
        _ => false,
    }
}

/// Whether the alert is about a project: its containers are the project's.
fn about_project(kind: AlertKind) -> bool {
    matches!(
        kind,
        AlertKind::DeploymentFailed | AlertKind::DomainDown | AlertKind::DomainErrors
    )
}

/// Actions that only repeat what anyone would try first.
fn obvious(action: AiAction) -> bool {
    matches!(action, AiAction::Redeploy | AiAction::RestartContainer)
}

// ---------------------------------------------------------------- offering

/// What the hub knows of the alert's project and server.
#[derive(Debug, Default)]
struct Facts {
    /// It can be deployed: ready, with commands.
    deployable: bool,
    /// It can be backed up: ready.
    ready: bool,
    /// The release it ran before the current one.
    previous: Option<String>,
    /// The addresses the server's agent counted as attacking it around the
    /// alert: the only ones that may be banned.
    attackers: HashSet<IpAddr>,
}

async fn facts(db: &PgPool, project_id: Uuid) -> sqlx::Result<Facts> {
    let Some(project) = projects::get_project(db, project_id).await? else {
        return Ok(Facts::default());
    };
    let ready = project.state == ProjectState::Ready && project.found;
    let current = project.repo.as_ref().and_then(|r| r.tag.clone());
    let previous = match (&project.track, current) {
        (ProjectTrack::Release { pattern, .. }, Some(current)) if ready => {
            previous_release(db, project_id, &current)
                .await?
                // A branch it was on before following releases is no release.
                .filter(|tag| refs::matches(pattern, tag))
        }
        _ => None,
    };
    Ok(Facts {
        deployable: ready && !project.commands.is_empty(),
        ready,
        previous,
        attackers: HashSet::new(),
    })
}

/// The release a project following releases ran before `current`: the
/// version of its last successful deployment before the one that switched
/// to `current`. None when no deployment switched to it.
async fn previous_release(
    db: &PgPool,
    project_id: Uuid,
    current: &str,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        r"
        SELECT target FROM deployments
        WHERE project_id = $1 AND status = 'succeeded' AND target IS NOT NULL AND target <> $2
          AND started_at < (SELECT max(started_at) FROM deployments
                            WHERE project_id = $1 AND target = $2)
        ORDER BY started_at DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(current)
    .fetch_optional(db)
    .await
}

/// The addresses the alert's server counted as attacking it, from an hour
/// before the alert opened. An address written in a log line may be anyone's,
/// the attacker's choice included: these are the ones the agent saw connect.
///
/// The hourly counts are read from the hub's time: no attempt is dated after
/// the hub was told, so they hold none told earlier. They miss those of a
/// server behind, found among the attempts as told (kept `attacks::RAW_KEPT`)
/// on its own clock. A clock set back moves that start over older attempts:
/// the hub was told them before the hour (`told_at`), or they are dated past
/// the server's present.
async fn attackers(state: &AppState, alert: &Alert) -> sqlx::Result<HashSet<IpAddr>> {
    let Some(server_id) = alert.server_id else {
        return Ok(HashSet::new());
    };
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT address FROM attack_hourly \
         WHERE server_id = $1 AND hour >= $2 - INTERVAL '2 hours' \
         UNION \
         SELECT address FROM attack_events \
         WHERE server_id = $1 AND at BETWEEN $3 - INTERVAL '1 hour' AND $4 \
           AND COALESCE(told_at, at) >= $2 - INTERVAL '1 hour'",
    )
    .bind(server_id)
    .bind(alert.opened_at)
    .bind(state.attempt_date(server_id, alert.opened_at))
    .bind(state.attempt_date(server_id, Timestamp::now()))
    .fetch_all(&state.db)
    .await?;
    Ok(found
        .iter()
        .filter_map(|a| a.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .collect())
}

/// Lists the actions the model may propose for `alert` at the end of the
/// prompt, and tells it how. Nothing when none is allowed.
pub async fn offer(
    state: &AppState,
    alert: &Alert,
    context: &IncidentContext,
    options: &Options,
    prompt: &mut Prompt,
) {
    let mut facts = match alert.project_id.filter(|_| about_project(alert.kind)) {
        Some(id) => facts(&state.db, id).await.unwrap_or_else(|err| {
            tracing::warn!(%err, "cannot read the project of an alert");
            Facts::default()
        }),
        None => Facts::default(),
    };
    if allowed(alert.kind, AiAction::BanAddress) {
        facts.attackers = attackers(state, alert).await.unwrap_or_else(|err| {
            tracing::warn!(%err, "cannot read the attacks on an alert's server");
            HashSet::new()
        });
    }
    let offers = offers(alert, context, options, prompt, &facts);
    write(prompt, offers, options);
}

/// The actions allowed for `alert`, each on its subject.
fn offers(
    alert: &Alert,
    context: &IncidentContext,
    options: &Options,
    prompt: &Prompt,
    facts: &Facts,
) -> Vec<Offer> {
    let kind = alert.kind;
    let mut offers = Vec::new();
    let mut add = |action: AiAction, target: Option<String>| {
        if allowed(kind, action) {
            offers.push(Offer { action, target });
        }
    };
    if alert.server_id.is_some() {
        let excluded = |p: Option<Uuid>| p.is_some_and(|p| options.excluded.contains(&p));
        let containers = context
            .containers
            .iter()
            .filter(|c| !excluded(c.project_id) && subject(alert, context, &c.name, c.project_id))
            .filter(|c| is_container_name(&c.name))
            .filter_map(|c| match c.state {
                ContainerState::Running | ContainerState::Restarting => {
                    Some((AiAction::RestartContainer, c))
                }
                ContainerState::Exited | ContainerState::Created => {
                    Some((AiAction::StartContainer, c))
                }
                _ => None,
            })
            .take(CONTAINERS);
        for (action, c) in containers {
            add(action, Some(c.name.clone()));
        }
    }
    if facts.deployable {
        add(AiAction::Redeploy, None);
    }
    if let Some(previous) = &facts.previous {
        add(AiAction::Rollback, Some(previous.clone()));
    }
    if alert.server_id.is_some() {
        add(AiAction::PruneImages, None);
    }
    if facts.ready {
        add(AiAction::Backup, None);
    }
    if alert.server_id.is_some() {
        add(AiAction::VulnerabilityScan, None);
        add(AiAction::SecurityCheck, None);
    }
    for address in seen(prompt, options.pseudonymize, &facts.attackers) {
        add(AiAction::BanAddress, Some(address.to_string()));
    }
    offers
}

/// Whether the container `name` of `project` is the alert's subject: one of
/// its project's for an alert about a project, one the kernel killed for an
/// out-of-memory kill.
fn subject(alert: &Alert, context: &IncidentContext, name: &str, project: Option<Uuid>) -> bool {
    match alert.kind {
        AlertKind::OomKill => context
            .oom_kills
            .iter()
            .any(|k| k.container.as_deref() == Some(name)),
        kind if about_project(kind) => project.is_some() && project == alert.project_id,
        _ => false,
    }
}

static PSEUDONYM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bip-(\d+)\b").expect("a valid pattern"));

/// The public addresses in what was sent that the server counted as
/// attacking it, the most seen first: those that may be banned.
fn seen(prompt: &Prompt, pseudonymized: bool, attackers: &HashSet<IpAddr>) -> Vec<IpAddr> {
    let mut counts: HashMap<IpAddr, (usize, usize)> = HashMap::new();
    let mut count = |ip: IpAddr, order: usize| {
        let entry = counts.entry(ip).or_insert((0, order));
        entry.0 += 1;
    };
    if pseudonymized {
        let names: HashMap<String, IpAddr> = prompt.names.given().map(|(ip, n)| (n, ip)).collect();
        for (order, found) in PSEUDONYM.find_iter(&prompt.user).enumerate() {
            if let Some(ip) = names.get(found.as_str()) {
                count(ip.to_canonical(), order);
            }
        }
    } else {
        for (order, ip) in redact::addresses(&prompt.user).into_iter().enumerate() {
            count(ip.to_canonical(), order);
        }
    }
    let mut found: Vec<(IpAddr, (usize, usize))> = counts
        .into_iter()
        .filter(|(ip, _)| !bans::is_reserved(*ip) && attackers.contains(ip))
        .collect();
    found.sort_by(|(_, (a, first_a)), (_, (b, first_b))| b.cmp(a).then(first_a.cmp(first_b)));
    found
        .into_iter()
        .take(ADDRESSES)
        .map(|(ip, _)| ip)
        .collect()
}

/// Lists `offers` at the end of the prompt, and tells the model how to
/// propose them.
fn write(prompt: &mut Prompt, offers: Vec<Offer>, options: &Options) {
    if offers.is_empty() {
        return;
    }
    let nonce = &options.nonce;
    let names: HashMap<IpAddr, String> = prompt.names.given().collect();
    let mut menu = String::from("\n## Actions the tool may run, by reference\n");
    for (i, offer) in offers.iter().enumerate() {
        let what = match offer.action {
            AiAction::StartContainer => "start the stopped container named below",
            AiAction::RestartContainer => "restart the container named below",
            AiAction::Redeploy => {
                "run the project's deployment commands again, on its current version"
            }
            AiAction::Rollback => {
                "switch the project back to the release named below, then deploy it"
            }
            AiAction::PruneImages => "delete the server's images that no container uses",
            AiAction::Backup => "back up the project now",
            AiAction::VulnerabilityScan => "scan the server for known vulnerabilities",
            AiAction::SecurityCheck => "run the server's security checklist",
            AiAction::BanAddress => "ban the address named below on every server",
        };
        let _ = writeln!(menu, "[action-{}] {what}", i + 1);
        if let Some(target) = &offer.target {
            // Names anyone may have chosen: data, cleaned like the rest.
            let shown = match offer.action {
                AiAction::BanAddress if options.pseudonymize => target
                    .parse::<IpAddr>()
                    .ok()
                    .and_then(|ip| names.get(&ip).cloned())
                    .unwrap_or_default(),
                _ => clean(target, options, &mut prompt.names),
            };
            let _ = writeln!(menu, "<data-{nonce}>\n{shown}\n</data-{nonce}>");
        }
    }
    prompt.user.push_str(&menu);
    let language = language_name(&options.language);
    let _ = write!(
        prompt.system,
        "

The tool lists at the end the actions it may run, each with a reference such as [action-1]. \
To propose some, add to the JSON object:
\"actions\": [{{\"ref\": string, \"why\": string}}]
- Only references from that list, at most {PROPOSALS}. An administrator decides whether to apply each.
- Propose an action only when the cited items show it addresses the cause. Restarting or \
redeploying is not worth proposing, unless the cited items show a transient failure.
- Write why in {language}, as plain text."
    );
    prompt.actions = offers;
}

// ---------------------------------------------------------------- the answer

/// The proposals of the model's answer, kept in `findings`: only from the
/// actions offered, at most `PROPOSALS`, none when the analysis brings
/// nothing. Restarting or redeploying is kept only when the evidence cited
/// shows a failure that may pass by itself.
pub fn chosen(mut findings: AiFindings, content: &str, prompt: &Prompt) -> AiFindings {
    findings.actions.clear();
    if !findings.relevant || prompt.actions.is_empty() {
        return findings;
    }
    let Some(object) = json::object(content) else {
        return findings;
    };
    let transient = list(object.get("evidence")).iter().any(|entry| {
        let reference = match entry {
            Value::String(reference) => Some(reference.as_str()),
            Value::Object(entry) => ["ref", "reference", "id"]
                .iter()
                .find_map(|k| entry.get(*k).and_then(Value::as_str)),
            _ => None,
        };
        reference
            .and_then(|r| prompt.items.get(&normalize(r)))
            .is_some_and(|item| item.transient)
    });
    let mut picked = HashSet::new();
    for entry in list(object.get("actions")) {
        let (reference, why) = match entry {
            Value::String(reference) => (Some(reference.as_str()), None),
            Value::Object(entry) => (
                ["ref", "reference", "id", "action"]
                    .iter()
                    .find_map(|k| entry.get(*k).and_then(Value::as_str)),
                ["why", "reason", "note", "description"]
                    .iter()
                    .find_map(|k| entry.get(*k).and_then(|w| text(w, WHY_CHARS))),
            ),
            _ => (None, None),
        };
        // A reference of the list, nothing else: no action or target of the
        // model's own.
        let Some(index) = reference
            .map(normalize)
            .and_then(|r| r.strip_prefix("action-")?.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1))
        else {
            continue;
        };
        let Some(offer) = prompt.actions.get(index) else {
            continue;
        };
        if (obvious(offer.action) && !transient) || !picked.insert(index) {
            continue;
        }
        findings.actions.push(AiProposal {
            action: offer.action,
            target: offer.target.clone(),
            why: why.unwrap_or_default(),
        });
        if findings.actions.len() == PROPOSALS {
            break;
        }
    }
    findings
}

// ---------------------------------------------------------------- applying

fn stale() -> ApiError {
    ApiError::code(StatusCode::CONFLICT, "ai_action_stale")
}

/// Applies a proposal: `409 ai_action_expired` once its alert resolved,
/// `ai_action_applied` when it was already, `ai_action_stale` when its target
/// is no longer the alert's subject; else the action's own errors.
async fn apply(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    Path((id, index)): Path<(Uuid, u32)>,
) -> Result<(StatusCode, Json<AiActionRun>), ApiError> {
    let row: Option<(Option<Uuid>, Option<sqlx::types::Json<AiFindings>>)> =
        sqlx::query_as("SELECT alert_id, findings FROM ai_analyses WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let Some((Some(alert_id), Some(findings))) = row else {
        return Err(ApiError::not_found());
    };
    let proposal = usize::try_from(index)
        .ok()
        .and_then(|i| findings.0.actions.into_iter().nth(i))
        .ok_or_else(ApiError::not_found)?;
    let alert = alerts::get_alert(&state.db, alert_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if alert.resolved_at.is_some() {
        return Err(ApiError::code(StatusCode::CONFLICT, "ai_action_expired"));
    }
    check(&state, &alert, &proposal).await?;
    // Reserved before it runs, while the alert is still open: a second click
    // does not run it again, and the alert may have resolved during the check.
    let reserved = sqlx::query(
        "INSERT INTO ai_action_runs (analysis_id, position, alert_id, action, target, applied_by) \
         SELECT $1, $2, $3, $4, $5, $6 \
         WHERE EXISTS (SELECT 1 FROM alerts WHERE id = $3 AND resolved_at IS NULL) \
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(i32::try_from(index).unwrap_or(i32::MAX))
    .bind(alert.id)
    .bind(proposal.action.as_str())
    .bind(&proposal.target)
    .bind(user.id)
    .execute(&state.db)
    .await?;
    if reserved.rows_affected() == 0 {
        let applied: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM ai_action_runs WHERE analysis_id = $1 AND position = $2)",
        )
        .bind(id)
        .bind(i32::try_from(index).unwrap_or(i32::MAX))
        .fetch_one(&state.db)
        .await?;
        let code = if applied {
            "ai_action_applied"
        } else {
            "ai_action_expired"
        };
        return Err(ApiError::code(StatusCode::CONFLICT, code));
    }
    if let Err(err) = run(&state, &user, peer, headers, &alert, &proposal).await {
        sqlx::query("DELETE FROM ai_action_runs WHERE analysis_id = $1 AND position = $2")
            .bind(id)
            .bind(i32::try_from(index).unwrap_or(i32::MAX))
            .execute(&state.db)
            .await?;
        return Err(err);
    }
    let mut entry = Entry::new(ActivityKind::AiActionApplied)
        .user(user.id)
        .detail("action", proposal.action.as_str())
        .detail_opt("target", proposal.target.as_ref())
        .detail("alert", alert.kind.as_str());
    if let (Some(server_id), Some(name)) = (alert.server_id, &alert.server) {
        entry = entry.server_named(server_id, name);
    }
    if let (Some(project_id), Some(name)) = (alert.project_id, &alert.project) {
        entry = entry.project_named(project_id, name);
    }
    activity::record(&state, entry).await;
    let run = runs(&state.db, &alert)
        .await?
        .into_iter()
        .find(|r| r.analysis_id == id && r.index == index)
        .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::CREATED, Json(run)))
}

/// Checks again that the proposal acts on the alert's subject, as it is now.
async fn check(state: &AppState, alert: &Alert, proposal: &AiProposal) -> Result<(), ApiError> {
    if !allowed(alert.kind, proposal.action) {
        return Err(stale());
    }
    let project = alert.project_id.filter(|_| about_project(alert.kind));
    match proposal.action {
        AiAction::StartContainer | AiAction::RestartContainer => {
            let (Some(server_id), Some(name)) = (alert.server_id, proposal.target.as_deref())
            else {
                return Err(stale());
            };
            let list = containers::server_containers(state, server_id).await?;
            let container = list
                .containers
                .iter()
                .find(|c| c.name == name)
                .ok_or_else(stale)?;
            let context = super::context::of_alert(&state.db, alert.id)
                .await?
                .unwrap_or_default();
            let of = containers::project_of(state, server_id, container).await;
            if !subject(alert, &context, name, of) {
                return Err(stale());
            }
            Ok(())
        }
        AiAction::Redeploy | AiAction::Backup => project.map(drop).ok_or_else(stale),
        AiAction::Rollback => {
            let project = project.ok_or_else(stale)?;
            let previous = facts(&state.db, project).await?.previous;
            if previous.is_some() && previous == proposal.target {
                Ok(())
            } else {
                Err(stale())
            }
        }
        AiAction::PruneImages | AiAction::VulnerabilityScan | AiAction::SecurityCheck => {
            alert.server_id.map(drop).ok_or_else(stale)
        }
        AiAction::BanAddress => match proposal.target.as_deref().map(str::parse::<IpAddr>) {
            Some(Ok(ip))
                if !bans::is_reserved(ip)
                    && attackers(state, alert).await?.contains(&ip.to_canonical()) =>
            {
                Ok(())
            }
            _ => Err(stale()),
        },
    }
}

/// Runs the proposal through the route the UI uses for it.
async fn run(
    state: &AppState,
    user: &CurrentUser,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    alert: &Alert,
    proposal: &AiProposal,
) -> Result<(), ApiError> {
    let state = || State(state.clone());
    let user = || Extension(user.clone());
    let server = alert.server_id.ok_or_else(stale);
    let project = alert.project_id.ok_or_else(stale);
    let target = || proposal.target.clone().ok_or_else(stale);
    match proposal.action {
        AiAction::StartContainer | AiAction::RestartContainer => {
            let action = match proposal.action {
                AiAction::StartContainer => ContainerAction::Start,
                _ => ContainerAction::Restart,
            };
            let _ = containers::act(state(), user(), Path((server?, target()?, action))).await?;
        }
        AiAction::Redeploy => {
            let body = StartDeployment { target: None };
            let _ = deployments::start(state(), user(), Path(project?), Json(body)).await?;
        }
        AiAction::Rollback => {
            let body = StartDeployment {
                target: Some(CheckoutTarget::Tag { name: target()? }),
            };
            let _ = deployments::start(state(), user(), Path(project?), Json(body)).await?;
        }
        AiAction::PruneImages => {
            let _ = containers::prune_images(state(), user(), Path(server?)).await?;
        }
        AiAction::Backup => {
            let _ = backups::start(state(), user(), Path(project?)).await?;
        }
        AiAction::VulnerabilityScan => {
            let body = ScanRequest {
                server_id: server?,
                one_off: None,
            };
            let _ = vulnerabilities::scan_now(state(), Json(body)).await?;
        }
        AiAction::SecurityCheck => {
            let _ = checklist::check_now(state(), Path(server?)).await?;
        }
        AiAction::BanAddress => {
            // As long as the automatic rule bans for.
            let minutes = bans::rule(&state().0.db).await?.ban_minutes;
            let body = NewBan {
                address: target()?,
                minutes,
            };
            bans::ban(state(), user(), peer, headers, Json(body)).await?;
        }
    }
    Ok(())
}

#[derive(FromRow)]
struct RunRow {
    analysis_id: Uuid,
    position: i32,
    action: String,
    target: Option<String>,
    applied_by: Option<String>,
    applied_at: Timestamp,
}

/// The actions applied for `alert`, oldest first, with whether it ended
/// after each.
pub async fn runs(db: &PgPool, alert: &Alert) -> sqlx::Result<Vec<AiActionRun>> {
    let rows: Vec<RunRow> = sqlx::query_as(
        "SELECT r.analysis_id, r.position, r.action, r.target, u.username AS applied_by, \
                r.applied_at \
         FROM ai_action_runs r LEFT JOIN users u ON u.id = r.applied_by \
         WHERE r.alert_id = $1 ORDER BY r.applied_at",
    )
    .bind(alert.id)
    .fetch_all(db)
    .await?;
    let now = Timestamp::now();
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(AiActionRun {
                analysis_id: row.analysis_id,
                index: u32::try_from(row.position).ok()?,
                action: AiAction::parse(&row.action)?,
                target: row.target,
                applied_by: row.applied_by,
                outcome: outcome(alert, row.applied_at, now),
                applied_at: row.applied_at,
            })
        })
        .collect())
}

/// Whether the alert ended after an action applied at `applied_at`: the
/// alert rules check its condition every 30 seconds.
fn outcome(alert: &Alert, applied_at: Timestamp, now: Timestamp) -> AiActionOutcome {
    let watched = match alert.kind {
        AlertKind::OomKill => WATCHED_OOM,
        _ => WATCHED,
    };
    match alert.resolved_at {
        Some(resolved) if resolved >= applied_at => AiActionOutcome::Ended,
        _ if now - applied_at < watched => AiActionOutcome::Checking,
        _ => AiActionOutcome::Open,
    }
}

#[cfg(test)]
mod tests;
