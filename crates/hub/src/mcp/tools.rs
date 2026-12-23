//! The tools an MCP client calls: each reads, through the hub's own queries,
//! what the account reaches ([`Reach`]), and nothing changes.
//!
//! Every answer is JSON, bounded and redacted like the context of an AI
//! analysis (`ai::context`, `ai::redact`): each text is clipped to
//! `LINE_CHARS` characters and its secrets masked, public addresses get
//! pseudonyms when the AI settings ask for them, lists come in pages of at
//! most `MAX_LIMIT` items, and no answer passes `MAX_ANSWER` bytes.

use hinoko_protocol::{MetricRange, Timestamp, VulnLocation, Vulnerability, VulnerabilityOverview};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{INVALID_PARAMS, Reach, tokens::Account};
use crate::{
    activity,
    ai::{
        self,
        context::{self, DEPLOYMENT_LINES, EVENTS, clip},
        redact::{Pseudonyms, redact},
    },
    alerts, containers,
    projects::{self, deployments},
    protection::vulnerabilities,
    servers::{checklist, db},
    state::AppState,
};

/// Longest answer, in bytes of JSON.
pub const MAX_ANSWER: usize = 64 * 1024;
/// Items of a page: by default, and at most.
const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 50;
/// Points of a server's metrics: by default, and at most.
const DEFAULT_POINTS: u32 = 24;
const MAX_POINTS: u32 = 100;

/// What a tool answers: JSON, or what went wrong, for the model to read.
type Answer = Result<Value, String>;

const NOT_FOUND: &str = "Not found, or not reachable with this token.";

struct Tool {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    /// For administrators only: about servers, or the whole hub.
    admin: bool,
    input: fn() -> Value,
}

fn page_input() -> Map<String, Value> {
    let mut properties = Map::new();
    properties.insert(
        "offset".into(),
        json!({ "type": "integer", "minimum": 0, "description": "Items to skip: the `next_offset` of the previous page." }),
    );
    properties.insert(
        "limit".into(),
        json!({ "type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT }),
    );
    properties
}

fn object(mut properties: Map<String, Value>, extra: Value, required: &[&str]) -> Value {
    if let Value::Object(extra) = extra {
        properties.extend(extra);
    }
    json!({ "type": "object", "properties": properties, "required": required })
}

fn uuid(description: &str) -> Value {
    json!({ "type": "string", "format": "uuid", "description": description })
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "list_servers",
        title: "Servers",
        description: "The servers: online or not, system, size, agent version, and their latest metrics sample.",
        admin: true,
        input: || object(page_input(), json!({}), &[]),
    },
    Tool {
        name: "get_server_metrics",
        title: "Server metrics",
        description: "A server's CPU, memory, disk, network, load, steal, I/O wait and swap over a time range, averaged in points, oldest first.",
        admin: true,
        input: || {
            object(
                Map::new(),
                json!({
                    "server_id": uuid("From list_servers."),
                    "range": { "type": "string", "enum": ["1h", "6h", "24h", "7d"], "default": "24h" },
                    "points": { "type": "integer", "minimum": 1, "maximum": MAX_POINTS, "default": DEFAULT_POINTS },
                }),
                &["server_id"],
            )
        },
    },
    Tool {
        name: "list_projects",
        title: "Projects",
        description: "The projects: server, folder, state, git branch and commit, followed version and deployment commands.",
        admin: false,
        input: || object(page_input(), json!({}), &[]),
    },
    Tool {
        name: "list_project_containers",
        title: "Project containers",
        description: "A project's containers, as its server's agent sees them now: state, health, image, ports and restarts.",
        admin: false,
        input: || {
            object(
                page_input(),
                json!({ "project_id": uuid("From list_projects.") }),
                &["project_id"],
            )
        },
    },
    Tool {
        name: "list_alerts",
        title: "Open alerts",
        description: "The open alerts, the most severe first, then the newest: kind, server, project, domain and details.",
        admin: false,
        input: || object(page_input(), json!({}), &[]),
    },
    Tool {
        name: "list_deployments",
        title: "Deployments",
        description: "The latest deployments, newest first: status, target, who started it, error and exit code.",
        admin: false,
        input: || {
            object(
                page_input(),
                json!({ "project_id": uuid("Only this project's deployments.") }),
                &[],
            )
        },
    },
    Tool {
        name: "get_deployment_log",
        title: "Deployment output",
        description: "The last lines of a deployment's output, with the command that failed, its exit code and commit, and the project's last successful deployment.",
        admin: false,
        input: || {
            object(
                Map::new(),
                json!({
                    "deployment_id": uuid("From list_deployments."),
                    "lines": { "type": "integer", "minimum": 1, "maximum": DEPLOYMENT_LINES, "default": DEPLOYMENT_LINES },
                }),
                &["deployment_id"],
            )
        },
    },
    Tool {
        name: "list_vulnerabilities",
        title: "Vulnerabilities",
        description: "The vulnerable packages the last scans found, exploited ones first, then the most severe: where, package, installed and fixed versions, EPSS.",
        admin: false,
        input: || {
            object(
                page_input(),
                json!({
                    "server_id": uuid("Only this server's findings."),
                    "include_dismissed": { "type": "boolean", "default": false, "description": "Also the findings marked as needing no action." },
                }),
                &[],
            )
        },
    },
    Tool {
        name: "get_security_checklist",
        title: "Security checklist",
        description: "A server's security checklist as last checked: firewall, SSH sign-in, open ports, system updates, hub port and two-factor authentication.",
        admin: true,
        input: || {
            object(
                Map::new(),
                json!({ "server_id": uuid("From list_servers.") }),
                &["server_id"],
            )
        },
    },
    Tool {
        name: "list_activity",
        title: "Activity journal",
        description: "The activity journal, newest first: deployments, restarts, sign-ins, alerts and changes, with who and what.",
        admin: false,
        input: || {
            object(
                Map::new(),
                json!({
                    "project_id": uuid("Only the entries about this project."),
                    "server_id": uuid("Only the entries about this server."),
                    "before": { "type": "integer", "description": "The `next_before` of the previous page." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": EVENTS },
                }),
                &[],
            )
        },
    },
];

/// The tools an account may call.
pub(super) fn list(admin: bool) -> Vec<Value> {
    TOOLS
        .iter()
        .filter(|tool| admin || !tool.admin)
        .map(|tool| {
            json!({
                "name": tool.name,
                "title": tool.title,
                "description": tool.description,
                "inputSchema": (tool.input)(),
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            })
        })
        .collect()
}

/// Runs `tools/call`. An unknown tool, or one the account may not call, is
/// a protocol error; anything else that goes wrong is the tool's answer.
pub(super) async fn call(
    state: &AppState,
    account: &Account,
    params: &Value,
) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(tool) = TOOLS
        .iter()
        .find(|t| t.name == name && (account.admin || !t.admin))
    else {
        return Err((INVALID_PARAMS, format!("unknown tool: {name}")));
    };
    // Left out or `null`: none.
    let args = params
        .get("arguments")
        .filter(|a| !a.is_null())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let answer = run(state, account, tool.name, args).await;
    let (text, failed) = match answer {
        Ok(value) => {
            let text = value.to_string();
            if text.len() > MAX_ANSWER {
                (
                    "The answer is too large. Ask for fewer items.".to_owned(),
                    true,
                )
            } else {
                (text, false)
            }
        }
        Err(message) => (message, true),
    };
    Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": failed }))
}

async fn run(state: &AppState, account: &Account, name: &str, args: Value) -> Answer {
    let reach = Reach::of(&state.db, account).await.map_err(database)?;
    let pseudonymize = ai::pseudonymizes_ips(&state.db).await.map_err(database)?;
    let scrub = &mut Scrub(pseudonymize.then(Pseudonyms::default));
    match name {
        "list_servers" => list_servers(state, parse(args)?, scrub).await,
        "get_server_metrics" => server_metrics(state, parse(args)?, scrub).await,
        "list_projects" => list_projects(state, &reach, parse(args)?, scrub).await,
        "list_project_containers" => project_containers(state, &reach, parse(args)?, scrub).await,
        "list_alerts" => list_alerts(state, &reach, parse(args)?, scrub).await,
        "list_deployments" => list_deployments(state, &reach, parse(args)?, scrub).await,
        "get_deployment_log" => deployment_log(state, &reach, parse(args)?, scrub).await,
        "list_vulnerabilities" => list_vulnerabilities(state, &reach, parse(args)?, scrub).await,
        "get_security_checklist" => security_checklist(state, parse(args)?, scrub).await,
        "list_activity" => list_activity(state, &reach, parse(args)?, scrub).await,
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn parse<T: DeserializeOwned>(args: Value) -> Result<T, String> {
    serde_json::from_value(args).map_err(|err| format!("Invalid arguments: {err}"))
}

fn database(err: sqlx::Error) -> String {
    tracing::error!(%err, "MCP: database error");
    "The hub could not read its database. Try again.".to_owned()
}

fn json_of(value: impl Serialize) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------- bounds

/// Makes what leaves the hub safe to send, like an analysis's context:
/// every text clipped and redacted, public addresses given pseudonyms when
/// the AI settings ask for them, the same address the same one within an
/// answer.
pub(super) struct Scrub(pub Option<Pseudonyms>);

impl Scrub {
    pub fn value(&mut self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.text(text),
            Value::Array(items) => items.iter_mut().for_each(|v| self.value(v)),
            Value::Object(fields) => fields.values_mut().for_each(|v| self.value(v)),
            _ => {}
        }
    }

    /// Masked whole, then clipped: a secret or an address cut at the end
    /// would no longer match its rule, and part of it would go out.
    fn text(&mut self, text: &str) -> String {
        let text = redact(text);
        clip(&match &mut self.0 {
            Some(names) => names.apply(&text),
            None => text,
        })
    }

    fn of(&mut self, value: impl Serialize) -> Value {
        let mut value = json_of(value);
        self.value(&mut value);
        value
    }
}

/// Which page of a list.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Window {
    offset: usize,
    limit: Option<usize>,
}

impl Window {
    fn limit(&self) -> usize {
        self.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
    }
}

/// A page of `items`: `{ total, items, next_offset }`, the items scrubbed,
/// as many as the window asks that fit in the answer. The first one is
/// always there: alone too large, the answer says so.
fn paged<T: Serialize>(items: Vec<T>, window: &Window, scrub: &mut Scrub) -> Value {
    let total = items.len();
    let mut kept = Vec::new();
    let mut size = 0;
    for item in items.into_iter().skip(window.offset).take(window.limit()) {
        let value = scrub.of(item);
        let len = value.to_string().len() + 1;
        // Room for the rest of the page.
        if !kept.is_empty() && size + len > MAX_ANSWER - 256 {
            break;
        }
        size += len;
        kept.push(value);
    }
    let next = window.offset.saturating_add(kept.len());
    json!({
        "total": total,
        "items": kept,
        "next_offset": (next < total).then_some(next),
    })
}

// ---------------------------------------------------------------- servers

async fn list_servers(state: &AppState, window: Window, scrub: &mut Scrub) -> Answer {
    let servers = db::list_servers(&state.db, |id| state.is_online(id))
        .await
        .map_err(database)?;
    let servers: Vec<_> = servers.into_iter().map(|s| state.with_tunnel(s)).collect();
    Ok(paged(servers, &window, scrub))
}

#[derive(Deserialize)]
struct MetricsArgs {
    server_id: Uuid,
    range: Option<MetricRange>,
    points: Option<u32>,
}

async fn server_metrics(state: &AppState, args: MetricsArgs, scrub: &mut Scrub) -> Answer {
    let found = db::get_server(&state.db, args.server_id, false)
        .await
        .map_err(database)?;
    if found.is_none() {
        return Err(NOT_FOUND.into());
    }
    let range = args.range.unwrap_or(MetricRange::Day);
    let points = args.points.unwrap_or(DEFAULT_POINTS).clamp(1, MAX_POINTS);
    let now = state.sample_date(args.server_id, Timestamp::now());
    let metrics = db::metric_points(&state.db, args.server_id, range, points, now)
        .await
        .map_err(database)?;
    Ok(scrub.of(json!({ "server_id": args.server_id, "range": range, "points": metrics })))
}

#[derive(Deserialize)]
struct ServerArgs {
    server_id: Uuid,
}

async fn security_checklist(state: &AppState, args: ServerArgs, scrub: &mut Scrub) -> Answer {
    let checklist = checklist::checklist(state, args.server_id)
        .await
        .map_err(database)?
        .ok_or(NOT_FOUND)?;
    Ok(scrub.of(checklist))
}

// ---------------------------------------------------------------- projects

async fn list_projects(
    state: &AppState,
    reach: &Reach,
    window: Window,
    scrub: &mut Scrub,
) -> Answer {
    let projects = projects::list_projects(&state.db).await.map_err(database)?;
    let projects: Vec<_> = projects.into_iter().filter(|p| reach.sees(p.id)).collect();
    Ok(paged(projects, &window, scrub))
}

#[derive(Deserialize)]
struct ProjectArgs {
    project_id: Uuid,
    #[serde(flatten)]
    window: Window,
}

async fn project_containers(
    state: &AppState,
    reach: &Reach,
    args: ProjectArgs,
    scrub: &mut Scrub,
) -> Answer {
    if !reach.sees(args.project_id) {
        return Err(NOT_FOUND.into());
    }
    let project = projects::get_project(&state.db, args.project_id)
        .await
        .map_err(database)?
        .ok_or(NOT_FOUND)?;
    let list = containers::project_list(state, &project)
        .await
        .map_err(|err| match err.message() {
            "server_offline" => "The project's server is offline.".to_owned(),
            other => format!("The server's agent could not list the containers: {other}"),
        })?;
    let mut page = paged(list.containers, &args.window, scrub);
    page["docker"] = json!(list.docker);
    Ok(page)
}

async fn list_alerts(state: &AppState, reach: &Reach, window: Window, scrub: &mut Scrub) -> Answer {
    let alerts = alerts::open_alerts(&state.db).await.map_err(database)?;
    let alerts: Vec<_> = alerts
        .into_iter()
        .filter(|a| reach.sees_about(a.project_id))
        .collect();
    Ok(paged(alerts, &window, scrub))
}

#[derive(Deserialize)]
struct DeploymentsArgs {
    project_id: Option<Uuid>,
    #[serde(flatten)]
    window: Window,
}

async fn list_deployments(
    state: &AppState,
    reach: &Reach,
    args: DeploymentsArgs,
    scrub: &mut Scrub,
) -> Answer {
    let projects = match args.project_id {
        Some(id) if !reach.sees(id) => return Err(NOT_FOUND.into()),
        Some(id) => Some(vec![id]),
        None => reach.narrowed(),
    };
    let found = deployments::recent(&state.db, projects.as_deref(), deployments::LATEST)
        .await
        .map_err(database)?;
    let found: Vec<_> = found
        .into_iter()
        .filter(|d| reach.sees(d.project_id))
        .collect();
    Ok(paged(found, &args.window, scrub))
}

#[derive(Deserialize)]
struct LogArgs {
    deployment_id: Uuid,
    lines: Option<usize>,
}

async fn deployment_log(
    state: &AppState,
    reach: &Reach,
    args: LogArgs,
    scrub: &mut Scrub,
) -> Answer {
    let summary = deployments::get_deployment(&state.db, args.deployment_id)
        .await
        .map_err(database)?
        .filter(|d| reach.sees(d.project_id))
        .ok_or(NOT_FOUND)?;
    // Its last lines, clipped and redacted.
    let deployment = context::deployment(&state.db, summary.id)
        .await
        .map_err(database)?
        .ok_or(NOT_FOUND)?;
    let lines = args
        .lines
        .unwrap_or(DEPLOYMENT_LINES)
        .clamp(1, DEPLOYMENT_LINES);
    let mut skip = deployment.log.len().saturating_sub(lines);
    let mut value = loop {
        let mut shown = deployment.clone();
        shown.log.drain(..skip);
        shown.log_from = shown
            .log_from
            .saturating_add(u32::try_from(skip).unwrap_or(0));
        let value = scrub.of(json!({ "project_id": summary.project_id, "deployment": shown }));
        if value.to_string().len() <= MAX_ANSWER || skip >= deployment.log.len() {
            break value;
        }
        // The oldest lines go first.
        skip += (deployment.log.len() - skip).div_ceil(4);
    };
    value["lines"] = json!(value["deployment"]["log"].as_array().map_or(0, Vec::len));
    Ok(value)
}

// ---------------------------------------------------------------- vulnerabilities

#[derive(Deserialize)]
struct VulnerabilitiesArgs {
    server_id: Option<Uuid>,
    #[serde(default)]
    include_dismissed: bool,
    #[serde(flatten)]
    window: Window,
}

/// One finding, where it was found.
#[derive(Serialize)]
struct Finding {
    server_id: Uuid,
    location: VulnLocation,
    #[serde(flatten)]
    vulnerability: Vulnerability,
}

/// A member reads the findings of its projects' folders only.
fn findings(
    overview: VulnerabilityOverview,
    reach: &Reach,
    args: &VulnerabilitiesArgs,
) -> Vec<Finding> {
    let mut found: Vec<Finding> = overview
        .servers
        .into_iter()
        .filter(|s| args.server_id.is_none_or(|id| id == s.server_id))
        .flat_map(|s| {
            let server_id = s.server_id;
            s.locations.into_iter().map(move |l| (server_id, l))
        })
        .filter(|(_, l)| match &l.location {
            VulnLocation::Project { project_id } => reach.sees(*project_id),
            VulnLocation::Host | VulnLocation::Image { .. } => reach.admin,
        })
        .flat_map(|(server_id, l)| {
            let location = l.location;
            l.vulnerabilities
                .into_iter()
                .filter(|v| args.include_dismissed || v.dismissal.is_none())
                .map(move |vulnerability| Finding {
                    server_id,
                    location: location.clone(),
                    vulnerability,
                })
        })
        .collect();
    found.sort_by(|a, b| {
        let (a, b) = (&a.vulnerability, &b.vulnerability);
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
    });
    found
}

async fn list_vulnerabilities(
    state: &AppState,
    reach: &Reach,
    args: VulnerabilitiesArgs,
    scrub: &mut Scrub,
) -> Answer {
    let overview = vulnerabilities::read_overview(state, Timestamp::now().date())
        .await
        .map_err(database)?;
    let found = findings(overview, reach, &args);
    Ok(paged(found, &args.window, scrub))
}

// ---------------------------------------------------------------- activity

#[derive(Deserialize)]
struct ActivityArgs {
    project_id: Option<Uuid>,
    server_id: Option<Uuid>,
    before: Option<i64>,
    limit: Option<usize>,
}

async fn list_activity(
    state: &AppState,
    reach: &Reach,
    args: ActivityArgs,
    scrub: &mut Scrub,
) -> Answer {
    let projects = match args.project_id {
        Some(id) if !reach.sees(id) => return Err(NOT_FOUND.into()),
        Some(id) => Some(vec![id]),
        None => reach.narrowed(),
    };
    let limit = args.limit.unwrap_or(EVENTS).clamp(1, MAX_LIMIT);
    let page = activity::page(
        &state.db,
        args.before,
        i64::try_from(limit).unwrap_or(i64::MAX),
        args.server_id,
        projects.as_deref(),
        None,
    )
    .await
    .map_err(database)?;
    let mut kept = Vec::new();
    let mut size = 0;
    let mut next_before = page.next_before;
    for entry in page.entries {
        let id = entry.id;
        if !reach.sees_about(entry.project_id) {
            continue;
        }
        let value = scrub.of(entry);
        let len = value.to_string().len() + 1;
        if !kept.is_empty() && size + len > MAX_ANSWER - 256 {
            // The rest on the next page.
            next_before = kept
                .last()
                .and_then(|v: &Value| v["id"].as_i64())
                .or(Some(id));
            break;
        }
        size += len;
        kept.push(value);
    }
    Ok(json!({ "entries": kept, "next_before": next_before }))
}
