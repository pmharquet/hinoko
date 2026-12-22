//! The reverse proxy hinoko runs on a server: `hinoko-proxy`, a Caddy
//! container its agent starts and configures (see the agent's `proxy`).
//!
//! The hub owns what it should be: whether it runs (a setting of the server,
//! `PUT /servers/{id}/proxy`) and its routes, worked out from the domains of
//! the server's projects. A domain is routed, `hostname → 127.0.0.1:port`,
//! when it has a port that is its project's alone (`publication`). Exact
//! names come before wildcards, so a name wins over the wildcard above it.
//!
//! The whole desired state goes to the agent (`AgentRequest::Proxy`) when the
//! agent connects, when the proxy is enabled or disabled, and whenever the
//! routes change; the agent applies requests in order and answers how the
//! proxy is. That answer is kept in memory while the agent is connected, and
//! sent to the web clients (`LiveEvent::ProxyUpdated`). Failures go to the
//! activity journal once per distinct error.
//!
//! The domains of a project whose sign-in gate is on are routed through it
//! (`ProxyRoute::gate`, see `gate`), only by an agent that has it. In
//! tunnel-only mode they are closed, but for the visitors the hub relays
//! from its tunnel (`vpn::relay`), with certificates of its own authority;
//! those outside the tunnel's zones (`vpn::zones`) stay closed to them too.
//!
//! A domain may lead to a container of its project instead (a Compose
//! service, `ProxyRoute::container`): the agent finds the container from the
//! project's folder and sends the requests to its address. An agent that
//! does not say it can (`AgentHello::containers`) gets no such route: those
//! domains are `ProxyPublication::AgentOutdated`.
//!
//! A domain may serve only some client addresses, and cap the size of
//! requests (`DomainLimits`). Behind Cloudflare, the address is the visitor's
//! its edge names: its ranges go to the proxy along with the routes, again
//! when they change (`cdn::maintain`). An agent that cannot apply limits
//! (`AgentHello::limits`) would serve such a domain to anyone:
//! `ProxyPublication::LimitsUnsupported`, it gets its name closed to everyone
//! (`RouteGate::closed`), so that no wildcard above serves it either. One
//! without the gate (before 0.2.0) cannot close a name: it is left out, and a
//! wildcard above serves it without its limits.
//!
//! A domain may redirect its visitors to another address instead
//! (`ProxyRoute::redirect`): its route goes to no port, and the proxy answers
//! the redirect itself, behind the gate of a protected project, without the
//! response headers. An agent that cannot (`AgentHello::redirects`) would
//! send its requests to port 0: `ProxyPublication::RedirectUnsupported`, its
//! name is closed like that of a domain with limits it cannot apply.

pub mod cdn;
pub mod gate;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    routing::{get, put},
};
use hinoko_protocol::{
    ActivityKind, AgentReply, AgentRequest, BannedAddress, DomainContainer, DomainOverlap,
    DomainProblem, DomainRedirect, LiveEvent, OverlapKind, PortHolder, ProxyAccessLogSetting,
    ProxyConfig, ProxyDomain, ProxyError, ProxyOverview, ProxyPublication, ProxyRoute,
    ProxySetting, ProxyState, ProxyStatus, ProxyTunnel, RouteContainer, RouteGate, Timestamp,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    agents::link::{AgentLink, RequestError},
    domains::{self, check::wildcard_base},
    http::error::ApiError,
    protection::bans,
    proxy::gate::RouteGates,
    state::AppState,
    vpn::{ca, relay::Target},
};

/// Longest wait for the agent to apply a change: pulling Caddy's image on a
/// slow link is the long part (the agent gives up on it after 5 minutes).
const APPLY_TIMEOUT: Duration = Duration::from_secs(7 * 60);
/// The ports the proxy listens on: a domain leading there would loop.
const PROXY_PORTS: [u16; 2] = [80, 443];
/// How often the proxies get the tunnel's certificates again in tunnel-only
/// mode: those close to their end, or those of a root that ends soon, are
/// replaced within this time.
const TUNNEL_REFRESH_EVERY: Duration = Duration::from_secs(3_600);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/servers/{id}/proxy", get(get_one).put(set))
        .route("/servers/{id}/proxy/access-log", put(set_access_log))
}

// ---------------------------------------------------------------- routes

async fn get_one(
    State(state): State<AppState>,
    Path(server_id): Path<Uuid>,
) -> Result<Json<ProxyOverview>, ApiError> {
    overview(&state, server_id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Enables or disables the server's proxy, then applies it; the same value
/// again applies it again (to retry after a failure). Answers at once: how
/// it went comes as `LiveEvent::ProxyUpdated`.
async fn set(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<Uuid>,
    Json(body): Json<ProxySetting>,
) -> Result<Json<ProxyOverview>, ApiError> {
    let was = set_enabled(&state.db, server_id, body.enabled)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if was != body.enabled {
        let kind = if body.enabled {
            ActivityKind::ProxyEnabled
        } else {
            ActivityKind::ProxyDisabled
        };
        activity::record(&state, Entry::new(kind).server(server_id).user(user.id)).await;
        // Each domain of the server now says whether the proxy serves it.
        domains::publish_server(&state, server_id).await?;
    }
    sync(&state, server_id, true)
        .await
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Turns the access log on or off, and sends the configuration again so that
/// Caddy applies it live, without a restart. The same value again changes
/// nothing: no journal entry, nothing sent.
async fn set_access_log(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<Uuid>,
    Json(body): Json<ProxyAccessLogSetting>,
) -> Result<Json<ProxyOverview>, ApiError> {
    let was = set_access_log_enabled(&state.db, server_id, body.enabled)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if was != body.enabled {
        let kind = if body.enabled {
            ActivityKind::ProxyAccessLogEnabled
        } else {
            ActivityKind::ProxyAccessLogDisabled
        };
        activity::record(&state, Entry::new(kind).server(server_id).user(user.id)).await;
    }
    sync(&state, server_id, false)
        .await
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

// ------------------------------------------------------------ publication

/// Whether the proxy can serve a domain with this port, overlaps and
/// problems, or why not.
pub fn publication(
    port: Option<u16>,
    overlaps: &[DomainOverlap],
    problems: &[DomainProblem],
) -> ProxyPublication {
    let Some(port) = port else {
        return ProxyPublication::NoPort;
    };
    if PROXY_PORTS.contains(&port) {
        ProxyPublication::ProxyPort
    } else if overlaps.iter().any(|o| o.kind == OverlapKind::PortShared) {
        ProxyPublication::PortShared
    } else if problems.contains(&DomainProblem::PortOtherProject) {
        ProxyPublication::PortOtherProject
    } else {
        ProxyPublication::Published
    }
}

/// Like `publication`, for a domain that may lead to a container or redirect
/// instead: a container's ports are its own, nothing to share, and a
/// redirect goes to no port.
pub fn target_publication(
    port: Option<u16>,
    container: Option<&DomainContainer>,
    redirect: Option<&DomainRedirect>,
    overlaps: &[DomainOverlap],
    problems: &[DomainProblem],
) -> ProxyPublication {
    if container.is_some() || redirect.is_some() {
        ProxyPublication::Published
    } else {
        publication(port, overlaps, problems)
    }
}

/// Leaves out the domains that lead to a container when the server's
/// connected agent cannot route to one, closes those that redirect when it
/// cannot answer a redirect, and those with limits when it cannot apply them.
fn outdated(mut domains: Vec<ProxyDomain>, connected: bool, can: Capabilities) -> Vec<ProxyDomain> {
    if connected && !can.containers {
        for d in domains.iter_mut().filter(|d| d.container.is_some()) {
            d.publication = ProxyPublication::AgentOutdated;
        }
    }
    if connected && !can.redirects {
        for d in domains.iter_mut().filter(|d| d.redirect.is_some()) {
            d.publication = ProxyPublication::RedirectUnsupported;
        }
    }
    if connected && !can.limits {
        for d in domains
            .iter_mut()
            .filter(|d| d.publication == ProxyPublication::Published && !d.limits.is_empty())
        {
            d.publication = ProxyPublication::LimitsUnsupported;
        }
    }
    domains
}

/// Where the containers of a project are: its folder, and for the built-in
/// project hinoko's own Compose project (Compose may have run elsewhere).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Folder {
    path: String,
    compose_project: Option<String>,
}

/// The folders of the server's projects, by project, when a domain there
/// leads to a container.
async fn folders(
    state: &AppState,
    server_id: Uuid,
    overview: &ProxyOverview,
) -> sqlx::Result<HashMap<Uuid, Folder>> {
    if overview.domains.iter().all(|d| d.container.is_none()) {
        return Ok(HashMap::new());
    }
    let rows: Vec<(Uuid, String, bool)> =
        sqlx::query_as("SELECT id, path, builtin FROM projects WHERE server_id = $1")
            .bind(server_id)
            .fetch_all(&state.db)
            .await?;
    let own = state.own_compose(server_id);
    Ok(rows
        .into_iter()
        .map(|(id, path, builtin)| {
            let compose_project = own.clone().filter(|_| builtin);
            (
                id,
                Folder {
                    path,
                    compose_project,
                },
            )
        })
        .collect())
}

/// The server's domains in the order the proxy sees them: those it serves
/// first, exact names before wildcards, each by name; then the others by name.
fn ordered(mut domains: Vec<ProxyDomain>) -> Vec<ProxyDomain> {
    domains.sort_by(|a, b| {
        let key = |d: &ProxyDomain| {
            (
                d.publication != ProxyPublication::Published,
                d.publication == ProxyPublication::Published
                    && wildcard_base(&d.hostname).is_some(),
            )
        };
        key(a)
            .cmp(&key(b))
            .then_with(|| a.hostname.cmp(&b.hostname))
    });
    domains
}

/// The routes of the published domains among `ordered` ones, in their order.
/// A protected domain goes through the gate; it is left out when the agent
/// does not have it, and served inside the tunnel only under its zones. One
/// leading to a container names it in its project's folder, out of `folders`.
/// Those with limits or a redirect the agent cannot apply come after, closed
/// (`closed_route`); then exact names come before wildcards.
fn routes(
    ordered: &[ProxyDomain],
    gates: &RouteGates,
    folders: &HashMap<Uuid, Folder>,
) -> Vec<ProxyRoute> {
    let mut routes = served_routes(ordered, gates, folders);
    routes.extend(
        ordered
            .iter()
            .filter(|d| {
                matches!(
                    d.publication,
                    ProxyPublication::LimitsUnsupported | ProxyPublication::RedirectUnsupported
                )
            })
            .filter_map(|d| closed_route(d, gates)),
    );
    // Stable: the served ones keep their order.
    routes.sort_by_key(|r| wildcard_base(&r.hostname).is_some());
    routes
}

/// A domain with limits or a redirect its agent cannot apply, closed to
/// everyone like a name not routed. An agent without the gate cannot close
/// it: left out.
fn closed_route(domain: &ProxyDomain, gates: &RouteGates) -> Option<ProxyRoute> {
    if !gates.supported {
        return None;
    }
    // Closed: never dialled.
    let port = domain
        .port
        .or_else(|| domain.container.as_ref().map(|c| c.port))
        .or_else(|| domain.redirect.as_ref().map(|_| 0))?;
    Some(ProxyRoute {
        hostname: domain.hostname.clone(),
        port,
        gate: Some(RouteGate {
            open_paths: Vec::new(),
            closed: true,
            tunnel: false,
        }),
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    })
}

fn served_routes(
    ordered: &[ProxyDomain],
    gates: &RouteGates,
    folders: &HashMap<Uuid, Folder>,
) -> Vec<ProxyRoute> {
    ordered
        .iter()
        .filter(|d| d.publication == ProxyPublication::Published)
        .filter(|d| !d.protected || gates.supported)
        .filter_map(|d| {
            let tunnel = gates.closed && gates.tunnel.is_some() && gates.zones.covers(&d.hostname);
            let gate = d.protected.then(|| RouteGate {
                // Closed: nothing is served, open or not; but inside the tunnel.
                open_paths: if gates.closed && !tunnel {
                    Vec::new()
                } else {
                    gates
                        .open_paths
                        .get(&d.project_id)
                        .cloned()
                        .unwrap_or_default()
                },
                closed: gates.closed,
                tunnel,
            });
            let (port, container) = match (&d.container, &d.redirect) {
                (Some(c), _) => {
                    let folder = folders.get(&d.project_id)?;
                    let container = RouteContainer {
                        working_dir: folder.path.clone(),
                        compose_project: folder.compose_project.clone(),
                        service: c.service.clone(),
                    };
                    (c.port, Some(container))
                }
                // The proxy answers it: no port.
                (None, Some(_)) => (0, None),
                (None, None) => (d.port?, None),
            };
            Some(ProxyRoute {
                hostname: d.hostname.clone(),
                port,
                gate,
                container,
                // Set on an app's answers: a redirect has no app.
                headers: if d.redirect.is_some() {
                    Vec::new()
                } else {
                    d.headers.clone()
                },
                allowed: d.limits.allowed.clone(),
                max_request_mb: d.limits.max_request_mb,
                redirect: d.redirect.clone(),
                sticky: d.sticky,
            })
        })
        .collect()
}

/// What the agent should make of the proxy, from the server's overview; the
/// certificates of the names served inside the tunnel come later
/// (`tunnel_names`).
fn desired(
    overview: &ProxyOverview,
    gates: &RouteGates,
    folders: &HashMap<Uuid, Folder>,
) -> ProxyConfig {
    if !overview.enabled {
        return ProxyConfig::default();
    }
    let routes = routes(&overview.domains, gates, folders);
    let gated = routes.iter().any(|r| r.gate.is_some());
    let relayed = routes
        .iter()
        .any(|r| r.gate.as_ref().is_some_and(|g| g.tunnel));
    ProxyConfig {
        enabled: true,
        tunnel: gates
            .tunnel
            .as_ref()
            .filter(|_| relayed)
            .map(|path| ProxyTunnel {
                relay: path.relay.to_string(),
                subnet: path.subnet.clone(),
                certificates: Vec::new(),
            }),
        gate_url: gates.entry.clone().filter(|_| gated),
        // An agent too old to write it is not sent it.
        access_log: overview.access_log && !overview.access_log_outdated,
        trusted_proxies: if routes.iter().any(|r| !r.allowed.is_empty()) {
            cdn::trusted_proxies()
        } else {
            Vec::new()
        },
        // Counted whatever the agent: an older one ignores it.
        traffic: true,
        // Added when sent, for an agent that applies them (`with_bans`).
        banned: Vec::new(),
        routes,
    }
}

/// Gives `banned` no answer at a running proxy, each until its end; behind
/// Cloudflare, the visitor its edge names, so its ranges come too.
fn with_bans(config: &mut ProxyConfig, banned: Vec<BannedAddress>) {
    if !config.enabled || banned.is_empty() {
        return;
    }
    if config.trusted_proxies.is_empty() {
        config.trusted_proxies = cdn::trusted_proxies();
    }
    config.banned = banned;
}

/// The names the proxy serves inside the tunnel.
fn tunnel_names(config: &ProxyConfig) -> Vec<String> {
    config
        .routes
        .iter()
        .filter(|r| r.gate.as_ref().is_some_and(|g| g.tunnel))
        .map(|r| r.hostname.clone())
        .collect()
}

/// The certificates of the names served inside the tunnel, and where the
/// hub's relay sends them; without certificates they stay closed.
async fn with_tunnel(
    state: &AppState,
    server_id: Uuid,
    gates: &RouteGates,
    config: &mut ProxyConfig,
) {
    let names = tunnel_names(config);
    if let Some(tunnel) = config.tunnel.as_mut() {
        match ca::certificates(&state.db, &names).await {
            Ok(certificates) => tunnel.certificates = certificates,
            Err(err) => {
                tracing::warn!(%err, %server_id, "cannot issue the tunnel's certificates");
                config.tunnel = None;
            }
        }
    }
    if let Some(vpn) = &state.vpn {
        let target = config
            .tunnel
            .as_ref()
            .zip(gates.tunnel.as_ref())
            .map(|(tunnel, path)| Target {
                dial: path.dial,
                // Those the root vouches for, and no other.
                hostnames: tunnel
                    .certificates
                    .iter()
                    .map(|c| c.hostname.clone())
                    .collect(),
            });
        vpn.routes.set(server_id, target);
    }
}

/// Sends every server's proxy again when it changed, after the tunnel's zones
/// or Cloudflare's ranges changed, or as time goes by: the certificates of a
/// new root, those renewed, and the names now in or out. Every server is
/// tried; an error when the routes of one could not be worked out.
pub async fn sync_all(state: &AppState) -> sqlx::Result<()> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM servers")
        .fetch_all(&state.db)
        .await?;
    let mut failed = None;
    for id in ids {
        if let Err(err) = send(state, id, false).await {
            failed = Some(err);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// In tunnel-only mode, keeps the tunnel's certificates of every proxy
/// current: nothing else asks for them while domains and agents stay as
/// they are.
pub async fn refresh_tunnel(state: AppState) {
    let first = tokio::time::Instant::now() + TUNNEL_REFRESH_EVERY;
    let mut tick = tokio::time::interval_at(first, TUNNEL_REFRESH_EVERY);
    loop {
        tick.tick().await;
        if let Err(err) = sync_all(&state).await {
            tracing::warn!(%err, "cannot refresh the tunnel's certificates");
        }
    }
}

// ---------------------------------------------------------------- runtime

/// The proxy of each connected server, as far as the hub knows.
#[derive(Default)]
pub struct Proxies {
    servers: Mutex<HashMap<Uuid, Runtime>>,
    /// Working out a server's routes and sending them, one at a time, so that
    /// the agent gets them in the order the changes were made.
    sending: tokio::sync::Mutex<()>,
    /// What the connected agent of each server can do.
    agents: Mutex<HashMap<Uuid, Capabilities>>,
}

/// What the connected agent of a server can do with its proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The sign-in gate (`AgentHello::gate`).
    pub gate: bool,
    /// Access tokens through the gate (`AgentHello::gate_tokens`).
    pub gate_tokens: bool,
    /// Protected routes served inside the tunnel (`AgentHello::tunnel`).
    pub tunnel: bool,
    /// Projects that are plain folders (`AgentHello::folders`).
    pub folders: bool,
    /// Response headers on routes (`AgentHello::headers`).
    pub headers: bool,
    /// It runs on the hub's own machine.
    pub local: bool,
    /// Routes to containers (`AgentHello::containers`).
    pub containers: bool,
    /// The access log (`AgentHello::access_log`).
    pub access_log: bool,
    /// Allowed addresses and request size limits (`AgentHello::limits`).
    pub limits: bool,
    /// The security checklist (`AgentHello::security`).
    pub security: bool,
    /// Container stats, shells, deletion and image pruning
    /// (`AgentHello::container_tools`).
    pub container_tools: bool,
    /// Redirects on routes (`AgentHello::redirects`).
    pub redirects: bool,
    /// Backup downloads and dumps of the hub's database
    /// (`AgentHello::backup_files`).
    pub backup_files: bool,
    /// Vulnerability scans (`AgentHello::vulnerabilities`).
    pub vulnerabilities: bool,
    /// One-off scans without a scanner (`AgentHello::one_off_scans`).
    pub one_off_scans: bool,
    /// Traffic counted per route and the access log's top paths
    /// (`AgentHello::traffic`).
    pub traffic: bool,
    /// Finding the programs of its sockets when the network is shown
    /// (`AgentHello::network_on_demand`).
    pub network_on_demand: bool,
    /// Banned addresses at its firewall and proxy (`AgentHello::bans`).
    pub bans: bool,
    /// The agent refuses terminals (`AgentHello::terminal`).
    pub terminal_off: bool,
    /// AI workspaces (`AgentHello::workspaces`).
    pub workspaces: bool,
    /// Its projects' databases (`AgentHello::databases`): none from an older
    /// agent, false when it turns them off.
    pub databases: Option<bool>,
}

#[derive(Debug, Default)]
struct Runtime {
    /// The last state sent to the agent.
    sent: Option<ProxyConfig>,
    /// Requests sent and not answered yet.
    pending: u32,
    /// What the agent said last, and its `seq`.
    status: Option<ProxyStatus>,
    seq: u64,
    /// Since when the agent cannot read the proxy's counters, while so
    /// (`AgentMessage::ProxyCounting`).
    traffic_stopped: Option<Timestamp>,
    /// Since when, without a break, its agent says that it runs and reads its
    /// counters.
    counting_since: Option<Timestamp>,
}

impl Runtime {
    /// After news from the agent at `now`.
    fn note_counting(&mut self, now: Timestamp) {
        let runs = self
            .status
            .as_ref()
            .is_some_and(|s| s.state == ProxyState::Running);
        self.counting_since = if runs && self.traffic_stopped.is_none() {
            self.counting_since.or(Some(now))
        } else {
            None
        };
    }
}

impl Proxies {
    fn with<T>(&self, server_id: Uuid, f: impl FnOnce(&mut Runtime) -> T) -> T {
        let mut servers = self.servers.lock().expect("proxies lock poisoned");
        f(servers.entry(server_id).or_default())
    }

    /// The status and whether a change is on its way, for the overview.
    fn runtime(&self, server_id: Uuid) -> (Option<ProxyStatus>, bool) {
        let servers = self.servers.lock().expect("proxies lock poisoned");
        servers
            .get(&server_id)
            .map_or((None, false), |r| (r.status.clone(), r.pending > 0))
    }

    fn forget(&self, server_id: Uuid) {
        self.servers
            .lock()
            .expect("proxies lock poisoned")
            .remove(&server_id);
    }

    /// Whether the connected agent of the server cannot write the access log;
    /// false when none is connected.
    fn lacks_access_log(&self, server_id: Uuid) -> bool {
        self.agents
            .lock()
            .expect("proxies lock poisoned")
            .get(&server_id)
            .is_some_and(|can| !can.access_log)
    }

    /// What the connected agent of the server can do; nothing when none is.
    pub fn capabilities(&self, server_id: Uuid) -> Capabilities {
        self.agents
            .lock()
            .expect("proxies lock poisoned")
            .get(&server_id)
            .copied()
            .unwrap_or_default()
    }

    fn set_capabilities(&self, server_id: Uuid, can: Option<Capabilities>) {
        let mut agents = self.agents.lock().expect("proxies lock poisoned");
        match can {
            Some(can) => agents.insert(server_id, can),
            None => agents.remove(&server_id),
        };
    }

    /// Since when the connected agent of the server cannot read its proxy's
    /// counters, while so.
    pub fn traffic_stopped(&self, server_id: Uuid) -> Option<Timestamp> {
        let servers = self.servers.lock().expect("proxies lock poisoned");
        servers.get(&server_id).and_then(|r| r.traffic_stopped)
    }

    /// The agent said whether it can read its proxy's counters.
    pub fn counting(&self, server_id: Uuid, stopped_since: Option<Timestamp>) {
        self.with(server_id, |r| {
            r.traffic_stopped = stopped_since;
            r.note_counting(Timestamp::now());
        });
    }

    /// Whether the server's agent has counted what its proxy serves since
    /// `since` without a break: a domain without traffic then had no request.
    pub fn counted_since(&self, server_id: Uuid, since: Timestamp) -> bool {
        let servers = self.servers.lock().expect("proxies lock poisoned");
        let counting = servers.get(&server_id).and_then(|r| r.counting_since);
        drop(servers);
        self.capabilities(server_id).traffic && counting.is_some_and(|at| at <= since)
    }

    /// Keeps what the agent said, unless it already said something newer.
    /// Whether it was kept.
    fn report(&self, server_id: Uuid, seq: u64, status: ProxyStatus) -> bool {
        self.with(server_id, |r| {
            if seq < r.seq {
                return false;
            }
            r.seq = seq;
            r.status = Some(status);
            r.note_counting(Timestamp::now());
            true
        })
    }
}

/// The server's proxy as the web shows it; none when there is no such server.
pub async fn overview(state: &AppState, server_id: Uuid) -> sqlx::Result<Option<ProxyOverview>> {
    let Some((enabled, access_log)) = enabled(&state.db, server_id).await? else {
        return Ok(None);
    };
    let connected = state.agent(server_id).is_some();
    let can = state.proxies.capabilities(server_id);
    let domains = outdated(
        domains::of_server(&state.db, server_id).await?,
        connected,
        can,
    );
    let domains = ordered(domains);
    let (status, applying) = state.proxies.runtime(server_id);
    let headers_unsupported = connected && !can.headers;
    Ok(Some(ProxyOverview {
        server_id,
        enabled,
        status,
        applying,
        domains,
        access_log,
        access_log_outdated: access_log && state.proxies.lacks_access_log(server_id),
        headers_unsupported,
        limits_unsupported: connected && !can.limits,
    }))
}

/// Sends the server's desired proxy to its agent, when connected: when it
/// changed since it was last sent, or anyway with `force`. Tells the web
/// clients; the overview, none when there is no such server or its routes
/// could not be worked out.
pub async fn sync(state: &AppState, server_id: Uuid, force: bool) -> Option<ProxyOverview> {
    send(state, server_id, force).await.unwrap_or(None)
}

/// `sync`, with the error (already logged) when the server's routes could
/// not be worked out.
async fn send(
    state: &AppState,
    server_id: Uuid,
    force: bool,
) -> sqlx::Result<Option<ProxyOverview>> {
    let turn = state.proxies.sending.lock().await;
    let mut overview = match overview(state, server_id).await {
        Ok(Some(overview)) => overview,
        Ok(None) => {
            if let Some(vpn) = &state.vpn {
                vpn.routes.set(server_id, None);
            }
            return Ok(None);
        }
        Err(err) => {
            tracing::warn!(%err, %server_id, "cannot work out the proxy's routes");
            return Err(err);
        }
    };
    let gates = match gate::route_gates(state, server_id).await {
        Ok(gates) => gates,
        Err(err) => {
            tracing::warn!(%err, %server_id, "cannot work out the proxy's gates");
            return Err(err);
        }
    };
    let folders = match folders(state, server_id, &overview).await {
        Ok(folders) => folders,
        Err(err) => {
            tracing::warn!(%err, %server_id, "cannot find the folders of the proxy's containers");
            return Err(err);
        }
    };
    let mut config = desired(&overview, &gates, &folders);
    if state.proxies.capabilities(server_id).bans {
        match bans::active(&state.db).await {
            Ok(banned) => with_bans(&mut config, banned),
            Err(err) => {
                tracing::warn!(%err, %server_id, "cannot read the banned addresses");
                return Err(err);
            }
        }
    }
    if overview.headers_unsupported {
        // Served without them: what is sent is what the agent applies.
        for route in &mut config.routes {
            route.headers.clear();
        }
    }
    with_tunnel(state, server_id, &gates, &mut config).await;
    let sent = state.agent(server_id).and_then(|link| {
        let changed = state.proxies.with(server_id, |r| {
            if !force && r.sent.as_ref() == Some(&config) {
                return false;
            }
            r.sent = Some(config.clone());
            r.pending += 1;
            true
        });
        changed.then(|| {
            let request = link.send_request(AgentRequest::Proxy { config });
            (link, request)
        })
    });
    drop(turn);
    if let Some((link, request)) = sent {
        overview.applying = true;
        let state = state.clone();
        tokio::spawn(async move {
            let result = link.reply(request, APPLY_TIMEOUT).await;
            answered(&state, server_id, &link, result).await;
        });
    }
    state.publish(LiveEvent::ProxyUpdated {
        proxy: overview.clone(),
    });
    Ok(Some(overview))
}

/// The agent answered a `Proxy` request, or did not.
async fn answered(
    state: &AppState,
    server_id: Uuid,
    link: &Arc<AgentLink>,
    result: Result<AgentReply, RequestError>,
) {
    // A newer connection of the server started over.
    if !state
        .agent(server_id)
        .is_some_and(|l| Arc::ptr_eq(&l, link))
    {
        return;
    }
    state
        .proxies
        .with(server_id, |r| r.pending = r.pending.saturating_sub(1));
    match result {
        Ok(AgentReply::Proxy { seq, status }) => reported(state, server_id, seq, status).await,
        Ok(other) => {
            tracing::warn!(?other, %server_id, "unexpected answer to a proxy request");
            publish(state, server_id).await;
        }
        Err(err) => {
            tracing::warn!(?err, %server_id, "the agent did not apply the proxy");
            publish(state, server_id).await;
        }
    }
}

/// The agent said how the proxy is (an answer, or a change of its own).
pub async fn reported(state: &AppState, server_id: Uuid, seq: u64, status: ProxyStatus) {
    if state.proxies.report(server_id, seq, status.clone()) {
        journal(state, server_id, &status).await;
    }
    publish(state, server_id).await;
}

/// The server's agent said hello and is about to be attached: what it can do
/// is known before any route is worked out for it.
pub fn announced(state: &AppState, server_id: Uuid, can: Capabilities) {
    state.proxies.set_capabilities(server_id, Some(can));
}

/// The server's agent connected: it knows nothing of what the previous
/// connection sent, so it gets the whole state again.
pub async fn connected(state: &AppState, server_id: Uuid, can: Capabilities) {
    state.proxies.forget(server_id);
    state.proxies.set_capabilities(server_id, Some(can));
    sync(state, server_id, true).await;
}

/// The server's agent disconnected: how its proxy is, is unknown, and its
/// gate cannot let anyone in: the hub stops relaying to it.
pub async fn disconnected(state: &AppState, server_id: Uuid) {
    state.proxies.forget(server_id);
    state.proxies.set_capabilities(server_id, None);
    if let Some(vpn) = &state.vpn {
        vpn.routes.set(server_id, None);
    }
    publish(state, server_id).await;
}

async fn publish(state: &AppState, server_id: Uuid) {
    match overview(state, server_id).await {
        Ok(Some(proxy)) => state.publish(LiveEvent::ProxyUpdated { proxy }),
        Ok(None) => {}
        Err(err) => tracing::warn!(%err, %server_id, "cannot read the proxy"),
    }
}

// ---------------------------------------------------------------- journal

/// What the journal says of a failure: its kind, and a message when it has
/// one. Two reports of the same failure give the same text.
fn failure(error: &ProxyError) -> (&'static str, Option<String>) {
    match error {
        ProxyError::PortsTaken { holders } => (
            "ports_taken",
            Some(holders.iter().map(holder).collect::<Vec<_>>().join(", ")),
        ),
        ProxyError::NoDocker => ("no_docker", None),
        ProxyError::NoHostRoot => ("no_host_root", None),
        ProxyError::NameTaken => ("name_taken", None),
        ProxyError::Docker { message } => ("docker", Some(message.clone())),
        ProxyError::Caddy { message } => ("caddy", Some(message.clone())),
        ProxyError::Exited { output } => ("exited", Some(output.clone())),
    }
}

/// `80: nginx (1234)`, `443: web-1`.
fn holder(h: &PortHolder) -> String {
    let who = match (&h.container, &h.process, h.pid) {
        (Some(container), _, _) => container.clone(),
        (None, Some(process), Some(pid)) => format!("{process} ({pid})"),
        (None, Some(process), None) => process.clone(),
        (None, None, Some(pid)) => pid.to_string(),
        (None, None, None) => "?".into(),
    };
    format!("{}: {who}", h.port)
}

/// The failure of `status` to tell, when the proxy should run; none when all
/// is well. A running proxy that refused a change failed too.
fn failure_of(status: &ProxyStatus) -> Option<&ProxyError> {
    match status.state {
        ProxyState::Stopped => None,
        ProxyState::Running | ProxyState::Failed | ProxyState::Unavailable => status.error.as_ref(),
    }
}

/// Records a failure of an enabled proxy once: not again while the agent
/// keeps reporting the same one. A proxy running well forgets it.
async fn journal(state: &AppState, server_id: Uuid, status: &ProxyStatus) {
    let key = failure_of(status).map(|e| serde_json::to_string(e).unwrap_or_default());
    let told = match remember_failure(&state.db, server_id, key.as_deref()).await {
        Ok(told) => told,
        Err(err) => {
            tracing::warn!(%err, %server_id, "cannot read the proxy's last failure");
            return;
        }
    };
    if !told {
        return;
    }
    let Some(error) = failure_of(status) else {
        return;
    };
    let (kind, message) = failure(error);
    let entry = Entry::new(ActivityKind::ProxyFailed)
        .server(server_id)
        .detail("error", kind)
        .detail_opt("message", message);
    activity::record(state, entry).await;
}

// -------------------------------------------------------------- database

/// Whether the server's proxy is enabled, and its access log; none when
/// there is no such server.
async fn enabled(db: &PgPool, server_id: Uuid) -> sqlx::Result<Option<(bool, bool)>> {
    sqlx::query_as("SELECT proxy_enabled, proxy_access_log FROM servers WHERE id = $1")
        .bind(server_id)
        .fetch_optional(db)
        .await
}

/// Turns the server's access log on or off: whether it was on before; none
/// when there is no such server.
async fn set_access_log_enabled(
    db: &PgPool,
    server_id: Uuid,
    enabled: bool,
) -> sqlx::Result<Option<bool>> {
    sqlx::query_scalar(
        "UPDATE servers s SET proxy_access_log = $2
         FROM (SELECT id, proxy_access_log FROM servers WHERE id = $1 FOR UPDATE) old
         WHERE s.id = old.id
         RETURNING old.proxy_access_log",
    )
    .bind(server_id)
    .bind(enabled)
    .fetch_optional(db)
    .await
}

/// Enables or disables the server's proxy: whether it was enabled before;
/// none when there is no such server. A change forgets the last failure.
async fn set_enabled(db: &PgPool, server_id: Uuid, enabled: bool) -> sqlx::Result<Option<bool>> {
    sqlx::query_scalar(
        "UPDATE servers s SET proxy_enabled = $2,
             proxy_failure = CASE WHEN old.proxy_enabled = $2 THEN s.proxy_failure END
         FROM (SELECT id, proxy_enabled FROM servers WHERE id = $1 FOR UPDATE) old
         WHERE s.id = old.id
         RETURNING old.proxy_enabled",
    )
    .bind(server_id)
    .bind(enabled)
    .fetch_optional(db)
    .await
}

/// Stores `failure` as the last one of an enabled proxy, none once it runs
/// well: whether it is a new one, to tell. A disabled proxy has nothing to tell.
async fn remember_failure(
    db: &PgPool,
    server_id: Uuid,
    failure: Option<&str>,
) -> sqlx::Result<bool> {
    let changed = sqlx::query(
        "UPDATE servers SET proxy_failure = $2
         WHERE id = $1 AND proxy_enabled AND proxy_failure IS DISTINCT FROM $2",
    )
    .bind(server_id)
    .bind(failure)
    .execute(db)
    .await?;
    Ok(changed.rows_affected() > 0 && failure.is_some())
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::{DomainHeaders, DomainLimits, DomainSticky, HubMessage, ResponseHeader};
    use tokio::sync::mpsc;

    use super::*;
    use crate::{projects::tests::server, vpn::zones};

    /// The routes of domains that lead to ports of the server.
    fn routes(ordered: &[ProxyDomain], gates: &RouteGates) -> Vec<ProxyRoute> {
        super::routes(ordered, gates, &HashMap::new())
    }

    /// What the agent should make of a proxy without routes to containers.
    fn desired(overview: &ProxyOverview, gates: &RouteGates) -> ProxyConfig {
        super::desired(overview, gates, &HashMap::new())
    }

    fn domain(hostname: &str, port: Option<u16>, publication: ProxyPublication) -> ProxyDomain {
        ProxyDomain {
            domain_id: Uuid::new_v4(),
            project_id: Uuid::from_u128(7),
            hostname: hostname.into(),
            port,
            container: None,
            publication,
            protected: false,
            headers: Vec::new(),
            limits: Default::default(),
            sticky: false,
            redirect: None,
        }
    }

    fn overlap(kind: OverlapKind) -> DomainOverlap {
        DomainOverlap {
            kind,
            domain_id: Uuid::new_v4(),
            hostname: "other.example.com".into(),
            project_id: Uuid::new_v4(),
            port: Some(8080),
            container: None,
            redirect: None,
        }
    }

    #[test]
    fn publishes_a_port_that_is_its_projects_alone() {
        use ProxyPublication::*;
        assert_eq!(publication(Some(8080), &[], &[]), Published);
        assert_eq!(publication(None, &[], &[]), NoPort);
        assert_eq!(publication(Some(443), &[], &[]), ProxyPort);
        assert_eq!(publication(Some(80), &[], &[]), ProxyPort);
        assert_eq!(
            publication(Some(8080), &[overlap(OverlapKind::PortShared)], &[]),
            PortShared
        );
        assert_eq!(
            publication(Some(8080), &[], &[DomainProblem::PortOtherProject]),
            PortOtherProject
        );
        // A wildcard and a name below it are fine: the name wins for itself.
        assert_eq!(
            publication(
                Some(8080),
                &[
                    overlap(OverlapKind::Overlap),
                    overlap(OverlapKind::Redundant)
                ],
                &[
                    DomainProblem::PortNotListening,
                    DomainProblem::NotPointingToServer
                ]
            ),
            Published,
            "warnings that are not about whose port it is"
        );
        assert_eq!(
            publication(
                Some(8080),
                &[overlap(OverlapKind::PortShared)],
                &[DomainProblem::PortOtherProject]
            ),
            PortShared,
            "one reason, the first"
        );
    }

    #[test]
    fn routes_exact_names_before_wildcards() {
        use ProxyPublication::*;
        let all = ordered(vec![
            domain("*.example.com", Some(3000), Published),
            domain("zeta.example.org", Some(8080), Published),
            domain("bare.example.org", None, NoPort),
            domain("*.alpha.example", Some(4000), Published),
            domain("api.example.com", Some(8080), Published),
            domain("shared.example.net", Some(9000), PortShared),
        ]);
        let names: Vec<&str> = all.iter().map(|d| d.hostname.as_str()).collect();
        assert_eq!(
            names,
            [
                "api.example.com",
                "zeta.example.org",
                "*.alpha.example",
                "*.example.com",
                "bare.example.org",
                "shared.example.net",
            ]
        );
        let route = |hostname: &str, port| ProxyRoute {
            hostname: hostname.into(),
            port,
            gate: None,
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert_eq!(
            routes(&all, &RouteGates::default()),
            [
                route("api.example.com", 8080),
                route("zeta.example.org", 8080),
                route("*.alpha.example", 4000),
                route("*.example.com", 3000),
            ]
        );
    }

    #[test]
    fn closes_a_name_whose_limits_the_agent_cannot_apply() {
        use ProxyPublication::Published;
        let limited = |hostname: &str, port| ProxyDomain {
            limits: DomainLimits {
                allowed: vec!["203.0.113.0/24".into()],
                max_request_mb: Some(1),
            },
            ..domain(hostname, port, Published)
        };
        let all = ordered(outdated(
            vec![
                domain("*.example.com", Some(3000), Published),
                limited("a.example.com", Some(8080)),
                limited("*.limited.example", Some(4000)),
                domain("b.example.com", Some(8081), Published),
            ],
            true,
            Capabilities {
                gate: true,
                ..Capabilities::default()
            },
        ));
        let gates = RouteGates {
            supported: true,
            ..RouteGates::default()
        };
        let closed = RouteGate {
            open_paths: Vec::new(),
            closed: true,
            tunnel: false,
        };
        let routes = routes(&all, &gates);
        let names: Vec<(&str, Option<&RouteGate>)> = routes
            .iter()
            .map(|r| (r.hostname.as_str(), r.gate.as_ref()))
            .collect();
        // Exact names first: no wildcard above serves the closed one.
        assert_eq!(
            names,
            [
                ("b.example.com", None),
                ("a.example.com", Some(&closed)),
                ("*.example.com", None),
                ("*.limited.example", Some(&closed)),
            ]
        );
        assert!(
            routes
                .iter()
                .all(|r| r.allowed.is_empty() && r.max_request_mb.is_none()),
            "nothing the agent would ignore"
        );
        // An agent without the gate cannot close it: left out.
        let without_gate = routes_of(&all, &RouteGates::default());
        assert_eq!(without_gate, ["b.example.com", "*.example.com"]);
    }

    #[test]
    fn sends_the_sticky_option_of_a_domain_to_its_route() {
        use ProxyPublication::Published;
        let all = [
            ProxyDomain {
                sticky: true,
                ..domain("a.example.com", Some(8080), Published)
            },
            domain("b.example.com", Some(8081), Published),
        ];
        let routes = routes(&all, &RouteGates::default());
        let sticky: Vec<(&str, bool)> = routes
            .iter()
            .map(|r| (r.hostname.as_str(), r.sticky))
            .collect();
        assert_eq!(sticky, [("a.example.com", true), ("b.example.com", false)]);
    }

    fn routes_of(all: &[ProxyDomain], gates: &RouteGates) -> Vec<String> {
        routes(all, gates).into_iter().map(|r| r.hostname).collect()
    }

    #[test]
    fn redirects_through_an_agent_that_can_and_closes_the_name_on_one_that_cannot() {
        use ProxyPublication::Published;
        let to = DomainRedirect {
            to: "https://example.com/".into(),
            permanent: true,
            keep_path: true,
        };
        let redirecting = ProxyDomain {
            redirect: Some(to.clone()),
            headers: vec![hinoko_protocol::ResponseHeader {
                name: "X-Frame-Options".into(),
                value: "DENY".into(),
            }],
            limits: DomainLimits {
                allowed: vec!["203.0.113.0/24".into()],
                max_request_mb: None,
            },
            ..domain("www.example.com", None, Published)
        };
        assert_eq!(
            target_publication(None, None, Some(&to), &[], &[]),
            Published
        );
        let gates = RouteGates {
            supported: true,
            ..RouteGates::default()
        };
        let all = vec![
            redirecting.clone(),
            domain("*.example.com", Some(3000), Published),
        ];
        let can = Capabilities {
            gate: true,
            limits: true,
            redirects: true,
            ..Capabilities::default()
        };
        let served = routes(&ordered(outdated(all.clone(), true, can)), &gates);
        // No port, and no response headers: the proxy answers it.
        assert_eq!(
            served[0],
            ProxyRoute {
                hostname: "www.example.com".into(),
                port: 0,
                gate: None,
                container: None,
                headers: Vec::new(),
                allowed: vec!["203.0.113.0/24".into()],
                max_request_mb: None,
                redirect: Some(to),
                sticky: false,
            }
        );

        // An older agent would send its requests to port 0: closed instead,
        // so the wildcard does not serve it either.
        let old = Capabilities {
            redirects: false,
            ..can
        };
        let all = ordered(outdated(all, true, old));
        assert_eq!(all[1].publication, ProxyPublication::RedirectUnsupported);
        let routes = routes(&all, &gates);
        assert_eq!(
            routes
                .iter()
                .map(|r| (r.hostname.as_str(), r.gate.as_ref().map(|g| g.closed)))
                .collect::<Vec<_>>(),
            [("www.example.com", Some(true)), ("*.example.com", None)]
        );
        assert!(routes.iter().all(|r| r.redirect.is_none()));
        // An agent without the gate cannot close it: left out.
        assert_eq!(routes_of(&all, &RouteGates::default()), ["*.example.com"]);
    }

    #[test]
    fn sends_no_routes_while_disabled() {
        let overview = |enabled| ProxyOverview {
            server_id: Uuid::nil(),
            enabled,
            status: None,
            applying: false,
            access_log: false,
            access_log_outdated: false,
            domains: vec![domain(
                "a.example.com",
                Some(8080),
                ProxyPublication::Published,
            )],
            headers_unsupported: false,
            limits_unsupported: false,
        };
        let gates = RouteGates::default();
        assert_eq!(desired(&overview(true), &gates).routes.len(), 1);
        assert_eq!(desired(&overview(false), &gates), ProxyConfig::default());
    }

    #[test]
    fn gives_banned_addresses_no_answer_with_cloudflare_trusted_to_name_them() {
        let overview = |enabled| ProxyOverview {
            server_id: Uuid::nil(),
            enabled,
            status: None,
            applying: false,
            access_log: false,
            access_log_outdated: false,
            domains: vec![domain(
                "a.example.com",
                Some(8080),
                ProxyPublication::Published,
            )],
            headers_unsupported: false,
            limits_unsupported: false,
        };
        let gates = RouteGates::default();
        let ban = BannedAddress {
            address: "203.0.113.7".into(),
            until: "2026-12-14T10:00:00Z".parse().unwrap(),
        };
        let mut config = desired(&overview(true), &gates);
        assert!(config.banned.is_empty() && config.trusted_proxies.is_empty());
        with_bans(&mut config, vec![ban.clone()]);
        assert_eq!(config.banned, std::slice::from_ref(&ban));
        assert_eq!(config.trusted_proxies, cdn::trusted_proxies());

        // A stopped proxy answers nobody anyway; no ban, nothing changes.
        let mut stopped = desired(&overview(false), &gates);
        with_bans(&mut stopped, vec![ban]);
        assert_eq!(stopped, ProxyConfig::default());
        let mut none = desired(&overview(true), &gates);
        with_bans(&mut none, Vec::new());
        assert_eq!(none, desired(&overview(true), &gates));
    }

    #[test]
    fn sends_the_access_log_only_to_an_agent_that_has_it() {
        let overview = |access_log, access_log_outdated| ProxyOverview {
            server_id: Uuid::nil(),
            enabled: true,
            status: None,
            applying: false,
            access_log,
            access_log_outdated,
            domains: Vec::new(),
            headers_unsupported: false,
            limits_unsupported: false,
        };
        let gates = RouteGates::default();
        assert!(desired(&overview(true, false), &gates).access_log);
        assert!(!desired(&overview(true, true), &gates).access_log);
        assert!(!desired(&overview(false, false), &gates).access_log);
    }

    #[test]
    fn puts_the_gate_in_front_of_protected_domains_only_for_an_agent_that_has_it() {
        let project = Uuid::from_u128(7);
        let protected = |hostname: &str| ProxyDomain {
            protected: true,
            ..domain(hostname, Some(8080), ProxyPublication::Published)
        };
        let overview = ProxyOverview {
            server_id: Uuid::nil(),
            enabled: true,
            status: None,
            applying: false,
            access_log: false,
            access_log_outdated: false,
            domains: vec![
                protected("admin.example.com"),
                domain("www.example.com", Some(3000), ProxyPublication::Published),
            ],
            headers_unsupported: false,
            limits_unsupported: false,
        };
        let mut gates = RouteGates {
            supported: true,
            closed: false,
            tunnel: None,
            zones: zones::for_tests(&["example.com"]),
            entry: Some("https://hinoko.example.com/api/gate/authorize".into()),
            open_paths: HashMap::from([(project, vec!["/health".to_owned()])]),
        };
        let config = desired(&overview, &gates);
        assert_eq!(
            config.routes[0].gate,
            Some(RouteGate {
                open_paths: vec!["/health".into()],
                closed: false,
                tunnel: false,
            })
        );
        assert_eq!(config.routes[1].gate, None);
        assert_eq!(
            config.gate_url.as_deref(),
            Some("https://hinoko.example.com/api/gate/authorize")
        );

        // Tunnel-only: closed to everyone, nothing left open.
        gates.closed = true;
        let config = desired(&overview, &gates);
        assert_eq!(
            config.routes[0].gate,
            Some(RouteGate {
                open_paths: Vec::new(),
                closed: true,
                tunnel: false,
            })
        );

        // Tunnel-only, and the hub relays its visitors: served to them alone,
        // open paths included.
        gates.tunnel = Some(gate::TunnelPath {
            dial: "10.73.0.2".parse().unwrap(),
            relay: "10.73.0.1".parse().unwrap(),
            subnet: "10.73.0.0/24".into(),
        });
        let config = desired(&overview, &gates);
        assert_eq!(
            config.routes[0].gate,
            Some(RouteGate {
                open_paths: vec!["/health".into()],
                closed: true,
                tunnel: true,
            })
        );
        assert_eq!(config.routes[1].gate, None);
        assert_eq!(
            config.tunnel,
            Some(ProxyTunnel {
                relay: "10.73.0.1".into(),
                subnet: "10.73.0.0/24".into(),
                certificates: Vec::new(),
            })
        );
        assert_eq!(tunnel_names(&config), ["admin.example.com"]);

        // Outside the tunnel's zones: closed to its visitors too.
        gates.zones = zones::for_tests(&["example.org"]);
        let config = desired(&overview, &gates);
        assert_eq!(
            config.routes[0].gate,
            Some(RouteGate {
                open_paths: Vec::new(),
                closed: true,
                tunnel: false,
            })
        );
        assert_eq!(config.tunnel, None);
        assert!(tunnel_names(&config).is_empty());
        gates.zones = zones::for_tests(&["example.com"]);
        gates.tunnel = None;

        // An older agent would serve it to anyone: it is left out.
        gates.supported = false;
        let config = desired(&overview, &gates);
        let hosts: Vec<&str> = config.routes.iter().map(|r| r.hostname.as_str()).collect();
        assert_eq!(hosts, ["www.example.com"]);
        assert_eq!(config.gate_url, None, "no gate, no entry");
    }

    #[test]
    fn tells_a_failure_the_same_way_each_time() {
        let taken = ProxyError::PortsTaken {
            holders: vec![
                PortHolder {
                    port: 80,
                    container: None,
                    process: Some("nginx".into()),
                    pid: Some(1234),
                },
                PortHolder {
                    port: 443,
                    container: Some("web-1".into()),
                    process: Some("docker-proxy".into()),
                    pid: Some(99),
                },
            ],
        };
        assert_eq!(
            failure(&taken),
            ("ports_taken", Some("80: nginx (1234), 443: web-1".into()))
        );
        assert_eq!(failure(&ProxyError::NoDocker), ("no_docker", None));
        let running = |error| ProxyStatus {
            state: ProxyState::Running,
            error,
            image: None,
            containers: Vec::new(),
        };
        assert!(failure_of(&running(None)).is_none());
        assert!(failure_of(&running(Some(ProxyError::NoDocker))).is_some());
        let stopped = ProxyStatus {
            state: ProxyState::Stopped,
            error: Some(ProxyError::NoDocker),
            image: None,
            containers: Vec::new(),
        };
        assert!(failure_of(&stopped).is_none(), "disabled: nothing to tell");
    }

    #[test]
    fn keeps_since_when_an_agent_cannot_count_while_it_is_connected() {
        let proxies = Proxies::default();
        let id = Uuid::new_v4();
        assert_eq!(proxies.traffic_stopped(id), None);
        let since: Timestamp = "2026-12-14T10:00:02Z".parse().unwrap();
        proxies.counting(id, Some(since));
        assert_eq!(proxies.traffic_stopped(id), Some(since));
        proxies.counting(id, None);
        assert_eq!(proxies.traffic_stopped(id), None);
        // A new connection counts until its agent says otherwise.
        proxies.counting(id, Some(since));
        proxies.forget(id);
        assert_eq!(proxies.traffic_stopped(id), None);
    }

    fn status(state: ProxyState) -> ProxyStatus {
        ProxyStatus {
            state,
            error: None,
            image: None,
            containers: Vec::new(),
        }
    }

    #[test]
    fn tells_since_when_a_running_proxy_is_counted() {
        let proxies = Proxies::default();
        let id = Uuid::new_v4();
        let counted = || proxies.counted_since(id, Timestamp::now());
        let can = |traffic| Capabilities {
            traffic,
            ..Capabilities::default()
        };
        proxies.set_capabilities(id, Some(can(true)));
        assert!(!counted(), "connected, its proxy still unknown");
        let before = Timestamp::now() - time::Duration::seconds(1);
        proxies.report(id, 1, status(ProxyState::Running));
        assert!(counted());
        assert!(!proxies.counted_since(id, before), "not for so long");

        // Its counters cannot be read, then can again.
        proxies.counting(id, Some(before));
        assert!(!counted());
        proxies.counting(id, None);
        assert!(counted());
        assert!(!proxies.counted_since(id, before));

        proxies.report(id, 2, status(ProxyState::Failed));
        assert!(!counted(), "it does not run");
        proxies.report(id, 3, status(ProxyState::Running));
        assert!(counted());
        proxies.set_capabilities(id, Some(can(false)));
        assert!(!counted(), "an agent too old to count");
        proxies.set_capabilities(id, Some(can(true)));
        proxies.forget(id);
        assert!(!counted(), "disconnected");
    }

    #[test]
    fn keeps_the_newest_status() {
        let proxies = Proxies::default();
        let id = Uuid::new_v4();
        assert!(proxies.report(id, 2, status(ProxyState::Running)));
        assert!(
            !proxies.report(id, 1, status(ProxyState::Failed)),
            "an older answer, read late"
        );
        assert_eq!(
            proxies.runtime(id).0.map(|s| s.state),
            Some(ProxyState::Running)
        );
        proxies.forget(id);
        assert_eq!(proxies.runtime(id), (None, false));
        assert!(
            proxies.report(id, 1, status(ProxyState::Stopped)),
            "a new connection"
        );
    }

    /// Adds a project with one domain per `(hostname, port)`.
    async fn project_with(
        db: &PgPool,
        server_id: Uuid,
        path: &str,
        domains: &[(&str, Option<i32>)],
    ) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', $3, 'ready')")
            .bind(id)
            .bind(server_id)
            .bind(path)
            .execute(db)
            .await
            .unwrap();
        for (hostname, port) in domains {
            sqlx::query(
                "INSERT INTO domains (id, project_id, hostname, port) VALUES ($1, $2, $3, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(hostname)
            .bind(port)
            .execute(db)
            .await
            .unwrap();
        }
        id
    }

    fn user() -> CurrentUser {
        CurrentUser {
            id: Uuid::new_v4(),
            username: "ada".into(),
            role: hinoko_protocol::AccountRole::Admin,
            preferences: Default::default(),
            session_id: Uuid::new_v4(),
        }
    }

    /// Enables or disables the server's proxy as a signed-in user would.
    async fn switch(state: &AppState, server_id: Uuid, enabled: bool) -> ProxyOverview {
        let user = user();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin')",
        )
        .bind(user.id)
        .bind(format!("ada-{}", user.id.simple()))
        .execute(&state.db)
        .await
        .unwrap();
        set(
            State(state.clone()),
            Extension(user),
            Path(server_id),
            Json(ProxySetting { enabled }),
        )
        .await
        .unwrap()
        .0
    }

    /// The next proxy request the agent got.
    fn next_config(agent: &mut mpsc::UnboundedReceiver<HubMessage>) -> Option<(u64, ProxyConfig)> {
        match agent.try_recv() {
            Ok(HubMessage::Request {
                id,
                request: AgentRequest::Proxy { config },
            }) => Some((id, config)),
            Ok(other) => panic!("unexpected message {other:?}"),
            Err(_) => None,
        }
    }

    async fn kinds(db: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
            .fetch_all(db)
            .await
            .unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn enabling_pushes_the_routes_and_is_journaled(db: PgPool) {
        let server_id = server(&db).await;
        project_with(
            &db,
            server_id,
            "/srv/a",
            &[
                ("*.example.com", Some(3000)),
                ("app.example.com", Some(8080)),
                ("bare.example.com", None),
            ],
        )
        .await;
        let state = AppState::new(db.clone(), false);
        let (tx, mut agent) = mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        state.attach_agent(server_id, link.clone());

        // Disabled: the agent learns it on connect, with no routes.
        connected(
            &state,
            server_id,
            Capabilities {
                gate: true,
                ..Capabilities::default()
            },
        )
        .await;
        let (first, config) = next_config(&mut agent).unwrap();
        assert_eq!(config, ProxyConfig::default());
        let stopped = ProxyStatus {
            state: ProxyState::Stopped,
            error: None,
            image: None,
            containers: Vec::new(),
        };
        link.resolve(
            first,
            AgentReply::Proxy {
                seq: 1,
                status: stopped,
            },
        );

        let overview = switch(&state, server_id, true).await;
        assert!(overview.enabled && overview.applying);
        let (id, config) = next_config(&mut agent).unwrap();
        assert!(config.enabled);
        let hosts: Vec<&str> = config.routes.iter().map(|r| r.hostname.as_str()).collect();
        assert_eq!(hosts, ["app.example.com", "*.example.com"]);
        assert_eq!(
            overview
                .domains
                .last()
                .map(|d| (d.hostname.as_str(), d.publication)),
            Some(("bare.example.com", ProxyPublication::NoPort))
        );
        assert_eq!(kinds(&db).await, ["proxy_enabled"]);

        // The agent answers: running.
        let running = ProxyStatus {
            state: ProxyState::Running,
            error: None,
            image: Some("caddy:2".into()),
            containers: Vec::new(),
        };
        link.resolve(
            id,
            AgentReply::Proxy {
                seq: 2,
                status: running.clone(),
            },
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = overview_of(&state, server_id).await;
        assert_eq!((now.status, now.applying), (Some(running), false));

        // Nothing changed: nothing is sent; a change of route is.
        assert!(sync(&state, server_id, false).await.is_some());
        assert!(next_config(&mut agent).is_none());
        sqlx::query("UPDATE domains SET port = 4000 WHERE hostname = 'bare.example.com'")
            .execute(&db)
            .await
            .unwrap();
        sync(&state, server_id, false).await;
        let (_, config) = next_config(&mut agent).unwrap();
        assert_eq!(config.routes.len(), 3);

        // Enabling again only applies again; disabling is journaled.
        switch(&state, server_id, true).await;
        assert!(next_config(&mut agent).is_some());
        switch(&state, server_id, false).await;
        assert_eq!(next_config(&mut agent).unwrap().1, ProxyConfig::default());
        assert_eq!(kinds(&db).await, ["proxy_enabled", "proxy_disabled"]);
        let err = set(
            State(state.clone()),
            Extension(user()),
            Path(Uuid::new_v4()),
            Json(ProxySetting { enabled: true }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    /// Turns the access log on or off as a signed-in user would.
    async fn log_access(state: &AppState, server_id: Uuid, enabled: bool) -> ProxyOverview {
        let user = user();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin')",
        )
        .bind(user.id)
        .bind(format!("ada-{}", user.id.simple()))
        .execute(&state.db)
        .await
        .unwrap();
        set_access_log(
            State(state.clone()),
            Extension(user),
            Path(server_id),
            Json(ProxyAccessLogSetting { enabled }),
        )
        .await
        .unwrap()
        .0
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_access_log_is_sent_live_and_journaled(db: PgPool) {
        let server_id = server(&db).await;
        project_with(&db, server_id, "/srv/a", &[("app.example.com", Some(8080))]).await;
        let state = AppState::new(db.clone(), false);
        let (tx, mut agent) = mpsc::unbounded_channel();
        state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
        let can = Capabilities {
            access_log: true,
            ..Capabilities::default()
        };
        connected(&state, server_id, can).await;
        next_config(&mut agent).unwrap();
        switch(&state, server_id, true).await;
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(config.enabled && !config.access_log, "off by default");

        // On: sent at once, without a restart, and journaled.
        let overview = log_access(&state, server_id, true).await;
        assert!(overview.access_log && !overview.access_log_outdated);
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(config.enabled && config.access_log);
        assert_eq!(config.routes.len(), 1, "the routes stay");
        // The same value again: nothing is sent or journaled.
        log_access(&state, server_id, true).await;
        assert!(next_config(&mut agent).is_none());
        assert!(overview_of(&state, server_id).await.access_log);

        let overview = log_access(&state, server_id, false).await;
        assert!(!overview.access_log);
        assert!(!next_config(&mut agent).unwrap().1.access_log);
        assert_eq!(
            kinds(&db).await,
            [
                "proxy_enabled",
                "proxy_access_log_enabled",
                "proxy_access_log_disabled"
            ]
        );

        // An agent that cannot write it is not sent it, and the web is told.
        connected(&state, server_id, Capabilities::default()).await;
        next_config(&mut agent).unwrap();
        let overview = log_access(&state, server_id, true).await;
        assert!(overview.access_log && overview.access_log_outdated);
        assert!(next_config(&mut agent).is_none(), "nothing changed for it");
        // Off the server, nobody is outdated.
        disconnected(&state, server_id).await;
        let overview = overview_of(&state, server_id).await;
        assert!(overview.access_log && !overview.access_log_outdated);

        let err = set_access_log(
            State(state.clone()),
            Extension(user()),
            Path(Uuid::new_v4()),
            Json(ProxyAccessLogSetting { enabled: true }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    async fn overview_of(state: &AppState, server_id: Uuid) -> ProxyOverview {
        overview(state, server_id).await.unwrap().unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn journals_each_failure_once(db: PgPool) {
        let server_id = server(&db).await;
        let state = AppState::new(db.clone(), false);
        let failed = |port| ProxyStatus {
            state: ProxyState::Failed,
            error: Some(ProxyError::PortsTaken {
                holders: vec![PortHolder {
                    port,
                    container: None,
                    process: Some("nginx".into()),
                    pid: Some(1),
                }],
            }),
            image: None,
            containers: Vec::new(),
        };
        // Disabled: a failure is nobody's business.
        reported(&state, server_id, 1, failed(80)).await;
        assert!(kinds(&db).await.is_empty());

        set_enabled(&db, server_id, true).await.unwrap();
        reported(&state, server_id, 2, failed(80)).await;
        reported(&state, server_id, 3, failed(80)).await;
        assert_eq!(kinds(&db).await, ["proxy_failed"], "the same failure");
        reported(&state, server_id, 4, failed(443)).await;
        assert_eq!(kinds(&db).await.len(), 2, "another one");
        let running = ProxyStatus {
            state: ProxyState::Running,
            error: None,
            image: None,
            containers: Vec::new(),
        };
        reported(&state, server_id, 5, running).await;
        reported(&state, server_id, 6, failed(443)).await;
        assert_eq!(kinds(&db).await.len(), 3, "failing again after running");

        let details: serde_json::Value =
            sqlx::query_scalar("SELECT details FROM activity ORDER BY id DESC LIMIT 1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(details["error"], "ports_taken");
        assert_eq!(details["message"], "443: nginx (1)");

        // Disabling forgets it: enabled again, the same failure is told again.
        set_enabled(&db, server_id, false).await.unwrap();
        set_enabled(&db, server_id, true).await.unwrap();
        reported(&state, server_id, 7, failed(443)).await;
        assert_eq!(kinds(&db).await.len(), 4);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn domains_say_whether_the_proxy_serves_them(db: PgPool) {
        let server_id = server(&db).await;
        let a = project_with(&db, server_id, "/srv/a", &[("a.example.com", Some(8080))]).await;
        project_with(
            &db,
            server_id,
            "/srv/b",
            &[("b.example.com", Some(8080)), ("c.example.com", Some(3000))],
        )
        .await;
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();

        let found = domains::of_server(&db, server_id).await.unwrap();
        let of = |name: &str| {
            found
                .iter()
                .find(|d| d.hostname == name)
                .unwrap()
                .publication
        };
        assert_eq!(of("a.example.com"), ProxyPublication::PortShared);
        assert_eq!(of("b.example.com"), ProxyPublication::PortShared);
        assert_eq!(of("c.example.com"), ProxyPublication::Published);
        assert!(
            domains::of_server(&db, Uuid::new_v4())
                .await
                .unwrap()
                .is_empty()
        );

        // Enabling tells every domain of the server; they carry it.
        switch(&state, server_id, true).await;
        let mut told = Vec::new();
        while let Ok(message) = live.try_recv() {
            if let LiveEvent::DomainUpdated { domain } = &message.event {
                told.push((domain.hostname.clone(), domain.proxy));
            }
        }
        told.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            told,
            [
                (
                    "a.example.com".to_owned(),
                    Some(ProxyPublication::PortShared)
                ),
                (
                    "b.example.com".to_owned(),
                    Some(ProxyPublication::PortShared)
                ),
                (
                    "c.example.com".to_owned(),
                    Some(ProxyPublication::Published)
                ),
            ]
        );
        // The project's other domains have it removed with it.
        sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(a)
            .execute(&db)
            .await
            .unwrap();
        let routes = routes(
            &overview_of(&state, server_id).await.domains,
            &RouteGates::default(),
        );
        assert_eq!(routes.len(), 2, "b.example.com has its port to itself now");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn response_headers_reach_the_agent_that_can_set_them(db: PgPool) {
        let server_id = server(&db).await;
        let project =
            project_with(&db, server_id, "/srv/a", &[("a.example.com", Some(8080))]).await;
        let domain_id: Uuid = sqlx::query_scalar("SELECT id FROM domains WHERE project_id = $1")
            .bind(project)
            .fetch_one(&db)
            .await
            .unwrap();
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        switch(&state, server_id, true).await;
        let (tx, mut agent) = mpsc::unbounded_channel();
        state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
        let can = Capabilities {
            gate: true,
            headers: true,
            ..Capabilities::default()
        };
        connected(&state, server_id, can).await;
        assert!(
            next_config(&mut agent).unwrap().1.routes[0]
                .headers
                .is_empty()
        );

        let put = |rows: &[(&str, &str)]| {
            let state = state.clone();
            let body = DomainHeaders {
                headers: rows
                    .iter()
                    .map(|(name, value)| ResponseHeader {
                        name: (*name).into(),
                        value: (*value).into(),
                    })
                    .collect(),
            };
            async move {
                let user = user();
                sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin') ON CONFLICT DO NOTHING")
                    .bind(user.id)
                    .bind(format!("ada-{}", user.id.simple()))
                    .execute(&state.db)
                    .await
                    .unwrap();
                domains::set_headers(State(state), Extension(user), Path(domain_id), Json(body))
                    .await
            }
        };
        let rows = [
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ];
        let summary = put(&rows).await.unwrap().0;
        assert_eq!(
            summary
                .headers
                .iter()
                .map(|h| h.name.as_str())
                .collect::<Vec<_>>(),
            ["X-Frame-Options", "Referrer-Policy"]
        );
        let (_, config) = next_config(&mut agent).unwrap();
        assert_eq!(config.routes[0].headers, summary.headers);
        let mut told = false;
        while let Ok(message) = live.try_recv() {
            told |= matches!(&message.event, LiveEvent::DomainUpdated { domain } if domain.headers.len() == 2);
        }
        assert!(told, "the web clients are told");
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM activity WHERE kind = 'domain_headers_changed'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(details["headers"], "X-Frame-Options,Referrer-Policy");
        assert_eq!(details["domain"], "a.example.com");
        assert!(
            !details.to_string().contains("DENY"),
            "values are not journaled"
        );

        // The same list again: nothing is sent or journaled.
        let _ = put(&rows).await.unwrap();
        assert!(next_config(&mut agent).is_none());
        assert_eq!(
            kinds(&db)
                .await
                .iter()
                .filter(|k| *k == "domain_headers_changed")
                .count(),
            1
        );

        // Refused: nothing changes.
        let refused = put(&[("Server", "x")]).await.unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            overview_of(&state, server_id).await.domains[0]
                .headers
                .len(),
            2
        );
        let unknown = domains::set_headers(
            State(state.clone()),
            Extension(user()),
            Path(Uuid::new_v4()),
            Json(DomainHeaders {
                headers: Vec::new(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(unknown).status(),
            axum::http::StatusCode::NOT_FOUND
        );

        // An agent too old for them still gets the route, without them.
        connected(
            &state,
            server_id,
            Capabilities {
                headers: false,
                ..can
            },
        )
        .await;
        let overview = overview_of(&state, server_id).await;
        assert!(overview.headers_unsupported);
        assert_eq!(overview.domains[0].headers.len(), 2, "kept, to show");
        let (_, config) = next_config(&mut agent).unwrap();
        assert_eq!(config.routes.len(), 1);
        assert!(config.routes[0].headers.is_empty());
        connected(&state, server_id, can).await;
        assert!(!overview_of(&state, server_id).await.headers_unsupported);
        assert_eq!(
            next_config(&mut agent).unwrap().1.routes[0].headers.len(),
            2
        );

        // Cleared: back to none, journaled without names.
        let _ = put(&[("", "")]).await.unwrap();
        assert!(
            next_config(&mut agent).unwrap().1.routes[0]
                .headers
                .is_empty()
        );
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM activity WHERE kind = 'domain_headers_changed' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(details.get("headers").is_none());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_sticky_option_reaches_the_agent_and_the_journal(db: PgPool) {
        let server_id = server(&db).await;
        let project =
            project_with(&db, server_id, "/srv/a", &[("a.example.com", Some(8080))]).await;
        let domain_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM domains WHERE project_id = $1 AND hostname = 'a.example.com'",
        )
        .bind(project)
        .fetch_one(&db)
        .await
        .unwrap();
        let state = AppState::new(db.clone(), false);
        switch(&state, server_id, true).await;
        let (tx, mut agent) = mpsc::unbounded_channel();
        state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
        connected(&state, server_id, Capabilities::default()).await;
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(!config.routes[0].sticky, "off by default");

        let user = user();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin') ON CONFLICT DO NOTHING")
            .bind(user.id)
            .bind(format!("ada-{}", user.id.simple()))
            .execute(&db)
            .await
            .unwrap();
        let put = |sticky: bool| {
            domains::set_sticky(
                State(state.clone()),
                Extension(user.clone()),
                Path(domain_id),
                Json(DomainSticky { sticky }),
            )
        };
        assert!(put(true).await.unwrap().0.sticky);
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(config.routes[0].sticky);
        let details: serde_json::Value =
            sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'domain_sticky_changed'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(details["domain"], "a.example.com");
        assert_eq!(details["sticky"], "true");

        // Unchanged: nothing is sent or journaled.
        let _ = put(true).await.unwrap();
        assert!(next_config(&mut agent).is_none());

        assert!(!put(false).await.unwrap().0.sticky);
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(!config.routes[0].sticky);
        let unknown = domains::set_sticky(
            State(state.clone()),
            Extension(user.clone()),
            Path(Uuid::new_v4()),
            Json(DomainSticky { sticky: true }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(unknown).status(),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn limits_reach_only_an_agent_that_applies_them(db: PgPool) {
        let server_id = server(&db).await;
        let project = project_with(
            &db,
            server_id,
            "/srv/a",
            &[("a.example.com", Some(8080)), ("b.example.com", Some(8081))],
        )
        .await;
        let domain_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM domains WHERE project_id = $1 AND hostname = 'a.example.com'",
        )
        .bind(project)
        .fetch_one(&db)
        .await
        .unwrap();
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        switch(&state, server_id, true).await;
        let (tx, mut agent) = mpsc::unbounded_channel();
        state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
        let can = Capabilities {
            limits: true,
            ..Capabilities::default()
        };
        connected(&state, server_id, can).await;
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(
            config.trusted_proxies.is_empty(),
            "no allowed addresses yet"
        );

        let put = |allowed: &[&str], max_request_mb: Option<u32>| {
            let state = state.clone();
            let body = DomainLimits {
                allowed: allowed.iter().map(|a| (*a).to_owned()).collect(),
                max_request_mb,
            };
            async move {
                let user = user();
                sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin') ON CONFLICT DO NOTHING")
                    .bind(user.id)
                    .bind(format!("ada-{}", user.id.simple()))
                    .execute(&state.db)
                    .await
                    .unwrap();
                domains::set_limits(State(state), Extension(user), Path(domain_id), Json(body))
                    .await
            }
        };
        let summary = put(&["203.0.113.9/24", " 2001:db8::1 ", ""], Some(5))
            .await
            .unwrap()
            .0;
        let stored = DomainLimits {
            allowed: vec!["203.0.113.0/24".into(), "2001:db8::1".into()],
            max_request_mb: Some(5),
        };
        assert_eq!(summary.limits, stored);
        let (_, config) = next_config(&mut agent).unwrap();
        let a = config
            .routes
            .iter()
            .find(|r| r.hostname == "a.example.com")
            .unwrap();
        assert_eq!(a.allowed, stored.allowed);
        assert_eq!(a.max_request_mb, Some(5));
        let b = config
            .routes
            .iter()
            .find(|r| r.hostname == "b.example.com")
            .unwrap();
        assert!(b.allowed.is_empty() && b.max_request_mb.is_none());
        assert_eq!(
            config.trusted_proxies,
            cdn::trusted_proxies(),
            "the visitor behind Cloudflare is the one matched"
        );
        let mut told = false;
        while let Ok(message) = live.try_recv() {
            told |= matches!(&message.event, LiveEvent::DomainUpdated { domain } if domain.limits == stored);
        }
        assert!(told, "the web clients are told");
        let details: serde_json::Value =
            sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'domain_limits_changed'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(details["domain"], "a.example.com");
        assert_eq!(details["addresses"], "203.0.113.0/24, 2001:db8::1");
        assert_eq!(details["max_request_mb"], "5");

        // The same limits, written another way: nothing is sent or journaled.
        let _ = put(
            &["203.0.113.0/24", "2001:db8::1/128", "203.0.113.0/24"],
            Some(5),
        )
        .await
        .unwrap();
        assert!(next_config(&mut agent).is_none());
        assert_eq!(
            kinds(&db)
                .await
                .iter()
                .filter(|k| *k == "domain_limits_changed")
                .count(),
            1
        );

        // Refused: nothing changes.
        for (allowed, mb) in [
            (vec!["example.com", "10.0.0.0/33"], None),
            (vec!["10.0.0.1"], Some(0)),
        ] {
            let refused = put(&allowed[..], mb).await.unwrap_err();
            assert_eq!(
                axum::response::IntoResponse::into_response(refused).status(),
                axum::http::StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        assert!(next_config(&mut agent).is_none());
        let unknown = domains::set_limits(
            State(state.clone()),
            Extension(user()),
            Path(Uuid::new_v4()),
            Json(DomainLimits::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(unknown).status(),
            axum::http::StatusCode::NOT_FOUND
        );

        // An agent too old for them would serve the domain to anyone: it is
        // left out, the other one stays.
        connected(&state, server_id, Capabilities::default()).await;
        let overview = overview_of(&state, server_id).await;
        assert!(overview.limits_unsupported);
        let publication = |hostname: &str| {
            overview
                .domains
                .iter()
                .find(|d| d.hostname == hostname)
                .unwrap()
                .publication
        };
        assert_eq!(
            publication("a.example.com"),
            ProxyPublication::LimitsUnsupported
        );
        assert_eq!(publication("b.example.com"), ProxyPublication::Published);
        let (_, config) = next_config(&mut agent).unwrap();
        assert_eq!(
            config
                .routes
                .iter()
                .map(|r| r.hostname.as_str())
                .collect::<Vec<_>>(),
            ["b.example.com"]
        );
        assert!(config.trusted_proxies.is_empty());

        // One with the gate closes its name instead, so that no wildcard
        // above serves it.
        let gate = Capabilities {
            gate: true,
            ..Capabilities::default()
        };
        connected(&state, server_id, gate).await;
        let (_, config) = next_config(&mut agent).unwrap();
        let closed = RouteGate {
            open_paths: Vec::new(),
            closed: true,
            tunnel: false,
        };
        let routes: Vec<(&str, Option<&RouteGate>, &[String])> = config
            .routes
            .iter()
            .map(|r| (r.hostname.as_str(), r.gate.as_ref(), r.allowed.as_slice()))
            .collect();
        assert_eq!(
            routes,
            [
                ("b.example.com", None, &[][..]),
                ("a.example.com", Some(&closed), &[][..]),
            ]
        );
        assert!(config.trusted_proxies.is_empty());
        assert!(config.routes[1].max_request_mb.is_none());
        assert!(overview_of(&state, server_id).await.limits_unsupported);

        // A size limit alone does not need Cloudflare's ranges.
        connected(&state, server_id, can).await;
        while next_config(&mut agent).is_some() {}
        let _ = put(&[], Some(1)).await.unwrap();
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(config.trusted_proxies.is_empty());
        assert_eq!(config.routes[0].max_request_mb, Some(1));

        // Cleared: back to anyone, journaled without addresses nor size.
        let _ = put(&[], None).await.unwrap();
        let (_, config) = next_config(&mut agent).unwrap();
        assert!(
            config
                .routes
                .iter()
                .all(|r| r.allowed.is_empty() && r.max_request_mb.is_none())
        );
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM activity WHERE kind = 'domain_limits_changed' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(details.get("addresses").is_none());
        assert!(details.get("max_request_mb").is_none());
    }

    #[tokio::test]
    async fn an_answer_to_an_old_connection_is_dropped() {
        let pool = PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
        let state = AppState::new(pool, false);
        let id = Uuid::new_v4();
        let (tx, _rx) = mpsc::unbounded_channel();
        let old = Arc::new(AgentLink::new(tx));
        let (tx, _rx2) = mpsc::unbounded_channel();
        state.attach_agent(id, Arc::new(AgentLink::new(tx)));
        state.proxies.with(id, |r| r.pending = 1);
        let status = ProxyStatus {
            state: ProxyState::Running,
            error: None,
            image: None,
            containers: Vec::new(),
        };
        answered(&state, id, &old, Ok(AgentReply::Proxy { seq: 9, status })).await;
        assert_eq!(state.proxies.runtime(id), (None, true));
    }

    fn to_container(hostname: &str, project_id: Uuid, service: &str, port: u16) -> ProxyDomain {
        ProxyDomain {
            project_id,
            container: Some(DomainContainer {
                service: service.into(),
                port,
            }),
            ..domain(hostname, None, ProxyPublication::Published)
        }
    }

    #[test]
    fn a_container_is_published_unless_the_agent_cannot_route_to_it() {
        let web = DomainContainer {
            service: "web".into(),
            port: 80,
        };
        let shared = [overlap(OverlapKind::PortShared)];
        let problems = [DomainProblem::PortOtherProject];
        assert_eq!(
            target_publication(None, Some(&web), None, &shared, &problems),
            ProxyPublication::Published
        );
        assert_eq!(
            target_publication(Some(8080), None, None, &shared, &[]),
            ProxyPublication::PortShared
        );
        assert_eq!(
            target_publication(None, None, None, &[], &[]),
            ProxyPublication::NoPort
        );

        let all = vec![
            to_container("app.example.com", Uuid::from_u128(7), "web", 80),
            domain("port.example.com", Some(3000), ProxyPublication::Published),
        ];
        let can = Capabilities {
            containers: true,
            ..Capabilities::default()
        };
        assert_eq!(outdated(all.clone(), true, can), all);
        // No agent: what it can do is unknown, nothing is sent anyway.
        assert_eq!(outdated(all.clone(), false, Capabilities::default()), all);
        let marked = outdated(all, true, Capabilities::default());
        assert_eq!(
            marked.iter().map(|d| d.publication).collect::<Vec<_>>(),
            [ProxyPublication::AgentOutdated, ProxyPublication::Published]
        );
    }

    #[test]
    fn routes_to_containers_name_their_projects_folder() {
        let (app, own, gone) = (Uuid::from_u128(7), Uuid::from_u128(8), Uuid::from_u128(9));
        let folders = HashMap::from([
            (
                app,
                Folder {
                    path: "/srv/app".into(),
                    compose_project: None,
                },
            ),
            (
                own,
                Folder {
                    path: "/opt/hinoko".into(),
                    compose_project: Some("hinoko".into()),
                },
            ),
        ]);
        let all = ordered(vec![
            to_container("app.example.com", app, "web", 80),
            to_container("*.example.com", app, "web", 80),
            to_container("hub.example.com", own, "hub", 8080),
            // Its project went meanwhile.
            to_container("gone.example.com", gone, "web", 80),
            domain("port.example.com", Some(3000), ProxyPublication::Published),
            ProxyDomain {
                publication: ProxyPublication::AgentOutdated,
                ..to_container("old.example.com", app, "web", 80)
            },
        ]);
        let in_folder = |dir: &str, compose_project: Option<&str>, service: &str| {
            Some(RouteContainer {
                working_dir: dir.into(),
                compose_project: compose_project.map(Into::into),
                service: service.into(),
            })
        };
        let route = |hostname: &str, port, container| ProxyRoute {
            hostname: hostname.into(),
            port,
            gate: None,
            container,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert_eq!(
            super::routes(&all, &RouteGates::default(), &folders),
            [
                route("app.example.com", 80, in_folder("/srv/app", None, "web")),
                route(
                    "hub.example.com",
                    8080,
                    in_folder("/opt/hinoko", Some("hinoko"), "hub")
                ),
                route("port.example.com", 3000, None),
                route("*.example.com", 80, in_folder("/srv/app", None, "web")),
            ]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn only_an_agent_that_can_gets_routes_to_containers(db: PgPool) {
        let server_id = server(&db).await;
        let project_id = project_with(
            &db,
            server_id,
            "/srv/app",
            &[("port.example.com", Some(3000))],
        )
        .await;
        sqlx::query(
            "INSERT INTO domains (id, project_id, hostname, container_service, container_port)
             VALUES ($1, $2, 'app.example.com', 'web', 80)",
        )
        .bind(Uuid::new_v4())
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE servers SET proxy_enabled = true WHERE id = $1")
            .bind(server_id)
            .execute(&db)
            .await
            .unwrap();
        let state = AppState::new(db.clone(), false);
        let hostnames = |config: &ProxyConfig| {
            config
                .routes
                .iter()
                .map(|r| (r.hostname.clone(), r.container.clone()))
                .collect::<Vec<_>>()
        };

        // Before 0.3.0: the domain is left out, and says why.
        let (tx, mut agent) = mpsc::unbounded_channel();
        announced(&state, server_id, Capabilities::default());
        state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
        connected(&state, server_id, Capabilities::default()).await;
        let (_, config) = next_config(&mut agent).unwrap();
        assert_eq!(hostnames(&config), [("port.example.com".into(), None)]);
        let publication = |overview: &ProxyOverview, hostname: &str| {
            overview
                .domains
                .iter()
                .find(|d| d.hostname == hostname)
                .map(|d| d.publication)
        };
        let overview = overview_of(&state, server_id).await;
        assert_eq!(
            publication(&overview, "app.example.com"),
            Some(ProxyPublication::AgentOutdated)
        );

        // A newer agent, of hinoko's own install: its Compose project too.
        sqlx::query("UPDATE projects SET builtin = true WHERE id = $1")
            .bind(project_id)
            .execute(&db)
            .await
            .unwrap();
        state.set_own_compose(server_id, Some("hinoko".into()));
        let can = Capabilities {
            containers: true,
            ..Capabilities::default()
        };
        let (tx, mut agent) = mpsc::unbounded_channel();
        announced(&state, server_id, can);
        state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
        connected(&state, server_id, can).await;
        let (_, config) = next_config(&mut agent).unwrap();
        let web = RouteContainer {
            working_dir: "/srv/app".into(),
            compose_project: Some("hinoko".into()),
            service: "web".into(),
        };
        assert_eq!(
            hostnames(&config),
            [
                ("app.example.com".into(), Some(web)),
                ("port.example.com".into(), None),
            ]
        );
        assert_eq!(config.routes[0].port, 80);
        let overview = overview_of(&state, server_id).await;
        assert_eq!(
            publication(&overview, "app.example.com"),
            Some(ProxyPublication::Published)
        );
        // Offline: what the next agent can do is unknown.
        disconnected(&state, server_id).await;
        assert_eq!(
            state.proxies.capabilities(server_id),
            Capabilities::default()
        );
    }
}
