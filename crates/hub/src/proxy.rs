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

/// `config` as compared with the last one sent: the time its bans have left
/// goes down on its own, and the agent counts it down itself.
fn without_time_left(config: &ProxyConfig) -> ProxyConfig {
    let mut config = config.clone();
    for ban in &mut config.banned {
        ban.left_ms = None;
    }
    config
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
    /// The last state sent to the agent, `without_time_left`.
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
        let settled = without_time_left(&config);
        let changed = state.proxies.with(server_id, |r| {
            if !force && r.sent.as_ref() == Some(&settled) {
                return false;
            }
            r.sent = Some(settled);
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
mod tests;
