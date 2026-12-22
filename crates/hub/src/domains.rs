//! Domains of the projects, and their checks.
//!
//! Domains are records hinoko checks. A domain is a name or a wildcard
//! (`*.example.com`, one label deep), and may name what it leads to (`Lead`):
//! a port of the project's server, a port of a container of the project (a
//! Compose service), or another address its visitors are redirected to. Names are added as a list, all or none. When that
//! server runs hinoko's reverse proxy, the domain is routed there (see
//! `proxy`): every change that can alter its routes pushes them again.
//!
//! Each domain is checked (DNS, HTTPS, certificate: see `check`) every
//! `CHECK_EVERY` by the hub itself, and on demand. The last result is stored
//! with the domain; what it means (status, problems) is worked out when read,
//! since a certificate gets closer to its expiry on its own. So are overlaps:
//! a wildcard and a name it covers, across every project.

pub mod check;
pub mod headers;
pub mod history;
pub mod limits;
pub mod redirect;

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use hinoko_protocol::{
    ActivityKind, DomainCheck, DomainContainer, DomainHeaders, DomainLimits, DomainOverlap,
    DomainPort, DomainProblem, DomainRedirect, DomainRefusal, DomainRefusalReason, DomainStatus,
    DomainSticky, DomainSummary, DomainsRefused, HubMessage, LimitsLockout, LiveEvent, NewDomains,
    OverlapKind, PortCheck, ProxyDomain, ProxyPublication, ResponseHeader, ServerNetwork,
    Timestamp, is_container_name,
};
use sqlx::{FromRow, PgPool};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    containers,
    domains::check::{covering_wildcard, evaluate, parse_list, validate, wildcard_base},
    http::error::ApiError,
    proxy::{self, gate},
    state::AppState,
};

macro_rules! select {
    ($rest:literal) => {
        concat!(
            "SELECT d.id, d.project_id, p.server_id, d.hostname, d.is_primary, d.port, d.container_service, d.container_port,
                    d.redirect_to, d.redirect_permanent, d.redirect_keep_path, d.created_at, d.last_check::text AS last_check,
                    s.proxy_enabled, p.gate_enabled, d.response_headers::text AS response_headers,
                    d.allowed_addresses, d.max_request_mb, d.sticky
             FROM domains d JOIN projects p ON p.id = d.project_id JOIN servers s ON s.id = p.server_id ",
            $rest
        )
    };
}

/// Time between two rounds of checks of every domain.
const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// First round, once the hub has started and the agents had time to connect.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(20);
/// Checks running at once.
const CONCURRENCY: usize = 8;
/// Most domains per project.
const MAX_PER_PROJECT: i64 = 20;
/// Most names read from one list; a longer one is refused whole.
const MAX_LIST: usize = 100;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/domains", get(list))
        .route("/projects/{id}/domains", post(add))
        .route("/domains/{id}", axum::routing::delete(remove))
        .route("/domains/{id}/primary", put(set_primary))
        .route("/domains/{id}/port", put(set_port))
        .route("/domains/{id}/headers", put(set_headers))
        .route("/domains/{id}/limits", put(set_limits))
        .route("/domains/{id}/limits/lockout", post(limits_lockout))
        .route("/domains/{id}/sticky", put(set_sticky))
        .route("/domains/{id}/check", post(recheck))
        .route("/network", get(network))
}

// ---------------------------------------------------------------- routes

async fn list(State(state): State<AppState>) -> Result<Json<Vec<DomainSummary>>, ApiError> {
    Ok(Json(list_domains(&state.db).await?))
}

/// What the agents last said of their server's network. The page asks every
/// 15 seconds while it is open: each request tells the agents that can find
/// the programs of their sockets on demand to do so.
async fn network(State(state): State<AppState>) -> Json<Vec<ServerNetwork>> {
    network_shown(&state);
    Json(state.networks())
}

/// Tells the agents that find the programs of their sockets on demand that
/// someone shows their network.
fn network_shown(state: &AppState) {
    let agents: Vec<_> = state
        .agents
        .read()
        .expect("agents lock poisoned")
        .iter()
        .map(|(server_id, link)| (*server_id, link.clone()))
        .collect();
    for (server_id, link) in agents {
        if state.proxies.capabilities(server_id).network_on_demand {
            link.send(HubMessage::NetworkShown);
        }
    }
}

/// Adds every name of the list to a project, or none: when one is refused,
/// the answer (422, `DomainsRefused`) tells why for each. The new domains are
/// answered unchecked, and checked right after.
async fn add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_id): Path<Uuid>,
    Json(body): Json<NewDomains>,
) -> Result<Response, ApiError> {
    let names = parse_list(&body.hostnames);
    if names.is_empty() {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_domain"));
    }
    if names.len() > MAX_LIST {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "too_many_domains"));
    }
    let lead = Lead::of(body.port, body.container, body.redirect)?;
    if let Some(redirect) = lead.redirect()
        && let Some(name) = names.iter().find(|n| redirect::leads_back(redirect, n))
    {
        return Err(redirect::loop_refused(name));
    }
    let server_id = server_of(&state.db, project_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let before = endpoints(&state.db).await?;
    let ids = match insert_leading(&state.db, project_id, &names, &lead).await? {
        Ok(ids) => ids,
        Err(refused) => {
            let body = DomainsRefused {
                error: "domains_refused".into(),
                refused,
            };
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response());
        }
    };
    let all = publish_changes(&state, &before).await?;
    let added: Vec<DomainSummary> = ids
        .iter()
        .filter_map(|id| all.iter().find(|d| d.id == *id).cloned())
        .collect();
    for domain in &added {
        let entry = Entry::new(ActivityKind::DomainAdded)
            .server(server_id)
            .project(project_id)
            .user(user.id)
            .detail("domain", &domain.hostname)
            .detail_opt("port", domain.port)
            .detail_opt("container", domain.container.as_ref().map(container_detail))
            .detail_opt("redirect", domain.redirect.as_ref().map(|r| r.to.clone()));
        activity::record(&state, entry).await;
    }
    let targets = added
        .iter()
        .map(|d| {
            let target = Target {
                hostname: d.hostname.clone(),
                server_id,
                port: d.port.map(i32::from),
            };
            (d.id, target)
        })
        .collect();
    proxy::sync(&state, server_id, false).await;
    tokio::spawn(check_all(state.clone(), targets, None));
    Ok((StatusCode::CREATED, Json(added)).into_response())
}

async fn recheck(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainSummary>, ApiError> {
    let target = target(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(run_check(&state, id, &target).await?))
}

async fn set_primary(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainSummary>, ApiError> {
    let before = endpoints(&state.db).await?;
    make_primary(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    publish_changes(&state, &before)
        .await?
        .into_iter()
        .find(|d| d.id == id)
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Sets or clears the port or the container the domain leads to, or where it
/// redirects, then checks it again.
async fn set_port(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<DomainPort>,
) -> Result<Json<DomainSummary>, ApiError> {
    let lead = Lead::of(body.port, body.container, body.redirect)?;
    if let Some(redirect) = lead.redirect() {
        let current = target(&state.db, id)
            .await?
            .ok_or_else(ApiError::not_found)?;
        if redirect::leads_back(redirect, &current.hostname) {
            return Err(redirect::loop_refused(&current.hostname));
        }
    }
    let before = endpoints(&state.db).await?;
    let (old, target) = change_lead(&state.db, id, &lead)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if old == lead {
        return get_domain(&state.db, id)
            .await?
            .map(Json)
            .ok_or_else(ApiError::not_found);
    }
    let domain = publish_changes(&state, &before)
        .await?
        .into_iter()
        .find(|d| d.id == id)
        .ok_or_else(ApiError::not_found)?;
    let entry = Entry::new(ActivityKind::DomainPortChanged)
        .server(target.server_id)
        .project(domain.project_id)
        .user(user.id)
        .detail("domain", &domain.hostname)
        .detail_opt("from", old.port())
        .detail_opt("to", lead.port())
        .detail_opt("from_container", old.container().map(container_detail))
        .detail_opt("to_container", lead.container().map(container_detail))
        .detail_opt("from_redirect", old.redirect().map(|r| r.to.clone()))
        .detail_opt("to_redirect", lead.redirect().map(|r| r.to.clone()));
    activity::record(&state, entry).await;
    proxy::sync(&state, target.server_id, false).await;
    tokio::spawn(check_all(state.clone(), vec![(id, target)], None));
    Ok(Json(domain))
}

/// Replaces the response headers the domain sets, then sends them to its
/// server's proxy.
pub(crate) async fn set_headers(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<DomainHeaders>,
) -> Result<Json<DomainSummary>, ApiError> {
    let headers = self::headers::validate(&body.headers)?;
    let (old, server_id) = change_headers(&state.db, id, &headers)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let domain = get_domain(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if old == headers {
        return Ok(Json(domain));
    }
    state.publish(LiveEvent::DomainUpdated {
        domain: domain.clone(),
    });
    let names: Vec<&str> = headers.iter().map(|h| h.name.as_str()).collect();
    let entry = Entry::new(ActivityKind::DomainHeadersChanged)
        .server(server_id)
        .project(domain.project_id)
        .user(user.id)
        .detail("domain", &domain.hostname)
        .detail_opt("headers", (!names.is_empty()).then(|| names.join(",")));
    activity::record(&state, entry).await;
    proxy::sync(&state, server_id, false).await;
    Ok(Json(domain))
}

/// Sets whether a visitor stays on the same container when the domain's
/// service runs several, then sends it to its server's proxy.
pub(crate) async fn set_sticky(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<DomainSticky>,
) -> Result<Json<DomainSummary>, ApiError> {
    let (old, server_id) = change_sticky(&state.db, id, body.sticky)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let domain = get_domain(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if old == body.sticky {
        return Ok(Json(domain));
    }
    state.publish(LiveEvent::DomainUpdated {
        domain: domain.clone(),
    });
    let entry = Entry::new(ActivityKind::DomainStickyChanged)
        .server(server_id)
        .project(domain.project_id)
        .user(user.id)
        .detail("domain", &domain.hostname)
        .detail("sticky", body.sticky);
    activity::record(&state, entry).await;
    proxy::sync(&state, server_id, false).await;
    Ok(Json(domain))
}

/// Replaces who may reach the domain and how large a request may be, then
/// sends them to its server's proxy.
pub(crate) async fn set_limits(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<DomainLimits>,
) -> Result<Json<DomainSummary>, ApiError> {
    let limits = limits::validate(&body)?;
    let (old, server_id) = change_limits(&state.db, id, &limits)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let domain = get_domain(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if old == limits {
        return Ok(Json(domain));
    }
    state.publish(LiveEvent::DomainUpdated {
        domain: domain.clone(),
    });
    let entry = Entry::new(ActivityKind::DomainLimitsChanged)
        .server(server_id)
        .project(domain.project_id)
        .user(user.id)
        .detail("domain", &domain.hostname)
        .detail_opt(
            "addresses",
            (!limits.allowed.is_empty()).then(|| limits.allowed.join(", ")),
        )
        .detail_opt(
            "max_request_mb",
            limits.max_request_mb.map(|mb| mb.to_string()),
        );
    activity::record(&state, entry).await;
    proxy::sync(&state, server_id, false).await;
    Ok(Json(domain))
}

/// Whether the allowed addresses typed would refuse the one who asks, so the
/// web can warn before saving. It says so only when the hub can tell the
/// address the proxy checks (see `limits::checked_address`), and
/// answers nothing otherwise. Nothing is stored.
async fn limits_lockout(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<DomainLimits>,
) -> Result<Json<LimitsLockout>, ApiError> {
    let domain = get_domain(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let direct = state.vpn.is_none()
        && domain.proxy == Some(ProxyPublication::Published)
        && domain
            .check
            .as_ref()
            .is_some_and(|check| check.cdn.is_none() && check.dns_error.is_none());
    let address = limits::checked_address(&domain.hostname, direct, &headers, state.trust_proxy);
    Ok(Json(LimitsLockout {
        refused: limits::lockout(&body.allowed, address).map(|ip| ip.to_string()),
    }))
}

async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let before = endpoints(&state.db).await?;
    let (project_id, target) = delete(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.publish(LiveEvent::DomainRemoved {
        domain_id: id,
        project_id,
    });
    let entry = Entry::new(ActivityKind::DomainRemoved)
        .server(target.server_id)
        .project(project_id)
        .user(user.id)
        .detail("domain", &target.hostname);
    activity::record(&state, entry).await;
    // The oldest one that is left may have become the primary; overlaps went.
    publish_changes(&state, &before).await?;
    proxy::sync(&state, target.server_id, false).await;
    Ok(StatusCode::NO_CONTENT)
}

/// A port of the body: 1 to 65535, or none.
fn valid_port(port: Option<u16>) -> Result<Option<u16>, ApiError> {
    match port {
        Some(0) => Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_port")),
        port => Ok(port),
    }
}

/// What a domain leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Lead {
    Nothing,
    /// A port of the project's server.
    Port(u16),
    /// A port of a container of the project.
    Container(DomainContainer),
    /// Another address, its visitors redirected there.
    Redirect(DomainRedirect),
}

impl Lead {
    /// From a body: a port, a container or a redirect, or none of them.
    fn of(
        port: Option<u16>,
        container: Option<DomainContainer>,
        redirect: Option<DomainRedirect>,
    ) -> Result<Self, ApiError> {
        match (valid_port(port)?, container, redirect) {
            (None, None, None) => Ok(Self::Nothing),
            (Some(port), None, None) => Ok(Self::Port(port)),
            (None, Some(container), None) if !is_container_name(&container.service) => {
                Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_service"))
            }
            (None, Some(container), None) => {
                valid_port(Some(container.port))?;
                Ok(Self::Container(container))
            }
            (None, None, Some(redirect)) => Ok(Self::Redirect(redirect::validate(&redirect)?)),
            _ => Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_target")),
        }
    }

    /// As stored: `port`, `container_service` and `container_port`, the
    /// redirect (`redirect_of`).
    fn from_columns(
        port: Option<i32>,
        service: Option<&str>,
        container_port: Option<i32>,
        redirect: Option<DomainRedirect>,
    ) -> Self {
        let port_of = |p: Option<i32>| p.and_then(|p| u16::try_from(p).ok());
        match (port_of(port), service, port_of(container_port), redirect) {
            (Some(port), _, _, _) => Self::Port(port),
            (None, Some(service), Some(port), _) => Self::Container(DomainContainer {
                service: service.to_owned(),
                port,
            }),
            (None, _, _, Some(redirect)) => Self::Redirect(redirect),
            _ => Self::Nothing,
        }
    }

    fn port(&self) -> Option<u16> {
        match self {
            Self::Port(port) => Some(*port),
            _ => None,
        }
    }

    fn container(&self) -> Option<&DomainContainer> {
        match self {
            Self::Container(container) => Some(container),
            _ => None,
        }
    }

    fn redirect(&self) -> Option<&DomainRedirect> {
        match self {
            Self::Redirect(redirect) => Some(redirect),
            _ => None,
        }
    }
}

/// A redirect as stored: `redirect_to`, `redirect_permanent`,
/// `redirect_keep_path`; none without a destination.
fn redirect_of(to: Option<&str>, permanent: bool, keep_path: bool) -> Option<DomainRedirect> {
    to.map(|to| DomainRedirect {
        to: to.to_owned(),
        permanent,
        keep_path,
    })
}

/// A container in the journal's details: `web:8080`.
fn container_detail(container: &DomainContainer) -> String {
    format!("{}:{}", container.service, container.port)
}

// ---------------------------------------------------------------- checks

/// Checks a domain, stores the result and tells the web clients.
async fn run_check(state: &AppState, id: Uuid, target: &Target) -> Result<DomainSummary, ApiError> {
    let addresses = server_addresses(state, target.server_id).await;
    let before = get_domain(&state.db, id).await?;
    // A domain closed to everyone has no HTTPS to check; inside the tunnel,
    // it is checked through the hub's relay.
    let reach = gate::reach(state, id).await;
    // Its proxy may close the hub's request, like any client not allowed:
    // when hinoko's proxy serves it, through an agent that applies limits.
    let outdated = state.agent(target.server_id).is_some()
        && !state.proxies.capabilities(target.server_id).limits;
    let limited = !outdated
        && before.as_ref().is_some_and(|d| {
            !d.limits.allowed.is_empty() && d.proxy == Some(ProxyPublication::Published)
        });
    let mut result = check::check(&target.hostname, &addresses, reach, limited).await;
    if let Some(port) = target.port() {
        result.port = Some(port_check(state, target.server_id, port).await);
    }
    let domain = save_check(&state.db, id, &result)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let latency = result.https.as_ref().and_then(|h| h.latency_ms);
    if let Err(err) =
        self::history::record_check(&state.db, id, result.checked_at, domain.status, latency).await
    {
        tracing::warn!(%err, domain = %target.hostname, "cannot keep the check in the history");
    }
    for kind in transitions(before.as_ref(), &domain) {
        let entry = Entry::new(kind)
            .server(target.server_id)
            .project(domain.project_id)
            .detail("domain", &target.hostname);
        activity::record(state, entry).await;
    }
    state.publish(LiveEvent::DomainUpdated {
        domain: domain.clone(),
    });
    // The port may have become another project's, or stopped being one.
    if before.is_some_and(|b| b.proxy != domain.proxy) {
        proxy::sync(state, target.server_id, false).await;
    }
    Ok(domain)
}

/// What the server does with the port: its agent's sockets, and the container
/// publishing it with its project, when the agent can tell (Docker there,
/// agent online).
async fn port_check(state: &AppState, server_id: Uuid, port: u16) -> PortCheck {
    let listening = state
        .network
        .read()
        .expect("network lock poisoned")
        .get(&server_id)
        .map(|n| n.facts.listening.clone());
    let containers = containers::of_server_or_none(state, server_id).await;
    let publisher = check::publisher(port, &containers);
    let project = match publisher {
        Some(container) => containers::project_of(state, server_id, container).await,
        None => None,
    };
    check::port_check(port, listening.as_deref(), publisher, project)
}

/// What a check changed that the journal tells: a domain going down or coming
/// back, a certificate getting close to its expiry (the one seen from outside,
/// or the origin's behind a CDN); each once, when it starts.
fn transitions(before: Option<&DomainSummary>, after: &DomainSummary) -> Vec<ActivityKind> {
    let was_down = before.is_some_and(|b| b.status == DomainStatus::Down);
    let mut kinds = Vec::new();
    if after.status == DomainStatus::Down && !was_down {
        kinds.push(ActivityKind::DomainDown);
    } else if was_down && after.status != DomainStatus::Down {
        kinds.push(ActivityKind::DomainUp);
    }
    let starts = |problem| {
        after.problems.contains(&problem) && !before.is_some_and(|b| b.problems.contains(&problem))
    };
    if starts(DomainProblem::CertExpiring) || starts(DomainProblem::OriginCertExpiring) {
        kinds.push(ActivityKind::DomainCertExpiring);
    }
    kinds
}

/// What the hub knows of a server's addresses: the one its agent said at
/// hello, and those of the host's interfaces.
async fn server_addresses(state: &AppState, server_id: Uuid) -> Vec<IpAddr> {
    let hello: Option<String> = sqlx::query_scalar("SELECT ip FROM servers WHERE id = $1")
        .bind(server_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let reported = state
        .network
        .read()
        .expect("network lock poisoned")
        .get(&server_id)
        .map(|n| {
            n.facts
                .interfaces
                .iter()
                .flat_map(|i| i.addresses.iter().cloned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut all: Vec<IpAddr> = Vec::new();
    for addr in hello.into_iter().chain(reported) {
        if let Ok(addr) = addr.parse::<IpAddr>()
            && !all.contains(&addr)
        {
            all.push(addr);
        }
    }
    all
}

/// Checks the domains, a few at a time (`permits`, else `CONCURRENCY` of their own).
async fn check_all(state: AppState, targets: Vec<(Uuid, Target)>, permits: Option<Arc<Semaphore>>) {
    let permits = permits.unwrap_or_else(|| Arc::new(Semaphore::new(CONCURRENCY)));
    let mut round = tokio::task::JoinSet::new();
    for (id, target) in targets {
        let (state, permits) = (state.clone(), permits.clone());
        round.spawn(async move {
            let Ok(_permit) = permits.acquire().await else {
                return;
            };
            if let Err(err) = run_check(&state, id, &target).await {
                tracing::warn!(domain = %target.hostname, ?err, "domain check not saved");
            }
        });
    }
    while round.join_next().await.is_some() {}
}

/// Checks every domain now, then every `CHECK_EVERY`; a few at a time.
pub async fn run_checks(state: AppState) {
    tokio::time::sleep(FIRST_CHECK_AFTER).await;
    let mut tick = tokio::time::interval(CHECK_EVERY);
    let permits = Arc::new(Semaphore::new(CONCURRENCY));
    loop {
        tick.tick().await;
        match all_targets(&state.db).await {
            Ok(targets) => check_all(state.clone(), targets, Some(permits.clone())).await,
            Err(err) => tracing::warn!(%err, "cannot list the domains to check"),
        }
    }
}

// ------------------------------------------------------------- overlaps

/// What working out overlaps, and telling what changed, needs of a domain.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
struct Endpoint {
    id: Uuid,
    project_id: Uuid,
    server_id: Uuid,
    hostname: String,
    is_primary: bool,
    port: Option<i32>,
    container_service: Option<String>,
    container_port: Option<i32>,
    redirect_to: Option<String>,
    redirect_permanent: bool,
    redirect_keep_path: bool,
}

impl Endpoint {
    fn lead(&self) -> Lead {
        Lead::from_columns(
            self.port,
            self.container_service.as_deref(),
            self.container_port,
            redirect_of(
                self.redirect_to.as_deref(),
                self.redirect_permanent,
                self.redirect_keep_path,
            ),
        )
    }

    fn as_overlap(&self, kind: OverlapKind) -> DomainOverlap {
        let lead = self.lead();
        DomainOverlap {
            kind,
            domain_id: self.id,
            hostname: self.hostname.clone(),
            project_id: self.project_id,
            port: lead.port(),
            container: lead.container().cloned(),
            redirect: lead.redirect().cloned(),
        }
    }
}

/// For each domain, the others it collides with.
///
/// Names: a name and the wildcard right above it cover the same name. On two
/// projects or targets (ports, containers), both overlap (the exact name wins
/// for itself); on the same project and target, the name is redundant.
///
/// Ports: a port of a server is the entry point of one project. Domains of
/// several projects leading to the same port of the same server share it: each
/// names one domain of every other project there.
fn overlaps(all: &[Endpoint]) -> HashMap<Uuid, Vec<DomainOverlap>> {
    let wildcards: HashMap<&str, &Endpoint> = all
        .iter()
        .filter(|e| wildcard_base(&e.hostname).is_some())
        .map(|e| (e.hostname.as_str(), e))
        .collect();
    let mut found: HashMap<Uuid, Vec<DomainOverlap>> = HashMap::new();
    for exact in all {
        let Some(wildcard) =
            covering_wildcard(&exact.hostname).and_then(|w| wildcards.get(w.as_str()).copied())
        else {
            continue;
        };
        if exact.project_id == wildcard.project_id && exact.lead() == wildcard.lead() {
            found
                .entry(exact.id)
                .or_default()
                .push(wildcard.as_overlap(OverlapKind::Redundant));
        } else {
            found
                .entry(exact.id)
                .or_default()
                .push(wildcard.as_overlap(OverlapKind::Overlap));
            found
                .entry(wildcard.id)
                .or_default()
                .push(exact.as_overlap(OverlapKind::Overlap));
        }
    }

    // A container's ports are its own: only ports of the server are shared.
    let mut by_port: HashMap<(Uuid, i32), Vec<&Endpoint>> = HashMap::new();
    for e in all {
        if let Some(port) = e.port {
            by_port.entry((e.server_id, port)).or_default().push(e);
        }
    }
    for group in by_port.values() {
        // Each project there, through its first domain by name.
        let mut projects: BTreeMap<Uuid, &Endpoint> = BTreeMap::new();
        for e in group {
            projects
                .entry(e.project_id)
                .and_modify(|first| {
                    if e.hostname < first.hostname {
                        *first = e;
                    }
                })
                .or_insert(e);
        }
        if projects.len() < 2 {
            continue;
        }
        for e in group {
            for (project_id, other) in &projects {
                if *project_id != e.project_id {
                    found
                        .entry(e.id)
                        .or_default()
                        .push(other.as_overlap(OverlapKind::PortShared));
                }
            }
        }
    }

    for list in found.values_mut() {
        list.sort_by(|a, b| {
            (a.kind == OverlapKind::PortShared, &a.hostname)
                .cmp(&(b.kind == OverlapKind::PortShared, &b.hostname))
        });
    }
    found
}

/// Tells the web clients about every domain that a change made since `before`
/// altered: new ones, and those whose primary flag, target or overlaps moved.
/// Every domain, as they are now.
async fn publish_changes(
    state: &AppState,
    before: &[Endpoint],
) -> sqlx::Result<Vec<DomainSummary>> {
    let old = overlaps(before);
    let all = list_domains(&state.db).await?;
    for domain in &all {
        let same = before.iter().any(|e| is_endpoint_of(e, domain))
            && old.get(&domain.id).map_or(&[][..], Vec::as_slice) == domain.overlaps.as_slice();
        if !same {
            state.publish(LiveEvent::DomainUpdated {
                domain: domain.clone(),
            });
        }
    }
    Ok(all)
}

/// Whether `e` is how `domain` was (a project never changes servers).
fn is_endpoint_of(e: &Endpoint, domain: &DomainSummary) -> bool {
    e.id == domain.id
        && e.project_id == domain.project_id
        && e.hostname == domain.hostname
        && e.is_primary == domain.primary
        && e.lead().port() == domain.port
        && e.lead().container() == domain.container.as_ref()
        && e.lead().redirect() == domain.redirect.as_ref()
}

// -------------------------------------------------------------- database

/// A domain to check: its name, the server its project is on, its port.
#[derive(Debug, FromRow)]
struct Target {
    hostname: String,
    server_id: Uuid,
    port: Option<i32>,
}

impl Target {
    fn port(&self) -> Option<u16> {
        self.port.and_then(|p| u16::try_from(p).ok())
    }
}

#[derive(FromRow)]
struct DomainRow {
    id: Uuid,
    project_id: Uuid,
    server_id: Uuid,
    hostname: String,
    is_primary: bool,
    port: Option<i32>,
    container_service: Option<String>,
    container_port: Option<i32>,
    redirect_to: Option<String>,
    redirect_permanent: bool,
    redirect_keep_path: bool,
    created_at: Timestamp,
    last_check: Option<String>,
    /// Whether the server runs hinoko's reverse proxy.
    proxy_enabled: bool,
    /// Whether the project's sign-in gate is on.
    gate_enabled: bool,
    /// The response headers it sets, as JSON.
    response_headers: String,
    /// The client addresses its proxy serves; empty: anyone.
    allowed_addresses: Vec<String>,
    /// Largest request body, in MiB.
    max_request_mb: Option<i32>,
    /// A visitor stays on the same container of a spread service.
    sticky: bool,
}

impl DomainRow {
    fn endpoint(&self) -> Endpoint {
        Endpoint {
            id: self.id,
            project_id: self.project_id,
            server_id: self.server_id,
            hostname: self.hostname.clone(),
            is_primary: self.is_primary,
            port: self.port,
            container_service: self.container_service.clone(),
            container_port: self.container_port,
            redirect_to: self.redirect_to.clone(),
            redirect_permanent: self.redirect_permanent,
            redirect_keep_path: self.redirect_keep_path,
        }
    }

    fn into_summary(self, now: Timestamp, overlaps: Vec<DomainOverlap>) -> DomainSummary {
        let lead = self.endpoint().lead();
        let (port, container, redirect) = (
            lead.port(),
            lead.container().cloned(),
            lead.redirect().cloned(),
        );
        let check: Option<DomainCheck> = self
            .last_check
            .and_then(|json| serde_json::from_str(&json).ok());
        let (status, problems) = evaluate(check.as_ref(), port, self.project_id, now);
        let proxy = self.proxy_enabled.then(|| {
            proxy::target_publication(
                port,
                container.as_ref(),
                redirect.as_ref(),
                &overlaps,
                &problems,
            )
        });
        DomainSummary {
            id: self.id,
            project_id: self.project_id,
            hostname: self.hostname,
            primary: self.is_primary,
            port,
            container,
            redirect,
            created_at: self.created_at,
            status,
            problems,
            check,
            overlaps,
            proxy,
            protected: self.gate_enabled,
            headers: serde_json::from_str(&self.response_headers).unwrap_or_default(),
            limits: DomainLimits {
                allowed: self.allowed_addresses,
                max_request_mb: self.max_request_mb.and_then(|mb| u32::try_from(mb).ok()),
            },
            sticky: self.sticky,
        }
    }
}

async fn list_domains(db: &PgPool) -> sqlx::Result<Vec<DomainSummary>> {
    Ok(list_with_servers(db)
        .await?
        .into_iter()
        .map(|(_, d)| d)
        .collect())
}

/// Every domain, with the server of its project.
pub(crate) async fn list_with_servers(db: &PgPool) -> sqlx::Result<Vec<(Uuid, DomainSummary)>> {
    let rows: Vec<DomainRow> = sqlx::query_as(select!("ORDER BY d.is_primary DESC, d.hostname"))
        .fetch_all(db)
        .await?;
    let mut overlaps = overlaps(&rows.iter().map(DomainRow::endpoint).collect::<Vec<_>>());
    let now = Timestamp::now();
    Ok(rows
        .into_iter()
        .map(|r| {
            let found = overlaps.remove(&r.id).unwrap_or_default();
            (r.server_id, r.into_summary(now, found))
        })
        .collect())
}

/// The domains of the server's projects, as its reverse proxy sees them
/// (whether it runs or not), in no particular order.
pub(crate) async fn of_server(db: &PgPool, server_id: Uuid) -> sqlx::Result<Vec<ProxyDomain>> {
    Ok(list_with_servers(db)
        .await?
        .into_iter()
        .filter(|(server, _)| *server == server_id)
        .map(|(_, d)| {
            let overlaps = d.overlaps;
            let problems = d.problems;
            ProxyDomain {
                domain_id: d.id,
                project_id: d.project_id,
                publication: proxy::target_publication(
                    d.port,
                    d.container.as_ref(),
                    d.redirect.as_ref(),
                    &overlaps,
                    &problems,
                ),
                hostname: d.hostname,
                port: d.port,
                container: d.container,
                redirect: d.redirect,
                protected: d.protected,
                headers: d.headers,
                limits: d.limits,
                sticky: d.sticky,
            }
        })
        .collect())
}

/// Tells the web clients about every domain of the server's projects: its
/// reverse proxy was enabled or disabled.
pub(crate) async fn publish_server(state: &AppState, server_id: Uuid) -> sqlx::Result<()> {
    for (server, domain) in list_with_servers(&state.db).await? {
        if server == server_id {
            state.publish(LiveEvent::DomainUpdated { domain });
        }
    }
    Ok(())
}

pub(crate) async fn get_domain(db: &PgPool, id: Uuid) -> sqlx::Result<Option<DomainSummary>> {
    let row: Option<DomainRow> = sqlx::query_as(select!("WHERE d.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let found = overlaps(&endpoints(db).await?)
        .remove(&id)
        .unwrap_or_default();
    Ok(Some(row.into_summary(Timestamp::now(), found)))
}

async fn endpoints(db: &PgPool) -> sqlx::Result<Vec<Endpoint>> {
    sqlx::query_as(
        "SELECT d.id, d.project_id, p.server_id, d.hostname, d.is_primary, d.port,
                d.container_service, d.container_port,
                d.redirect_to, d.redirect_permanent, d.redirect_keep_path
         FROM domains d JOIN projects p ON p.id = d.project_id",
    )
    .fetch_all(db)
    .await
}

async fn server_of(db: &PgPool, project_id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT server_id FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

async fn target(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Target>> {
    sqlx::query_as(
        "SELECT d.hostname, p.server_id, d.port FROM domains d JOIN projects p ON p.id = d.project_id WHERE d.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

async fn all_targets(db: &PgPool) -> sqlx::Result<Vec<(Uuid, Target)>> {
    #[derive(FromRow)]
    struct Row {
        id: Uuid,
        #[sqlx(flatten)]
        target: Target,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.id, d.hostname, p.server_id, d.port FROM domains d JOIN projects p ON p.id = d.project_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.target)).collect())
}

/// Adds every name of the list to the project, all leading to `port`.
#[cfg(test)]
async fn insert_all(
    db: &PgPool,
    project_id: Uuid,
    names: &[String],
    port: Option<u16>,
) -> sqlx::Result<Result<Vec<Uuid>, Vec<DomainRefusal>>> {
    let lead = port.map_or(Lead::Nothing, Lead::Port);
    insert_leading(db, project_id, names, &lead).await
}

/// Adds every name of the list to the project, all leading to `lead`: their
/// ids, in the list's order. When a name is refused, adds none and tells why
/// for each refused name. The project's first exact name becomes its primary
/// domain when it has none (a wildcard only when the list has nothing else).
async fn insert_leading(
    db: &PgPool,
    project_id: Uuid,
    names: &[String],
    lead: &Lead,
) -> sqlx::Result<Result<Vec<Uuid>, Vec<DomainRefusal>>> {
    let refusal = |hostname: &str, reason, project_id| DomainRefusal {
        hostname: hostname.to_owned(),
        reason,
        project_id,
    };
    let mut refused = Vec::new();
    let mut valid: Vec<String> = Vec::new();
    for name in names {
        match validate(name) {
            Ok(hostname) if !valid.contains(&hostname) => valid.push(hostname),
            Ok(_) => {}
            Err(reason) => refused.push(refusal(name, reason, None)),
        }
    }

    let mut tx = db.begin().await?;
    // One list at a time per project, so that the limit holds.
    sqlx::query("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE")
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
    let taken: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT hostname, project_id FROM domains WHERE hostname = ANY($1)")
            .bind(&valid)
            .fetch_all(&mut *tx)
            .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(&mut *tx)
        .await?;
    let mut room = usize::try_from(MAX_PER_PROJECT - count).unwrap_or(0);
    let mut fresh: Vec<String> = Vec::new();
    for hostname in valid {
        if let Some((_, owner)) = taken.iter().find(|(h, _)| *h == hostname) {
            refused.push(refusal(&hostname, DomainRefusalReason::Taken, Some(*owner)));
        } else if room == 0 {
            refused.push(refusal(&hostname, DomainRefusalReason::TooMany, None));
        } else {
            room -= 1;
            fresh.push(hostname);
        }
    }
    if !refused.is_empty() {
        refused.sort_by_key(|r| names.iter().position(|n| *n == r.hostname));
        return Ok(Err(refused));
    }

    let primary = (count == 0).then(|| {
        fresh
            .iter()
            .position(|h| wildcard_base(h).is_none())
            .unwrap_or(0)
    });
    let mut ids = Vec::with_capacity(fresh.len());
    for (i, hostname) in fresh.iter().enumerate() {
        let id = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO domains (id, project_id, hostname, is_primary, port, container_service, container_port,
                                  redirect_to, redirect_permanent, redirect_keep_path)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(project_id)
        .bind(hostname)
        .bind(primary == Some(i))
        .bind(lead.port().map(i32::from))
        .bind(lead.container().map(|c| c.service.as_str()))
        .bind(lead.container().map(|c| i32::from(c.port)))
        .bind(lead.redirect().map(|r| r.to.as_str()))
        .bind(lead.redirect().is_none_or(|r| r.permanent))
        .bind(lead.redirect().is_none_or(|r| r.keep_path))
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            // Another list took it meanwhile.
            return Ok(Err(vec![refusal(
                hostname,
                DomainRefusalReason::Taken,
                None,
            )]));
        }
        ids.push(id);
    }
    tx.commit().await?;
    Ok(Ok(ids))
}

/// Sets the domain's port: the one it had, and what checking it needs.
#[cfg(test)]
async fn change_port(
    db: &PgPool,
    id: Uuid,
    port: Option<u16>,
) -> sqlx::Result<Option<(Option<u16>, Target)>> {
    let lead = port.map_or(Lead::Nothing, Lead::Port);
    let changed = change_lead(db, id, &lead).await?;
    Ok(changed.map(|(old, target)| (old.port(), target)))
}

/// Sets what the domain leads to: what it led to, and what checking it needs.
async fn change_lead(db: &PgPool, id: Uuid, lead: &Lead) -> sqlx::Result<Option<(Lead, Target)>> {
    let mut tx = db.begin().await?;
    let old: Option<Endpoint> = sqlx::query_as(
        "SELECT d.id, d.project_id, p.server_id, d.hostname, d.is_primary, d.port,
                d.container_service, d.container_port,
                d.redirect_to, d.redirect_permanent, d.redirect_keep_path
         FROM domains d JOIN projects p ON p.id = d.project_id
         WHERE d.id = $1 FOR UPDATE OF d",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(old) = old else {
        return Ok(None);
    };
    let target: Target = sqlx::query_as(
        "UPDATE domains d SET port = $2, container_service = $3, container_port = $4,
             redirect_to = $5, redirect_permanent = $6, redirect_keep_path = $7
         FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING d.hostname, p.server_id, d.port",
    )
    .bind(id)
    .bind(lead.port().map(i32::from))
    .bind(lead.container().map(|c| c.service.as_str()))
    .bind(lead.container().map(|c| i32::from(c.port)))
    .bind(lead.redirect().map(|r| r.to.as_str()))
    .bind(lead.redirect().is_none_or(|r| r.permanent))
    .bind(lead.redirect().is_none_or(|r| r.keep_path))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((old.lead(), target)))
}

/// Stores the domain's response headers; the ones it had and its server.
async fn change_headers(
    db: &PgPool,
    id: Uuid,
    headers: &[ResponseHeader],
) -> sqlx::Result<Option<(Vec<ResponseHeader>, Uuid)>> {
    let mut tx = db.begin().await?;
    let old: Option<String> =
        sqlx::query_scalar("SELECT response_headers::text FROM domains WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(old) = old else {
        return Ok(None);
    };
    let server_id: Uuid = sqlx::query_scalar(
        "UPDATE domains d SET response_headers = $2::jsonb FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING p.server_id",
    )
    .bind(id)
    .bind(serde_json::to_string(headers).unwrap_or_else(|_| "[]".into()))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((
        serde_json::from_str(&old).unwrap_or_default(),
        server_id,
    )))
}

/// Stores whether a visitor of the domain stays on one container; the
/// previous value and the domain's server.
async fn change_sticky(db: &PgPool, id: Uuid, sticky: bool) -> sqlx::Result<Option<(bool, Uuid)>> {
    let mut tx = db.begin().await?;
    let old: Option<bool> =
        sqlx::query_scalar("SELECT sticky FROM domains WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(old) = old else {
        return Ok(None);
    };
    let server_id: Uuid = sqlx::query_scalar(
        "UPDATE domains d SET sticky = $2 FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING p.server_id",
    )
    .bind(id)
    .bind(sticky)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((old, server_id)))
}

/// Stores the domain's limits; the ones it had and its server.
async fn change_limits(
    db: &PgPool,
    id: Uuid,
    limits: &DomainLimits,
) -> sqlx::Result<Option<(DomainLimits, Uuid)>> {
    let mut tx = db.begin().await?;
    let old: Option<(Vec<String>, Option<i32>)> = sqlx::query_as(
        "SELECT allowed_addresses, max_request_mb FROM domains WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((allowed, max_request_mb)) = old else {
        return Ok(None);
    };
    let server_id: Uuid = sqlx::query_scalar(
        "UPDATE domains d SET allowed_addresses = $2, max_request_mb = $3 FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING p.server_id",
    )
    .bind(id)
    .bind(&limits.allowed)
    .bind(limits.max_request_mb.and_then(|mb| i32::try_from(mb).ok()))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let old = DomainLimits {
        allowed,
        max_request_mb: max_request_mb.and_then(|mb| u32::try_from(mb).ok()),
    };
    Ok(Some((old, server_id)))
}

async fn save_check(
    db: &PgPool,
    id: Uuid,
    check: &DomainCheck,
) -> sqlx::Result<Option<DomainSummary>> {
    let json = serde_json::to_string(check).unwrap_or_default();
    let saved =
        sqlx::query("UPDATE domains SET checked_at = $2, last_check = $3::jsonb WHERE id = $1")
            .bind(id)
            .bind(check.checked_at)
            .bind(json)
            .execute(db)
            .await?;
    if saved.rows_affected() == 0 {
        // Removed while it was being checked.
        return Ok(None);
    }
    get_domain(db, id).await
}

/// Makes the domain the primary one of its project; the project's id.
async fn make_primary(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Uuid>> {
    let mut tx = db.begin().await?;
    let project: Option<Uuid> =
        sqlx::query_scalar("SELECT project_id FROM domains WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(project_id) = project else {
        return Ok(None);
    };
    sqlx::query("UPDATE domains SET is_primary = false WHERE project_id = $1 AND is_primary")
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE domains SET is_primary = true WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(project_id))
}

/// Removes the domain; the oldest of the project's others takes over as the
/// primary one, an exact name before a wildcard. The project's id, and the
/// removed domain's name and server.
async fn delete(db: &PgPool, id: Uuid) -> sqlx::Result<Option<(Uuid, Target)>> {
    let mut tx = db.begin().await?;
    #[derive(FromRow)]
    struct Removed {
        project_id: Uuid,
        is_primary: bool,
        #[sqlx(flatten)]
        target: Target,
    }
    let removed: Option<Removed> = sqlx::query_as(
        "DELETE FROM domains d USING projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING d.project_id, d.is_primary, d.hostname, p.server_id, d.port",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(removed) = removed else {
        return Ok(None);
    };
    if removed.is_primary {
        sqlx::query(
            "UPDATE domains SET is_primary = true WHERE id =
             (SELECT id FROM domains WHERE project_id = $1
              ORDER BY hostname LIKE '*.%', created_at, id LIMIT 1)",
        )
        .bind(removed.project_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Some((removed.project_id, removed.target)))
}

#[cfg(test)]
mod tests;
