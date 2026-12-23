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
mod overlaps;
pub mod redirect;
mod store;

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use hinoko_protocol::{
    ActivityKind, DomainContainer, DomainHeaders, DomainLimits, DomainOverlap, DomainPort,
    DomainProblem, DomainRedirect, DomainStatus, DomainSticky, DomainSummary, DomainsRefused,
    HubMessage, LimitsLockout, LiveEvent, NewDomains, OverlapKind, PortCheck, ProxyPublication,
    ServerNetwork, is_container_name,
};
use sqlx::FromRow;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    containers,
    domains::{
        check::parse_list,
        overlaps::overlaps,
        store::{
            all_targets, change_headers, change_lead, change_limits, change_sticky, delete,
            endpoints, insert_leading, list_domains, make_primary, save_check, server_of, target,
        },
    },
    http::error::ApiError,
    proxy::{self, gate},
    state::AppState,
};

pub(crate) use store::{get_domain, list_with_servers, of_server};

// What only the tests use.
#[cfg(test)]
use {
    hinoko_protocol::{DomainCheck, DomainRefusal, DomainRefusalReason, Timestamp},
    sqlx::PgPool,
    std::collections::HashMap,
    store::{MAX_PER_PROJECT, change_port, insert_all},
};

/// Time between two rounds of checks of every domain.
const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// First round, once the hub has started and the agents had time to connect.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(20);
/// Checks running at once.
const CONCURRENCY: usize = 8;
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

#[cfg(test)]
mod tests;
