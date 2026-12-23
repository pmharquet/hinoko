//! The checks of the domains: one on demand, every one at each round, and what
//! a check changed for the journal.

use std::{net::IpAddr, sync::Arc, time::Duration};

use hinoko_protocol::{
    ActivityKind, DomainProblem, DomainStatus, DomainSummary, LiveEvent, PortCheck,
    ProxyPublication,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    containers,
    domains::{
        Target, check, history,
        store::{all_targets, get_domain, save_check},
    },
    http::error::ApiError,
    proxy::{self, gate},
    state::AppState,
};

/// Time between two rounds of checks of every domain.
const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// First round, once the hub has started and the agents had time to connect.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(20);
/// Checks running at once.
const CONCURRENCY: usize = 8;

/// Checks a domain, stores the result and tells the web clients.
pub(super) async fn run_check(
    state: &AppState,
    id: Uuid,
    target: &Target,
) -> Result<DomainSummary, ApiError> {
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
pub(super) fn transitions(
    before: Option<&DomainSummary>,
    after: &DomainSummary,
) -> Vec<ActivityKind> {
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
pub(super) async fn check_all(
    state: AppState,
    targets: Vec<(Uuid, Target)>,
    permits: Option<Arc<Semaphore>>,
) {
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
