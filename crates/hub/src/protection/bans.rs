//! Banned addresses: `/api/bans`, what the security page shows and does.
//!
//! An administrator bans one address for a while, at most 30 days
//! (`MAX_BAN_MINUTES`), or lifts a ban. Every server whose agent can
//! (`AgentHello::bans`) applies them: its firewall drops their packets, on
//! every port (`AgentRequest::Bans`), and its reverse proxy gives them no
//! answer (`ProxyConfig::banned`, see `proxy`). The hub sends the whole list
//! to an agent when it connects and whenever the list changes, with the time
//! each ban has left: its end is on the hub's clock, and a server's may be far
//! from it. A ban that ended is deleted within `EXPIRE_EVERY`, and the servers
//! get the list without it; their firewalls already forgot it, at its end,
//! connected to the hub or not.
//!
//! Some addresses are never banned ([`Protection`]): those that are not on
//! the internet (private, loopback, link-local…); the tunnel's, the networks
//! tunnel-only mode lets in, and where each peer's tunnel comes from (its
//! endpoint); the allowlist's; the address of the request; those the valid
//! sessions signed in from; those of hinoko's servers (their interfaces,
//! where their agents connect from, and what the hub's public URL and tunnel
//! endpoint resolve to); and Cloudflare's, which carry visitors. An IPv6
//! address of a session, an endpoint or the request protects its /64, like
//! the sign-in throttle counts it. Changing the allowlist lifts the bans it
//! now covers. Each agent also leaves out the address it reaches the hub at
//! (see the agent's `firewall`), which no setting of the hub may tell.
//!
//! A ban is refused when the hub cannot tell the request's own public
//! address: through the tunnel, it is the endpoint of the caller's tunnel;
//! any other address off the internet hides it (an SSH tunnel, a reverse
//! proxy the hub does not trust).
//!
//! The automatic rule ([`AutoBanRule`], a workspace setting) bans, every
//! `AUTOMATIC_EVERY`, the addresses that made its attempts within its window
//! (`attack_events`, see `attacks`), through the same protection, cap and
//! journal, with no account. An address's attempts count from the start or
//! the lift of its last ban on (`auto_ban_since`): those it was banned for
//! don't ban it again. Both start on the clock of the server that dated the
//! attempts (`AppState::clocks_behind`).

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, put},
};
use hinoko_protocol::{
    ActivityKind, AgentReply, AgentRequest, AutoBanRule, Ban, BanAllowlist, BanOverview, BanServer,
    BannedAddress, FirewallStatus, MAX_AUTO_BAN_ATTEMPTS, MAX_AUTO_BAN_WINDOW_MINUTES,
    MAX_BAN_ALLOWLIST, MAX_BAN_MINUTES, MAX_BANS, NewBan, Timestamp,
};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

use crate::{
    accounts::auth::{self, ClientAddr, CurrentUser},
    activity::{self, Entry},
    agents::link::{AgentLink, RequestError},
    domains::limits,
    http::error::ApiError,
    proxy::{self, cdn},
    state::AppState,
    vpn::Vpn,
};

/// How often bans that ended are deleted.
const EXPIRE_EVERY: Duration = Duration::from_secs(30);
/// How often the automatic rule looks at the attempts: agents tell theirs
/// every 15 seconds.
const AUTOMATIC_EVERY: Duration = Duration::from_secs(10);
/// Longest wait for an agent to apply the list.
const APPLY_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Longest wait for the hub's own names to resolve.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/bans", get(overview).post(ban))
        .route("/bans/{address}", delete(lift))
        .route("/bans/allowlist", put(set_allowlist))
        .route("/bans/rule", put(set_rule))
}

// ---------------------------------------------------------------- protection

/// Why an address can't be banned; the web shows its error `code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// Not on the internet: private, loopback, link-local, shared (CGNAT),
    /// multicast, unspecified or reserved.
    Reserved,
    /// The address the request came from.
    Yours,
    /// A valid session signed in from it.
    SignedIn,
    /// The tunnel's, a network tunnel-only mode lets in, or where a peer's
    /// tunnel comes from.
    Tunnel,
    Allowlisted,
    /// One of hinoko's servers, the hub's included.
    Server,
    /// Cloudflare's: it carries visitors.
    Cdn,
}

impl Protection {
    fn code(self) -> &'static str {
        match self {
            Self::Reserved => "ban_reserved",
            Self::Yours => "ban_yours",
            Self::SignedIn => "ban_signed_in",
            Self::Tunnel => "ban_tunnel",
            Self::Allowlisted => "ban_allowlisted",
            Self::Server => "ban_server",
            Self::Cdn => "ban_cdn",
        }
    }
}

/// An address or a CIDR range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    /// `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`; an IPv4 address
    /// mapped in IPv6 is the IPv4 one. None for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let normalized = limits::normalize(text.trim())?;
        let (addr, prefix) = match normalized.split_once('/') {
            Some((addr, prefix)) => (addr.parse().ok()?, prefix.parse().ok()?),
            None => {
                let addr: IpAddr = normalized.parse().ok()?;
                (addr, if addr.is_ipv4() { 32 } else { 128 })
            }
        };
        Some(Self { addr, prefix })
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// Whether `ip` is not on the internet: see [`Protection::Reserved`].
/// Documentation ranges (`203.0.113.0/24`, `2001:db8::/32`) are not reserved.
pub fn is_reserved(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // "This network", shared address space (CGNAT), reserved.
                || a == 0
                || (a == 100 && (b & 0xc0) == 64)
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local (fc00::/7) and link-local (fe80::/10).
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// What keeps addresses from being banned, gathered for one change.
#[derive(Debug, Default)]
pub struct Protected {
    /// The request's own address.
    pub yours: Option<IpAddr>,
    /// Where the valid sessions signed in from (IPv6 ones by /64).
    pub signed_in: Vec<IpAddr>,
    pub tunnel: Vec<Net>,
    /// Where the peers' tunnels come from (IPv6 ones by /64).
    pub endpoints: Vec<IpAddr>,
    pub allowlist: Vec<Net>,
    /// The servers' addresses: those of their interfaces, where their agents
    /// connect from, and the hub's public ones (IPv6 ones by /64).
    pub servers: Vec<IpAddr>,
    pub cdn: Vec<Net>,
}

impl Protected {
    /// Why `ip` can't be banned; none when it can.
    pub fn protection(&self, ip: IpAddr) -> Option<Protection> {
        let ip = ip.to_canonical();
        // An IPv6 host usually gets a /64: all of it is the same client.
        let client = auth::grouped(ip);
        let same = |other: &IpAddr| *other == ip || auth::grouped(*other) == client;
        if is_reserved(ip) {
            Some(Protection::Reserved)
        } else if self.yours.as_ref().is_some_and(same) {
            Some(Protection::Yours)
        } else if self.signed_in.iter().any(same) {
            Some(Protection::SignedIn)
        } else if self.tunnel.iter().any(|n| n.contains(ip)) || self.endpoints.iter().any(same) {
            Some(Protection::Tunnel)
        } else if self.allowlist.iter().any(|n| n.contains(ip)) {
            Some(Protection::Allowlisted)
        } else if self.servers.iter().any(same) {
            Some(Protection::Server)
        } else if self.cdn.iter().any(|n| n.contains(ip)) {
            Some(Protection::Cdn)
        } else {
            None
        }
    }
}

/// What protects addresses now, for a request from `yours`; the allowlist
/// aside, read where it is locked (see [`ban`]).
async fn protected(state: &AppState, yours: Option<IpAddr>) -> sqlx::Result<Protected> {
    let signed_in: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT client FROM sessions WHERE client IS NOT NULL AND expires_at > now()",
    )
    .fetch_all(&state.db)
    .await?;
    let mut servers: Vec<String> =
        sqlx::query_scalar("SELECT ip FROM servers WHERE ip IS NOT NULL")
            .fetch_all(&state.db)
            .await?;
    for network in state.networks() {
        for interface in network.facts.interfaces {
            servers.extend(interface.addresses);
        }
    }
    let mut servers: Vec<IpAddr> = servers
        .iter()
        .filter_map(|a| Net::parse(a.split('/').next().unwrap_or(a)))
        .map(|n| n.addr)
        .collect();
    servers.extend(state.bans.agent_addresses());
    let endpoint = state.vpn.as_ref().and_then(|vpn| {
        let endpoint = vpn.config.endpoint.as_deref()?;
        Some((endpoint, vpn.config.listen_port))
    });
    servers.extend(resolve(&hub_hosts(state.public_url.as_ref(), endpoint)).await);
    let tunnel = state
        .vpn
        .as_ref()
        .map(|vpn| {
            std::iter::once(vpn.config.address)
                .chain(vpn.config.allow.iter().copied())
                .map(|net| Net {
                    addr: IpAddr::V4(net.addr),
                    prefix: net.prefix,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Protected {
        yours,
        signed_in: signed_in.iter().filter_map(|c| c.parse().ok()).collect(),
        tunnel,
        endpoints: state
            .vpn
            .as_ref()
            .map(|v| v.endpoints())
            .unwrap_or_default(),
        allowlist: Vec::new(),
        servers,
        cdn: cdn::trusted_proxies()
            .iter()
            .filter_map(|r| Net::parse(r))
            .collect(),
    })
}

/// The hosts the hub is reached at from the internet, with a port to
/// resolve them: its public URL's, and its tunnel endpoint's (`host:port`,
/// or a bare host on `listen_port`).
fn hub_hosts(public_url: Option<&Url>, endpoint: Option<(&str, u16)>) -> Vec<(String, u16)> {
    let mut hosts = Vec::new();
    if let Some(url) = public_url
        && let Some(host) = url.host_str()
    {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        hosts.push((host.to_owned(), url.port_or_known_default().unwrap_or(443)));
    }
    if let Some((endpoint, listen_port)) = endpoint {
        let endpoint = endpoint.trim();
        let host = match endpoint.parse::<std::net::SocketAddr>() {
            Ok(addr) => (addr.ip().to_string(), addr.port()),
            Err(_) if endpoint.parse::<IpAddr>().is_ok() => (endpoint.to_owned(), listen_port),
            Err(_) => match endpoint
                .rsplit_once(':')
                .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
            {
                Some((host, port)) => (host.to_owned(), port),
                None => (endpoint.to_owned(), listen_port),
            },
        };
        if !host.0.is_empty() {
            hosts.push(host);
        }
    }
    hosts
}

/// The addresses `hosts` resolve to now; a host that doesn't resolve in
/// `RESOLVE_TIMEOUT` gives none.
async fn resolve(hosts: &[(String, u16)]) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    for (host, port) in hosts {
        let lookup = tokio::net::lookup_host((host.as_str(), *port));
        match tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await {
            Ok(Ok(found)) => addresses.extend(found.map(|a| a.ip().to_canonical())),
            Ok(Err(err)) => tracing::warn!(%err, %host, "cannot resolve the hub's own address"),
            Err(_) => tracing::warn!(%host, "the hub's own address did not resolve in time"),
        }
    }
    addresses
}

// ------------------------------------------------------------------ storage

/// The bans in force, those ending soonest first, with the time each has
/// left: what the firewalls and the reverse proxies get.
pub async fn active(db: &PgPool) -> sqlx::Result<Vec<BannedAddress>> {
    let rows: Vec<(String, Timestamp, i64)> = sqlx::query_as(
        "SELECT address, until, ceil(extract(epoch FROM until - now()) * 1000)::int8 \
         FROM bans WHERE until > now() ORDER BY until",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(address, until, left)| BannedAddress {
            address,
            until,
            left_ms: u64::try_from(left).ok(),
        })
        .collect())
}

async fn allowlist<'e>(db: impl sqlx::PgExecutor<'e>) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT entry FROM ban_allowlist ORDER BY position")
        .fetch_all(db)
        .await
}

/// The automatic rule, as saved.
pub async fn rule(db: &PgPool) -> sqlx::Result<AutoBanRule> {
    let (enabled, attempts, window, minutes): (bool, i32, i32, i32) = sqlx::query_as(
        "SELECT auto_ban, auto_ban_attempts, auto_ban_window_minutes, auto_ban_minutes \
         FROM settings",
    )
    .fetch_one(db)
    .await?;
    let default = AutoBanRule::default();
    Ok(AutoBanRule {
        enabled,
        attempts: u32::try_from(attempts).unwrap_or(default.attempts),
        window_minutes: u32::try_from(window).unwrap_or(default.window_minutes),
        ban_minutes: u32::try_from(minutes).unwrap_or(default.ban_minutes),
    })
}

/// The automatic rule counts the attempts of `addresses` from now on.
async fn count_from_now<'e>(
    db: impl sqlx::PgExecutor<'e>,
    addresses: &[String],
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO auto_ban_since (address, since) SELECT unnest($1::text[]), now() \
         ON CONFLICT (address) DO UPDATE SET since = EXCLUDED.since",
    )
    .bind(addresses)
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- runtime

/// What the hub knows of each connected server's firewall.
#[derive(Default)]
pub struct Bans {
    servers: Mutex<HashMap<Uuid, Runtime>>,
    /// Where each connected agent connects from.
    agents: Mutex<HashMap<Uuid, IpAddr>>,
    /// Reading the list and sending it, one server at a time, so that each
    /// agent gets the lists in the order of the changes.
    sending: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default)]
struct Runtime {
    /// Requests sent and not answered yet.
    pending: u32,
    /// What the agent said last.
    firewall: Option<FirewallStatus>,
}

impl Bans {
    fn with<T>(&self, server_id: Uuid, f: impl FnOnce(&mut Runtime) -> T) -> T {
        let mut servers = self.servers.lock().expect("bans lock poisoned");
        f(servers.entry(server_id).or_default())
    }

    fn runtime(&self, server_id: Uuid) -> (bool, Option<FirewallStatus>) {
        let servers = self.servers.lock().expect("bans lock poisoned");
        servers
            .get(&server_id)
            .map_or((false, None), |r| (r.pending > 0, r.firewall.clone()))
    }

    fn agent_addresses(&self) -> Vec<IpAddr> {
        let agents = self.agents.lock().expect("bans lock poisoned");
        agents.values().copied().collect()
    }
}

/// The server's agent connected from `address` (none when unknown): it gets
/// the bans, when it can apply them.
pub async fn connected(state: &AppState, server_id: Uuid, address: Option<IpAddr>) {
    state
        .bans
        .servers
        .lock()
        .expect("bans lock poisoned")
        .remove(&server_id);
    {
        let mut agents = state.bans.agents.lock().expect("bans lock poisoned");
        match address.filter(|a| !a.is_unspecified()) {
            Some(address) => agents.insert(server_id, address),
            None => agents.remove(&server_id),
        };
    }
    if let Err(err) = send(state, server_id).await {
        tracing::warn!(%err, %server_id, "cannot send the bans");
    }
}

/// The server's agent disconnected: what its firewall holds is unknown.
pub fn disconnected(state: &AppState, server_id: Uuid) {
    state
        .bans
        .servers
        .lock()
        .expect("bans lock poisoned")
        .remove(&server_id);
    state
        .bans
        .agents
        .lock()
        .expect("bans lock poisoned")
        .remove(&server_id);
}

/// Sends the bans in force to the server's agent, when connected and able.
async fn send(state: &AppState, server_id: Uuid) -> sqlx::Result<()> {
    let Some(link) = state.agent(server_id) else {
        return Ok(());
    };
    if !state.proxies.capabilities(server_id).bans {
        return Ok(());
    }
    let turn = state.bans.sending.lock().await;
    let bans = active(&state.db).await?;
    let request = link.send_request(AgentRequest::Bans { bans });
    state.bans.with(server_id, |r| r.pending += 1);
    drop(turn);
    let state = state.clone();
    tokio::spawn(async move {
        let result = link.reply(request, APPLY_TIMEOUT).await;
        answered(&state, server_id, &link, result);
    });
    Ok(())
}

/// The agent answered a `Bans` request, or did not.
fn answered(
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
    let firewall = match result {
        Ok(AgentReply::Bans { firewall }) => Some(firewall),
        Ok(other) => {
            tracing::warn!(?other, %server_id, "unexpected answer to the bans");
            None
        }
        Err(err) => {
            tracing::warn!(?err, %server_id, "the agent did not apply the bans");
            None
        }
    };
    if let Some(FirewallStatus::Failed { message }) = &firewall {
        tracing::warn!(%message, %server_id, "the server's firewall did not take the bans");
    }
    state.bans.with(server_id, |r| {
        r.pending = r.pending.saturating_sub(1);
        if firewall.is_some() {
            r.firewall = firewall;
        }
    });
}

/// The bans changed: every connected server gets them, at its firewall and
/// its proxy.
async fn changed(state: &AppState) {
    let servers: Vec<Uuid> = state
        .agents
        .read()
        .expect("agents lock poisoned")
        .keys()
        .copied()
        .collect();
    for server_id in servers {
        if let Err(err) = send(state, server_id).await {
            tracing::warn!(%err, %server_id, "cannot send the bans");
        }
        proxy::sync(state, server_id, false).await;
    }
}

/// Deletes the bans that ended, every `EXPIRE_EVERY`, and sends the servers
/// the list without them.
pub async fn expire(state: AppState) {
    let mut tick = tokio::time::interval(EXPIRE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match delete_ended(&state.db).await {
            Ok(ended) if ended.is_empty() => {}
            Ok(ended) => {
                tracing::info!(count = ended.len(), "bans ended");
                changed(&state).await;
            }
            Err(err) => tracing::warn!(%err, "cannot delete the bans that ended"),
        }
    }
}

async fn delete_ended(db: &PgPool) -> sqlx::Result<Vec<String>> {
    // Past the longest window, every attempt counted is newer anyway.
    sqlx::query("DELETE FROM auto_ban_since WHERE since < now() - make_interval(mins => $1)")
        .bind(i32::try_from(MAX_AUTO_BAN_WINDOW_MINUTES).unwrap_or(i32::MAX))
        .execute(db)
        .await?;
    sqlx::query_scalar("DELETE FROM bans WHERE until <= now() RETURNING address")
        .fetch_all(db)
        .await
}

// ---------------------------------------------------------------- automatic

/// An address the automatic rule banned.
#[derive(Debug, PartialEq, Eq)]
pub struct Banned {
    pub address: String,
    /// The attempts it made within the window.
    pub attempts: i64,
    pub until: Timestamp,
}

/// Runs the automatic rule every `AUTOMATIC_EVERY`.
pub async fn automatic(state: AppState) {
    let mut tick = tokio::time::interval(AUTOMATIC_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(err) = ban_automatically(&state).await {
            tracing::warn!(%err, "cannot apply the automatic ban rule");
        }
    }
}

/// Bans, for the rule's duration, every address that made the rule's
/// attempts within its window and is not banned yet, unless it can't be
/// banned ([`Protected`]) or `MAX_BANS` are; nothing while the rule is off.
/// Journals each ban and sends the new list to the servers.
///
/// A server behind the hub's clock dates its attempts too early: its window
/// starts as much earlier. The attempts of one ahead are stored at the hub's
/// time at the latest: its window does not move. Until a server's first sample
/// since the hub started, its clock is unknown and its window does not move
/// either: behind, its attempts then look older than they are, so none counts
/// that is out of the window, and the others count once the sample is there.
///
/// A clock that jumps back moves the window over attempts dated before the
/// jump: those the hub was told (`told_at`) before the window, or before the
/// start or the lift of the last ban, never count.
pub async fn ban_automatically(state: &AppState) -> sqlx::Result<Vec<Banned>> {
    let rule = rule(&state.db).await?;
    if !rule.enabled {
        return Ok(Vec::new());
    }
    let to_i32 = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
    let (known, mut behind) = state.clocks_behind();
    for gap in &mut behind {
        *gap = gap.max(0.0);
    }
    // Bounds what is read of the attempts, by their index.
    let most_behind = behind.iter().copied().fold(0.0, f64::max);
    let found: Vec<(String, i64)> = sqlx::query_as(
        "SELECT e.address, sum(e.count)::int8 FROM attack_events e \
         LEFT JOIN auto_ban_since s ON s.address = e.address \
         LEFT JOIN UNNEST($4::uuid[], $5::float8[]) AS clock (id, behind) \
                ON clock.id = e.server_id \
         CROSS JOIN LATERAL ( \
             SELECT make_interval(secs => COALESCE(clock.behind, 0)) AS behind \
         ) AS gap \
         WHERE e.at > now() - make_interval(mins => $1) - make_interval(secs => $6) \
           AND e.at > now() - make_interval(mins => $1) - gap.behind \
           AND COALESCE(e.told_at, e.at) > now() - make_interval(mins => $1) \
           AND (s.since IS NULL OR (e.at > s.since - gap.behind \
                                    AND COALESCE(e.told_at, e.at) > s.since)) \
           AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.address = e.address AND b.until > now()) \
         GROUP BY e.address HAVING sum(e.count) >= $2 \
         ORDER BY 2 DESC, 1 LIMIT $3",
    )
    .bind(to_i32(rule.window_minutes))
    .bind(i64::from(rule.attempts))
    .bind(i64::try_from(MAX_BANS).unwrap_or(i64::MAX))
    .bind(known)
    .bind(behind)
    .bind(most_behind)
    .fetch_all(&state.db)
    .await?;
    // Addresses off the internet first: they need no lookup.
    let found: Vec<(IpAddr, i64)> = found
        .into_iter()
        .filter_map(|(address, attempts)| Some((address.parse::<IpAddr>().ok()?, attempts)))
        .filter(|(ip, _)| !is_reserved(*ip))
        .collect();
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let mut protected = protected(state, None).await?;
    let minutes = to_i32(rule.ban_minutes.clamp(1, MAX_BAN_MINUTES));
    let mut banned = Vec::new();
    let mut tx = state.db.begin().await?;
    // As for a ban by an account: the cap and the allowlist hold.
    sqlx::query("LOCK TABLE bans IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    protected.allowlist = allowlist(&mut *tx)
        .await?
        .iter()
        .filter_map(|e| Net::parse(e))
        .collect();
    let active: i64 = sqlx::query_scalar("SELECT count(*) FROM bans WHERE until > now()")
        .fetch_one(&mut *tx)
        .await?;
    let mut room = MAX_BANS.saturating_sub(usize::try_from(active).unwrap_or(usize::MAX));
    for (ip, attempts) in found {
        if let Some(protection) = protected.protection(ip) {
            tracing::debug!(%ip, ?protection, "the automatic rule spares a protected address");
            continue;
        }
        if room == 0 {
            tracing::warn!(
                max = MAX_BANS,
                "too many bans: the automatic rule bans no more"
            );
            break;
        }
        let address = ip.to_string();
        // A ban in force, an account's included, keeps its end.
        let until: Option<Timestamp> = sqlx::query_scalar(
            "INSERT INTO bans (address, until, banned_by, automatic) \
             VALUES ($1, now() + make_interval(mins => $2), NULL, true) \
             ON CONFLICT (address) DO UPDATE \
             SET since = now(), until = EXCLUDED.until, banned_by = NULL, automatic = true \
             WHERE bans.until <= now() \
             RETURNING until",
        )
        .bind(&address)
        .bind(minutes)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(until) = until {
            room -= 1;
            banned.push(Banned {
                address,
                attempts,
                until,
            });
        }
    }
    let addresses: Vec<String> = banned.iter().map(|b| b.address.clone()).collect();
    count_from_now(&mut *tx, &addresses).await?;
    tx.commit().await?;
    for ban in &banned {
        tracing::info!(address = %ban.address, until = %ban.until, attempts = ban.attempts, "address banned automatically");
        activity::record(
            state,
            Entry::new(ActivityKind::AddressBanned)
                .detail("address", &ban.address)
                .detail(
                    "until",
                    ban.until.truncate(time::Duration::SECOND).to_string(),
                )
                .detail("automatic", "true")
                .detail("attempts", ban.attempts.to_string()),
        )
        .await;
    }
    if !banned.is_empty() {
        changed(state).await;
    }
    Ok(banned)
}

// --------------------------------------------------------------------- api

/// The request's own public address: none when the hub cannot tell it (see
/// [`public_address`]).
fn caller(
    state: &AppState,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: &HeaderMap,
) -> Option<IpAddr> {
    let peer = peer.map(|Extension(ConnectInfo(ClientAddr(addr)))| addr.ip());
    let ip = auth::client_ip(state.trust_proxy, headers, peer)?;
    public_address(state.vpn.as_deref(), ip)
}

/// The public address behind a request from `ip`: through the tunnel, where
/// the caller's tunnel comes from. None for any other address off the
/// internet, which hides the public one, and for a peer whose endpoint is
/// not known yet.
fn public_address(vpn: Option<&Vpn>, ip: IpAddr) -> Option<IpAddr> {
    if let Some(vpn) = vpn
        && vpn.config.address.contains_ip(ip)
    {
        return vpn.endpoint_of(ip);
    }
    (!is_reserved(ip)).then_some(ip)
}

fn refused(code: &'static str) -> ApiError {
    ApiError::code(StatusCode::UNPROCESSABLE_ENTITY, code)
}

#[derive(sqlx::FromRow)]
struct BanRow {
    address: String,
    since: Timestamp,
    until: Timestamp,
    by: Option<String>,
    automatic: bool,
}

impl From<BanRow> for Ban {
    fn from(row: BanRow) -> Self {
        Self {
            address: row.address,
            since: row.since,
            until: row.until,
            by: row.by,
            automatic: row.automatic,
        }
    }
}

async fn overview(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
) -> Result<Json<BanOverview>, ApiError> {
    let bans: Vec<Ban> = sqlx::query_as::<_, BanRow>(
        "SELECT b.address, b.since, b.until, u.username AS by, b.automatic FROM bans b \
         LEFT JOIN users u ON u.id = b.banned_by \
         WHERE b.until > now() ORDER BY b.until, b.address",
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(Ban::from)
    .collect();
    let servers: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM servers ORDER BY name")
        .fetch_all(&state.db)
        .await?;
    let servers = servers
        .into_iter()
        .map(|(server_id, name)| {
            let online = state.agent(server_id).is_some();
            let (applying, firewall) = state.bans.runtime(server_id);
            BanServer {
                server_id,
                name,
                online,
                outdated: online && !state.proxies.capabilities(server_id).bans,
                applying,
                firewall: firewall.filter(|_| online),
            }
        })
        .collect();
    Ok(Json(BanOverview {
        bans,
        allowlist: allowlist(&state.db).await?,
        servers,
        your_address: caller(&state, peer, &headers).map(|ip| ip.to_string()),
        rule: rule(&state.db).await?,
    }))
}

/// One address, as the hub writes it; none for anything else (a range, a
/// name).
fn address(text: &str) -> Option<IpAddr> {
    text.trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

pub(crate) async fn ban(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    Json(body): Json<NewBan>,
) -> Result<StatusCode, ApiError> {
    let ip = address(&body.address).ok_or_else(|| refused("invalid_ban_address"))?;
    if !(1..=MAX_BAN_MINUTES).contains(&body.minutes) {
        return Err(refused("invalid_ban_duration"));
    }
    // Who asks must stay out of it, whatever the address.
    let yours = caller(&state, peer, &headers).ok_or_else(|| refused("ban_unknown_client"))?;
    let mut protected = protected(&state, Some(yours)).await?;
    let address = ip.to_string();
    let mut tx = state.db.begin().await?;
    // Counted and written at once: concurrent bans cannot pass the cap. The
    // allowlist is read under the same lock as its changes take.
    sqlx::query("LOCK TABLE bans IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    protected.allowlist = allowlist(&mut *tx)
        .await?
        .iter()
        .filter_map(|e| Net::parse(e))
        .collect();
    if let Some(protection) = protected.protection(ip) {
        return Err(refused(protection.code()));
    }
    let others: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bans WHERE until > now() AND address <> $1")
            .bind(&address)
            .fetch_one(&mut *tx)
            .await?;
    if usize::try_from(others).unwrap_or(usize::MAX) >= MAX_BANS {
        return Err(refused("too_many_bans"));
    }
    let until: Timestamp = sqlx::query_scalar(
        "INSERT INTO bans (address, until, banned_by) \
         VALUES ($1, now() + make_interval(mins => $2), $3) \
         ON CONFLICT (address) DO UPDATE \
         SET since = now(), until = EXCLUDED.until, banned_by = EXCLUDED.banned_by, \
             automatic = false \
         RETURNING until",
    )
    .bind(&address)
    .bind(i32::try_from(body.minutes).unwrap_or(i32::MAX))
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await?;
    count_from_now(&mut *tx, std::slice::from_ref(&address)).await?;
    tx.commit().await?;
    tracing::info!(%address, %until, username = %user.username, "address banned");
    activity::record(
        &state,
        Entry::new(ActivityKind::AddressBanned)
            .user(user.id)
            .detail("address", &address)
            .detail("until", until.truncate(time::Duration::SECOND).to_string()),
    )
    .await;
    changed(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn lift(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(text): Path<String>,
) -> Result<StatusCode, ApiError> {
    let Some(ip) = address(&text) else {
        return Err(ApiError::not_found());
    };
    let address = ip.to_string();
    let mut tx = state.db.begin().await?;
    let lifted: Option<String> =
        sqlx::query_scalar("DELETE FROM bans WHERE address = $1 RETURNING address")
            .bind(&address)
            .fetch_optional(&mut *tx)
            .await?;
    if lifted.is_none() {
        return Err(ApiError::not_found());
    }
    // The attempts it was banned for don't ban it again.
    count_from_now(&mut *tx, std::slice::from_ref(&address)).await?;
    tx.commit().await?;
    tracing::info!(%address, username = %user.username, "ban lifted");
    activity::record(
        &state,
        Entry::new(ActivityKind::AddressUnbanned)
            .user(user.id)
            .detail("address", &address),
    )
    .await;
    changed(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The allowlist as it is stored: blank entries skipped, each address or
/// range once, written by `limits::normalize`, in order. Every entry
/// that is neither an IP nor a CIDR range is named in one refusal.
fn validate_allowlist(body: &BanAllowlist) -> Result<Vec<String>, ApiError> {
    let mut entries: Vec<String> = Vec::new();
    let mut invalid: Vec<&str> = Vec::new();
    for entry in body
        .entries
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
    {
        match limits::normalize(entry) {
            Some(net) if !entries.contains(&net) => entries.push(net),
            Some(_) => {}
            None => invalid.push(entry),
        }
    }
    if !invalid.is_empty() {
        let detail: String = invalid.join(", ").chars().take(200).collect();
        return Err(refused("invalid_addresses").with_detail(detail));
    }
    if entries.len() > MAX_BAN_ALLOWLIST {
        return Err(refused("ban_allowlist_too_long"));
    }
    Ok(entries)
}

async fn set_allowlist(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<BanAllowlist>,
) -> Result<Json<Vec<String>>, ApiError> {
    let entries = validate_allowlist(&body)?;
    let nets: Vec<Net> = entries.iter().filter_map(|e| Net::parse(e)).collect();
    let mut tx = state.db.begin().await?;
    sqlx::query("LOCK TABLE bans IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM ban_allowlist")
        .execute(&mut *tx)
        .await?;
    for (position, entry) in entries.iter().enumerate() {
        sqlx::query("INSERT INTO ban_allowlist (entry, position) VALUES ($1, $2)")
            .bind(entry)
            .bind(i32::try_from(position).unwrap_or(i32::MAX))
            .execute(&mut *tx)
            .await?;
    }
    // The bans it now covers end here.
    let banned: Vec<String> = sqlx::query_scalar("SELECT address FROM bans")
        .fetch_all(&mut *tx)
        .await?;
    let lifted: Vec<String> = banned
        .into_iter()
        .filter(|a| {
            a.parse::<IpAddr>()
                .is_ok_and(|ip| nets.iter().any(|n| n.contains(ip)))
        })
        .collect();
    if !lifted.is_empty() {
        sqlx::query("DELETE FROM bans WHERE address = ANY($1)")
            .bind(&lifted)
            .execute(&mut *tx)
            .await?;
        count_from_now(&mut *tx, &lifted).await?;
    }
    tx.commit().await?;
    activity::record(
        &state,
        Entry::new(ActivityKind::BanAllowlistChanged)
            .user(user.id)
            .detail_opt("entries", (!entries.is_empty()).then(|| entries.join(", ")))
            .detail_opt("lifted", (!lifted.is_empty()).then(|| lifted.join(", "))),
    )
    .await;
    if !lifted.is_empty() {
        changed(&state).await;
    }
    Ok(Json(entries))
}

/// The rule as it is stored, with each value in its bounds.
fn validate_rule(rule: AutoBanRule) -> Result<(i32, i32, i32), ApiError> {
    if !(1..=MAX_AUTO_BAN_ATTEMPTS).contains(&rule.attempts)
        || !(1..=MAX_AUTO_BAN_WINDOW_MINUTES).contains(&rule.window_minutes)
    {
        return Err(refused("invalid_ban_rule"));
    }
    if !(1..=MAX_BAN_MINUTES).contains(&rule.ban_minutes) {
        return Err(refused("invalid_ban_duration"));
    }
    let to_i32 = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
    Ok((
        to_i32(rule.attempts),
        to_i32(rule.window_minutes),
        to_i32(rule.ban_minutes),
    ))
}

async fn set_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<AutoBanRule>,
) -> Result<Json<AutoBanRule>, ApiError> {
    let (attempts, window, minutes) = validate_rule(body)?;
    sqlx::query(
        "UPDATE settings SET auto_ban = $1, auto_ban_attempts = $2, \
         auto_ban_window_minutes = $3, auto_ban_minutes = $4",
    )
    .bind(body.enabled)
    .bind(attempts)
    .bind(window)
    .bind(minutes)
    .execute(&state.db)
    .await?;
    tracing::info!(?body, username = %user.username, "automatic ban rule changed");
    Ok(Json(rule(&state.db).await?))
}

#[cfg(test)]
mod tests;
