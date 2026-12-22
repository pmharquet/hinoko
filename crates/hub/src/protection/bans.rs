//! Banned addresses: `/api/bans`, what the security page shows and does.
//!
//! An administrator bans one address for a while, at most 30 days
//! (`MAX_BAN_MINUTES`), or lifts a ban. Every server whose agent can
//! (`AgentHello::bans`) applies them: its firewall drops their packets, on
//! every port (`AgentRequest::Bans`), and its reverse proxy gives them no
//! answer (`ProxyConfig::banned`, see `proxy`). The hub sends the whole list
//! to an agent when it connects and whenever the list changes. A ban that
//! ended is deleted within `EXPIRE_EVERY`, and the servers get the list
//! without it; their firewalls already forgot it, at its end, connected to
//! the hub or not.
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
//! don't ban it again.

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
    activity::{self, Entry},
    agents::link::{AgentLink, RequestError},
    auth::{self, ClientAddr, CurrentUser},
    cdn, domain_limits,
    http::error::ApiError,
    proxy,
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
        let normalized = domain_limits::normalize(text.trim())?;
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

/// The bans in force, those ending soonest first: what the firewalls and
/// the reverse proxies get.
pub async fn active(db: &PgPool) -> sqlx::Result<Vec<BannedAddress>> {
    let rows: Vec<(String, Timestamp)> =
        sqlx::query_as("SELECT address, until FROM bans WHERE until > now() ORDER BY until")
            .fetch_all(db)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(address, until)| BannedAddress { address, until })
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
pub async fn ban_automatically(state: &AppState) -> sqlx::Result<Vec<Banned>> {
    let rule = rule(&state.db).await?;
    if !rule.enabled {
        return Ok(Vec::new());
    }
    let to_i32 = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
    let found: Vec<(String, i64)> = sqlx::query_as(
        "SELECT e.address, sum(e.count)::int8 FROM attack_events e \
         LEFT JOIN auto_ban_since s ON s.address = e.address \
         WHERE e.at > now() - make_interval(mins => $1) \
           AND (s.since IS NULL OR e.at > s.since) \
           AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.address = e.address AND b.until > now()) \
         GROUP BY e.address HAVING sum(e.count) >= $2 \
         ORDER BY 2 DESC, 1 LIMIT $3",
    )
    .bind(to_i32(rule.window_minutes))
    .bind(i64::from(rule.attempts))
    .bind(i64::try_from(MAX_BANS).unwrap_or(i64::MAX))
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
/// range once, written by `domain_limits::normalize`, in order. Every entry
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
        match domain_limits::normalize(entry) {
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
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use axum::{
        body::Body,
        http::{Request, header},
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::api;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The addresses banned now.
    async fn addresses(db: &PgPool) -> sqlx::Result<Vec<String>> {
        Ok(active(db).await?.into_iter().map(|b| b.address).collect())
    }

    fn net(text: &str) -> Net {
        Net::parse(text).unwrap()
    }

    #[test]
    fn never_bans_addresses_off_the_internet() {
        for reserved in [
            "10.1.2.3",
            "172.16.0.9",
            "192.168.1.20",
            "127.0.0.1",
            "169.254.10.1",
            "100.64.3.4",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.251",
            "240.0.0.1",
            "::1",
            "::",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:192.168.1.20",
        ] {
            assert!(is_reserved(ip(reserved)), "{reserved}");
            assert_eq!(
                Protected::default().protection(ip(reserved)),
                Some(Protection::Reserved),
                "{reserved}"
            );
        }
        for public in [
            "203.0.113.7",
            "198.51.100.9",
            "100.128.0.1",
            "8.8.8.8",
            "2001:db8::7",
            "2a01:4f8::1",
        ] {
            assert!(!is_reserved(ip(public)), "{public}");
            assert_eq!(
                Protected::default().protection(ip(public)),
                None,
                "{public}"
            );
        }
    }

    #[test]
    fn never_bans_the_tunnel_the_allowlist_accounts_servers_or_cloudflare() {
        let protected = Protected {
            yours: Some(ip("198.51.100.20")),
            signed_in: vec![ip("198.51.100.30"), ip("2001:db8:aa:bb::")],
            tunnel: vec![
                Net {
                    addr: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)),
                    prefix: 24,
                },
                net("203.0.113.128/25"),
            ],
            endpoints: vec![ip("198.51.100.50"), ip("2001:db8:ee:ff::1")],
            allowlist: vec![net("192.0.2.0/24"), net("2001:db8:ffff::/48")],
            servers: vec![ip("198.51.100.40"), ip("2001:db8:cc:dd::")],
            cdn: vec![net("173.245.48.0/20")],
        };
        let cases = [
            ("198.51.100.20", Some(Protection::Yours)),
            ("::ffff:198.51.100.20", Some(Protection::Yours)),
            ("198.51.100.30", Some(Protection::SignedIn)),
            // The /64 a session signed in from.
            ("2001:db8:aa:bb::1234", Some(Protection::SignedIn)),
            ("2001:db8:aa:bc::1", None),
            ("203.0.113.200", Some(Protection::Tunnel)),
            ("203.0.113.7", None),
            // Where a peer's tunnel comes from, by /64 for IPv6.
            ("198.51.100.50", Some(Protection::Tunnel)),
            ("2001:db8:ee:ff::99", Some(Protection::Tunnel)),
            ("198.51.100.51", None),
            ("192.0.2.77", Some(Protection::Allowlisted)),
            ("2001:db8:ffff:1::9", Some(Protection::Allowlisted)),
            ("198.51.100.40", Some(Protection::Server)),
            ("2001:db8:cc:dd::9", Some(Protection::Server)),
            ("173.245.50.1", Some(Protection::Cdn)),
            ("198.51.100.21", None),
            // The tunnel's own subnet is private anyway.
            ("10.8.0.7", Some(Protection::Reserved)),
        ];
        for (address, wanted) in cases {
            assert_eq!(protected.protection(ip(address)), wanted, "{address}");
        }
        // Your own IPv6 address protects its /64.
        let yours = Protected {
            yours: Some(ip("2001:db8:1:2:3:4:5:6")),
            ..Protected::default()
        };
        assert_eq!(
            yours.protection(ip("2001:db8:1:2::99")),
            Some(Protection::Yours)
        );
    }

    #[test]
    fn tells_the_public_address_behind_a_request() {
        // Off the tunnel: a public address is the caller's, any other hides it.
        assert_eq!(
            public_address(None, ip("198.51.100.20")),
            Some(ip("198.51.100.20"))
        );
        for hidden in ["172.18.0.1", "127.0.0.1", "10.73.0.2", "::1", "fd00::1"] {
            assert_eq!(public_address(None, ip(hidden)), None, "{hidden}");
        }
        // Through the tunnel: where the caller's tunnel comes from.
        let vpn = Vpn::for_tests(true);
        vpn.set_endpoints_for_tests(&[(Ipv4Addr::new(10, 73, 0, 2), "198.51.100.60")]);
        assert_eq!(
            public_address(Some(&vpn), ip("10.73.0.2")),
            Some(ip("198.51.100.60"))
        );
        // A peer whose endpoint isn't known yet, and a network let in.
        assert_eq!(public_address(Some(&vpn), ip("10.73.0.3")), None);
        assert_eq!(public_address(Some(&vpn), ip("172.30.73.2")), None);
        assert_eq!(
            public_address(Some(&vpn), ip("203.0.113.9")),
            Some(ip("203.0.113.9"))
        );
    }

    #[test]
    fn names_the_hosts_the_hub_is_reached_at() {
        let url = |text: &str| Url::parse(text).unwrap();
        let hosts = |url: Option<&Url>, endpoint| hub_hosts(url, endpoint);
        let owned = |list: &[(&str, u16)]| -> Vec<(String, u16)> {
            list.iter().map(|(h, p)| ((*h).to_owned(), *p)).collect()
        };
        assert!(hosts(None, None).is_empty());
        assert_eq!(
            hosts(
                Some(&url("https://hinoko.example.com")),
                Some(("hub.example.com:51000", 51820))
            ),
            owned(&[("hinoko.example.com", 443), ("hub.example.com", 51000)])
        );
        assert_eq!(
            hosts(Some(&url("http://[2001:db8::5]:8080")), None),
            owned(&[("2001:db8::5", 8080)])
        );
        for (endpoint, wanted) in [
            ("198.51.100.5:51000", ("198.51.100.5", 51000)),
            ("[2001:db8::5]:51000", ("2001:db8::5", 51000)),
            ("2001:db8::5", ("2001:db8::5", 51820)),
            ("198.51.100.5", ("198.51.100.5", 51820)),
            ("hub.example.com", ("hub.example.com", 51820)),
        ] {
            assert_eq!(
                hosts(None, Some((endpoint, 51820))),
                owned(&[wanted]),
                "{endpoint}"
            );
        }
    }

    #[tokio::test]
    async fn resolves_the_hub_s_own_addresses() {
        let hosts = hub_hosts(
            Some(&Url::parse("https://198.51.100.5").unwrap()),
            Some(("[2001:db8::5]:51820", 51820)),
        );
        assert_eq!(
            resolve(&hosts).await,
            [ip("198.51.100.5"), ip("2001:db8::5")]
        );
    }

    #[test]
    fn reads_addresses_and_ranges() {
        assert!(net("203.0.113.0/24").contains(ip("203.0.113.255")));
        assert!(!net("203.0.113.0/24").contains(ip("203.0.114.0")));
        assert!(net("203.0.113.9/24").contains(ip("203.0.113.1")));
        assert!(net("203.0.113.7").contains(ip("::ffff:203.0.113.7")));
        assert!(!net("203.0.113.7").contains(ip("203.0.113.8")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(!net("0.0.0.0/0").contains(ip("2001:db8::1")));
        assert!(net("2001:db8::/32").contains(ip("2001:db8:ffff::1")));
        for invalid in [
            "",
            "example.com",
            "203.0.113.0/33",
            "203.0.113.0/+8",
            "{env.HOME}",
        ] {
            assert_eq!(Net::parse(invalid), None, "{invalid}");
        }
        assert_eq!(address(" 2001:DB8::7 ").unwrap().to_string(), "2001:db8::7");
        assert_eq!(
            address("::ffff:203.0.113.7").unwrap().to_string(),
            "203.0.113.7"
        );
        assert_eq!(address("203.0.113.0/24"), None);
    }

    #[test]
    fn keeps_each_allowlist_entry_once_and_names_the_invalid_ones() {
        let list = |entries: &[&str]| BanAllowlist {
            entries: entries.iter().map(|e| (*e).to_owned()).collect(),
        };
        assert_eq!(
            validate_allowlist(&list(&[
                "203.0.113.9/24",
                " ",
                "203.0.113.0/24",
                "2001:DB8::1"
            ]))
            .unwrap(),
            ["203.0.113.0/24", "2001:db8::1"]
        );
        let err = validate_allowlist(&list(&["203.0.113.7", "office", "{env.HOME}"])).unwrap_err();
        let wanted = refused("invalid_addresses").with_detail("office, {env.HOME}");
        assert_eq!(format!("{err:?}"), format!("{wanted:?}"));
        let many = BanAllowlist {
            entries: (0..=MAX_BAN_ALLOWLIST)
                .map(|i| format!("2001:db8::{i:x}"))
                .collect(),
        };
        let err = validate_allowlist(&many).unwrap_err();
        assert_eq!(
            format!("{err:?}"),
            format!("{:?}", refused("ban_allowlist_too_long"))
        );
    }

    #[test]
    fn bounds_the_automatic_rule() {
        let rule = |attempts, window_minutes, ban_minutes| AutoBanRule {
            enabled: true,
            attempts,
            window_minutes,
            ban_minutes,
        };
        assert_eq!(validate_rule(rule(10, 10, 1440)).unwrap(), (10, 10, 1440));
        assert_eq!(
            validate_rule(rule(
                MAX_AUTO_BAN_ATTEMPTS,
                MAX_AUTO_BAN_WINDOW_MINUTES,
                MAX_BAN_MINUTES
            ))
            .unwrap(),
            (10_000, 1440, 43_200)
        );
        assert_eq!(validate_rule(rule(1, 1, 1)).unwrap(), (1, 1, 1));
        let code = |rule| format!("{:?}", validate_rule(rule).unwrap_err());
        for wrong in [
            rule(0, 10, 60),
            rule(MAX_AUTO_BAN_ATTEMPTS + 1, 10, 60),
            rule(10, 0, 60),
            rule(10, MAX_AUTO_BAN_WINDOW_MINUTES + 1, 60),
        ] {
            assert_eq!(code(wrong), format!("{:?}", refused("invalid_ban_rule")));
        }
        for wrong in [rule(10, 10, 0), rule(10, 10, MAX_BAN_MINUTES + 1)] {
            assert_eq!(
                code(wrong),
                format!("{:?}", refused("invalid_ban_duration"))
            );
        }
    }

    // ------------------------------------------------------------ with Postgres

    fn hub(pool: &PgPool) -> (AppState, axum::Router) {
        let state = AppState::new(pool.clone(), false);
        let router = axum::Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state.clone());
        (state, router)
    }

    async fn admin(pool: &PgPool, client: Option<&str>) -> String {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, 'x', 'admin')",
        )
        .bind(id)
        .bind(format!("admin-{}", &id.to_string()[..8]))
        .execute(pool)
        .await
        .unwrap();
        auth::create_session_from(pool, id, None, client.map(ip))
            .await
            .unwrap()
    }

    /// A request from `client` (none: no peer known) with the session `token`.
    async fn call(
        hub: &axum::Router,
        method: &str,
        uri: &str,
        token: &str,
        client: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let mut req = req
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        if let Some(client) = client {
            let addr = SocketAddr::new(ip(client), 50_000);
            req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
        }
        let response = hub.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn bans_and_lifts_an_address_and_journals_both(pool: PgPool) {
        let (_, hub) = hub(&pool);
        let me = "198.51.100.20";
        let token = admin(&pool, Some(me)).await;

        let new = json!({ "address": "203.0.113.7", "minutes": 60 });
        let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(new)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(overview["your_address"], me);
        let bans = overview["bans"].as_array().unwrap();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0]["address"], "203.0.113.7");
        assert!(bans[0]["by"].as_str().unwrap().starts_with("admin-"));
        let since: Timestamp = bans[0]["since"].as_str().unwrap().parse().unwrap();
        let until: Timestamp = bans[0]["until"].as_str().unwrap().parse().unwrap();
        assert_eq!((until - since).whole_minutes(), 60);
        assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);

        // Banned again: a new end, still one ban.
        let again = json!({ "address": "203.0.113.7", "minutes": 5 });
        let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(again)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let banned = active(&pool).await.unwrap();
        assert_eq!(banned.len(), 1);
        assert!(banned[0].until < Timestamp::now() + time::Duration::minutes(6));

        let (status, _) = call(
            &hub,
            "DELETE",
            "/api/bans/203.0.113.7",
            &token,
            Some(me),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(addresses(&pool).await.unwrap().is_empty());
        let (status, _) = call(
            &hub,
            "DELETE",
            "/api/bans/203.0.113.7",
            &token,
            Some(me),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            kinds,
            ["address_banned", "address_banned", "address_unbanned"]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn refuses_to_ban_protected_addresses(pool: PgPool) {
        let state = AppState::new(pool.clone(), false)
            .with_public_url(Some(Url::parse("https://198.51.100.50").unwrap()));
        let hub = axum::Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state);
        let me = "198.51.100.20";
        let token = admin(&pool, Some(me)).await;
        // Another account, signed in from elsewhere.
        admin(&pool, Some("198.51.100.30")).await;
        let (status, _) = call(
            &hub,
            "PUT",
            "/api/bans/allowlist",
            &token,
            Some(me),
            Some(json!({ "entries": ["192.0.2.0/24"] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        sqlx::query(
            "INSERT INTO servers (id, name, hostname, os, ip, cpu_cores, memory_total, disk_total, \
             agent_version, last_seen) VALUES ($1, 'web-01', 'web-01', 'Linux', '198.51.100.40', \
             1, 1, 1, '0.3.0', now())",
        )
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();

        for (address, code) in [
            ("127.0.0.1", "ban_reserved"),
            ("10.8.0.2", "ban_reserved"),
            ("fe80::1", "ban_reserved"),
            (me, "ban_yours"),
            ("198.51.100.30", "ban_signed_in"),
            ("192.0.2.9", "ban_allowlisted"),
            ("198.51.100.40", "ban_server"),
            // The hub's own public address.
            ("198.51.100.50", "ban_server"),
            ("203.0.113.0/24", "invalid_ban_address"),
            ("example.com", "invalid_ban_address"),
        ] {
            let body = json!({ "address": address, "minutes": 60 });
            let (status, error) =
                call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{address}");
            assert_eq!(error["error"], code, "{address}");
        }
        for minutes in [0, MAX_BAN_MINUTES + 1] {
            let body = json!({ "address": "203.0.113.7", "minutes": minutes });
            let (_, error) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
            assert_eq!(error["error"], "invalid_ban_duration", "{minutes}");
        }
        // Without the request's own public address, nothing is banned: none
        // known, or one off the internet that hides it (an SSH tunnel, a
        // reverse proxy the hub doesn't trust).
        for from in [None, Some("172.18.0.1"), Some("127.0.0.1")] {
            let body = json!({ "address": "203.0.113.7", "minutes": 60 });
            let (status, error) = call(&hub, "POST", "/api/bans", &token, from, Some(body)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{from:?}");
            assert_eq!(error["error"], "ban_unknown_client", "{from:?}");
            let (_, overview) = call(&hub, "GET", "/api/bans", &token, from, None).await;
            assert_eq!(overview["your_address"], Value::Null, "{from:?}");
        }
        assert!(addresses(&pool).await.unwrap().is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn never_bans_where_the_tunnels_come_from(pool: PgPool) {
        let vpn = Arc::new(Vpn::for_tests(true));
        vpn.set_endpoints_for_tests(&[
            (Ipv4Addr::new(10, 73, 0, 2), "198.51.100.60"),
            (Ipv4Addr::new(10, 73, 0, 3), "198.51.100.61"),
        ]);
        let state = AppState::new(pool.clone(), false).with_vpn(Some(vpn));
        let hub = axum::Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state);
        // Signed in through the tunnel, from 10.73.0.2.
        let me = "10.73.0.2";
        let token = admin(&pool, Some(me)).await;
        let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
        assert_eq!(overview["your_address"], "198.51.100.60");
        for (address, code) in [
            // Your own tunnel's endpoint, and another peer's.
            ("198.51.100.60", "ban_yours"),
            ("198.51.100.61", "ban_tunnel"),
        ] {
            let body = json!({ "address": address, "minutes": 60 });
            let (status, error) =
                call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{address}");
            assert_eq!(error["error"], code, "{address}");
        }
        // A peer whose endpoint isn't known yet can't tell its own.
        let body = json!({ "address": "203.0.113.7", "minutes": 60 });
        let (_, error) = call(
            &hub,
            "POST",
            "/api/bans",
            &token,
            Some("10.73.0.9"),
            Some(body),
        )
        .await;
        assert_eq!(error["error"], "ban_unknown_client");
        let body = json!({ "address": "203.0.113.7", "minutes": 60 });
        let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_allowlist_lifts_the_bans_it_covers(pool: PgPool) {
        let (_, hub) = hub(&pool);
        let me = "198.51.100.20";
        let token = admin(&pool, Some(me)).await;
        for address in ["203.0.113.7", "203.0.113.8", "198.51.100.9"] {
            let body = json!({ "address": address, "minutes": 60 });
            let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{address}");
        }
        let (status, entries) = call(
            &hub,
            "PUT",
            "/api/bans/allowlist",
            &token,
            Some(me),
            Some(json!({ "entries": ["203.0.113.9/24", "", "2001:DB8::1"] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(entries, json!(["203.0.113.0/24", "2001:db8::1"]));
        assert_eq!(addresses(&pool).await.unwrap(), ["198.51.100.9"]);
        let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
        assert_eq!(
            overview["allowlist"],
            json!(["203.0.113.0/24", "2001:db8::1"])
        );
        let details: Value =
            sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'ban_allowlist_changed'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(details["lifted"], "203.0.113.7, 203.0.113.8");

        let (status, error) = call(
            &hub,
            "PUT",
            "/api/bans/allowlist",
            &token,
            Some(me),
            Some(json!({ "entries": ["203.0.113.0/24", "office"] })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error["error"], "invalid_addresses");
        assert_eq!(error["detail"], "office");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn ended_bans_are_deleted_and_never_sent(pool: PgPool) {
        sqlx::query(
            "INSERT INTO bans (address, since, until) VALUES \
             ('203.0.113.7', now() - interval '2 hours', now() - interval '1 minute'), \
             ('203.0.113.8', now(), now() + interval '1 hour')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.8"]);
        assert_eq!(delete_ended(&pool).await.unwrap(), ["203.0.113.7"]);
        assert!(delete_ended(&pool).await.unwrap().is_empty());
        let left: Vec<String> = sqlx::query_scalar("SELECT address FROM bans")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(left, ["203.0.113.8"]);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn members_cannot_ban(pool: PgPool) {
        let (_, hub) = hub(&pool);
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'bob', 'x', 'member')",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        let token = auth::create_session(&pool, id, None).await.unwrap();
        let body = json!({ "address": "203.0.113.7", "minutes": 60 });
        let (status, _) = call(
            &hub,
            "POST",
            "/api/bans",
            &token,
            Some("198.51.100.20"),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &hub,
            "GET",
            "/api/bans",
            &token,
            Some("198.51.100.20"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// `count` attempts of `address` on the hub, `minutes_ago`.
    async fn attempts(pool: &PgPool, address: &str, count: i32, minutes_ago: i32) {
        sqlx::query(
            "INSERT INTO attack_events (server_id, at, kind, address, count) \
             VALUES (NULL, now() - make_interval(mins => $1), 'hub_sign_in', $2, $3)",
        )
        .bind(minutes_ago)
        .bind(address)
        .bind(count)
        .execute(pool)
        .await
        .unwrap();
    }

    fn banned(found: &[Banned]) -> Vec<(&str, i64)> {
        found
            .iter()
            .map(|b| (b.address.as_str(), b.attempts))
            .collect()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_rule_bans_past_its_attempts_within_its_window(pool: PgPool) {
        let (state, hub) = hub(&pool);
        let me = "198.51.100.20";
        let token = admin(&pool, Some(me)).await;
        // The default: 10 attempts in 10 minutes, banned 24 hours.
        let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
        assert_eq!(
            overview["rule"],
            json!({ "enabled": true, "attempts": 10, "window_minutes": 10, "ban_minutes": 1440 })
        );

        // One short of the threshold.
        attempts(&pool, "203.0.113.7", 9, 1).await;
        // At the threshold, over two reports.
        attempts(&pool, "203.0.113.8", 4, 8).await;
        attempts(&pool, "203.0.113.8", 6, 1).await;
        // Many, but before the window.
        attempts(&pool, "203.0.113.9", 50, 11).await;
        // Half in the window, half before it.
        attempts(&pool, "2001:db8::9", 6, 12).await;
        attempts(&pool, "2001:db8::9", 6, 2).await;
        let found = ban_automatically(&state).await.unwrap();
        assert_eq!(banned(&found), [("203.0.113.8", 10)]);
        let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
        let ban = &overview["bans"][0];
        assert_eq!(ban["address"], "203.0.113.8");
        assert_eq!(ban["automatic"], true);
        assert_eq!(ban["by"], Value::Null);
        let since: Timestamp = ban["since"].as_str().unwrap().parse().unwrap();
        let until: Timestamp = ban["until"].as_str().unwrap().parse().unwrap();
        assert_eq!((until - since).whole_minutes(), 24 * 60);
        // Journaled with no account, as automatic.
        let (user, details): (Option<Uuid>, Value) =
            sqlx::query_as("SELECT user_id, details FROM activity WHERE kind = 'address_banned'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(user, None);
        assert_eq!(details["address"], "203.0.113.8");
        assert_eq!(details["automatic"], "true");
        assert_eq!(details["attempts"], "10");

        // Banned already: not again.
        assert!(ban_automatically(&state).await.unwrap().is_empty());
        // One more attempt reaches the threshold.
        attempts(&pool, "203.0.113.7", 1, 0).await;
        let found = ban_automatically(&state).await.unwrap();
        assert_eq!(banned(&found), [("203.0.113.7", 10)]);

        // Lifted by an account: the attempts it was banned for don't count.
        let (status, _) = call(
            &hub,
            "DELETE",
            "/api/bans/203.0.113.8",
            &token,
            Some(me),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(ban_automatically(&state).await.unwrap().is_empty());
        assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);
        // New attempts do.
        sqlx::query("UPDATE auto_ban_since SET since = since - interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        attempts(&pool, "203.0.113.8", 10, 0).await;
        let found = ban_automatically(&state).await.unwrap();
        assert_eq!(banned(&found), [("203.0.113.8", 10)]);

        // An account's ban keeps its end and its author.
        let manual = json!({ "address": "198.51.100.9", "minutes": 60 });
        let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(manual)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        attempts(&pool, "198.51.100.9", 30, 0).await;
        assert!(ban_automatically(&state).await.unwrap().is_empty());
        let (automatic, by): (bool, Option<Uuid>) =
            sqlx::query_as("SELECT automatic, banned_by FROM bans WHERE address = '198.51.100.9'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!automatic && by.is_some());

        // Turned off: nothing more.
        let off =
            json!({ "enabled": false, "attempts": 3, "window_minutes": 60, "ban_minutes": 60 });
        let (status, rule) = call(
            &hub,
            "PUT",
            "/api/bans/rule",
            &token,
            Some(me),
            Some(off.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rule, off);
        attempts(&pool, "198.51.100.10", 5, 30).await;
        assert!(ban_automatically(&state).await.unwrap().is_empty());
        // On again, with its own threshold, window and duration.
        let on = json!({ "enabled": true, "attempts": 3, "window_minutes": 60, "ban_minutes": 60 });
        call(&hub, "PUT", "/api/bans/rule", &token, Some(me), Some(on)).await;
        // Every address past it within the hour, the most attempts first.
        let found = ban_automatically(&state).await.unwrap();
        assert_eq!(
            banned(&found),
            [
                ("203.0.113.9", 50),
                ("2001:db8::9", 12),
                ("198.51.100.10", 5)
            ]
        );
        // The ban ends by the database's clock: measure it with that clock,
        // which may run ahead of this process's.
        let db_now: Timestamp = sqlx::query_scalar("SELECT now()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let left = found[0].until - db_now;
        assert!(left > time::Duration::minutes(59) && left <= time::Duration::minutes(60));

        // Out of bounds: refused, the rule unchanged.
        let wrong =
            json!({ "enabled": true, "attempts": 0, "window_minutes": 60, "ban_minutes": 60 });
        let (status, error) =
            call(&hub, "PUT", "/api/bans/rule", &token, Some(me), Some(wrong)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error["error"], "invalid_ban_rule");
        assert_eq!(super::rule(&pool).await.unwrap().attempts, 3);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_rule_never_bans_protected_addresses(pool: PgPool) {
        let vpn = Arc::new(Vpn::for_tests(true));
        vpn.set_endpoints_for_tests(&[(Ipv4Addr::new(10, 73, 0, 2), "198.51.100.60")]);
        let state = AppState::new(pool.clone(), false)
            .with_public_url(Some(Url::parse("https://198.51.100.50").unwrap()))
            .with_vpn(Some(vpn));
        let hub = axum::Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state.clone());
        let me = "198.51.100.20";
        let token = admin(&pool, Some(me)).await;
        // Another account signed in from an IPv6 /64.
        admin(&pool, Some("2001:db8:aa:bb::1")).await;
        let (status, _) = call(
            &hub,
            "PUT",
            "/api/bans/allowlist",
            &token,
            Some(me),
            Some(json!({ "entries": ["192.0.2.0/24"] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        sqlx::query(
            "INSERT INTO servers (id, name, hostname, os, ip, cpu_cores, memory_total, disk_total, \
             agent_version, last_seen) VALUES ($1, 'web-01', 'web-01', 'Linux', '198.51.100.40', \
             1, 1, 1, '0.3.0', now())",
        )
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        let cloudflare = cdn::trusted_proxies()
            .iter()
            .find_map(|r| Net::parse(r).filter(|n| n.addr.is_ipv4()))
            .unwrap()
            .addr
            .to_string();

        for address in [
            // Off the internet.
            "10.0.0.5",
            "172.18.0.1",
            "fe80::1",
            // A session's address, and its /64.
            me,
            "2001:db8:aa:bb::99",
            // The allowlist.
            "192.0.2.9",
            // A server, and the hub's own public address.
            "198.51.100.40",
            "198.51.100.50",
            // Where a peer's tunnel comes from.
            "198.51.100.60",
            cloudflare.as_str(),
        ] {
            attempts(&pool, address, 100, 1).await;
        }
        attempts(&pool, "203.0.113.7", 10, 1).await;
        let found = ban_automatically(&state).await.unwrap();
        assert_eq!(banned(&found), [("203.0.113.7", 10)]);
        assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);
        // Spared again on the next pass.
        assert!(ban_automatically(&state).await.unwrap().is_empty());
    }
}
