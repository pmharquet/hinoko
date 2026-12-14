//! The sign-in gate of a project's domains.
//!
//! When a project's gate is on, the reverse proxy of its server asks the hub
//! about every request for one of its domains, through the server's agent
//! (Caddy → agent on a local socket → hub over the agent's connection: the
//! proxy needs no route to the hub). Every hinoko account may go through.
//!
//! A visitor without a gate session is sent to `GET /api/gate/authorize`
//! with the page asked for. Signed in to the hub (else through the sign-in
//! page and back, `?next=`), it gets a single-use code, valid a minute, on
//! the callback path of that domain (`GATE_CALLBACK`), which the proxy
//! answers: the agent redeems the code for a gate session, sets that domain's
//! own cookie (`GATE_COOKIE`: host-only, `Secure`, `HttpOnly`,
//! `SameSite=Lax`) and sends the visitor back to the page. The hub's own
//! session cookie is left as it is.
//!
//! A gate session belongs to the hub session that opened it: signing out,
//! revoking that session or its expiry ends it, and so does turning the gate
//! off. The agent keeps answers a few seconds, so that is felt within
//! seconds. Redirects only go to the domains of protected projects that the
//! proxy serves.
//!
//! Protected domains are exposed like the hub: with `HINOKO_VPN_ONLY`, the
//! proxy closes them to everyone (no route, no certificate), but for the
//! visitors the hub relays from its tunnel (`vpn::relay`); they sign in on
//! the hub's tunnel address. A domain outside the tunnel's zones
//! (`vpn::zones`) is not relayed: it stays closed to everyone.

use std::{collections::HashMap, net::Ipv4Addr};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use hinoko_protocol::{
    ActivityKind, GATE_CALLBACK, GATE_PREFIX, GateAnswer, GateQuery, GateSetting,
    MAX_OPEN_PATH_LEN, MAX_OPEN_PATHS, ProjectGate, ProxyPublication,
};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::{self, CurrentUser},
    domain_check::{Reach, covering_wildcard, normalize_hostname},
    domains,
    proxy::{self, Capabilities},
    state::AppState,
    vpn::zones::{self, Zones},
};

/// How long a code stays valid: the browser is redirected with it at once.
const CODE_TTL: chrono::Duration = chrono::Duration::seconds(60);
/// Longest page address kept to go back to.
const MAX_TARGET: usize = 2048;
/// As in the sign-in journal of `auth`.
const JOURNAL_USERNAME_LEN: usize = 64;
const JOURNAL_USER_AGENT_LEN: usize = 200;

/// `/projects/{id}/gate`, behind the session middleware.
pub fn router() -> Router<AppState> {
    Router::new().route("/projects/{id}/gate", get(get_one).put(set))
}

/// `/gate/authorize`, which reads the session cookie itself: without one, it
/// sends the browser to sign in rather than answering 401.
pub fn public_router() -> Router<AppState> {
    Router::new().route("/gate/authorize", get(authorize))
}

// ---------------------------------------------------------------- settings

async fn get_one(
    State(state): State<AppState>,
    Path(project_id): Path<Uuid>,
) -> Result<Json<ProjectGate>, ApiError> {
    gate_of(&state, project_id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Turns the gate on or off and sets the open paths; the proxy of the
/// project's server gets its routes again.
async fn set(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_id): Path<Uuid>,
    Json(body): Json<GateSetting>,
) -> Result<Json<ProjectGate>, ApiError> {
    let open_paths = open_paths(&body.open_paths)?;
    let mut tx = state.db.begin().await?;
    let current: Option<(Uuid, bool, Vec<String>)> = sqlx::query_as(
        "SELECT server_id, gate_enabled, gate_open_paths FROM projects WHERE id = $1 FOR UPDATE",
    )
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (server_id, was_enabled, was_open) = current.ok_or_else(ApiError::not_found)?;
    if body.enabled && !was_enabled && sign_in_origin(&state).is_none() {
        return Err(ApiError::code(StatusCode::CONFLICT, "no_public_url"));
    }
    sqlx::query("UPDATE projects SET gate_enabled = $2, gate_open_paths = $3 WHERE id = $1")
        .bind(project_id)
        .bind(body.enabled)
        .bind(&open_paths)
        .execute(&mut *tx)
        .await?;
    if !body.enabled {
        // Off ends every gate session of the project.
        sqlx::query("DELETE FROM gate_sessions WHERE project_id = $1")
            .bind(project_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM gate_codes WHERE project_id = $1")
            .bind(project_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    let kind = match (was_enabled, body.enabled) {
        (false, true) => Some(ActivityKind::GateEnabled),
        (true, false) => Some(ActivityKind::GateDisabled),
        _ if was_open != open_paths => Some(ActivityKind::GateOpenPathsChanged),
        _ => None,
    };
    if let Some(kind) = kind {
        let entry = Entry::new(kind)
            .server(server_id)
            .project(project_id)
            .user(user.id)
            .detail_opt(
                "paths",
                (!open_paths.is_empty()).then(|| open_paths.join(", ")),
            );
        activity::record(&state, entry).await;
    }
    if was_enabled != body.enabled {
        // Each domain of the project now says whether it is protected.
        domains::publish_server(&state, server_id).await?;
    }
    proxy::sync(&state, server_id, false).await;
    gate_of(&state, project_id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// The gate of a project as the web shows it; none when there is no such project.
async fn gate_of(state: &AppState, project_id: Uuid) -> sqlx::Result<Option<ProjectGate>> {
    let row: Option<(Uuid, bool, Vec<String>)> = sqlx::query_as(
        "SELECT server_id, gate_enabled, gate_open_paths FROM projects WHERE id = $1",
    )
    .bind(project_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((server_id, enabled, open_paths)) = row else {
        return Ok(None);
    };
    let connected = state.agent(server_id).is_some();
    let can = state.proxies.capabilities(server_id);
    let tunnel_only = tunnel_only(state);
    let tunnel_closed = tunnel_only
        && connected
        && can.tunnel
        && tunnel_path(state, server_id, can).await?.is_none();
    let outside_zones = if tunnel_only && enabled {
        outside_zones(state, project_id).await?
    } else {
        Vec::new()
    };
    Ok(Some(ProjectGate {
        project_id,
        enabled,
        open_paths,
        sign_in_url: sign_in_origin(state),
        tunnel_only,
        tunnel_closed,
        outside_zones,
        agent_outdated: connected && (!can.gate || (tunnel_only && !can.tunnel)),
    }))
}

/// The domains of a project that no zone of the tunnel covers, by name.
async fn outside_zones(state: &AppState, project_id: Uuid) -> sqlx::Result<Vec<String>> {
    let zones = zones::load(&state.db).await?;
    let hostnames: Vec<String> =
        sqlx::query_scalar("SELECT hostname FROM domains WHERE project_id = $1 ORDER BY hostname")
            .bind(project_id)
            .fetch_all(&state.db)
            .await?;
    Ok(hostnames.into_iter().filter(|h| !zones.covers(h)).collect())
}

/// The open paths of a request as stored: trimmed, without a trailing slash,
/// each once; or why one cannot be.
fn open_paths(paths: &[String]) -> Result<Vec<String>, ApiError> {
    let mut valid: Vec<String> = Vec::new();
    for path in paths {
        let path = path.trim();
        if path.is_empty() {
            continue;
        }
        let path = open_path(path).ok_or_else(|| {
            ApiError::code(StatusCode::BAD_REQUEST, "invalid_open_path").with_detail(path)
        })?;
        if !valid.contains(&path) {
            valid.push(path);
        }
    }
    if valid.len() > MAX_OPEN_PATHS {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "too_many_open_paths",
        ));
    }
    Ok(valid)
}

/// A path the gate can leave open, without its trailing slash: absolute,
/// made of the characters of a URL path but `%`, `*` and the braces (which
/// Caddy would read), without `.` or `..` segments nor empty ones. Not the
/// whole site (`/`), nor the gate's own paths.
fn open_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > MAX_OPEN_PATH_LEN {
        return None;
    }
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()+,;=:@/".contains(&b);
    if !path.bytes().all(allowed) {
        return None;
    }
    let path = path.trim_end_matches('/');
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    if path.is_empty()
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return None;
    }
    let reserved = GATE_PREFIX.trim_end_matches('/');
    if path.eq_ignore_ascii_case(reserved)
        || path
            .to_ascii_lowercase()
            .starts_with(&GATE_PREFIX.to_ascii_lowercase())
    {
        return None;
    }
    Some(path.to_owned())
}

// -------------------------------------------------------------- sign-in

#[derive(Deserialize)]
struct AuthorizeQuery {
    url: Option<String>,
}

/// Where the gate sends a visitor who is not signed in to a protected
/// domain, with the page asked for (`url`): signed in to the hub, the
/// browser goes back to that domain with a code; else it signs in first.
async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Some(url) = query.url else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(target) = Target::parse(&url) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let user = match auth::token_from_headers(&headers, state.secure_cookie) {
        Some(token) => auth::user_for_token(&state.db, token).await,
        None => Ok(None),
    };
    let user = match user {
        Ok(Some(user)) => user,
        Ok(None) => {
            let back = format!("/api/gate/authorize?url={}", encode(&url));
            return found(&format!("/?next={}", encode(&back)));
        }
        Err(err) => return ApiError::from(err).into_response(),
    };
    let issued = issue_code(&state, &user, &target).await;
    match issued {
        Ok(Some(code)) => found(&format!(
            "https://{}{GATE_CALLBACK}?code={code}",
            target.host
        )),
        // Not a domain the gate protects: nowhere to send the browser.
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => ApiError::from(err).into_response(),
    }
}

/// A code to carry back to `target`, when its domain is one the gate
/// protects.
async fn issue_code(
    state: &AppState,
    user: &CurrentUser,
    target: &Target,
) -> sqlx::Result<Option<String>> {
    let Some((project_id, _)) = protected_project(&state.db, &target.host).await? else {
        return Ok(None);
    };
    let code = random_token();
    sqlx::query(
        "INSERT INTO gate_codes (code_hash, session_id, project_id, hostname, target, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(hash(&code))
    .bind(user.session_id)
    .bind(project_id)
    .bind(&target.host)
    .bind(&target.path)
    .bind(Utc::now() + CODE_TTL)
    .execute(&state.db)
    .await?;
    Ok(Some(code))
}

fn found(location: &str) -> Response {
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, "no-store"),
        ],
    )
        .into_response()
}

/// A page of a protected domain to go back to.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    /// Lowercase, without port.
    host: String,
    /// Path and query; `/` when the path could lead off the domain.
    path: String,
}

impl Target {
    /// `https://host[:443]/path?query`; the fragment is dropped.
    fn parse(url: &str) -> Option<Self> {
        if url.len() > MAX_TARGET || url.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return None;
        }
        let rest = url
            .get(..8)
            .filter(|s| s.eq_ignore_ascii_case("https://"))
            .map(|_| &url[8..])?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let authority = authority.to_ascii_lowercase();
        let host = authority.strip_suffix(":443").unwrap_or(&authority);
        let host = normalize_hostname(host).filter(|h| *h == host)?;
        let path = path.split('#').next().unwrap_or_default();
        let path = match path {
            "" => "/".to_owned(),
            p if p.starts_with('?') => format!("/{p}"),
            // `//evil.example` or `/\evil.example` would leave the domain.
            p if p.starts_with("//") || p.contains('\\') => "/".to_owned(),
            p => p.to_owned(),
        };
        Some(Self { host, path })
    }
}

/// The protected project `host` leads to, and its server: through a domain of
/// that project (the name itself, else the wildcard above it) that the proxy
/// of its server serves.
async fn protected_project(db: &PgPool, host: &str) -> sqlx::Result<Option<(Uuid, Uuid)>> {
    #[derive(FromRow)]
    struct Row {
        hostname: String,
        project_id: Uuid,
        server_id: Uuid,
        gate_enabled: bool,
        proxy_enabled: bool,
    }
    let Some(host) = normalize_hostname(host) else {
        return Ok(None);
    };
    let wildcard = covering_wildcard(&host).unwrap_or_else(|| host.clone());
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.hostname, d.project_id, p.server_id, p.gate_enabled, s.proxy_enabled
         FROM domains d JOIN projects p ON p.id = d.project_id JOIN servers s ON s.id = p.server_id
         WHERE d.hostname = $1 OR d.hostname = $2",
    )
    .bind(&host)
    .bind(&wildcard)
    .fetch_all(db)
    .await?;
    // An exact name wins over the wildcard above it, as in the proxy.
    let Some(row) = rows
        .iter()
        .find(|r| r.hostname == host)
        .or_else(|| rows.iter().find(|r| r.hostname == wildcard))
    else {
        return Ok(None);
    };
    if !row.gate_enabled || !row.proxy_enabled {
        return Ok(None);
    }
    let served = domains::of_server(db, row.server_id)
        .await?
        .into_iter()
        .any(|d| d.hostname == row.hostname && d.publication == ProxyPublication::Published);
    Ok(served.then_some((row.project_id, row.server_id)))
}

// ---------------------------------------------------------------- agents

/// Answers the gate of `server_id`'s proxy. A failure denies.
pub async fn answer(state: &AppState, server_id: Uuid, query: GateQuery) -> GateAnswer {
    let result = match query {
        GateQuery::Check { host, token } => check(state, server_id, &host, &token).await,
        GateQuery::Redeem {
            host,
            code,
            client,
            user_agent,
        } => {
            let visitor = Visitor { client, user_agent };
            redeem(state, server_id, &host, &code, visitor).await
        }
    };
    result.unwrap_or_else(|err| {
        tracing::warn!(%err, %server_id, "gate question not answered");
        GateAnswer::Denied
    })
}

/// Who the token of a gate cookie belongs to, on `host` of `server_id`.
async fn check(
    state: &AppState,
    server_id: Uuid,
    host: &str,
    token: &str,
) -> sqlx::Result<GateAnswer> {
    if !is_token(token) {
        return Ok(GateAnswer::Denied);
    }
    let username: Option<String> = sqlx::query_scalar(
        "SELECT u.username FROM gate_sessions g
         JOIN sessions s ON s.id = g.session_id
         JOIN users u ON u.id = s.user_id
         JOIN projects p ON p.id = g.project_id
         WHERE g.token_hash = $1 AND g.hostname = $2 AND p.server_id = $3 AND p.gate_enabled
           AND g.expires_at > now() AND s.expires_at > now()",
    )
    .bind(hash(token))
    .bind(host.to_ascii_lowercase())
    .bind(server_id)
    .fetch_optional(&state.db)
    .await?;
    Ok(
        username.map_or(GateAnswer::Denied, |username| GateAnswer::Allowed {
            username,
        }),
    )
}

/// The visitor redeeming a code, for the sign-in journal.
struct Visitor {
    client: Option<String>,
    user_agent: Option<String>,
}

/// A gate session for the code's domain, once: the code goes whatever the
/// outcome.
async fn redeem(
    state: &AppState,
    server_id: Uuid,
    host: &str,
    code: &str,
    visitor: Visitor,
) -> sqlx::Result<GateAnswer> {
    #[derive(FromRow)]
    struct Row {
        hostname: String,
        target: String,
        expires_at: DateTime<Utc>,
        project_id: Uuid,
        session_id: Uuid,
        server_id: Uuid,
        session_expires: DateTime<Utc>,
        username: String,
    }
    if !is_token(code) {
        return Ok(GateAnswer::Denied);
    }
    let row: Option<Row> = sqlx::query_as(
        "DELETE FROM gate_codes c USING sessions s, projects p, users u
         WHERE c.code_hash = $1 AND s.id = c.session_id AND p.id = c.project_id AND u.id = s.user_id
         RETURNING c.hostname, c.target, c.expires_at, c.project_id, c.session_id, p.server_id,
                   s.expires_at AS session_expires, u.username",
    )
    .bind(hash(code))
    .fetch_optional(&state.db)
    .await?;
    let now = Utc::now();
    let Some(row) = row.filter(|r| {
        r.expires_at > now
            && r.session_expires > now
            && r.server_id == server_id
            && r.hostname == host.to_ascii_lowercase()
    }) else {
        return Ok(GateAnswer::Denied);
    };
    // Still a domain of the project the proxy protects.
    let protected = protected_project(&state.db, &row.hostname).await?;
    if protected.map(|(p, _)| p) != Some(row.project_id) {
        return Ok(GateAnswer::Denied);
    }
    let token = random_token();
    sqlx::query(
        "INSERT INTO gate_sessions (token_hash, session_id, project_id, hostname, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(hash(&token))
    .bind(row.session_id)
    .bind(row.project_id)
    .bind(&row.hostname)
    .bind(row.session_expires)
    .execute(&state.db)
    .await?;
    journal(
        &state.db,
        &row.username,
        row.project_id,
        &row.hostname,
        &visitor,
    )
    .await;
    Ok(GateAnswer::Redeemed {
        token,
        max_age_secs: u64::try_from((row.session_expires - now).num_seconds()).unwrap_or(0),
        path: row.target,
    })
}

/// Adds a sign-in through the gate to the sign-in journal; a failure is
/// only logged, like the hub's own sign-ins.
async fn journal(db: &PgPool, username: &str, project_id: Uuid, host: &str, visitor: &Visitor) {
    let peer = visitor
        .client
        .as_deref()
        .and_then(|c| c.trim().parse::<std::net::IpAddr>().ok());
    // Grouped as the sign-in limit counts addresses.
    let client = auth::client_address(false, &HeaderMap::new(), peer);
    let user_agent = visitor
        .user_agent
        .as_deref()
        .map(|ua| ua.chars().take(JOURNAL_USER_AGENT_LEN).collect::<String>());
    let res = sqlx::query(
        "INSERT INTO sign_in_attempts (username, client, user_agent, success, project_id, host)
         VALUES ($1, $2, $3, true, $4, $5)",
    )
    .bind(
        username
            .chars()
            .take(JOURNAL_USERNAME_LEN)
            .collect::<String>(),
    )
    .bind(client.to_string())
    .bind(user_agent)
    .bind(project_id)
    .bind(host)
    .execute(db)
    .await;
    if let Err(err) = res {
        tracing::warn!(%err, "could not record a gate sign-in");
    }
}

// ----------------------------------------------------------------- proxy

/// What the proxy of a server needs to put the gate in front of routes.
#[derive(Debug, Default)]
pub struct RouteGates {
    /// Its agent can: an older one would serve protected domains to anyone.
    pub supported: bool,
    /// Protected domains are closed to everyone (`HINOKO_VPN_ONLY`)...
    pub closed: bool,
    /// ...but for the visitors the hub relays from its tunnel, this way;
    /// none: closed to them too.
    pub tunnel: Option<TunnelPath>,
    /// The tunnel's zones: a domain outside them is closed to its visitors
    /// too.
    pub zones: Zones,
    /// Where visitors who are not signed in go.
    pub entry: Option<String>,
    /// The open paths of each protected project of the server.
    pub open_paths: HashMap<Uuid, Vec<String>>,
}

/// How the hub relays tunnel visitors to a server's proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPath {
    /// Where the hub reaches the proxy.
    pub dial: Ipv4Addr,
    /// The hub's address as the proxy sees it.
    pub relay: Ipv4Addr,
    /// The tunnel's subnet, in CIDR notation.
    pub subnet: String,
}

pub async fn route_gates(state: &AppState, server_id: Uuid) -> sqlx::Result<RouteGates> {
    let rows: Vec<(Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT id, gate_open_paths FROM projects WHERE server_id = $1 AND gate_enabled",
    )
    .bind(server_id)
    .fetch_all(&state.db)
    .await?;
    let can = state.proxies.capabilities(server_id);
    let closed = tunnel_only(state);
    let tunnel = if closed && can.tunnel {
        tunnel_path(state, server_id, can).await?
    } else {
        None
    };
    let zones = match tunnel {
        Some(_) => zones::load(&state.db).await?,
        None => Zones::default(),
    };
    Ok(RouteGates {
        supported: can.gate,
        closed,
        tunnel,
        zones,
        entry: sign_in_origin(state).map(|origin| format!("{origin}/api/gate/authorize")),
        open_paths: rows.into_iter().collect(),
    })
}

/// How the hub reaches the proxy of a server from its tunnel: the server's
/// peer address; for the hub's own machine, whose agent is no peer, the
/// gateway of the hub's container. None in other cases, or when the hub
/// answers outside its tunnel too.
async fn tunnel_path(
    state: &AppState,
    server_id: Uuid,
    can: Capabilities,
) -> sqlx::Result<Option<TunnelPath>> {
    let Some(vpn) = state.vpn.as_ref().filter(|v| v.config.only) else {
        return Ok(None);
    };
    let address = vpn.config.address;
    let subnet = format!("{}/{}", address.network(), address.prefix);
    let peer: Option<String> = sqlx::query_scalar(
        "SELECT v.address FROM vpn_peers v JOIN servers s ON s.name = v.name
         WHERE s.id = $1 AND v.kind = 'server'",
    )
    .bind(server_id)
    .fetch_optional(&state.db)
    .await?;
    if let Some(dial) = peer.and_then(|a| a.parse().ok()) {
        return Ok(Some(TunnelPath {
            dial,
            relay: address.addr,
            subnet,
        }));
    }
    Ok(vpn.local.filter(|_| can.local).map(|local| TunnelPath {
        dial: local.dial,
        relay: local.source,
        subnet,
    }))
}

/// Where visitors of protected domains sign in: in tunnel-only mode the
/// hub's tunnel address, which is the one they reach; else its public origin
/// (`HINOKO_PUBLIC_URL`), e.g. `https://hinoko.example.com`.
fn sign_in_origin(state: &AppState) -> Option<String> {
    if let Some(vpn) = state.vpn.as_ref().filter(|v| v.config.only) {
        return Some(format!(
            "http://{}:{}",
            vpn.config.address.addr, vpn.config.http_port
        ));
    }
    state
        .public_url
        .as_ref()
        .map(|url| url.origin().ascii_serialization())
}

/// How the hub can check the domain: from outside, or only its name when it
/// is closed to everyone; through the relay of the tunnel when its proxy
/// serves it there.
pub async fn reach(state: &AppState, domain_id: Uuid) -> Reach {
    if !tunnel_only(state) {
        return Reach::Public;
    }
    let row: Option<(bool, Uuid, String)> = sqlx::query_as(
        "SELECT p.gate_enabled AND s.proxy_enabled, s.id, d.hostname
         FROM domains d JOIN projects p ON p.id = d.project_id JOIN servers s ON s.id = p.server_id
         WHERE d.id = $1",
    )
    .bind(domain_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((true, server_id, hostname)) = row else {
        return Reach::Public;
    };
    let relayed = state
        .vpn
        .as_ref()
        .filter(|vpn| vpn.routes.serves(server_id) && vpn.routes.covers(&hostname));
    let Some(vpn) = relayed else {
        return Reach::Closed;
    };
    match crate::vpn::ca::root(&state.db).await {
        Ok(root) => Reach::Tunnel {
            relay: vpn.config.address.addr,
            root: root.certificate,
        },
        Err(err) => {
            tracing::warn!(%err, "the tunnel's root certificate cannot be read");
            Reach::Closed
        }
    }
}

// ---------------------------------------------------------------- helpers

/// The hub only answers inside its tunnel.
fn tunnel_only(state: &AppState) -> bool {
    state.vpn.as_ref().is_some_and(|v| v.config.only)
}

/// Deletes the codes and gate sessions past their time.
pub async fn prune(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM gate_codes WHERE expires_at <= now()")
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM gate_sessions WHERE expires_at <= now()")
        .execute(db)
        .await?;
    Ok(())
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A token or code as `random_token` makes them.
fn is_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Percent-encodes everything but the unreserved characters of a URL.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_open_only_plain_paths() {
        let ok = |p: &str| open_path(p);
        assert_eq!(ok("/health").as_deref(), Some("/health"));
        assert_eq!(ok("/api/public/").as_deref(), Some("/api/public"));
        assert_eq!(
            ok("/webhooks/git-hub_1.0").as_deref(),
            Some("/webhooks/git-hub_1.0")
        );
        for bad in [
            "",
            "/",
            "health",
            "/api/*",
            "/a b",
            "/a%2fb",
            "/a/../admin",
            "/a/./b",
            "//a",
            "/a//b",
            "/a\\b",
            "/a?b",
            "/a#b",
            "/{a}",
            "/.hinoko",
            "/.hinoko/callback",
            "/.HINOKO/x",
        ] {
            assert_eq!(open_path(bad), None, "{bad}");
        }
        assert_eq!(
            open_path(&format!("/{}", "a".repeat(MAX_OPEN_PATH_LEN))),
            None
        );

        let paths: Vec<String> = ["/a", " /b/ ", "", "/a"].map(String::from).to_vec();
        assert_eq!(open_paths(&paths).unwrap(), ["/a", "/b"]);
        let many: Vec<String> = (0..=MAX_OPEN_PATHS).map(|i| format!("/p{i}")).collect();
        assert!(open_paths(&many).is_err());
    }

    #[test]
    fn goes_back_only_to_a_page_of_the_domain() {
        let target = |url: &str| Target::parse(url);
        assert_eq!(
            target("https://App.Example.com/reports?year=2026#top"),
            Some(Target {
                host: "app.example.com".into(),
                path: "/reports?year=2026".into(),
            })
        );
        assert_eq!(target("https://app.example.com:443").unwrap().path, "/");
        assert_eq!(target("https://app.example.com?a=b").unwrap().path, "/?a=b");
        // A path that would lead off the domain goes back to its root.
        assert_eq!(
            target("https://app.example.com//evil.example/")
                .unwrap()
                .path,
            "/"
        );
        assert_eq!(
            target("https://app.example.com/\\evil.example")
                .unwrap()
                .path,
            "/"
        );
        for bad in [
            "http://app.example.com/",
            "https://app.example.com:8443/",
            "https://user@app.example.com/",
            "https://app.example.com/a b",
            "https://app.example.com/\n",
            "javascript:alert(1)",
            "/relative",
            "https:///x",
        ] {
            assert_eq!(target(bad), None, "{bad}");
        }
    }

    async fn user_with_session(db: &PgPool, username: &str) -> (Uuid, String) {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, $2, '!')")
            .bind(id)
            .bind(username)
            .execute(db)
            .await
            .unwrap();
        (id, auth::create_session(db, id, None).await.unwrap())
    }

    /// A served server with a protected project answering on `hostname`.
    async fn protected_site(db: &PgPool, hostname: &str) -> (Uuid, Uuid) {
        let server_id = crate::projects::tests::server(db).await;
        sqlx::query("UPDATE servers SET proxy_enabled = true WHERE id = $1")
            .bind(server_id)
            .execute(db)
            .await
            .unwrap();
        let project_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state, gate_enabled)
             VALUES ($1, $2, 'app', '/srv/app', 'ready', true)",
        )
        .bind(project_id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO domains (id, project_id, hostname, port) VALUES ($1, $2, $3, 8080)",
        )
        .bind(Uuid::new_v4())
        .bind(project_id)
        .bind(hostname)
        .execute(db)
        .await
        .unwrap();
        (server_id, project_id)
    }

    async fn authorize_as(state: &AppState, token: Option<&str>, url: &str) -> Response {
        let mut headers = HeaderMap::new();
        if let Some(token) = token {
            let cookie = format!("{}={token}", auth::cookie_name(state.secure_cookie));
            headers.insert(header::COOKIE, cookie.parse().unwrap());
        }
        let query = AuthorizeQuery {
            url: Some(url.into()),
        };
        authorize(State(state.clone()), headers, Query(query)).await
    }

    fn location(response: &Response) -> &str {
        response.headers()[header::LOCATION].to_str().unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn signs_a_visitor_in_once_through_the_hub(db: PgPool) {
        let (server_id, project_id) = protected_site(&db, "admin.example.com").await;
        let (_, hub_token) = user_with_session(&db, "ada").await;
        let state = AppState::new(db.clone(), true);
        let page = "https://admin.example.com/reports?year=2026";

        // Not signed in to the hub: through its sign-in, then back here.
        let response = authorize_as(&state, None, page).await;
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            location(&response),
            "/?next=%2Fapi%2Fgate%2Fauthorize%3Furl%3Dhttps%253A%252F%252Fadmin.example.com%252Freports%253Fyear%253D2026"
        );

        // Signed in: a code for that domain.
        let response = authorize_as(&state, Some(&hub_token), page).await;
        assert_eq!(response.status(), StatusCode::FOUND);
        let code = location(&response)
            .strip_prefix("https://admin.example.com/.hinoko/callback?code=")
            .unwrap()
            .to_owned();
        // Not for a name the gate does not protect.
        let elsewhere = authorize_as(&state, Some(&hub_token), "https://evil.example/").await;
        assert_eq!(elsewhere.status(), StatusCode::NOT_FOUND);

        let redeem = |server, host: &str, code: &str| {
            answer(
                &state,
                server,
                GateQuery::Redeem {
                    host: host.into(),
                    code: code.into(),
                    client: Some("203.0.113.7".into()),
                    user_agent: Some("Firefox".into()),
                },
            )
        };
        // Only the proxy of that server, for that name, once.
        assert_eq!(
            redeem(Uuid::new_v4(), "admin.example.com", &code).await,
            GateAnswer::Denied
        );
        let response = authorize_as(&state, Some(&hub_token), page).await;
        let code = location(&response).rsplit('=').next().unwrap().to_owned();
        let GateAnswer::Redeemed {
            token,
            max_age_secs,
            path,
        } = redeem(server_id, "admin.example.com", &code).await
        else {
            panic!("not redeemed");
        };
        assert_eq!(path, "/reports?year=2026");
        assert!(max_age_secs > 29 * 24 * 3600);
        assert_eq!(
            redeem(server_id, "admin.example.com", &code).await,
            GateAnswer::Denied,
            "single use"
        );

        let check = |host: &str| {
            answer(
                &state,
                server_id,
                GateQuery::Check {
                    host: host.into(),
                    token: token.clone(),
                },
            )
        };
        assert_eq!(
            check("admin.example.com").await,
            GateAnswer::Allowed {
                username: "ada".into()
            }
        );
        assert_eq!(check("other.example.com").await, GateAnswer::Denied);

        // The sign-in journal tells where it happened.
        let journal: (String, String, Option<Uuid>, Option<String>) =
            sqlx::query_as("SELECT username, client, project_id, host FROM sign_in_attempts")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(
            journal,
            (
                "ada".into(),
                "203.0.113.7".into(),
                Some(project_id),
                Some("admin.example.com".into())
            )
        );

        // Signing out of the hub ends it.
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(auth::hash_token(&hub_token))
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(check("admin.example.com").await, GateAnswer::Denied);
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM gate_sessions")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn turning_the_gate_off_ends_its_sessions(db: PgPool) {
        let (server_id, project_id) = protected_site(&db, "admin.example.com").await;
        let (user_id, hub_token) = user_with_session(&db, "ada").await;
        let state = AppState::new(db.clone(), true)
            .with_public_url(Some(url::Url::parse("https://hinoko.example.com").unwrap()));
        let response = authorize_as(&state, Some(&hub_token), "https://admin.example.com/").await;
        let code = location(&response).rsplit('=').next().unwrap().to_owned();
        let query = GateQuery::Redeem {
            host: "admin.example.com".into(),
            code,
            client: None,
            user_agent: None,
        };
        let GateAnswer::Redeemed { token, .. } = answer(&state, server_id, query).await else {
            panic!("not redeemed");
        };

        let user = auth::user_for_token(&db, &hub_token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user.id, user_id);
        let setting = GateSetting {
            enabled: false,
            open_paths: vec!["/health/".into()],
        };
        let Json(gate) = set(
            State(state.clone()),
            Extension(user.clone()),
            Path(project_id),
            Json(setting),
        )
        .await
        .unwrap();
        assert!(!gate.enabled);
        assert_eq!(gate.open_paths, ["/health"]);
        assert_eq!(
            gate.sign_in_url.as_deref(),
            Some("https://hinoko.example.com")
        );
        let check = GateQuery::Check {
            host: "admin.example.com".into(),
            token,
        };
        assert_eq!(answer(&state, server_id, check).await, GateAnswer::Denied);
        let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM activity ORDER BY at")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(kinds, ["gate_disabled"]);

        // Without its public address, the hub cannot send anyone to sign in.
        let bare = AppState::new(db.clone(), true);
        let setting = GateSetting {
            enabled: true,
            open_paths: Vec::new(),
        };
        let refused = set(
            State(bare),
            Extension(user),
            Path(project_id),
            Json(setting),
        )
        .await;
        assert!(refused.is_err());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_domains_outside_the_tunnels_zones_closed(db: PgPool) {
        use crate::vpn::{
            Vpn,
            relay::Target,
            zones::{self as tunnel_zones},
        };

        let (server_id, project_id) = protected_site(&db, "admin.example.com").await;
        let outside = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO domains (id, project_id, hostname, port) VALUES ($1, $2, 'github.com', 8081)",
        )
        .bind(outside)
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();
        let inside: Uuid =
            sqlx::query_scalar("SELECT id FROM domains WHERE hostname = 'admin.example.com'")
                .fetch_one(&db)
                .await
                .unwrap();
        let vpn = std::sync::Arc::new(Vpn::for_tests(true));
        let state = AppState::new(db.clone(), true).with_vpn(Some(vpn.clone()));

        // No zone yet: every domain is outside.
        let gate = gate_of(&state, project_id).await.unwrap().unwrap();
        assert_eq!(gate.outside_zones, ["admin.example.com", "github.com"]);

        let zones = tunnel_zones::for_tests(&["example.com"]);
        tunnel_zones::save(&db, &zones).await.unwrap();
        vpn.routes.set_zones(zones);
        let gate = gate_of(&state, project_id).await.unwrap().unwrap();
        assert_eq!(gate.outside_zones, ["github.com"]);

        // Checked through the relay inside the zones, closed outside them.
        vpn.routes.set(
            server_id,
            Some(Target {
                dial: "10.73.0.2".parse().unwrap(),
                hostnames: vec!["admin.example.com".into(), "github.com".into()],
            }),
        );
        assert!(matches!(reach(&state, inside).await, Reach::Tunnel { .. }));
        assert_eq!(reach(&state, outside).await, Reach::Closed);

        // Without tunnel-only mode, zones do not matter.
        let open = AppState::new(db.clone(), true)
            .with_vpn(Some(std::sync::Arc::new(Vpn::for_tests(false))));
        let gate = gate_of(&open, project_id).await.unwrap().unwrap();
        assert!(gate.outside_zones.is_empty());
    }
}
