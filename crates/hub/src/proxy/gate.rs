//! The sign-in gate of a project's domains.
//!
//! When a project's gate is on, the reverse proxy of its server asks the hub
//! about every request for one of its domains, through the server's agent
//! (Caddy → agent on a local socket → hub over the agent's connection: the
//! proxy needs no route to the hub). Administrators may go through, and the
//! members given the project (see `users::may_sign_in_to`); another member
//! gets a bare `403` from the hub.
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
//! A script or another server gets through with an access token of the
//! project instead (`GATE_TOKEN_HEADER`): created on the project's page,
//! shown once, only its SHA-256 kept, optionally expiring. The proxy removes
//! the header before the app, which gets `token:<name>` as the user.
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
    routing::{delete, get},
};
use hinoko_protocol::{
    ActivityKind, GATE_CALLBACK, GATE_PREFIX, GATE_TOKEN_PREFIX, GateAnswer, GateQuery,
    GateSetting, GateToken, GateTokenSecret, MAX_GATE_TOKEN_NAME, MAX_GATE_TOKENS,
    MAX_OPEN_PATH_LEN, MAX_OPEN_PATHS, NewGateToken, ProjectGate, ProxyPublication, Timestamp,
};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    accounts::{
        auth::{self, CurrentUser},
        users,
    },
    activity::{self, Entry},
    domains::{
        self,
        check::{Reach, covering_wildcard, normalize_hostname},
    },
    http::error::ApiError,
    proxy::{self, Capabilities},
    state::AppState,
    vpn::zones::{self, Zones},
};

/// How long a code stays valid: the browser is redirected with it at once.
const CODE_TTL: time::Duration = time::Duration::seconds(60);
/// Longest page address kept to go back to.
const MAX_TARGET: usize = 2048;
/// As in the sign-in journal of `auth`.
const JOURNAL_USERNAME_LEN: usize = 64;
const JOURNAL_USER_AGENT_LEN: usize = 200;

/// `/projects/{id}/gate` and its access tokens, behind the session middleware.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects/{id}/gate", get(get_one).put(set))
        .route(
            "/projects/{id}/gate/tokens",
            get(list_tokens).post(create_token),
        )
        .route(
            "/projects/{id}/gate/tokens/{token_id}",
            delete(revoke_token),
        )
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
        tokens_outdated: connected && can.gate && !can.gate_tokens,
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

// ---------------------------------------------------------------- tokens

/// The columns read into a [`TokenRow`], `t` being `gate_tokens`.
macro_rules! token_columns {
    () => {
        "t.id, t.name, t.created_at, u.username AS created_by, t.expires_at, t.last_used_at"
    };
}

#[derive(FromRow)]
struct TokenRow {
    id: Uuid,
    name: String,
    created_at: Timestamp,
    created_by: Option<String>,
    expires_at: Option<Timestamp>,
    last_used_at: Option<Timestamp>,
}

impl From<TokenRow> for GateToken {
    fn from(row: TokenRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            created_at: row.created_at,
            created_by: row.created_by,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
        }
    }
}

/// The access tokens of a project, by name; expired ones too, until revoked.
async fn list_tokens(
    State(state): State<AppState>,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Vec<GateToken>>, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)")
        .bind(project_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(ApiError::not_found());
    }
    let rows: Vec<TokenRow> = sqlx::query_as(concat!(
        "SELECT ",
        token_columns!(),
        " FROM gate_tokens t LEFT JOIN users u ON u.id = t.created_by
          WHERE t.project_id = $1 ORDER BY lower(t.name), t.created_at"
    ))
    .bind(project_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// A new access token, shown this once: only its hash is kept.
async fn create_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_id): Path<Uuid>,
    Json(body): Json<NewGateToken>,
) -> Result<(StatusCode, Json<GateTokenSecret>), ApiError> {
    let name = token_name(&body.name)?;
    if body.expires_at.is_some_and(|at| at <= Timestamp::now()) {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_token_expiry",
        ));
    }
    let mut tx = state.db.begin().await?;
    // Locked, so that two creations cannot both pass the count.
    let server_id: Option<Uuid> =
        sqlx::query_scalar("SELECT server_id FROM projects WHERE id = $1 FOR UPDATE")
            .bind(project_id)
            .fetch_optional(&mut *tx)
            .await?;
    let server_id = server_id.ok_or_else(ApiError::not_found)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM gate_tokens WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(&mut *tx)
        .await?;
    if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_GATE_TOKENS {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "too_many_tokens"));
    }
    let secret = format!("{GATE_TOKEN_PREFIX}{}", random_token());
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO gate_tokens (id, project_id, name, token_hash, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (project_id, name) DO NOTHING",
    )
    .bind(id)
    .bind(project_id)
    .bind(&name)
    .bind(hash(&secret))
    .bind(user.id)
    .bind(body.expires_at)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::code(StatusCode::CONFLICT, "token_name_taken"));
    }
    let row: TokenRow = sqlx::query_as(concat!(
        "SELECT ",
        token_columns!(),
        " FROM gate_tokens t LEFT JOIN users u ON u.id = t.created_by WHERE t.id = $1"
    ))
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(project = %project_id, by = %user.username, "gate access token created");
    let entry = Entry::new(ActivityKind::GateTokenCreated)
        .server(server_id)
        .project(project_id)
        .user(user.id)
        .detail("token", &name);
    activity::record(&state, entry).await;
    Ok((
        StatusCode::CREATED,
        Json(GateTokenSecret {
            token: row.into(),
            secret,
        }),
    ))
}

/// Revokes an access token: it is deleted, and the gate refuses it once the
/// agent's answer about it is past (seconds).
async fn revoke_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_id, token_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let row: Option<(String, Uuid)> = sqlx::query_as(
        "DELETE FROM gate_tokens t USING projects p
         WHERE t.id = $1 AND t.project_id = $2 AND p.id = t.project_id
         RETURNING t.name, p.server_id",
    )
    .bind(token_id)
    .bind(project_id)
    .fetch_optional(&state.db)
    .await?;
    let (name, server_id) = row.ok_or_else(ApiError::not_found)?;
    tracing::info!(project = %project_id, by = %user.username, "gate access token revoked");
    let entry = Entry::new(ActivityKind::GateTokenRevoked)
        .server(server_id)
        .project(project_id)
        .user(user.id)
        .detail("token", &name);
    activity::record(&state, entry).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The trimmed name of a token, if it is one.
fn token_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_GATE_TOKEN_NAME
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_token_name",
        ));
    }
    Ok(name.to_owned())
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
        Ok(Issued::Code(code)) => found(&format!(
            "https://{}{GATE_CALLBACK}?code={code}",
            target.host
        )),
        // Not a domain the gate protects: nowhere to send the browser.
        Ok(Issued::NotProtected) => StatusCode::NOT_FOUND.into_response(),
        // A member without this project: refused, without a word.
        Ok(Issued::Refused) => {
            (StatusCode::FORBIDDEN, [(header::CACHE_CONTROL, "no-store")]).into_response()
        }
        Err(err) => ApiError::from(err).into_response(),
    }
}

/// What the gate's sign-in gives a signed-in account.
enum Issued {
    /// A code to carry back to the domain.
    Code(String),
    /// Not a domain the gate protects.
    NotProtected,
    /// A member not given the project.
    Refused,
}

/// A code to carry back to `target`, when its domain is one the gate
/// protects and `user` may sign in to its project.
async fn issue_code(state: &AppState, user: &CurrentUser, target: &Target) -> sqlx::Result<Issued> {
    let Some((project_id, _)) = protected_project(&state.db, &target.host).await? else {
        return Ok(Issued::NotProtected);
    };
    if !users::may_sign_in_to(&state.db, user.id, Some(project_id)).await? {
        tracing::info!(username = %user.username, %project_id, "gate sign-in refused: project not granted");
        return Ok(Issued::Refused);
    }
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
    .bind(Timestamp::now() + CODE_TTL)
    .execute(&state.db)
    .await?;
    Ok(Issued::Code(code))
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
        GateQuery::Token { host, token } => check_token(state, server_id, &host, &token).await,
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

/// Who the token of a gate cookie belongs to, on `host` of `server_id`: a
/// gate session of the protected project that `host` still leads to there,
/// whose account may still sign in to it.
async fn check(
    state: &AppState,
    server_id: Uuid,
    host: &str,
    token: &str,
) -> sqlx::Result<GateAnswer> {
    if !is_token(token) {
        return Ok(GateAnswer::Denied);
    }
    let row: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT u.username, g.project_id FROM gate_sessions g
         JOIN sessions s ON s.id = g.session_id
         JOIN users u ON u.id = s.user_id
         WHERE g.token_hash = $1 AND g.hostname = $2
           AND g.expires_at > now() AND s.expires_at > now()
           AND (u.role = 'admin' OR EXISTS (SELECT 1 FROM user_projects a
                                            WHERE a.user_id = u.id AND a.project_id = g.project_id))",
    )
    .bind(hash(token))
    .bind(host.to_ascii_lowercase())
    .fetch_optional(&state.db)
    .await?;
    let Some((username, project_id)) = row else {
        return Ok(GateAnswer::Denied);
    };
    // The name may lead to another project since the session was issued: a
    // domain added, deleted or moved. Checked as `redeem` does.
    if protected_project(&state.db, host).await? != Some((project_id, server_id)) {
        return Ok(GateAnswer::Denied);
    }
    Ok(GateAnswer::Allowed { username })
}

/// Whether an access token lets a request in on `host` of `server_id`: a
/// token, not expired, of the protected project that `host` leads to there.
async fn check_token(
    state: &AppState,
    server_id: Uuid,
    host: &str,
    token: &str,
) -> sqlx::Result<GateAnswer> {
    if !is_access_token(token) {
        return Ok(GateAnswer::Denied);
    }
    let token_hash = hash(token);
    let row: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT project_id, name FROM gate_tokens
         WHERE token_hash = $1 AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await?;
    let Some((project_id, name)) = row else {
        return Ok(GateAnswer::Denied);
    };
    if protected_project(&state.db, host).await? != Some((project_id, server_id)) {
        return Ok(GateAnswer::Denied);
    }
    sqlx::query("UPDATE gate_tokens SET last_used_at = now() WHERE token_hash = $1")
        .bind(&token_hash)
        .execute(&state.db)
        .await?;
    Ok(GateAnswer::Allowed {
        username: format!("token:{name}"),
    })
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
        expires_at: Timestamp,
        project_id: Uuid,
        session_id: Uuid,
        server_id: Uuid,
        session_expires: Timestamp,
        user_id: Uuid,
        username: String,
    }
    if !is_token(code) {
        return Ok(GateAnswer::Denied);
    }
    let row: Option<Row> = sqlx::query_as(
        "DELETE FROM gate_codes c USING sessions s, projects p, users u
         WHERE c.code_hash = $1 AND s.id = c.session_id AND p.id = c.project_id AND u.id = s.user_id
         RETURNING c.hostname, c.target, c.expires_at, c.project_id, c.session_id, p.server_id,
                   s.expires_at AS session_expires, u.id AS user_id, u.username",
    )
    .bind(hash(code))
    .fetch_optional(&state.db)
    .await?;
    let now = Timestamp::now();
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
    // Still allowed in: the account's access may have changed since.
    if !users::may_sign_in_to(&state.db, row.user_id, Some(row.project_id)).await? {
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
        max_age_secs: u64::try_from((row.session_expires - now).whole_seconds()).unwrap_or(0),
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

/// An access token as `create_token` makes them.
fn is_access_token(value: &str) -> bool {
    value.strip_prefix(GATE_TOKEN_PREFIX).is_some_and(is_token)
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
mod tests;
