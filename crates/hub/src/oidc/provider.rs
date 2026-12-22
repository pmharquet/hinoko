//! The OpenID Connect endpoints: discovery, JWKS, authorize, token, userinfo,
//! revocation (RFC 7009) and RP-initiated logout.

use std::time::Duration;

use axum::{
    Form, Json, Router,
    extract::{Query, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hinoko_protocol::{AccountRole, ActivityKind, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tower_http::cors::{Any, CorsLayer};
use url::{Url, form_urlencoded};
use uuid::Uuid;

use super::{
    ACCESS_TTL, CODE_TTL, LAST_USED_GRANULARITY, SCOPES, hash, issuer, keys, known_scopes,
    logout::{self, Ended},
    random_secret,
};
use crate::{
    accounts::{auth, users},
    activity::{self, Entry},
    state::AppState,
};

/// Longest `state` and `nonce` passed through.
const MAX_STATE_LEN: usize = 2048;
const MAX_NONCE_LEN: usize = 512;

pub fn router() -> Router<AppState> {
    // Public apps run in the browser: they read these from another origin.
    // No cookie is involved, so any origin may.
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .max_age(Duration::from_secs(3_600));
    let for_apps = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oidc/jwks", get(jwks))
        .route("/oidc/token", post(token))
        .route("/oidc/userinfo", get(userinfo).post(userinfo))
        .route("/oidc/revoke", post(revoke))
        .layer(cors);
    Router::new()
        .route("/oidc/authorize", get(authorize_query).post(authorize_form))
        .route("/oidc/logout", get(logout_query).post(logout_form))
        .merge(for_apps)
}

/// Ends the hub session `grant` was given in, if `app` holds it, and tells the
/// apps signed in from that session. Whether there was a session to end.
async fn end_session_of(state: &AppState, grant: Uuid, app: Uuid) -> sqlx::Result<bool> {
    let mut tx = state.db.begin().await?;
    let session: Option<Uuid> =
        sqlx::query_scalar("SELECT session_id FROM oidc_grants WHERE id = $1 AND app_id = $2")
            .bind(grant)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(session) = session else {
        return Ok(false);
    };
    let apps = logout::collect(&mut *tx, &Ended::Session(session)).await?;
    let ended = sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    logout::notify(state, apps);
    Ok(ended > 0)
}

/// An answer for an unexpected failure; details go to the log only.
fn internal(err: impl std::fmt::Display) -> Response {
    tracing::error!(%err, "OpenID Connect provider error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

fn no_store(mut res: Response) -> Response {
    let headers = res.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    res
}

/// A 303 to `location`, never cached.
fn see_other(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(location) => {
            no_store((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
        }
        Err(err) => internal(err),
    }
}

// ---------------------------------------------------------------- discovery

async fn discovery(State(state): State<AppState>) -> Response {
    let Some(issuer) = issuer(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oidc/authorize"),
        "token_endpoint": format!("{issuer}/oidc/token"),
        "userinfo_endpoint": format!("{issuer}/oidc/userinfo"),
        "jwks_uri": format!("{issuer}/oidc/jwks"),
        "end_session_endpoint": format!("{issuer}/oidc/logout"),
        "revocation_endpoint": format!("{issuer}/oidc/revoke"),
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "scopes_supported": SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "sid", "preferred_username", "name", "email", "email_verified"],
        "authorization_response_iss_parameter_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
    });
    ([(header::CACHE_CONTROL, "public, max-age=3600")], Json(doc)).into_response()
}

async fn jwks(State(state): State<AppState>) -> Response {
    match keys::jwks(&state.db).await {
        Ok(set) => ([(header::CACHE_CONTROL, "public, max-age=300")], Json(set)).into_response(),
        Err(err) => internal(err),
    }
}

// ---------------------------------------------------------------- the apps

/// An app as the endpoints need it.
#[derive(sqlx::FromRow)]
struct App {
    id: Uuid,
    name: String,
    secret_hash: Option<Vec<u8>>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    refresh_tokens: bool,
    project_id: Option<Uuid>,
    enabled: bool,
}

impl App {
    fn public(&self) -> bool {
        self.secret_hash.is_none()
    }
}

async fn load_app(db: &sqlx::PgPool, client_id: Option<&str>) -> sqlx::Result<Option<App>> {
    let Some(id) = client_id.and_then(|id| Uuid::parse_str(id).ok()) else {
        return Ok(None);
    };
    sqlx::query_as(
        "SELECT id, name, secret_hash, redirect_uris, post_logout_redirect_uris, \
         refresh_tokens, project_id, enabled FROM oidc_apps WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

/// Notes that the app was used, at most once per [`LAST_USED_GRANULARITY`].
async fn app_used(db: &sqlx::PgPool, app: Uuid) {
    let res = sqlx::query(
        "UPDATE oidc_apps SET last_used_at = now() \
         WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2)",
    )
    .bind(app)
    .bind(Timestamp::now() - LAST_USED_GRANULARITY)
    .execute(db)
    .await;
    if let Err(err) = res {
        tracing::warn!(%err, "cannot note an app's last use");
    }
}

// ---------------------------------------------------------------- authorize

/// The parameters of an authorization request this provider reads.
#[derive(Debug, Default, Deserialize)]
struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    response_mode: Option<String>,
    prompt: Option<String>,
    request: Option<String>,
    request_uri: Option<String>,
}

impl AuthorizeParams {
    /// The request again, as a path on the hub: where the sign-in comes back
    /// to. Re-encoded, so it holds only URL-safe characters.
    fn path(&self) -> String {
        let mut query = form_urlencoded::Serializer::new(String::new());
        for (name, value) in [
            ("response_type", &self.response_type),
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("scope", &self.scope),
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge", &self.code_challenge),
            ("code_challenge_method", &self.code_challenge_method),
            ("response_mode", &self.response_mode),
            ("prompt", &self.prompt),
        ] {
            if let Some(value) = value {
                query.append_pair(name, value);
            }
        }
        format!("/oidc/authorize?{}", query.finish())
    }

    /// What makes the request invalid, as an OAuth error code; checked once
    /// the app and its redirect URI are known.
    fn invalid(&self, app: &App) -> Option<&'static str> {
        if self.request.is_some() {
            return Some("request_not_supported");
        }
        if self.request_uri.is_some() {
            return Some("request_uri_not_supported");
        }
        if self.response_type.as_deref() != Some("code") {
            return Some("unsupported_response_type");
        }
        if !matches!(self.response_mode.as_deref(), None | Some("query")) {
            return Some("invalid_request");
        }
        let scope = self.scope.as_deref().unwrap_or_default();
        if !scope.split_ascii_whitespace().any(|s| s == "openid") {
            return Some("invalid_scope");
        }
        if self.state.as_ref().is_some_and(|s| s.len() > MAX_STATE_LEN)
            || self.nonce.as_ref().is_some_and(|n| n.len() > MAX_NONCE_LEN)
        {
            return Some("invalid_request");
        }
        // PKCE: S256 only (no `plain`), and required from public apps.
        match (
            self.code_challenge.as_deref(),
            self.code_challenge_method.as_deref(),
        ) {
            (Some(challenge), Some("S256")) if is_s256_challenge(challenge) => None,
            (None, None) if !app.public() => None,
            _ => Some("invalid_request"),
        }
    }
}

/// A S256 code challenge: the base64url SHA-256 of the verifier.
fn is_s256_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A code verifier (RFC 7636): 43 to 128 unreserved characters.
fn is_code_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Where the answer of a valid authorization request goes: the app's
/// redirect URI, with the `state` it sent and the issuer (RFC 9207).
struct Back<'a> {
    redirect_uri: &'a str,
    state: Option<&'a str>,
    issuer: &'a str,
}

impl Back<'_> {
    fn with(&self, pairs: &[(&str, &str)]) -> Response {
        let Ok(mut url) = Url::parse(self.redirect_uri) else {
            return internal("registered redirect URI no longer parses");
        };
        {
            let mut query = url.query_pairs_mut();
            for (name, value) in pairs {
                query.append_pair(name, value);
            }
            if let Some(state) = self.state {
                query.append_pair("state", state);
            }
            query.append_pair("iss", self.issuer);
        }
        see_other(url.as_str())
    }

    fn error(&self, error: &str) -> Response {
        self.with(&[("error", error)])
    }
}

/// A request that cannot be sent back to the app (unknown app, redirect URI
/// not registered): answered here, without redirecting anywhere.
fn refuse(error: &'static str) -> Response {
    no_store(
        (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            error,
        )
            .into_response(),
    )
}

async fn authorize_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    params: Result<Query<AuthorizeParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    match params {
        Ok(Query(params)) => authorize(state, headers, params).await,
        Err(_) => refuse("invalid_request"),
    }
}

async fn authorize_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    params: Result<Form<AuthorizeParams>, FormRejection>,
) -> Response {
    match params {
        Ok(Form(params)) => authorize(state, headers, params).await,
        Err(_) => refuse("invalid_request"),
    }
}

async fn authorize(state: AppState, headers: HeaderMap, params: AuthorizeParams) -> Response {
    let Some(issuer) = issuer(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let app = match load_app(&state.db, params.client_id.as_deref()).await {
        Ok(Some(app)) => app,
        Ok(None) => return refuse("invalid_client"),
        Err(err) => return internal(err),
    };
    let Some(redirect_uri) = params
        .redirect_uri
        .as_deref()
        .filter(|uri| app.redirect_uris.iter().any(|r| r == uri))
    else {
        return refuse("invalid_redirect_uri");
    };
    let back = Back {
        redirect_uri,
        state: params.state.as_deref(),
        issuer: &issuer,
    };
    if !app.enabled {
        return back.error("unauthorized_client");
    }
    if let Some(error) = params.invalid(&app) {
        return back.error(error);
    }

    let session = match auth::token_from_headers(&headers, state.secure_cookie) {
        Some(token) => match auth::user_for_token(&state.db, token).await {
            Ok(user) => user,
            Err(err) => return internal(err),
        },
        None => None,
    };
    let Some(session) = session else {
        let prompt = params.prompt.as_deref().unwrap_or_default();
        if prompt.split_ascii_whitespace().any(|p| p == "none") {
            return back.error("login_required");
        }
        return sign_in_first(&headers, &params.path());
    };
    // A member signs in only to the apps of its projects.
    match users::may_sign_in_to(&state.db, session.id, app.project_id).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(username = %session.username, app = %app.id, "app sign-in refused: project not granted");
            return back.error("access_denied");
        }
        Err(err) => return internal(err),
    }

    let code = random_secret();
    let res = sqlx::query(
        "INSERT INTO oidc_codes (code_hash, app_id, session_id, redirect_uri, scope, nonce, \
         code_challenge, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(hash(&code))
    .bind(app.id)
    .bind(session.session_id)
    .bind(redirect_uri)
    .bind(known_scopes(params.scope.as_deref().unwrap_or_default()))
    .bind(params.nonce.as_deref())
    .bind(params.code_challenge.as_deref())
    .bind(Timestamp::now() + CODE_TTL)
    .execute(&state.db)
    .await;
    if let Err(err) = res {
        return internal(err);
    }
    back.with(&[("code", &code)])
}

/// No session: the browser signs in on the hub's page, which comes back to
/// `path` once signed in.
///
/// The session cookie is `SameSite=Strict`: a browser coming from an app on
/// another site does not send it. A page of the hub sends it back to the same
/// request from the hub's own origin first, so that a signed-in account goes
/// straight through.
fn sign_in_first(headers: &HeaderMap, path: &str) -> Response {
    let cross_site = headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"cross-site");
    if !cross_site {
        let next: String = form_urlencoded::byte_serialize(path.as_bytes()).collect();
        return see_other(&format!("/?next={next}"));
    }
    let target = path
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;");
    let script = serde_json::to_string(path)
        .unwrap_or_default()
        .replace('<', "\\u003c");
    let inline = format!("location.replace({script})");
    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">\
         <title></title><script>{inline}</script>\
         <noscript><meta http-equiv=\"refresh\" content=\"0;url={target}\"></noscript>"
    );
    let csp = crate::http::headers::csp_for_inline_script(&inline);
    no_store(
        (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CONTENT_SECURITY_POLICY, csp.as_str()),
            ],
            page,
        )
            .into_response(),
    )
}

// -------------------------------------------------------------------- token

#[derive(Debug, Default, Deserialize)]
struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    /// Revocation (RFC 7009).
    token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// An OAuth error answer of the token and revocation endpoints (RFC 6749 §5.2).
struct OAuthError {
    error: &'static str,
    /// The app authenticated with HTTP Basic: a failure is a 401 asking for it.
    basic: bool,
}

impl OAuthError {
    fn new(error: &'static str) -> Self {
        Self {
            error,
            basic: false,
        }
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let status = match self.error {
            "invalid_client" => StatusCode::UNAUTHORIZED,
            "server_error" => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::BAD_REQUEST,
        };
        let mut res = no_store((status, Json(json!({ "error": self.error }))).into_response());
        if self.basic && status == StatusCode::UNAUTHORIZED {
            res.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
        }
        res
    }
}

impl From<sqlx::Error> for OAuthError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(%err, "OpenID Connect database error");
        Self::new("server_error")
    }
}

impl From<anyhow::Error> for OAuthError {
    fn from(err: anyhow::Error) -> Self {
        tracing::error!(%err, "OpenID Connect provider error");
        Self::new("server_error")
    }
}

/// The client id and secret of an HTTP Basic `Authorization` header, each
/// form-urlencoded (RFC 6749 §2.3.1).
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    let decode = |s: &str| {
        form_urlencoded::parse(format!("x={s}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
    };
    Some((decode(id)?, decode(secret)?))
}

/// The app making a token or revocation request: a confidential app proves
/// itself with its secret (Basic or in the form), a public one only names
/// itself. A disabled app is refused like an unknown one.
async fn authenticate(
    db: &sqlx::PgPool,
    headers: &HeaderMap,
    form: &TokenForm,
) -> Result<App, OAuthError> {
    let basic = basic_credentials(headers);
    let used_basic = basic.is_some();
    let refused = OAuthError {
        error: "invalid_client",
        basic: used_basic,
    };
    let (client_id, secret) = match (basic, form.client_secret.as_deref()) {
        (Some(_), Some(_)) => return Err(OAuthError::new("invalid_request")),
        (Some((id, secret)), None) => {
            if form.client_id.as_deref().is_some_and(|other| other != id) {
                return Err(OAuthError::new("invalid_request"));
            }
            (Some(id), Some(secret))
        }
        (None, secret) => (form.client_id.clone(), secret.map(str::to_owned)),
    };
    let Some(app) = load_app(db, client_id.as_deref()).await? else {
        return Err(refused);
    };
    let authenticated = match (&app.secret_hash, secret) {
        (Some(expected), Some(secret)) => bool::from(hash(&secret).ct_eq(expected)),
        (None, None) => true,
        _ => false,
    };
    if !authenticated || !app.enabled {
        return Err(refused);
    }
    Ok(app)
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return OAuthError::new("invalid_request").into_response();
    };
    let Some(issuer) = issuer(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let result = match authenticate(&state.db, &headers, &form).await {
        Ok(app) => match form.grant_type.as_deref() {
            Some("authorization_code") => exchange_code(&state, &issuer, &app, &form).await,
            Some("refresh_token") => refresh(&state, &issuer, &app, &form).await,
            Some(_) => Err(OAuthError::new("unsupported_grant_type")),
            None => Err(OAuthError::new("invalid_request")),
        },
        Err(err) => Err(err),
    };
    match result {
        Ok(tokens) => no_store(Json(tokens).into_response()),
        Err(err) => err.into_response(),
    }
}

/// The hub session a grant hangs on, while it lasts, and its account.
#[derive(sqlx::FromRow)]
struct Session {
    user_id: Uuid,
    username: String,
    email: Option<String>,
    role: String,
    created_at: Timestamp,
    expires_at: Timestamp,
}

async fn live_session(db: &sqlx::PgPool, id: Uuid) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(
        "SELECT s.user_id, u.username, u.email, u.role, s.created_at, s.expires_at \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.id = $1 AND s.expires_at > now()",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

async fn exchange_code(
    state: &AppState,
    issuer: &str,
    app: &App,
    form: &TokenForm,
) -> Result<Value, OAuthError> {
    let code = form
        .code
        .as_deref()
        .ok_or(OAuthError::new("invalid_request"))?;
    let code_hash = hash(code);
    #[derive(sqlx::FromRow)]
    struct Code {
        app_id: Uuid,
        session_id: Uuid,
        redirect_uri: String,
        scope: String,
        nonce: Option<String>,
        code_challenge: Option<String>,
        expires_at: Timestamp,
    }
    // Used up by this exchange, whatever comes next.
    let issued: Option<Code> = sqlx::query_as(
        "UPDATE oidc_codes SET used_at = now() WHERE code_hash = $1 AND used_at IS NULL \
         RETURNING app_id, session_id, redirect_uri, scope, nonce, code_challenge, expires_at",
    )
    .bind(&code_hash)
    .fetch_optional(&state.db)
    .await?;
    let Some(issued) = issued else {
        // Exchanged twice: someone else may hold the tokens of the first
        // exchange, which are revoked (RFC 6749 §4.1.2).
        let revoked = sqlx::query(
            "DELETE FROM oidc_grants WHERE id = \
             (SELECT grant_id FROM oidc_codes WHERE code_hash = $1 AND used_at IS NOT NULL)",
        )
        .bind(&code_hash)
        .execute(&state.db)
        .await?;
        if revoked.rows_affected() > 0 {
            tracing::warn!(app = %app.id, "authorization code reused: its tokens are revoked");
        }
        return Err(OAuthError::new("invalid_grant"));
    };
    let pkce_ok = match (
        issued.code_challenge.as_deref(),
        form.code_verifier.as_deref(),
    ) {
        (Some(challenge), Some(verifier)) => {
            is_code_verifier(verifier)
                && bool::from(
                    URL_SAFE_NO_PAD
                        .encode(Sha256::digest(verifier.as_bytes()))
                        .as_bytes()
                        .ct_eq(challenge.as_bytes()),
                )
        }
        (None, None) => true,
        _ => false,
    };
    if issued.app_id != app.id
        || issued.expires_at <= Timestamp::now()
        || form.redirect_uri.as_deref() != Some(issued.redirect_uri.as_str())
        || !pkce_ok
    {
        return Err(OAuthError::new("invalid_grant"));
    }
    let Some(session) = live_session(&state.db, issued.session_id).await? else {
        return Err(OAuthError::new("invalid_grant"));
    };
    if !users::may_sign_in_to(&state.db, session.user_id, app.project_id).await? {
        return Err(OAuthError::new("invalid_grant"));
    }

    let key = keys::signing_key(&state.db).await?;
    let mut tx = state.db.begin().await?;
    // One grant per app and session: signing in to the app again in the same
    // session adds to it.
    let (grant_id, created): (Uuid, bool) = sqlx::query_as(
        "INSERT INTO oidc_grants (id, app_id, session_id) VALUES ($1, $2, $3) \
         ON CONFLICT (app_id, session_id) DO UPDATE SET last_used_at = now() \
         RETURNING id, (xmax = 0)",
    )
    .bind(Uuid::new_v4())
    .bind(app.id)
    .bind(issued.session_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE oidc_codes SET grant_id = $1 WHERE code_hash = $2")
        .bind(grant_id)
        .bind(&code_hash)
        .execute(&mut *tx)
        .await?;
    let tokens = issue(
        &mut tx,
        Issue {
            issuer,
            key: &key,
            app,
            grant_id,
            session: &session,
            scope: &issued.scope,
            nonce: issued.nonce.as_deref(),
        },
    )
    .await?;
    tx.commit().await?;
    app_used(&state.db, app.id).await;

    if created {
        let mut entry = Entry::new(ActivityKind::AppSignedIn)
            .user(session.user_id)
            .detail("app", &app.name);
        if let Some(project) = app.project_id {
            entry = entry.project(project);
        }
        activity::record(state, entry).await;
    }
    Ok(tokens)
}

async fn refresh(
    state: &AppState,
    issuer: &str,
    app: &App,
    form: &TokenForm,
) -> Result<Value, OAuthError> {
    let token = form
        .refresh_token
        .as_deref()
        .ok_or(OAuthError::new("invalid_request"))?;
    let key = keys::signing_key(&state.db).await?;
    let mut tx = state.db.begin().await?;
    #[derive(sqlx::FromRow)]
    struct Found {
        grant_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        scope: String,
        expires_at: Timestamp,
        used_at: Option<Timestamp>,
    }
    // Locked: a token sent twice at once is used once, then reused.
    let found: Option<Found> = sqlx::query_as(
        "SELECT g.id AS grant_id, g.app_id, g.session_id, t.scope, t.expires_at, t.used_at \
         FROM oidc_tokens t JOIN oidc_grants g ON g.id = t.grant_id \
         WHERE t.token_hash = $1 AND t.kind = 'refresh' FOR UPDATE OF t",
    )
    .bind(hash(token))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(Found {
        grant_id,
        app_id,
        session_id,
        scope: granted,
        expires_at,
        used_at,
    }) = found
    else {
        return Err(OAuthError::new("invalid_grant"));
    };
    if app_id != app.id {
        return Err(OAuthError::new("invalid_grant"));
    }
    if used_at.is_some() {
        // Rotated already: whoever used it first, the app or a thief, the
        // other one holds a copy. Every token of the grant is revoked.
        tx.rollback().await?;
        reused(state, app, grant_id, session_id).await?;
        return Err(OAuthError::new("invalid_grant"));
    }
    if !app.refresh_tokens || expires_at <= Timestamp::now() {
        return Err(OAuthError::new("invalid_grant"));
    }
    // A narrower scope may be asked for, never a wider one.
    let scope = match form.scope.as_deref() {
        Some(requested) => {
            let granted: Vec<&str> = granted.split(' ').collect();
            if requested
                .split_ascii_whitespace()
                .any(|s| !granted.contains(&s))
            {
                return Err(OAuthError::new("invalid_scope"));
            }
            known_scopes(requested)
        }
        None => granted,
    };
    let Some(session) = live_session(&state.db, session_id).await? else {
        return Err(OAuthError::new("invalid_grant"));
    };
    if !users::may_sign_in_to(&state.db, session.user_id, app.project_id).await? {
        return Err(OAuthError::new("invalid_grant"));
    }
    // Rotated: a refresh token works once. It is kept, marked used, to catch
    // a copy that comes back.
    sqlx::query("UPDATE oidc_tokens SET used_at = now() WHERE token_hash = $1")
        .bind(hash(token))
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE oidc_grants SET last_used_at = now() WHERE id = $1")
        .bind(grant_id)
        .execute(&mut *tx)
        .await?;
    let tokens = issue(
        &mut tx,
        Issue {
            issuer,
            key: &key,
            app,
            grant_id,
            session: &session,
            scope: &scope,
            nonce: None,
        },
    )
    .await?;
    tx.commit().await?;
    app_used(&state.db, app.id).await;
    Ok(tokens)
}

/// A refresh token that was already used came back: revokes its grant, with
/// every token in it, and notes it in the activity. The app signs in again.
async fn reused(state: &AppState, app: &App, grant: Uuid, session: Uuid) -> sqlx::Result<()> {
    let username: Option<String> = sqlx::query_scalar(
        "SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1",
    )
    .bind(session)
    .fetch_optional(&state.db)
    .await?;
    let revoked = sqlx::query("DELETE FROM oidc_grants WHERE id = $1")
        .bind(grant)
        .execute(&state.db)
        .await?
        .rows_affected();
    if revoked == 0 {
        return Ok(());
    }
    tracing::warn!(app = %app.id, "refresh token reused: its grant is revoked");
    let mut entry = Entry::new(ActivityKind::AppTokenReused)
        .detail("app", &app.name)
        .detail_opt("username", username);
    if let Some(project) = app.project_id {
        entry = entry.project(project);
    }
    activity::record(state, entry).await;
    Ok(())
}

/// What a token answer is made of.
struct Issue<'a> {
    issuer: &'a str,
    key: &'a keys::SigningKey,
    app: &'a App,
    grant_id: Uuid,
    session: &'a Session,
    scope: &'a str,
    nonce: Option<&'a str>,
}

/// Stores a new access token (and refresh token, when the app gets them) and
/// signs the ID token: the token endpoint's answer.
async fn issue(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    issue: Issue<'_>,
) -> Result<Value, OAuthError> {
    let now = Timestamp::now();
    let access_token = random_secret();
    sqlx::query(
        "INSERT INTO oidc_tokens (token_hash, grant_id, kind, scope, expires_at) \
         VALUES ($1, $2, 'access', $3, $4)",
    )
    .bind(hash(&access_token))
    .bind(issue.grant_id)
    .bind(issue.scope)
    .bind(now + ACCESS_TTL)
    .execute(&mut **tx)
    .await?;
    let refresh_token = if issue.app.refresh_tokens {
        let token = random_secret();
        // It dies with the hub session at the latest.
        sqlx::query(
            "INSERT INTO oidc_tokens (token_hash, grant_id, kind, scope, expires_at) \
             VALUES ($1, $2, 'refresh', $3, $4)",
        )
        .bind(hash(&token))
        .bind(issue.grant_id)
        .bind(issue.scope)
        .bind(issue.session.expires_at)
        .execute(&mut **tx)
        .await?;
        Some(token)
    } else {
        None
    };

    let digest = Sha256::digest(access_token.as_bytes());
    let mut claims = json!({
        "iss": issue.issuer,
        "sub": issue.session.user_id.to_string(),
        "aud": issue.app.id.to_string(),
        "iat": now.unix_seconds(),
        "exp": (now + ACCESS_TTL).unix_seconds(),
        "auth_time": issue.session.created_at.unix_seconds(),
        "at_hash": URL_SAFE_NO_PAD.encode(&digest[..16]),
        "sid": issue.grant_id.to_string(),
    });
    if let Some(nonce) = issue.nonce {
        claims["nonce"] = json!(nonce);
    }
    add_profile(
        &mut claims,
        issue.scope,
        &issue.session.username,
        issue.session.email.as_deref(),
        auth::role_of(&issue.session.role),
    );
    let id_token = issue.key.sign(&claims)?;

    let mut answer = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL.whole_seconds(),
        "id_token": id_token,
        "scope": issue.scope,
    });
    if let Some(token) = refresh_token {
        answer["refresh_token"] = json!(token);
    }
    Ok(answer)
}

/// The claims of the `profile` and `email` scopes. Accounts have no display
/// name: `name` is the username. An account without an address sends no
/// `email` claim. hinoko sends no email, so it cannot verify an address: an
/// administrator's counts as verified, since administrators are trusted with
/// root on the servers. A member's does not: it could enter the address of
/// someone an app already knows.
fn add_profile(
    claims: &mut Value,
    scope: &str,
    username: &str,
    email: Option<&str>,
    role: AccountRole,
) {
    let has = |wanted: &str| scope.split(' ').any(|s| s == wanted);
    if has("profile") {
        claims["preferred_username"] = json!(username);
        claims["name"] = json!(username);
    }
    if has("email")
        && let Some(email) = email
    {
        claims["email"] = json!(email);
        claims["email_verified"] = json!(role == AccountRole::Admin);
    }
}

// ----------------------------------------------------------------- userinfo

async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let refused = || {
        no_store(
            (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
            )
                .into_response(),
        )
    };
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
    else {
        return refused();
    };
    #[derive(sqlx::FromRow)]
    struct Found {
        id: Uuid,
        user_id: Uuid,
        username: String,
        email: Option<String>,
        role: String,
        scope: String,
    }
    // As `users::may_sign_in_to`: a member who lost the app's project gets
    // nothing, even before its grant is revoked.
    let found: Result<Option<Found>, _> = sqlx::query_as(
        "SELECT g.id, s.user_id, u.username, u.email, u.role, t.scope \
         FROM oidc_tokens t \
         JOIN oidc_grants g ON g.id = t.grant_id \
         JOIN oidc_apps a ON a.id = g.app_id \
         JOIN sessions s ON s.id = g.session_id \
         JOIN users u ON u.id = s.user_id \
         WHERE t.token_hash = $1 AND t.kind = 'access' AND t.expires_at > now() \
         AND s.expires_at > now() AND a.enabled \
         AND (u.role = 'admin' OR EXISTS (SELECT 1 FROM user_projects p \
              WHERE p.user_id = u.id AND p.project_id = a.project_id))",
    )
    .bind(hash(token.trim()))
    .fetch_optional(&state.db)
    .await;
    let Found {
        id: grant_id,
        user_id,
        username,
        email,
        role,
        scope,
    } = match found {
        Ok(Some(found)) => found,
        Ok(None) => return refused(),
        Err(err) => return internal(err),
    };
    let res = sqlx::query(
        "UPDATE oidc_grants SET last_used_at = now() WHERE id = $1 AND last_used_at < $2",
    )
    .bind(grant_id)
    .bind(Timestamp::now() - LAST_USED_GRANULARITY)
    .execute(&state.db)
    .await;
    if let Err(err) = res {
        tracing::warn!(%err, "cannot note a grant's last use");
    }
    let mut claims = json!({ "sub": user_id.to_string() });
    add_profile(
        &mut claims,
        &scope,
        &username,
        email.as_deref(),
        auth::role_of(&role),
    );
    no_store(Json(claims).into_response())
}

// --------------------------------------------------------------- revocation

/// RFC 7009: an app gives up a token. Revoking a refresh token revokes the
/// whole grant. Unknown tokens are not an error.
async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return OAuthError::new("invalid_request").into_response();
    };
    let app = match authenticate(&state.db, &headers, &form).await {
        Ok(app) => app,
        Err(err) => return err.into_response(),
    };
    let Some(token) = form.token.as_deref() else {
        return OAuthError::new("invalid_request").into_response();
    };
    let revoked: Result<Option<(String, Uuid)>, _> = sqlx::query_as(
        "DELETE FROM oidc_tokens t USING oidc_grants g \
         WHERE t.token_hash = $1 AND g.id = t.grant_id AND g.app_id = $2 \
         RETURNING t.kind, g.id",
    )
    .bind(hash(token))
    .bind(app.id)
    .fetch_optional(&state.db)
    .await;
    match revoked {
        Ok(Some((kind, grant))) if kind == "refresh" => {
            if let Err(err) = sqlx::query("DELETE FROM oidc_grants WHERE id = $1")
                .bind(grant)
                .execute(&state.db)
                .await
            {
                return internal(err);
            }
        }
        Ok(_) => {}
        Err(err) => return internal(err),
    }
    no_store(StatusCode::OK.into_response())
}

// ------------------------------------------------------------------- logout

#[derive(Debug, Default, Deserialize)]
struct LogoutParams {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    client_id: Option<String>,
}

async fn logout_query(
    State(state): State<AppState>,
    params: Result<Query<LogoutParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    logout(state, params.map(|Query(p)| p).unwrap_or_default()).await
}

async fn logout_form(
    State(state): State<AppState>,
    params: Result<Form<LogoutParams>, FormRejection>,
) -> Response {
    logout(state, params.map(|Form(p)| p).unwrap_or_default()).await
}

/// RP-initiated logout: with an ID token this hub gave the app, the hub
/// session the app was signed in from ends, which revokes every app token of
/// that session. Without one nobody is signed out (a link elsewhere must not
/// sign anyone out). The browser then goes to the app's registered sign-out
/// address, or to the hub.
async fn logout(state: AppState, params: LogoutParams) -> Response {
    let Some(issuer) = issuer(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let claims = match params.id_token_hint.as_deref() {
        Some(token) => match keys::verify(&state.db, token).await {
            Ok(claims) => claims.filter(|c| c["iss"] == issuer.as_str()),
            Err(err) => return internal(err),
        },
        None => None,
    };
    let audience = claims.as_ref().and_then(|c| match &c["aud"] {
        Value::String(aud) => Some(aud.clone()),
        Value::Array(auds) => auds.first().and_then(Value::as_str).map(str::to_owned),
        _ => None,
    });
    let client_id = match (audience, params.client_id) {
        (Some(aud), Some(id)) if aud != id => None,
        (aud, id) => aud.or(id),
    };
    let app = match load_app(&state.db, client_id.as_deref()).await {
        Ok(app) => app,
        Err(err) => return internal(err),
    };
    if let (Some(app), Some(claims)) = (&app, &claims) {
        let grant = claims["sid"].as_str().and_then(|s| Uuid::parse_str(s).ok());
        if let Some(grant) = grant {
            match end_session_of(&state, grant, app.id).await {
                Ok(true) => {
                    tracing::info!(app = %app.id, "hub session ended by an app's sign-out");
                }
                Ok(false) => {}
                Err(err) => return internal(err),
            }
        }
    }
    let target = params.post_logout_redirect_uri.as_deref().filter(|uri| {
        app.as_ref()
            .is_some_and(|app| app.post_logout_redirect_uris.iter().any(|u| u == uri))
    });
    match target.and_then(|uri| Url::parse(uri).ok()) {
        Some(mut url) => {
            if let Some(state) = params.state.as_deref() {
                url.query_pairs_mut().append_pair("state", state);
            }
            see_other(url.as_str())
        }
        None => see_other("/"),
    }
}
