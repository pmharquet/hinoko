//! User accounts and cookie sessions.
//!
//! The session cookie holds a random opaque token; only its SHA-256 is stored
//! in the `sessions` table. `/api/auth/*` is the only unauthenticated part of
//! the API besides `/api/agent`, which has its own token. The signed-in user's
//! own account is managed under `/api/me` (see `me.rs`).

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use hinoko_protocol::{AuthStatus, Credentials, DateFormat, Preferences, TimeFormat, UserInfo};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{api::ApiError, state::AppState};

pub const COOKIE_NAME: &str = "hinoko_session";
/// How long a session stays valid after login.
const SESSION_TTL: chrono::Duration = chrono::Duration::days(30);
/// A session's last-seen time is written at most this often.
const LAST_SEEN_GRANULARITY: chrono::Duration = chrono::Duration::minutes(1);
pub const MIN_PASSWORD_LEN: usize = 8;
const MAX_FIELD_LEN: usize = 256;
/// Wrong passwords allowed per user on sensitive account actions, per window.
const MAX_PASSWORD_FAILURES: u32 = 5;
const PASSWORD_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/status", get(status))
        .route("/auth/setup", post(setup))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
}

/// The user a request is signed in as; inserted by [`require_session`].
#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub id: Uuid,
    pub username: String,
    pub preferences: Preferences,
    /// Public id of the session the request was made with.
    pub session_id: Uuid,
}

/// The preference columns of `users`, read with `#[sqlx(flatten)]`.
#[derive(Debug, sqlx::FromRow)]
pub struct PreferenceRow {
    locale: Option<String>,
    time_zone: Option<String>,
    date_format: Option<String>,
    time_format: Option<String>,
}

impl From<PreferenceRow> for Preferences {
    fn from(row: PreferenceRow) -> Self {
        Preferences {
            locale: row.locale,
            time_zone: row.time_zone,
            // The table's CHECK constraints keep these parseable.
            date_format: row.date_format.as_deref().and_then(DateFormat::parse),
            time_format: row.time_format.as_deref().and_then(TimeFormat::parse),
        }
    }
}

// ---------------------------------------------------------------- passwords

pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// Argon2 is deliberately slow: keep it off the async workers.
pub async fn hash_blocking(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)
}

pub async fn verify_blocking(password: String, hash: String) -> Result<bool, ApiError> {
    tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .map_err(ApiError::internal)
}

// ------------------------------------------------------------------- tokens

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub fn token_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE_NAME).then_some(value))
        .filter(|v| !v.is_empty())
}

pub fn session_cookie(token: &str, secure: bool, max_age_secs: i64) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure}"
    )
}

// ----------------------------------------------------------------- database

pub async fn user_count(db: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await
}

pub async fn create_session(
    db: &PgPool,
    user_id: Uuid,
    device: Option<String>,
) -> Result<String, sqlx::Error> {
    let token = new_token();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at, device) VALUES ($1, $2, $3, $4)",
    )
    .bind(hash_token(&token))
    .bind(user_id)
    .bind(Utc::now() + SESSION_TTL)
    .bind(device)
    .execute(db)
    .await?;
    Ok(token)
}

pub async fn user_for_token(db: &PgPool, token: &str) -> Result<Option<CurrentUser>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        session_id: Uuid,
        last_seen_at: DateTime<Utc>,
        user_id: Uuid,
        username: String,
        #[sqlx(flatten)]
        preferences: PreferenceRow,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT s.id AS session_id, s.last_seen_at, u.id AS user_id, u.username, \
         u.locale, u.time_zone, u.date_format, u.time_format \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = $1 AND s.expires_at > now()",
    )
    .bind(hash_token(token))
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if Utc::now() - row.last_seen_at > LAST_SEEN_GRANULARITY {
        sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id = $1")
            .bind(row.session_id)
            .execute(db)
            .await?;
    }
    Ok(Some(CurrentUser {
        id: row.user_id,
        username: row.username,
        preferences: row.preferences.into(),
        session_id: row.session_id,
    }))
}

pub async fn prune_sessions(db: &PgPool, now: DateTime<Utc>) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
        .bind(now)
        .execute(db)
        .await?
        .rows_affected())
}

/// Browser and OS from a `User-Agent`, e.g. "Firefox · Windows": enough to
/// recognise a session, without storing the full fingerprint.
pub fn device_from(headers: &HeaderMap) -> Option<String> {
    let ua = headers.get(header::USER_AGENT)?.to_str().ok()?;
    let browser = [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
        ("curl/", "curl"),
    ]
    .into_iter()
    .find_map(|(token, name)| ua.contains(token).then_some(name));
    let os = [
        ("Windows", "Windows"),
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Mac OS X", "macOS"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find_map(|(token, name)| ua.contains(token).then_some(name));
    match (browser, os) {
        (Some(b), Some(o)) => Some(format!("{b} · {o}")),
        (Some(name), None) | (None, Some(name)) => Some(name.to_owned()),
        (None, None) => None,
    }
}

/// Counts wrong passwords per user on sensitive account actions, and refuses
/// further attempts for a while once there are too many.
#[derive(Default)]
pub struct PasswordThrottle {
    failures: Mutex<HashMap<Uuid, (u32, Instant)>>,
}

impl PasswordThrottle {
    /// 429 while the user has used up their attempts.
    pub fn check(&self, user: Uuid) -> Result<(), ApiError> {
        self.check_at(user, Instant::now())
    }

    fn check_at(&self, user: Uuid, now: Instant) -> Result<(), ApiError> {
        let mut failures = self.failures.lock().expect("throttle lock poisoned");
        match failures.get(&user) {
            Some(&(_, since)) if now.duration_since(since) >= PASSWORD_FAILURE_WINDOW => {
                failures.remove(&user);
                Ok(())
            }
            Some(&(count, _)) if count >= MAX_PASSWORD_FAILURES => Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many wrong passwords, try again later",
            )),
            _ => Ok(()),
        }
    }

    pub fn failed(&self, user: Uuid) {
        self.failed_at(user, Instant::now());
    }

    fn failed_at(&self, user: Uuid, now: Instant) {
        let mut failures = self.failures.lock().expect("throttle lock poisoned");
        failures.entry(user).or_insert((0, now)).0 += 1;
    }

    pub fn succeeded(&self, user: Uuid) {
        self.failures
            .lock()
            .expect("throttle lock poisoned")
            .remove(&user);
    }
}

/// Checks the signed-in user's password before a sensitive action: 403 when
/// wrong, 429 after too many wrong attempts.
pub async fn confirm_password(
    state: &AppState,
    user: &CurrentUser,
    password: String,
) -> Result<(), ApiError> {
    state.password_throttle.check(user.id)?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await?;
    if verify_blocking(password, hash).await? {
        state.password_throttle.succeeded(user.id);
        Ok(())
    } else {
        state.password_throttle.failed(user.id);
        Err(ApiError::new(StatusCode::FORBIDDEN, "wrong password"))
    }
}

// --------------------------------------------------------------- middleware

/// Rejects requests without a valid session cookie with 401.
pub async fn require_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = token_from_headers(req.headers()) else {
        return ApiError::unauthorized().into_response();
    };
    match user_for_token(&state.db, token).await {
        Ok(Some(user)) => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        Ok(None) => ApiError::unauthorized().into_response(),
        Err(err) => ApiError::from(err).into_response(),
    }
}

// ----------------------------------------------------------------- handlers

async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuthStatus>, ApiError> {
    let user = match token_from_headers(&headers) {
        Some(token) => user_for_token(&state.db, token).await?,
        None => None,
    };
    let setup_required = user.is_none() && user_count(&state.db).await? == 0;
    Ok(Json(AuthStatus {
        setup_required,
        user: user.map(|u| UserInfo {
            username: u.username,
            preferences: u.preferences,
        }),
    }))
}

/// The trimmed username, if valid; the same rule for setup and renaming.
pub fn validate_username(username: &str) -> Result<&str, ApiError> {
    let username = username.trim();
    if username.is_empty() || username.len() > MAX_FIELD_LEN {
        return Err(ApiError::bad_request("invalid username"));
    }
    Ok(username)
}

pub fn validate_password(password: &str) -> Result<(), ApiError> {
    if password.len() < MIN_PASSWORD_LEN || password.len() > MAX_FIELD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be {MIN_PASSWORD_LEN} to {MAX_FIELD_LEN} characters"
        )));
    }
    Ok(())
}

fn validate(creds: &Credentials) -> Result<(), ApiError> {
    validate_username(&creds.username)?;
    validate_password(&creds.password)
}

fn signed_in(state: &AppState, token: &str, user: UserInfo) -> Response {
    (
        [(
            header::SET_COOKIE,
            session_cookie(token, state.secure_cookie, SESSION_TTL.num_seconds()),
        )],
        Json(user),
    )
        .into_response()
}

/// Expires the session cookie in the browser.
pub fn signed_out(state: &AppState) -> Response {
    (
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            session_cookie("", state.secure_cookie, 0),
        )],
    )
        .into_response()
}

/// First-run setup: creates the admin account, only while no user exists.
async fn setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(creds): Json<Credentials>,
) -> Result<Response, ApiError> {
    validate(&creds)?;
    let username = creds.username.trim().to_owned();
    let hash = hash_blocking(creds.password).await?;
    let id = Uuid::new_v4();

    // The advisory lock serialises concurrent setups: only the first one sees an empty table.
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hinoko-setup'))")
        .execute(&mut *tx)
        .await?;
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    if existing > 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "setup already done"));
    }
    sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(&username)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    tracing::info!(%username, "admin account created");
    let token = create_session(&state.db, id, device_from(&headers)).await?;
    Ok(signed_in(
        &state,
        &token,
        UserInfo {
            username,
            preferences: Preferences::default(),
        },
    ))
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(creds): Json<Credentials>,
) -> Result<Response, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        username: String,
        password_hash: String,
        #[sqlx(flatten)]
        preferences: PreferenceRow,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, username, password_hash, locale, time_zone, date_format, time_format \
         FROM users WHERE username = $1",
    )
    .bind(creds.username.trim())
    .fetch_optional(&state.db)
    .await?;
    // Verify against a dummy hash for unknown users, so timing does not reveal them.
    let hash = match &row {
        Some(row) => row.password_hash.clone(),
        None => state.dummy_hash.to_string(),
    };
    let ok = verify_blocking(creds.password, hash).await?;
    match row {
        Some(row) if ok => {
            let token = create_session(&state.db, row.id, device_from(&headers)).await?;
            let user = UserInfo {
                username: row.username,
                preferences: row.preferences.into(),
            };
            Ok(signed_in(&state, &token, user))
        }
        _ => Err(ApiError::unauthorized_with("invalid username or password")),
    }
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(token) = token_from_headers(&headers) {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(hash_token(token))
            .execute(&state.db)
            .await?;
    }
    Ok(signed_out(&state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let hash = hash_password("correct horse").unwrap();
        assert!(hash.starts_with("$argon2id$"), "{hash}");
        assert!(verify_password("correct horse", &hash));
        assert!(!verify_password("wrong horse", &hash));
        assert!(!verify_password("x", "not a hash"));
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let (a, b) = (new_token(), new_token());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_eq!(hash_token(&a).len(), 32);
        assert_ne!(hash_token(&a), hash_token(&b));
    }

    #[test]
    fn reads_the_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "a=1; hinoko_session=abc; b=2".parse().unwrap(),
        );
        assert_eq!(token_from_headers(&headers), Some("abc"));
        headers.insert(header::COOKIE, "other=1".parse().unwrap());
        assert_eq!(token_from_headers(&headers), None);
    }

    #[test]
    fn describes_the_device_coarsely() {
        let device = |ua: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::USER_AGENT, ua.parse().unwrap());
            device_from(&headers)
        };
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        assert_eq!(device(firefox).as_deref(), Some("Firefox · Windows"));
        let edge = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0";
        assert_eq!(device(edge).as_deref(), Some("Edge · Windows"));
        let safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
        assert_eq!(device(safari).as_deref(), Some("Safari · iOS"));
        let android = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36";
        assert_eq!(device(android).as_deref(), Some("Chrome · Android"));
        assert_eq!(device("something else"), None);
        assert_eq!(device_from(&HeaderMap::new()), None);
    }

    #[test]
    fn throttles_wrong_passwords_per_user() {
        let throttle = PasswordThrottle::default();
        let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
        let start = Instant::now();
        for _ in 0..MAX_PASSWORD_FAILURES {
            assert!(throttle.check_at(alice, start).is_ok());
            throttle.failed_at(alice, start);
        }
        assert!(throttle.check_at(alice, start).is_err());
        assert!(throttle.check_at(bob, start).is_ok());
        // The window ends, and so does the block.
        assert!(
            throttle
                .check_at(alice, start + PASSWORD_FAILURE_WINDOW)
                .is_ok()
        );
        // A right password clears the count.
        throttle.failed_at(bob, start);
        throttle.succeeded(bob);
        assert!(throttle.failures.lock().unwrap().get(&bob).is_none());
    }

    #[test]
    fn cookie_flags() {
        let c = session_cookie("t", false, 10);
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && !c.contains("Secure"));
        assert!(session_cookie("t", true, 10).ends_with("; Secure"));
    }
}
