//! User accounts and cookie sessions.
//!
//! The session cookie holds a random opaque token; only its SHA-256 is stored
//! in the `sessions` table. `/api/auth/*` is the only unauthenticated part of
//! the API besides `/api/agent`, which has its own token.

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
use hinoko_protocol::{AuthStatus, Credentials, UserInfo};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{api::ApiError, state::AppState};

pub const COOKIE_NAME: &str = "hinoko_session";
/// How long a session stays valid after login.
const SESSION_TTL: chrono::Duration = chrono::Duration::days(30);
const MIN_PASSWORD_LEN: usize = 8;
const MAX_FIELD_LEN: usize = 256;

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
    pub username: String,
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
async fn hash_blocking(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)
}

async fn verify_blocking(password: String, hash: String) -> Result<bool, ApiError> {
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

fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn token_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE_NAME).then_some(value))
        .filter(|v| !v.is_empty())
}

fn session_cookie(token: &str, secure: bool, max_age_secs: i64) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure}"
    )
}

// ----------------------------------------------------------------- database

async fn user_count(db: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await
}

async fn create_session(db: &PgPool, user_id: Uuid) -> Result<String, sqlx::Error> {
    let token = new_token();
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(hash_token(&token))
        .bind(user_id)
        .bind(Utc::now() + SESSION_TTL)
        .execute(db)
        .await?;
    Ok(token)
}

async fn user_for_token(db: &PgPool, token: &str) -> Result<Option<CurrentUser>, sqlx::Error> {
    let username: Option<String> = sqlx::query_scalar(
        "SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = $1 AND s.expires_at > now()",
    )
    .bind(hash_token(token))
    .fetch_optional(db)
    .await?;
    Ok(username.map(|username| CurrentUser { username }))
}

pub async fn prune_sessions(db: &PgPool, now: DateTime<Utc>) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
        .bind(now)
        .execute(db)
        .await?
        .rows_affected())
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
        }),
    }))
}

fn validate(creds: &Credentials) -> Result<(), ApiError> {
    let username = creds.username.trim();
    if username.is_empty() || username.len() > MAX_FIELD_LEN {
        return Err(ApiError::bad_request("invalid username"));
    }
    if creds.password.len() < MIN_PASSWORD_LEN || creds.password.len() > MAX_FIELD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be {MIN_PASSWORD_LEN} to {MAX_FIELD_LEN} characters"
        )));
    }
    Ok(())
}

fn signed_in(state: &AppState, token: &str, username: String) -> Response {
    (
        [(
            header::SET_COOKIE,
            session_cookie(token, state.secure_cookie, SESSION_TTL.num_seconds()),
        )],
        Json(UserInfo { username }),
    )
        .into_response()
}

/// First-run setup: creates the admin account, only while no user exists.
async fn setup(
    State(state): State<AppState>,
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
    let token = create_session(&state.db, id).await?;
    Ok(signed_in(&state, &token, username))
}

async fn login(
    State(state): State<AppState>,
    Json(creds): Json<Credentials>,
) -> Result<Response, ApiError> {
    let row: Option<(Uuid, String, String)> =
        sqlx::query_as("SELECT id, username, password_hash FROM users WHERE username = $1")
            .bind(creds.username.trim())
            .fetch_optional(&state.db)
            .await?;
    // Verify against a dummy hash for unknown users, so timing does not reveal them.
    let hash = match &row {
        Some((_, _, hash)) => hash.clone(),
        None => state.dummy_hash.to_string(),
    };
    let ok = verify_blocking(creds.password, hash).await?;
    match row {
        Some((id, username, _)) if ok => {
            let token = create_session(&state.db, id).await?;
            Ok(signed_in(&state, &token, username))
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
    Ok((
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            session_cookie("", state.secure_cookie, 0),
        )],
    )
        .into_response())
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
    fn cookie_flags() {
        let c = session_cookie("t", false, 10);
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && !c.contains("Secure"));
        assert!(session_cookie("t", true, 10).ends_with("; Secure"));
    }
}
