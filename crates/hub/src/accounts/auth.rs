//! User accounts and cookie sessions.
//!
//! The session cookie holds a random opaque token; only its SHA-256 is stored
//! in the `sessions` table. `/api/auth/*` is the only unauthenticated part of
//! the API besides `/api/agent`, which has its own token. The signed-in user's
//! own account is managed under `/api/me` (see `me.rs`).
//!
//! An account is an administrator or a member ([`AccountRole`]). Members reach
//! only their own account (`/api/me`): every other route of the API is behind
//! [`require_admin`]. They sign in to the projects an administrator chose
//! (see [`crate::accounts::users::may_sign_in_to`]).

mod guard;
mod sessions;
mod throttle;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hinoko_protocol::{
    AccountRole, ActivityKind, AttackKind, AuthStatus, Credentials, DateFormat, Preferences,
    SetupInput, TimeFormat, UserInfo,
};
use rand::RngCore;
use sqlx::PgPool;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    http::error::ApiError,
    oidc::logout::{self, Ended},
    state::AppState,
};
use sessions::{SESSION_TTL, hex, record_sign_in, session_cookie};

#[cfg(any(test, doc))]
pub use guard::cross_origin_write;
pub use guard::{
    ClientAddr, client_address, client_ip, grouped, refuse_cross_origin_writes, request_host,
    require_admin, require_same_origin, require_session, same_origin,
};
#[cfg(test)]
pub use sessions::{COOKIE_NAME, cookie_name, create_session};
pub(crate) use sessions::{JOURNAL_USER_AGENT_LEN, JOURNAL_USERNAME_LEN, new_token, truncate};
pub use sessions::{
    create_session_from, device_from, hash_token, prune_sessions, prune_sign_ins, session_ended,
    token_from_headers, user_for_token,
};
pub(crate) use throttle::MAX_SIGN_IN_FAILURES;
pub use throttle::{Factor, PasswordThrottle, SignInThrottle};

// What only the tests use.
#[cfg(test)]
use {
    axum::{extract::Request, http::Method},
    std::net::{IpAddr, SocketAddr},
};

pub const MIN_PASSWORD_LEN: usize = 8;
const MAX_FIELD_LEN: usize = 256;
/// Argon2 computations running at once, at most (see [`PasswordHashing`]).
const MAX_HASHING_SLOTS: usize = 4;
/// How long a password waits for a free slot before a `429`.
const HASHING_WAIT: Duration = Duration::from_secs(2);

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
    pub role: AccountRole,
    pub preferences: Preferences,
    /// Public id of the session the request was made with.
    pub session_id: Uuid,
}

impl CurrentUser {
    /// What the web UI shows of the user.
    pub fn info(&self) -> UserInfo {
        UserInfo {
            username: self.username.clone(),
            role: self.role,
            preferences: self.preferences.clone(),
        }
    }
}

/// An account's role as stored; the table's CHECK constraint keeps it one of
/// them, and anything else counts as the narrower one.
pub fn role_of(stored: &str) -> AccountRole {
    AccountRole::parse(stored).unwrap_or(AccountRole::Member)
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

/// Caps the Argon2 computations running at once, for every password the hub
/// hashes or checks. Each one takes about 19 MiB and a core until it ends, so
/// a burst of sign-ins could otherwise use up the memory of a small server.
/// A password that finds no free slot in time is refused with a `429`
/// (`busy`), before any work.
pub struct PasswordHashing {
    slots: Arc<Semaphore>,
    wait: Duration,
}

impl Default for PasswordHashing {
    /// One slot per CPU, up to [`MAX_HASHING_SLOTS`].
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Self::new(cpus.min(MAX_HASHING_SLOTS), HASHING_WAIT)
    }
}

impl PasswordHashing {
    fn new(slots: usize, wait: Duration) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(slots.max(1))),
            wait,
        }
    }

    /// Runs `work` on the blocking pool, off the async workers, once a slot
    /// is free.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ApiError> {
        let slot = tokio::time::timeout(self.wait, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| {
                tracing::warn!("password refused: too many being checked at once");
                ApiError::code(StatusCode::TOO_MANY_REQUESTS, "busy")
            })?
            .map_err(ApiError::internal)?;
        // The work holds the slot: a request dropped meanwhile frees it only
        // once Argon2 is done.
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            work()
        })
        .await
        .map_err(ApiError::internal)
    }
}

pub async fn hash_blocking(state: &AppState, password: String) -> Result<String, ApiError> {
    state
        .password_hashing
        .run(move || hash_password(&password))
        .await?
        .map_err(ApiError::internal)
}

pub async fn verify_blocking(
    state: &AppState,
    password: String,
    hash: String,
) -> Result<bool, ApiError> {
    state
        .password_hashing
        .run(move || verify_password(&password, &hash))
        .await
}

/// The one-time token that creating the first account asks for, so that
/// whoever reaches a new hub before its operator cannot claim it. The hub
/// makes one when it starts without any account and writes it to its log;
/// the setup spends it. Kept in memory only: a restart makes a new one.
#[derive(Debug, Default)]
pub struct SetupToken(Mutex<Option<String>>);

impl SetupToken {
    /// A new token, which replaces any previous one.
    pub fn issue(&self) -> String {
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        let token = hex(&bytes);
        *self.0.lock().expect("setup token lock poisoned") = Some(token.clone());
        token
    }

    /// Whether `given` is the current token, compared in constant time.
    fn matches(&self, given: &str) -> bool {
        use subtle::ConstantTimeEq;
        self.0
            .lock()
            .expect("setup token lock poisoned")
            .as_deref()
            .is_some_and(|token| token.as_bytes().ct_eq(given.trim().as_bytes()).into())
    }

    fn spend(&self) {
        *self.0.lock().expect("setup token lock poisoned") = None;
    }
}

pub async fn user_count(db: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await
}

/// Checks the signed-in user's password before a sensitive action: 403 when
/// wrong, 429 after too many wrong attempts.
pub async fn confirm_password(
    state: &AppState,
    user: &CurrentUser,
    password: String,
) -> Result<(), ApiError> {
    // Before the password check: a refused user costs no Argon2 work, and the
    // attempt counts until its outcome is known.
    let attempt = state.password_throttle.begin(user.id, Factor::Password)?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await?;
    if verify_blocking(state, password, hash).await? {
        attempt.succeeded();
        Ok(())
    } else {
        attempt.failed();
        Err(ApiError::new(StatusCode::FORBIDDEN, "wrong password"))
    }
}

// ----------------------------------------------------------------- handlers

async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuthStatus>, ApiError> {
    let user = match token_from_headers(&headers, state.secure_cookie) {
        Some(token) => user_for_token(&state.db, token).await?,
        None => None,
    };
    let setup_required = user.is_none() && user_count(&state.db).await? == 0;
    Ok(Json(AuthStatus {
        setup_required,
        terminal: user.is_some() && state.terminal,
        user: user.map(|u| u.info()),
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

/// The address in lowercase, if it looks like one: a local part and a domain
/// around a single `@`, no whitespace or control character, 254 characters at most. hinoko cannot
/// check more, since it sends no email.
pub fn validate_email(email: &str) -> Result<String, ApiError> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && !email.contains(|c: char| c.is_whitespace() || c.is_control())
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if !valid {
        return Err(ApiError::bad_request("invalid email"));
    }
    Ok(email)
}

pub fn validate_password(password: &str) -> Result<(), ApiError> {
    if password.len() < MIN_PASSWORD_LEN || password.len() > MAX_FIELD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be {MIN_PASSWORD_LEN} to {MAX_FIELD_LEN} characters"
        )));
    }
    Ok(())
}

pub(crate) fn signed_in(state: &AppState, token: &str, user: UserInfo) -> Response {
    (
        [(
            header::SET_COOKIE,
            session_cookie(token, state.secure_cookie, SESSION_TTL.whole_seconds()),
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

/// First-run setup: creates the admin account, only while no user exists and
/// with the setup token of the hub's log (see [`SetupToken`]).
async fn setup(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    Json(input): Json<SetupInput>,
) -> Result<Response, ApiError> {
    // First: a request without the token costs no Argon2 work.
    if !state.setup_token.matches(&input.token) {
        let peer = peer.map(|Extension(ConnectInfo(ClientAddr(addr)))| addr.ip());
        let client = client_address(state.trust_proxy, &headers, peer);
        tracing::warn!(%client, "setup refused: wrong setup token");
        return Err(ApiError::code(StatusCode::FORBIDDEN, "invalid_setup_token"));
    }
    validate_username(&input.username)?;
    validate_password(&input.password)?;
    let username = input.username.trim().to_owned();
    let hash = hash_blocking(&state, input.password).await?;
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
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, $3, 'admin')",
    )
    .bind(id)
    .bind(&username)
    .bind(hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state.setup_token.spend();

    tracing::info!(%username, "admin account created");
    let peer = peer.map(|Extension(ConnectInfo(ClientAddr(addr)))| addr.ip());
    let client = client_address(state.trust_proxy, &headers, peer);
    let token = create_session_from(&state.db, id, device_from(&headers), Some(client)).await?;
    Ok(signed_in(
        &state,
        &token,
        UserInfo {
            username,
            role: AccountRole::Admin,
            preferences: Preferences::default(),
        },
    ))
}

async fn login(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    Json(creds): Json<Credentials>,
) -> Result<Response, ApiError> {
    let peer = peer.map(|Extension(ConnectInfo(ClientAddr(addr)))| addr.ip());
    let client = client_address(state.trust_proxy, &headers, peer);
    // Before the password check: a refused address costs no Argon2 work, and
    // the attempt counts until its outcome is known.
    let attempt = state.sign_in_throttle.begin(client)?;
    let username = creds.username.trim();

    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        username: String,
        password_hash: String,
        role: String,
        #[sqlx(flatten)]
        preferences: PreferenceRow,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, username, password_hash, role, locale, time_zone, date_format, time_format \
         FROM users WHERE username = $1",
    )
    .bind(username)
    .fetch_optional(&state.db)
    .await?;
    // Verify against a dummy hash for unknown users, so timing does not reveal them.
    let hash = match &row {
        Some(row) => row.password_hash.clone(),
        None => state.dummy_hash.to_string(),
    };
    let ok = verify_blocking(&state, creds.password, hash).await?;
    let success = ok && row.is_some();
    // A second factor still to give: the sign-in is not over, no session yet.
    let second_step = match &row {
        Some(row) if ok => crate::accounts::twofactor::challenge(&state, row.id).await?,
        _ => None,
    };
    if second_step.is_none() {
        record_sign_in(&state.db, client, username, &headers, success).await;
    }
    match row {
        Some(_) if second_step.is_some() => Ok(second_step.expect("checked just above")),
        Some(row) if ok => {
            attempt.succeeded(username);
            let token =
                create_session_from(&state.db, row.id, device_from(&headers), Some(client)).await?;
            let user = UserInfo {
                username: row.username,
                role: role_of(&row.role),
                preferences: row.preferences.into(),
            };
            Ok(signed_in(&state, &token, user))
        }
        _ => {
            let refused = attempt.failed(username);
            tracing::info!(%client, "failed sign-in");
            state
                .attacks
                .record(AttackKind::HubSignIn, client, Some(username));
            if refused {
                // Once per throttling, not per attempt.
                activity::record(
                    &state,
                    Entry::new(ActivityKind::SignInsThrottled)
                        .detail("client", client)
                        .detail("failures", MAX_SIGN_IN_FAILURES),
                )
                .await;
            }
            Err(ApiError::unauthorized_with("invalid username or password"))
        }
    }
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(token) = token_from_headers(&headers, state.secure_cookie) {
        let hash = hash_token(token);
        let mut tx = state.db.begin().await?;
        let apps = logout::collect(&mut *tx, &Ended::Token(hash.clone())).await?;
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(hash)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        logout::notify(&state, apps);
    }
    Ok(signed_out(&state))
}

#[cfg(test)]
mod tests;
