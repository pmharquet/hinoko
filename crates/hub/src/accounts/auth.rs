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

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hinoko_protocol::{
    AccountRole, ActivityKind, AttackKind, AuthStatus, Credentials, DateFormat, Preferences,
    SetupInput, ThrottledClient, TimeFormat, Timestamp, UserInfo,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    accounts::revocations::{Credential, Standing},
    activity::{self, Entry},
    http::error::ApiError,
    oidc::logout::{self, Ended},
    state::AppState,
};

/// The session cookie, when it is not `Secure` (see [`cookie_name`]).
pub const COOKIE_NAME: &str = "hinoko_session";
/// The session cookie, when it is `Secure`: browsers accept a `__Host-`
/// cookie only from the host itself, `Secure`, on `Path=/` and without a
/// `Domain`, so a sibling subdomain cannot set one for the hub.
pub const SECURE_COOKIE_NAME: &str = "__Host-hinoko_session";
/// How long a session stays valid after login.
const SESSION_TTL: time::Duration = time::Duration::days(30);
/// A session's last-seen time is written at most this often.
const LAST_SEEN_GRANULARITY: time::Duration = time::Duration::minutes(1);
pub const MIN_PASSWORD_LEN: usize = 8;
const MAX_FIELD_LEN: usize = 256;
/// Wrong passwords allowed per user on sensitive account actions, per window.
const MAX_PASSWORD_FAILURES: u32 = 5;
const PASSWORD_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Failed sign-ins allowed per client address, per window.
pub(crate) const MAX_SIGN_IN_FAILURES: u32 = 10;
const SIGN_IN_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Past this many tracked addresses, the expired ones are dropped.
const MAX_TRACKED_CLIENTS: usize = 10_000;
/// Argon2 computations running at once, at most (see [`PasswordHashing`]).
const MAX_HASHING_SLOTS: usize = 4;
/// How long a password waits for a free slot before a `429`.
const HASHING_WAIT: Duration = Duration::from_secs(2);
/// Longest username and user agent kept in the sign-in journal.
pub(crate) const JOURNAL_USERNAME_LEN: usize = 64;
pub(crate) const JOURNAL_USER_AGENT_LEN: usize = 200;
/// How long the sign-in journal is kept.
const JOURNAL_RETENTION: time::Duration = time::Duration::days(90);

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

// ------------------------------------------------------------------- tokens

pub(crate) fn new_token() -> String {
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

/// The name of the session cookie: with the `__Host-` prefix when it is
/// `Secure` (`HINOKO_SECURE_COOKIE`). Only this name is read, so a cookie a
/// sibling host planted under the other one is ignored.
pub fn cookie_name(secure: bool) -> &'static str {
    if secure {
        SECURE_COOKIE_NAME
    } else {
        COOKIE_NAME
    }
}

/// The session token the request's cookie holds.
pub fn token_from_headers(headers: &HeaderMap, secure: bool) -> Option<&str> {
    let wanted = cookie_name(secure);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == wanted).then_some(value))
        .filter(|v| !v.is_empty())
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

pub fn session_cookie(token: &str, secure: bool, max_age_secs: i64) -> String {
    let name = cookie_name(secure);
    let secure = if secure { "; Secure" } else { "" };
    format!("{name}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure}")
}

// ----------------------------------------------------------------- database

pub async fn user_count(db: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await
}

/// A session signed in from nowhere known, for tests.
#[cfg(test)]
pub async fn create_session(
    db: &PgPool,
    user_id: Uuid,
    device: Option<String>,
) -> Result<String, sqlx::Error> {
    create_session_from(db, user_id, device, None).await
}

/// A session signed in from `client` (see [`client_address`]): an address
/// that can't be banned while the session is valid (see `bans`).
pub async fn create_session_from(
    db: &PgPool,
    user_id: Uuid,
    device: Option<String>,
    client: Option<IpAddr>,
) -> Result<String, sqlx::Error> {
    let token = new_token();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at, device, client) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(hash_token(&token))
    .bind(user_id)
    .bind(Timestamp::now() + SESSION_TTL)
    .bind(device)
    .bind(
        client
            .filter(|c| !c.is_unspecified())
            .map(|c| c.to_string()),
    )
    .execute(db)
    .await?;
    Ok(token)
}

pub async fn user_for_token(db: &PgPool, token: &str) -> Result<Option<CurrentUser>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        session_id: Uuid,
        last_seen_at: Timestamp,
        user_id: Uuid,
        username: String,
        role: String,
        #[sqlx(flatten)]
        preferences: PreferenceRow,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT s.id AS session_id, s.last_seen_at, u.id AS user_id, u.username, u.role, \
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
    if Timestamp::now() - row.last_seen_at > LAST_SEEN_GRANULARITY {
        sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id = $1")
            .bind(row.session_id)
            .execute(db)
            .await?;
    }
    Ok(Some(CurrentUser {
        id: row.user_id,
        username: row.username,
        role: role_of(&row.role),
        preferences: row.preferences.into(),
        session_id: row.session_id,
    }))
}

/// Whether the session `id` still holds, and until when: a sign-out, a
/// revocation, the account's removal or its expiry ends it.
pub async fn session_standing(db: &PgPool, id: Uuid) -> Result<Standing, sqlx::Error> {
    let until: Option<Timestamp> =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = $1 AND expires_at > now()")
            .bind(id)
            .fetch_optional(db)
            .await?;
    Ok(until.map_or(Standing::Ended, |until| Standing::Holds {
        until: Some(until),
    }))
}

/// Resolves once the session `id` no longer holds, within a second or so of
/// its end (see `revocations`).
pub async fn session_ended(state: &AppState, id: Uuid) {
    state
        .revocations
        .ended(Credential::Session(id), || session_standing(&state.db, id))
        .await;
}

/// Deletes the expired sessions, and tells the apps signed in from them.
pub async fn prune_sessions(state: &AppState, now: Timestamp) -> Result<u64, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let apps = logout::collect(&mut *tx, &Ended::Expired(now)).await?;
    let pruned = sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    logout::notify(state, apps);
    Ok(pruned)
}

/// Adds an attempt to the sign-in journal; the password is never passed here.
/// A journal failure must not block signing in, so it is only logged. Attempts
/// refused by the throttle are not recorded: an attacker could fill the table.
async fn record_sign_in(
    db: &PgPool,
    client: IpAddr,
    username: &str,
    headers: &HeaderMap,
    success: bool,
) {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|ua| truncate(ua, JOURNAL_USER_AGENT_LEN));
    let res = sqlx::query(
        "INSERT INTO sign_in_attempts (username, client, user_agent, success) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(truncate(username, JOURNAL_USERNAME_LEN))
    .bind(client.to_string())
    .bind(user_agent)
    .bind(success)
    .execute(db)
    .await;
    if let Err(err) = res {
        tracing::warn!(%err, "could not record a sign-in attempt");
    }
}

pub(crate) fn truncate(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

pub async fn prune_sign_ins(db: &PgPool, now: Timestamp) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM sign_in_attempts WHERE at <= $1")
        .bind(now - JOURNAL_RETENTION)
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

/// Counts wrong passwords and codes per user on sensitive account actions,
/// and refuses further attempts for a while once there are too many.
///
/// A password or code being checked counts against the limit until its
/// outcome is known (see [`PasswordThrottle::begin`]), so attempts sent all at
/// once cannot get past it. Passwords and codes are counted apart: the right
/// password clears only wrong passwords, so whoever knows it still has only a
/// few guesses at the code.
#[derive(Default)]
pub struct PasswordThrottle {
    users: Mutex<HashMap<(Uuid, Factor), PasswordFailures>>,
}

/// What a [`PasswordThrottle`] attempt checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Factor {
    Password,
    /// A code of the authenticator app or a recovery code.
    Code,
}

struct PasswordFailures {
    failures: u32,
    /// When the first failure of the window was counted.
    since: Instant,
    /// Passwords or codes of this user being checked right now.
    pending: u32,
}

type Users = HashMap<(Uuid, Factor), PasswordFailures>;

impl PasswordThrottle {
    fn lock(&self) -> MutexGuard<'_, Users> {
        self.users.lock().expect("throttle lock poisoned")
    }

    /// Starts a check of `user`'s password or code: 429 while the user has
    /// used up their attempts at that factor, those still being checked
    /// included. The attempt counts against the limit until it ends, and no
    /// longer counts if it is dropped without an outcome.
    pub fn begin(&self, user: Uuid, factor: Factor) -> Result<PasswordAttempt<'_>, ApiError> {
        self.begin_at(user, factor, Instant::now())
    }

    fn begin_at(
        &self,
        user: Uuid,
        factor: Factor,
        now: Instant,
    ) -> Result<PasswordAttempt<'_>, ApiError> {
        let mut users = self.lock();
        let f = users.entry((user, factor)).or_insert(PasswordFailures {
            failures: 0,
            since: now,
            pending: 0,
        });
        if f.failures > 0 && now.duration_since(f.since) >= PASSWORD_FAILURE_WINDOW {
            // The window ends, and so does the block.
            f.failures = 0;
        }
        if f.failures + f.pending >= MAX_PASSWORD_FAILURES {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                match factor {
                    Factor::Password => "too many wrong passwords, try again later",
                    Factor::Code => "too many wrong codes, try again later",
                },
            ));
        }
        f.pending += 1;
        Ok(PasswordAttempt {
            throttle: self,
            key: (user, factor),
            ended: false,
        })
    }

    /// Ends a check started by [`PasswordThrottle::begin`].
    fn end(&self, key: (Uuid, Factor), outcome: Outcome, now: Instant) {
        let mut users = self.lock();
        let Some(f) = users.get_mut(&key) else {
            return;
        };
        f.pending = f.pending.saturating_sub(1);
        match outcome {
            Outcome::Wrong => {
                if f.failures == 0 || now.duration_since(f.since) >= PASSWORD_FAILURE_WINDOW {
                    // The window starts at the first failure.
                    f.failures = 0;
                    f.since = now;
                }
                f.failures += 1;
            }
            Outcome::Right => f.failures = 0,
            Outcome::Unknown => {}
        }
        if f.failures == 0 && f.pending == 0 {
            users.remove(&key);
        }
    }
}

/// How a [`PasswordAttempt`] ended.
enum Outcome {
    Wrong,
    Right,
    /// Dropped before the check was over, as when the hub is busy.
    Unknown,
}

/// A password or code check for one user, counted by its [`PasswordThrottle`]
/// until it ends.
pub struct PasswordAttempt<'a> {
    throttle: &'a PasswordThrottle,
    key: (Uuid, Factor),
    ended: bool,
}

impl PasswordAttempt<'_> {
    /// A wrong password or code: counted against the user's limit for that
    /// factor.
    pub fn failed(self) {
        self.failed_at(Instant::now());
    }

    fn failed_at(mut self, now: Instant) {
        self.ended = true;
        self.throttle.end(self.key, Outcome::Wrong, now);
    }

    /// The right password or code: clears the user's failures at that factor
    /// only.
    pub fn succeeded(mut self) {
        self.ended = true;
        self.throttle.end(self.key, Outcome::Right, Instant::now());
    }
}

impl Drop for PasswordAttempt<'_> {
    fn drop(&mut self) {
        if !self.ended {
            self.throttle
                .end(self.key, Outcome::Unknown, Instant::now());
        }
    }
}

/// Counts failed sign-ins per client address, and refuses further attempts
/// from that address for a while once there are too many.
///
/// Failures count the same whether the username exists or not, so the limit
/// reveals nothing about accounts. They are kept per username so that a
/// successful sign-in clears only that username's failures: signing in to
/// one's own account does not buy more guesses on another one. There is no
/// per-account limit, which would let anyone lock a real user out.
///
/// A password being checked counts against the limit until its outcome is
/// known (see [`SignInThrottle::begin`]), so attempts sent all at once cannot
/// get past it.
#[derive(Default)]
pub struct SignInThrottle {
    clients: Mutex<HashMap<IpAddr, SignInFailures>>,
}

struct SignInFailures {
    since: Instant,
    by_username: HashMap<String, u32>,
    /// Passwords from this address being checked right now.
    pending: u32,
}

impl SignInFailures {
    fn failures(&self) -> u32 {
        self.by_username.values().sum()
    }

    fn is_empty(&self) -> bool {
        self.by_username.is_empty() && self.pending == 0
    }
}

type Clients = HashMap<IpAddr, SignInFailures>;

impl SignInThrottle {
    fn lock(&self) -> MutexGuard<'_, Clients> {
        self.clients.lock().expect("throttle lock poisoned")
    }

    /// 429 while the address has used up its attempts.
    pub fn check(&self, client: IpAddr) -> Result<(), ApiError> {
        self.check_at(client, Instant::now())
    }

    fn check_at(&self, client: IpAddr, now: Instant) -> Result<(), ApiError> {
        let mut clients = self.lock();
        Self::refusal(&mut clients, client, now)
    }

    /// Starts a password check from `client`: 429 while the address has used
    /// up its attempts, those still being checked included. The attempt
    /// counts against the limit until it ends, and no longer counts if it is
    /// dropped without an outcome.
    pub fn begin(&self, client: IpAddr) -> Result<SignInAttempt<'_>, ApiError> {
        self.begin_at(client, Instant::now())
    }

    fn begin_at(&self, client: IpAddr, now: Instant) -> Result<SignInAttempt<'_>, ApiError> {
        let mut clients = self.lock();
        Self::refusal(&mut clients, client, now)?;
        Self::entry(&mut clients, client, now).pending += 1;
        Ok(SignInAttempt {
            throttle: self,
            client,
            ended: false,
        })
    }

    fn refusal(clients: &mut Clients, client: IpAddr, now: Instant) -> Result<(), ApiError> {
        let Some(f) = clients.get_mut(&client) else {
            return Ok(());
        };
        if now.duration_since(f.since) >= SIGN_IN_FAILURE_WINDOW {
            f.by_username.clear();
            f.since = now;
            if f.is_empty() {
                clients.remove(&client);
            }
            return Ok(());
        }
        if f.failures() + f.pending >= MAX_SIGN_IN_FAILURES {
            tracing::warn!(%client, "sign-in refused: too many failures");
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed sign-ins, try again later",
            ));
        }
        Ok(())
    }

    fn entry(clients: &mut Clients, client: IpAddr, now: Instant) -> &mut SignInFailures {
        if clients.len() >= MAX_TRACKED_CLIENTS {
            clients.retain(|_, f| {
                f.pending > 0 || now.duration_since(f.since) < SIGN_IN_FAILURE_WINDOW
            });
        }
        clients.entry(client).or_insert_with(|| SignInFailures {
            since: now,
            by_username: HashMap::new(),
            pending: 0,
        })
    }

    /// Counts a failure; `true` when it is the one that gets the address refused.
    pub fn failed(&self, client: IpAddr, username: &str) -> bool {
        self.failed_at(client, username, Instant::now())
    }

    fn failed_at(&self, client: IpAddr, username: &str, now: Instant) -> bool {
        let mut clients = self.lock();
        Self::add_failure(&mut clients, client, username, now)
    }

    fn add_failure(clients: &mut Clients, client: IpAddr, username: &str, now: Instant) -> bool {
        let failures = Self::entry(clients, client, now);
        if failures.by_username.is_empty() {
            // The window starts at the first failure.
            failures.since = now;
        }
        // Bounded: an address stops being counted once it is refused.
        let username: String = username.chars().take(MAX_FIELD_LEN).collect();
        *failures.by_username.entry(username).or_default() += 1;
        failures.failures() == MAX_SIGN_IN_FAILURES
    }

    /// Ends a password check started by [`SignInThrottle::begin`].
    fn end(clients: &mut Clients, client: IpAddr) {
        if let Some(f) = clients.get_mut(&client) {
            f.pending = f.pending.saturating_sub(1);
            if f.is_empty() {
                clients.remove(&client);
            }
        }
    }

    /// The addresses refused right now, for the security page.
    pub fn refused(&self) -> Vec<ThrottledClient> {
        self.refused_at(Instant::now())
    }

    fn refused_at(&self, now: Instant) -> Vec<ThrottledClient> {
        let clients = self.lock();
        let mut refused: Vec<_> = clients
            .iter()
            .filter_map(|(client, f)| {
                let elapsed = now.duration_since(f.since);
                let failures = f.failures();
                (elapsed < SIGN_IN_FAILURE_WINDOW && failures >= MAX_SIGN_IN_FAILURES).then(|| {
                    ThrottledClient {
                        client: client.to_string(),
                        failures,
                        retry_after_secs: u32::try_from(
                            (SIGN_IN_FAILURE_WINDOW - elapsed).as_secs(),
                        )
                        .unwrap_or(u32::MAX),
                    }
                })
            })
            .collect();
        refused.sort_by_key(|c| std::cmp::Reverse(c.retry_after_secs));
        refused
    }

    pub fn succeeded(&self, client: IpAddr, username: &str) {
        let mut clients = self.lock();
        Self::clear(&mut clients, client, username);
    }

    fn clear(clients: &mut Clients, client: IpAddr, username: &str) {
        if let Some(failures) = clients.get_mut(&client) {
            failures.by_username.remove(username);
            if failures.is_empty() {
                clients.remove(&client);
            }
        }
    }
}

/// A password check from one address, counted by its [`SignInThrottle`]
/// until it ends.
pub struct SignInAttempt<'a> {
    throttle: &'a SignInThrottle,
    client: IpAddr,
    ended: bool,
}

impl SignInAttempt<'_> {
    /// A wrong password; `true` when it is the failure that gets the address
    /// refused (see [`SignInThrottle::failed`]).
    pub fn failed(self, username: &str) -> bool {
        self.failed_at(username, Instant::now())
    }

    fn failed_at(mut self, username: &str, now: Instant) -> bool {
        let mut clients = self.throttle.lock();
        SignInThrottle::end(&mut clients, self.client);
        self.ended = true;
        SignInThrottle::add_failure(&mut clients, self.client, username, now)
    }

    /// The right password: clears the failures of `username` (see
    /// [`SignInThrottle::succeeded`]).
    pub fn succeeded(mut self, username: &str) {
        let mut clients = self.throttle.lock();
        SignInThrottle::end(&mut clients, self.client);
        self.ended = true;
        SignInThrottle::clear(&mut clients, self.client, username);
    }
}

impl Drop for SignInAttempt<'_> {
    fn drop(&mut self) {
        if !self.ended {
            let mut clients = self.throttle.lock();
            SignInThrottle::end(&mut clients, self.client);
        }
    }
}

/// The TCP peer of a connection, set on each request by [`crate::http::serve`].
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub SocketAddr);

/// The address a request comes from: the TCP peer or, behind a trusted
/// reverse proxy (`HINOKO_TRUST_PROXY`), the last `X-Forwarded-For` entry,
/// the one the proxy appended itself. IPv6 addresses are grouped by /64, the
/// block a single host usually gets (see [`grouped`]).
pub fn client_address(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> IpAddr {
    client_ip(trust_proxy, headers, peer).map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), grouped)
}

/// The address a request comes from, as [`client_address`] reads it but not
/// grouped; an IPv4 address mapped in IPv6 is the IPv4 one. None when
/// neither the peer nor a trusted proxy tells it.
pub fn client_ip(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let forwarded = trust_proxy
        .then(|| {
            headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .next_back()
        })
        .flatten()
        .and_then(|v| v.trim().parse::<IpAddr>().ok());
    forwarded.or(peer).map(|ip| ip.to_canonical())
}

/// An address as the throttles and the sign-in journal count it: an IPv6
/// one as its /64, the block a single host usually gets.
pub fn grouped(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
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

// --------------------------------------------------------------- middleware

/// Rejects requests without a valid session cookie with 401.
pub async fn require_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = token_from_headers(req.headers(), state.secure_cookie) else {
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

/// Refuses, with `403` (`admin_required`), a request of a member: behind
/// [`require_session`], on every route but the user's own account. Default
/// deny: a route a member may use is left out of this layer on purpose.
pub async fn require_admin(req: Request, next: Next) -> Response {
    match req.extensions().get::<CurrentUser>() {
        Some(user) if user.role == AccountRole::Admin => next.run(req).await,
        Some(_) => ApiError::code(StatusCode::FORBIDDEN, "admin_required").into_response(),
        None => ApiError::unauthorized().into_response(),
    }
}

/// The host (and port) a request was sent to: as the reverse proxy received
/// it (`X-Forwarded-Host`, with `HINOKO_TRUST_PROXY`), else its `Host`.
pub fn request_host(headers: &HeaderMap, trust_proxy: bool) -> Option<&str> {
    let value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    trust_proxy
        .then(|| value(header::HeaderName::from_static("x-forwarded-host")))
        .flatten()
        // The first host when proxies added theirs.
        .map(|h| h.split(',').next().unwrap_or_default())
        .or_else(|| value(header::HOST))
}

/// Whether a WebSocket upgrade comes from a page of this hub: the `Origin` a
/// browser sends must name the host the request was sent to (see
/// [`request_host`]).
pub fn same_origin(headers: &HeaderMap, trust_proxy: bool) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|origin| names_request_host(origin, headers, trust_proxy))
}

/// Whether `origin` (`scheme://host[:port]`) names the host the request was
/// sent to (see [`request_host`]).
fn names_request_host(origin: &str, headers: &HeaderMap, trust_proxy: bool) -> bool {
    let Some((scheme, origin)) = origin.split_once("://") else {
        return false;
    };
    let Some(host) = request_host(headers, trust_proxy) else {
        return false;
    };
    let normalize = |authority: &str| {
        let authority = authority.trim().to_ascii_lowercase();
        let default_port = match scheme.to_ascii_lowercase().as_str() {
            "https" => ":443",
            _ => ":80",
        };
        authority
            .strip_suffix(default_port)
            .map(str::to_owned)
            .unwrap_or(authority)
    };
    !origin.is_empty() && normalize(origin) == normalize(host)
}

/// Refuses, with a bare `403`, a browser WebSocket upgrade that does not come
/// from a page of this hub (see [`same_origin`]). The session cookie is
/// `SameSite=Strict`, but a sibling host of the same site would still send it.
pub async fn require_same_origin(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if !same_origin(req.headers(), state.trust_proxy) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

/// Whether a request that may change something comes from a page of another
/// origin: a sibling subdomain (same site, so `SameSite=Strict` lets the
/// session cookie through) or any other site.
///
/// Browsers send `Origin` with every request but `GET` and `HEAD`; it must be
/// the hub's, the host the request was sent to (see [`same_origin`]) or the
/// public URL's origin. Without it, `Sec-Fetch-Site` must be `same-origin`,
/// else the `Referer` must be a page of the hub. A request with none of them
/// comes from no web page (`curl`, a script) and is let through.
pub fn cross_origin_write(
    method: &Method,
    headers: &HeaderMap,
    trust_proxy: bool,
    public_url: Option<&url::Url>,
) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let is_hub = |origin: &str| {
        names_request_host(origin, headers, trust_proxy)
            || public_url
                .is_some_and(|url| origin.eq_ignore_ascii_case(&url.origin().ascii_serialization()))
    };
    let text = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or_default());
    if let Some(origin) = text(header::ORIGIN.as_str()) {
        return !is_hub(origin.trim());
    }
    if let Some(site) = text("sec-fetch-site") {
        return !site.trim().eq_ignore_ascii_case("same-origin");
    }
    if let Some(referer) = text(header::REFERER.as_str()) {
        let origin = url::Url::parse(referer.trim())
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default();
        return !is_hub(&origin);
    }
    false
}

/// Refuses, with a bare `403`, a request of the API that may change something
/// and comes from a page of another origin (see [`cross_origin_write`]).
pub async fn refuse_cross_origin_writes(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if cross_origin_write(
        req.method(),
        req.headers(),
        state.trust_proxy,
        state.public_url.as_ref(),
    ) {
        tracing::debug!(method = %req.method(), path = req.uri().path(), "cross-origin request refused");
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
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
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn origin_headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn email_is_lowercased_and_free_of_control_characters() {
        assert_eq!(
            validate_email(" Bob@Example.COM ").unwrap(),
            "bob@example.com"
        );
        for bad in [
            "a\u{7}b@c.d",
            "a\u{0}b@c.d",
            "a b@c.d",
            "a@@c.d",
            "@c.d",
            "a@",
        ] {
            assert!(validate_email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn accepts_only_pages_of_the_hub() {
        let same = |pairs: &[(&'static str, &str)]| same_origin(&origin_headers(pairs), false);
        assert!(same(&[
            ("origin", "http://localhost:5173"),
            ("host", "localhost:5173")
        ]));
        assert!(same(&[
            ("origin", "https://Hinoko.example.com"),
            ("host", "hinoko.example.com:443")
        ]));
        assert!(same(&[
            ("origin", "http://10.73.0.1:8080"),
            ("host", "10.73.0.1:8080")
        ]));
        assert!(!same(&[
            ("origin", "https://evil.example"),
            ("host", "hinoko.example.com")
        ]));
        assert!(!same(&[
            ("origin", "https://hinoko.example.com.evil"),
            ("host", "hinoko.example.com")
        ]));
        assert!(!same(&[
            ("origin", "http://localhost:5174"),
            ("host", "localhost:5173")
        ]));
        assert!(!same(&[("origin", "null"), ("host", "localhost")]));
        assert!(!same(&[("host", "localhost")]), "no origin");
        assert!(!same(&[("origin", "http://localhost")]), "no host");
    }

    #[test]
    fn reads_the_proxy_s_host_only_when_trusted() {
        let pairs = [
            ("origin", "https://hinoko.example.com"),
            ("host", "127.0.0.1:8080"),
            ("x-forwarded-host", "hinoko.example.com"),
        ];
        assert!(same_origin(&origin_headers(&pairs), true));
        assert!(!same_origin(&origin_headers(&pairs), false));
        let spoofed = [
            ("origin", "https://evil.example"),
            ("host", "hinoko.example.com"),
            ("x-forwarded-host", "evil.example"),
        ];
        assert!(!same_origin(&origin_headers(&spoofed), false));
    }

    #[test]
    fn refuses_writes_from_pages_of_other_origins() {
        let public = url::Url::parse("https://hinoko.example.com").unwrap();
        let refused = |method: Method, pairs: &[(&'static str, &str)]| {
            cross_origin_write(&method, &origin_headers(pairs), false, Some(&public))
        };
        let host = ("host", "hinoko.example.com");
        // Reading is never refused: `SameSite` and CORS keep its answer away.
        assert!(!refused(
            Method::GET,
            &[("origin", "https://evil.test"), host]
        ));
        assert!(!refused(
            Method::HEAD,
            &[("origin", "https://evil.test"), host]
        ));
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(refused(
                method.clone(),
                &[("origin", "https://evil.test"), host]
            ));
            // A sibling subdomain is same-site, not same-origin.
            assert!(refused(
                method.clone(),
                &[("origin", "https://app.example.com"), host]
            ));
            assert!(refused(method.clone(), &[("origin", "null"), host]));
            assert!(!refused(
                method.clone(),
                &[("origin", "https://hinoko.example.com"), host]
            ));
        }
        // The public URL is the hub's, whatever host a proxy sent.
        assert!(!refused(
            Method::POST,
            &[
                ("origin", "https://hinoko.example.com"),
                ("host", "127.0.0.1:8080")
            ]
        ));
        assert!(refused(
            Method::POST,
            &[
                ("origin", "http://hinoko.example.com"),
                ("host", "127.0.0.1:8080")
            ]
        ));
        // Without `Origin`: `Sec-Fetch-Site`, then `Referer`.
        assert!(!refused(
            Method::POST,
            &[("sec-fetch-site", "same-origin"), host]
        ));
        assert!(refused(
            Method::POST,
            &[("sec-fetch-site", "same-site"), host]
        ));
        assert!(refused(
            Method::POST,
            &[("sec-fetch-site", "cross-site"), host]
        ));
        assert!(!refused(
            Method::POST,
            &[("referer", "https://hinoko.example.com/profile"), host]
        ));
        assert!(refused(
            Method::POST,
            &[("referer", "https://app.example.com/"), host]
        ));
        // No browser page behind it (`curl`, a script): let through.
        assert!(!refused(Method::POST, &[host]));
        assert!(!refused(Method::DELETE, &[]));
    }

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
        assert_eq!(token_from_headers(&headers, false), Some("abc"));
        headers.insert(header::COOKIE, "other=1".parse().unwrap());
        assert_eq!(token_from_headers(&headers, false), None);
    }

    #[test]
    fn a_secure_hub_reads_only_its_host_only_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "hinoko_session=planted; __Host-hinoko_session=abc"
                .parse()
                .unwrap(),
        );
        assert_eq!(token_from_headers(&headers, true), Some("abc"));
        assert_eq!(token_from_headers(&headers, false), Some("planted"));
        // A cookie set by a sibling host, or before the rename: signed out.
        headers.insert(header::COOKIE, "hinoko_session=abc".parse().unwrap());
        assert_eq!(token_from_headers(&headers, true), None);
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
    fn reports_the_failure_that_gets_an_address_refused_once() {
        let throttle = SignInThrottle::default();
        let client = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
        let now = Instant::now();
        let results: Vec<bool> = (0..MAX_SIGN_IN_FAILURES + 2)
            .map(|_| throttle.failed_at(client, "alice", now))
            .collect();
        assert_eq!(results.iter().filter(|r| **r).count(), 1);
        assert!(results[MAX_SIGN_IN_FAILURES as usize - 1]);
    }

    #[test]
    fn lists_only_the_refused_addresses() {
        let throttle = SignInThrottle::default();
        let (blocked, fine) = (
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
        );
        let start = Instant::now();
        for _ in 0..MAX_SIGN_IN_FAILURES {
            throttle.failed_at(blocked, "alice", start);
        }
        throttle.failed_at(fine, "alice", start);
        let later = start + Duration::from_secs(60);
        let refused = throttle.refused_at(later);
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].client, "203.0.113.1");
        assert_eq!(refused[0].failures, MAX_SIGN_IN_FAILURES);
        assert_eq!(refused[0].retry_after_secs, 15 * 60 - 60);
        assert!(
            throttle
                .refused_at(start + SIGN_IN_FAILURE_WINDOW)
                .is_empty()
        );
    }

    #[test]
    fn throttles_wrong_passwords_per_user() {
        let throttle = PasswordThrottle::default();
        let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
        let start = Instant::now();
        for _ in 0..MAX_PASSWORD_FAILURES {
            throttle
                .begin_at(alice, Factor::Password, start)
                .unwrap()
                .failed_at(start);
        }
        assert_eq!(
            throttle
                .begin_at(alice, Factor::Password, start)
                .err()
                .unwrap()
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(throttle.begin_at(bob, Factor::Password, start).is_ok());
        // The window ends, and so does the block.
        assert!(
            throttle
                .begin_at(alice, Factor::Password, start + PASSWORD_FAILURE_WINDOW)
                .is_ok()
        );
        // A right password clears the count.
        throttle
            .begin_at(bob, Factor::Password, start)
            .unwrap()
            .failed_at(start);
        throttle
            .begin_at(bob, Factor::Password, start)
            .unwrap()
            .succeeded();
        assert!(
            throttle
                .users
                .lock()
                .unwrap()
                .get(&(bob, Factor::Password))
                .is_none()
        );
    }

    #[test]
    fn counts_the_passwords_of_a_user_being_checked() {
        let throttle = PasswordThrottle::default();
        let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
        let now = Instant::now();
        let counted = |throttle: &PasswordThrottle| {
            throttle
                .users
                .lock()
                .unwrap()
                .get(&(alice, Factor::Password))
                .map(|f| (f.failures, f.pending))
        };

        // Sent all at once: the attempts beyond the limit are refused before
        // any outcome is known.
        let attempts: Vec<_> = (0..MAX_PASSWORD_FAILURES)
            .map(|_| throttle.begin_at(alice, Factor::Password, now).unwrap())
            .collect();
        assert!(throttle.begin_at(alice, Factor::Password, now).is_err());
        assert!(throttle.begin_at(bob, Factor::Password, now).is_ok());
        // Dropped without an outcome, as when the hub is busy: no longer counted.
        drop(attempts);
        assert_eq!(counted(&throttle), None);

        // A wrong password counts as a failure while the others still count
        // as pending; a right one clears the failures.
        let (a, b, c) = (
            throttle.begin_at(alice, Factor::Password, now).unwrap(),
            throttle.begin_at(alice, Factor::Password, now).unwrap(),
            throttle.begin_at(alice, Factor::Password, now).unwrap(),
        );
        assert_eq!(counted(&throttle), Some((0, 3)));
        a.failed_at(now);
        assert_eq!(counted(&throttle), Some((1, 2)));
        b.succeeded();
        assert_eq!(counted(&throttle), Some((0, 1)));
        c.failed_at(now);
        assert_eq!(counted(&throttle), Some((1, 0)));
    }

    #[test]
    fn a_right_password_leaves_wrong_codes_counted() {
        let throttle = PasswordThrottle::default();
        let alice = Uuid::new_v4();
        let now = Instant::now();
        // The right password before each wrong code, as on turning two-factor
        // authentication off.
        for _ in 0..MAX_PASSWORD_FAILURES {
            throttle
                .begin_at(alice, Factor::Password, now)
                .unwrap()
                .succeeded();
            throttle
                .begin_at(alice, Factor::Code, now)
                .unwrap()
                .failed_at(now);
        }
        assert_eq!(
            throttle
                .begin_at(alice, Factor::Code, now)
                .err()
                .unwrap()
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        // Passwords are still checked, and a right one clears only them.
        throttle
            .begin_at(alice, Factor::Password, now)
            .unwrap()
            .succeeded();
        assert!(throttle.begin_at(alice, Factor::Code, now).is_err());
        // Wrong passwords don't use up the codes' attempts either.
        let bob = Uuid::new_v4();
        for _ in 0..MAX_PASSWORD_FAILURES {
            throttle
                .begin_at(bob, Factor::Password, now)
                .unwrap()
                .failed_at(now);
        }
        assert!(throttle.begin_at(bob, Factor::Password, now).is_err());
        assert!(throttle.begin_at(bob, Factor::Code, now).is_ok());
    }

    #[test]
    fn throttles_failed_sign_ins_per_address() {
        let throttle = SignInThrottle::default();
        let (attacker, other): (IpAddr, IpAddr) = (
            "203.0.113.7".parse().unwrap(),
            "198.51.100.2".parse().unwrap(),
        );
        let start = Instant::now();
        // Known and unknown usernames count the same.
        for i in 0..MAX_SIGN_IN_FAILURES {
            assert!(throttle.check_at(attacker, start).is_ok());
            let username = if i % 2 == 0 { "admin" } else { "nobody" };
            throttle.failed_at(attacker, username, start);
        }
        assert_eq!(
            throttle
                .check_at(attacker, start)
                .unwrap_err()
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        // Other addresses, the real user's included, are not affected.
        assert!(throttle.check_at(other, start).is_ok());
        // The window ends, and so does the block.
        assert!(
            throttle
                .check_at(attacker, start + SIGN_IN_FAILURE_WINDOW)
                .is_ok()
        );
    }

    #[test]
    fn a_sign_in_clears_only_its_own_username() {
        let throttle = SignInThrottle::default();
        let client: IpAddr = "203.0.113.7".parse().unwrap();
        let start = Instant::now();
        throttle.failed_at(client, "alice", start);
        throttle.failed_at(client, "alice", start);
        throttle.failed_at(client, "bob", start);
        throttle.succeeded(client, "alice");
        let total: u32 = throttle.clients.lock().unwrap()[&client]
            .by_username
            .values()
            .sum();
        assert_eq!(total, 1);
        throttle.succeeded(client, "bob");
        assert!(throttle.clients.lock().unwrap().is_empty());
    }

    #[test]
    fn counts_the_passwords_being_checked() {
        let throttle = SignInThrottle::default();
        let (client, other): (IpAddr, IpAddr) = (
            "203.0.113.7".parse().unwrap(),
            "198.51.100.2".parse().unwrap(),
        );
        let now = Instant::now();
        let pending = |throttle: &SignInThrottle| {
            throttle
                .clients
                .lock()
                .unwrap()
                .get(&client)
                .map(|f| (f.failures(), f.pending))
        };

        // Sent all at once: the attempts beyond the limit are refused before
        // any outcome is known.
        let attempts: Vec<_> = (0..MAX_SIGN_IN_FAILURES)
            .map(|_| throttle.begin_at(client, now).unwrap())
            .collect();
        assert!(throttle.begin_at(client, now).is_err());
        assert!(throttle.check_at(client, now).is_err());
        assert!(throttle.begin_at(other, now).is_ok());
        // Dropped without an outcome, as when the hub is busy: no longer counted.
        drop(attempts);
        assert_eq!(pending(&throttle), None);

        // A wrong password counts as a failure, a right one clears its username.
        let (a, b) = (
            throttle.begin_at(client, now).unwrap(),
            throttle.begin_at(client, now).unwrap(),
        );
        assert_eq!(pending(&throttle), Some((0, 2)));
        assert!(!a.failed_at("alice", now));
        b.succeeded("bob");
        assert_eq!(pending(&throttle), Some((1, 0)));

        // The failure that gets the address refused is reported once.
        let attempts: Vec<_> = (1..MAX_SIGN_IN_FAILURES)
            .map(|_| throttle.begin_at(client, now).unwrap())
            .collect();
        let refused: Vec<bool> = attempts
            .into_iter()
            .map(|a| a.failed_at("alice", now))
            .collect();
        assert_eq!(refused.iter().filter(|r| **r).count(), 1);
        assert_eq!(refused.last(), Some(&true));
        assert!(throttle.begin_at(client, now).is_err());
        // The window ends, and so does the block.
        assert!(
            throttle
                .begin_at(client, now + SIGN_IN_FAILURE_WINDOW)
                .is_ok()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn caps_the_argon2_computations_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hashing = Arc::new(PasswordHashing::new(3, Duration::from_secs(60)));
        let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let tasks: Vec<_> = (0..12)
            .map(|_| {
                let (hashing, running, peak) = (
                    Arc::clone(&hashing),
                    Arc::clone(&running),
                    Arc::clone(&peak),
                );
                tokio::spawn(async move {
                    hashing
                        .run(move || {
                            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(now, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(50));
                            running.fetch_sub(1, Ordering::SeqCst);
                        })
                        .await
                })
            })
            .collect();
        for task in tasks {
            assert!(task.await.unwrap().is_ok());
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!((2..=3).contains(&peak), "{peak} at once");
    }

    #[tokio::test]
    async fn refuses_a_password_when_no_slot_frees_in_time() {
        let hashing = Arc::new(PasswordHashing::new(1, Duration::from_millis(50)));
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let first = tokio::spawn({
            let hashing = Arc::clone(&hashing);
            async move {
                hashing
                    .run(move || {
                        started_tx.send(()).unwrap();
                        released.recv().unwrap();
                    })
                    .await
            }
        });
        started.await.unwrap();
        // The request goes away, but its Argon2 still runs and holds the slot.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let refused = hashing.run(|| ()).await.unwrap_err().into_response();
        assert_eq!(
            answer(refused).await,
            (StatusCode::TOO_MANY_REQUESTS, "busy".to_owned())
        );
        // Once it is done, the slot is free again.
        release.send(()).unwrap();
        let hashing = PasswordHashing {
            wait: Duration::from_secs(60),
            slots: Arc::clone(&hashing.slots),
        };
        assert!(hashing.run(|| ()).await.is_ok());
    }

    /// The status of an answer and its error code or message.
    async fn answer(res: Response) -> (StatusCode, String) {
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let error = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .unwrap_or_default();
        (status, error)
    }

    /// `POST /api/auth/login` from `client`: its status and error.
    async fn sign_in(
        hub: &Router,
        client: &str,
        username: &str,
        password: &str,
    ) -> (StatusCode, String) {
        use tower::ServiceExt;
        let body = serde_json::json!({ "username": username, "password": password });
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let addr = SocketAddr::new(client.parse().unwrap(), 50_000);
        req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
        answer(hub.clone().oneshot(req).await.unwrap()).await
    }

    /// `POST /api/auth/login` from `client`.
    async fn login_from(hub: &Router, client: &str, username: &str, password: &str) -> StatusCode {
        sign_in(hub, client, username, password).await.0
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn failed_sign_ins_are_throttled(pool: PgPool) {
        let state = AppState::new(pool.clone(), false);
        let hub: Router = Router::new()
            .nest("/api", crate::api::router(state.clone()))
            .with_state(state.clone());
        let (attacker, user) = ("203.0.113.7", "198.51.100.2");
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', $2, 'admin')")
            .bind(Uuid::new_v4())
            .bind(hash_password("correct horse").unwrap())
            .execute(&pool)
            .await
            .unwrap();

        // A successful sign-in starts the count over: twice just under the
        // limit, with a sign-in in between, is never refused.
        for _ in 0..2 {
            for _ in 0..MAX_SIGN_IN_FAILURES - 1 {
                let status = login_from(&hub, user, "alice", "typo").await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
            }
            let status = login_from(&hub, user, "alice", "correct horse").await;
            assert_eq!(status, StatusCode::OK);
        }

        // Unknown and known usernames are counted alike.
        for i in 0..MAX_SIGN_IN_FAILURES {
            let username = if i % 2 == 0 { "alice" } else { "nobody" };
            let status = login_from(&hub, attacker, username, "guess").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        for username in ["alice", "nobody"] {
            let status = login_from(&hub, attacker, username, "guess").await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        }
        // Even the right password is refused from that address, so guessing
        // cannot go on; the real user, from elsewhere, still signs in.
        let status = login_from(&hub, attacker, "alice", "correct horse").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let status = login_from(&hub, user, "alice", "correct horse").await;
        assert_eq!(status, StatusCode::OK);

        // Each failure is an attack on the hub; the attempts refused unchecked are not.
        let attacks = state.attacks.take();
        let from = |address: &str| -> u32 {
            attacks
                .iter()
                .filter(|e| {
                    e.address == address && e.kind == hinoko_protocol::AttackKind::HubSignIn
                })
                .map(|e| e.count)
                .sum()
        };
        assert_eq!(from(attacker), MAX_SIGN_IN_FAILURES);
        assert_eq!(from(user), 2 * (MAX_SIGN_IN_FAILURES - 1));
        assert!(
            attacks
                .iter()
                .any(|e| e.username.as_deref() == Some("nobody"))
        );
    }

    /// A hub whose Argon2 computations are capped at `slots`, with `alice`.
    async fn hub_with_slots(pool: &PgPool, slots: usize, wait: Duration) -> (Router, AppState) {
        let mut state = AppState::new(pool.clone(), false);
        state.password_hashing = Arc::new(PasswordHashing::new(slots, wait));
        let hub: Router = Router::new()
            .nest("/api", crate::api::router(state.clone()))
            .with_state(state.clone());
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', $2, 'admin')")
            .bind(Uuid::new_v4())
            .bind(hash_password("correct horse").unwrap())
            .execute(pool)
            .await
            .unwrap();
        (hub, state)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn concurrent_sign_ins_are_capped(pool: PgPool) {
        let (hub, state) = hub_with_slots(&pool, 2, Duration::from_secs(60)).await;
        let attacker = "203.0.113.7";
        let client: IpAddr = attacker.parse().unwrap();
        let pending = || {
            state
                .sign_in_throttle
                .clients
                .lock()
                .unwrap()
                .get(&client)
                .map_or((0, 0), |f| (f.failures(), f.pending))
        };

        // Every slot taken: the sign-ins sent at once wait for one.
        let slots = Arc::clone(&state.password_hashing.slots)
            .acquire_many_owned(2)
            .await
            .unwrap();
        let extra = 5;
        let tries: Vec<_> = (0..MAX_SIGN_IN_FAILURES + extra)
            .map(|_| {
                let hub = hub.clone();
                tokio::spawn(async move { sign_in(&hub, attacker, "alice", "guess").await })
            })
            .collect();
        tokio::time::timeout(Duration::from_secs(30), async {
            while pending() != (0, MAX_SIGN_IN_FAILURES)
                || tries.iter().filter(|t| t.is_finished()).count() < extra as usize
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the sign-ins beyond the limit are refused at once");

        // The ones beyond the address's limit were refused before Argon2;
        // the others ran none yet.
        let journaled: i64 = sqlx::query_scalar("SELECT count(*) FROM sign_in_attempts")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(journaled, 0);
        drop(slots);
        let mut answers = Vec::new();
        for task in tries {
            answers.push(task.await.unwrap().0);
        }
        let count = |status| answers.iter().filter(|s| **s == status).count() as u32;
        assert_eq!(count(StatusCode::UNAUTHORIZED), MAX_SIGN_IN_FAILURES);
        assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), extra);
        assert_eq!(pending(), (MAX_SIGN_IN_FAILURES, 0));
        // The slots are all free again.
        assert_eq!(state.password_hashing.slots.available_permits(), 2);
        let status = login_from(&hub, attacker, "alice", "correct horse").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn concurrent_password_confirmations_are_capped(pool: PgPool) {
        let (_, state) = hub_with_slots(&pool, 2, Duration::from_secs(60)).await;
        let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let user = CurrentUser {
            id,
            username: "alice".to_owned(),
            role: AccountRole::Admin,
            preferences: Preferences::default(),
            session_id: Uuid::new_v4(),
        };
        let confirm = |password: String| {
            let (state, user) = (state.clone(), user.clone());
            tokio::spawn(async move {
                match confirm_password(&state, &user, password).await {
                    Ok(()) => StatusCode::OK,
                    Err(e) => e.into_response().status(),
                }
            })
        };
        let counted = || {
            state
                .password_throttle
                .users
                .lock()
                .unwrap()
                .get(&(id, Factor::Password))
                .map_or((0, 0), |f| (f.failures, f.pending))
        };

        // Every slot taken: the confirmations sent at once wait for one.
        let slots = Arc::clone(&state.password_hashing.slots)
            .acquire_many_owned(2)
            .await
            .unwrap();
        let extra = 5;
        let tries: Vec<_> = (0..MAX_PASSWORD_FAILURES + extra)
            .map(|i| confirm(format!("guess {i}")))
            .collect();
        tokio::time::timeout(Duration::from_secs(30), async {
            while counted() != (0, MAX_PASSWORD_FAILURES)
                || tries.iter().filter(|t| t.is_finished()).count() < extra as usize
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the confirmations beyond the limit are refused at once");

        // The ones beyond the user's limit were refused before Argon2; the
        // others are counted once checked.
        drop(slots);
        let mut answers = Vec::new();
        for task in tries {
            answers.push(task.await.unwrap());
        }
        let count = |status| answers.iter().filter(|s| **s == status).count() as u32;
        assert_eq!(count(StatusCode::FORBIDDEN), MAX_PASSWORD_FAILURES);
        assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), extra);
        assert_eq!(counted(), (MAX_PASSWORD_FAILURES, 0));
        assert_eq!(state.password_hashing.slots.available_permits(), 2);
        // Even the right password is refused now.
        let status = confirm("correct horse".to_owned()).await.unwrap();
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_busy_hub_refuses_sign_ins_without_counting_them(pool: PgPool) {
        let (hub, state) = hub_with_slots(&pool, 1, Duration::from_millis(100)).await;
        let user = "198.51.100.2";
        let slot = Arc::clone(&state.password_hashing.slots)
            .acquire_owned()
            .await
            .unwrap();
        for _ in 0..MAX_SIGN_IN_FAILURES + 1 {
            let refused = sign_in(&hub, user, "alice", "correct horse").await;
            assert_eq!(refused, (StatusCode::TOO_MANY_REQUESTS, "busy".to_owned()));
        }
        assert!(state.sign_in_throttle.clients.lock().unwrap().is_empty());
        // Once a slot is free, the same address signs in.
        drop(slot);
        let status = login_from(&hub, user, "alice", "correct horse").await;
        assert_eq!(status, StatusCode::OK);
    }

    /// `POST /api/auth/setup` with `body`: its status and error code.
    async fn setup_with(hub: &Router, body: serde_json::Value) -> (StatusCode, String) {
        use tower::ServiceExt;
        let req = Request::builder()
            .method("POST")
            .uri("/api/auth/setup")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        answer(hub.clone().oneshot(req).await.unwrap()).await
    }

    #[test]
    fn checks_the_setup_token() {
        let setup = SetupToken::default();
        // None issued: nothing matches, the empty string included.
        assert!(!setup.matches(""));
        let token = setup.issue();
        assert_eq!(token.len(), 32);
        assert!(setup.matches(&token));
        // Pasted with the line break of the log.
        assert!(setup.matches(&format!(" {token}\n")));
        assert!(!setup.matches(&token[..31]));
        assert!(!setup.matches(&token.to_uppercase()));
        assert!(!setup.matches(""));
        // A new token replaces the previous one.
        let new = setup.issue();
        assert!(!setup.matches(&token) && setup.matches(&new));
        setup.spend();
        assert!(!setup.matches(&new));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn setup_needs_the_token_once(pool: PgPool) {
        let state = AppState::new(pool.clone(), false);
        let token = state.setup_token.issue();
        let hub: Router = Router::new()
            .nest("/api", crate::api::router(state.clone()))
            .with_state(state);
        let admin = |token: Option<&str>| {
            let mut body = serde_json::json!({ "username": "admin", "password": "correct horse" });
            if let Some(token) = token {
                body["token"] = token.into();
            }
            body
        };
        let refused = (StatusCode::FORBIDDEN, "invalid_setup_token".to_owned());

        // Without the token, with an empty or a wrong one: refused.
        assert_eq!(setup_with(&hub, admin(None)).await, refused);
        assert_eq!(setup_with(&hub, admin(Some(""))).await, refused);
        let wrong = "0".repeat(token.len());
        assert_eq!(setup_with(&hub, admin(Some(&wrong))).await, refused);
        assert_eq!(user_count(&pool).await.unwrap(), 0);

        // The right token is checked before the fields, and kept when they
        // are wrong.
        let short = serde_json::json!({ "username": "admin", "password": "short", "token": token });
        assert_eq!(setup_with(&hub, short).await.0, StatusCode::BAD_REQUEST);
        let (status, _) = setup_with(&hub, admin(Some(&token))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(user_count(&pool).await.unwrap(), 1);

        // Once used, it is spent.
        let again =
            serde_json::json!({ "username": "other", "password": "correct horse", "token": token });
        assert_eq!(setup_with(&hub, again).await, refused);
        assert_eq!(user_count(&pool).await.unwrap(), 1);
    }

    #[test]
    fn reads_the_client_address() {
        let peer: IpAddr = "172.18.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "10.0.0.9, 203.0.113.7".parse().unwrap());
        headers.append("x-forwarded-for", "198.51.100.2".parse().unwrap());
        // Without a trusted proxy the header is ignored: anyone can send it.
        assert_eq!(client_address(false, &headers, Some(peer)), peer);
        // Behind one, the last entry is the address the proxy saw.
        assert_eq!(
            client_address(true, &headers, Some(peer)),
            "198.51.100.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_address(true, &HeaderMap::new(), Some(peer)), peer);
        // IPv6 hosts are grouped by /64; IPv4-mapped addresses are IPv4.
        let v6 = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        assert_eq!(
            client_address(false, &HeaderMap::new(), Some(v6)),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
        let mapped = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(
            client_address(false, &HeaderMap::new(), Some(mapped)),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn cookie_flags() {
        let c = session_cookie("t", false, 10);
        assert!(c.starts_with("hinoko_session=t;"), "{c}");
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && !c.contains("Secure"));
        // `__Host-`: Secure, Path=/ and no Domain, or browsers drop it.
        let c = session_cookie("t", true, 10);
        assert!(c.starts_with("__Host-hinoko_session=t;"), "{c}");
        assert!(c.contains("; Path=/;") && c.ends_with("; Secure") && !c.contains("Domain"));
    }
}
