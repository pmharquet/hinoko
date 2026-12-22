//! Two-factor authentication with time-based one-time codes (see `totp.rs`).
//!
//! **Sign-in.** After a right password, an account with two-factor
//! authentication (or any account, once the workspace requires it) gets no
//! session but a *pending sign-in*: a random token in the short-lived
//! `hinoko_2fa` cookie, only its SHA-256 stored in `two_factor_pending`. The
//! second step (`/api/auth/2fa/*`) turns it into an ordinary session, exactly
//! like a sign-in without a second factor. Every way of signing in goes
//! through [`challenge`], called by `auth::login`.
//!
//! **Codes.** A code is accepted within one step on each side of the current
//! one and only once: the latest accepted step is stored, and a step at or
//! below it is a replay. A recovery code is single use (its row is deleted).
//!
//! **Limits.** Wrong codes count in the per-address sign-in throttle, a
//! pending sign-in is deleted after a few of them, and an account whose
//! second factor was guessed wrong too often recently is refused for a while
//! (counted from the sign-in journal, so it survives restarts). Only someone
//! with the right password can reach the second step.
//!
//! **Account actions** (`/api/me/2fa/*`) are for the signed-in account,
//! members included. Setting it up, turning it off and new recovery codes ask
//! for its password: a stolen session cannot add its own authenticator, nor
//! remove the owner's. The reset of someone else's two-factor authentication
//! is `POST /api/users/{id}/2fa/reset`, for administrators, and
//! `hinoko-hub user reset-2fa` serves when nobody can sign in. The workspace's
//! requirement applies to every account, members included.

use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hinoko_protocol::{
    ActivityKind, CodeInput, PasswordAndCode, Preferences, RecoveryCodes, SecondFactorStep,
    SignInChallenge, Timestamp, TwoFactorEnrollment, TwoFactorReset, TwoFactorSetup,
    TwoFactorStatus, UserInfo,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    accounts::{
        auth::{self, ClientAddr, CurrentUser, Factor, PreferenceRow},
        totp,
    },
    activity::{self, Entry},
    http::error::ApiError,
    secrets::{self, Column},
    state::AppState,
};

pub const PENDING_COOKIE: &str = "hinoko_2fa";
/// How long a pending sign-in waits for the second factor.
const PENDING_TTL: time::Duration = time::Duration::minutes(5);
/// Once the second factor is set up during a sign-in: time to save the
/// recovery codes before going on.
const ENROLLED_TTL: time::Duration = time::Duration::minutes(10);
/// Wrong codes after which a pending sign-in is deleted.
const MAX_PENDING_ATTEMPTS: i32 = 5;
/// Pending sign-ins kept per account: the oldest are dropped.
const MAX_PENDING_PER_USER: i64 = 5;
/// Wrong second factors allowed per account, per window.
const MAX_ACCOUNT_FAILURES: i64 = 10;
const ACCOUNT_FAILURE_WINDOW: time::Duration = time::Duration::minutes(15);
/// A secret set up but never confirmed is replaced after this long.
const UNCONFIRMED_TTL: time::Duration = time::Duration::hours(1);

/// The signed-in account's own second factor: members too.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/me/2fa", get(status))
        .route("/me/2fa/setup", post(setup))
        .route("/me/2fa/enable", post(enable))
        .route("/me/2fa/disable", post(disable))
        .route("/me/2fa/recovery-codes", post(regenerate))
}

/// Another account's second factor: administrators only.
pub fn admin_router() -> Router<AppState> {
    Router::new().route("/users/{id}/2fa/reset", post(reset_account))
}

/// The second step of a sign-in: no session yet, so outside `require_session`.
pub fn auth_router() -> Router<AppState> {
    Router::new()
        .route("/auth/2fa/verify", post(verify))
        .route("/auth/2fa/setup", post(pending_setup))
        .route("/auth/2fa/enable", post(pending_enable))
        .route("/auth/2fa/complete", post(complete))
}

// ----------------------------------------------------------------- database

pub async fn is_enabled(db: &PgPool, user: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1 AND enabled_at IS NOT NULL)",
    )
    .bind(user)
    .fetch_one(db)
    .await
}

/// Whether the workspace requires every account to have it.
pub async fn required(db: &PgPool) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT require_two_factor FROM settings")
        .fetch_one(db)
        .await
}

pub async fn prune_pending(db: &PgPool, now: Timestamp) -> sqlx::Result<u64> {
    Ok(
        sqlx::query("DELETE FROM two_factor_pending WHERE expires_at <= $1")
            .bind(now)
            .execute(db)
            .await?
            .rows_affected(),
    )
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What a code turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Checked {
    Totp,
    /// A recovery code, and how many are left.
    Recovery {
        left: i64,
    },
    /// A code of the authenticator app that was accepted before.
    Replayed,
    Wrong,
}

impl Checked {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Totp | Self::Recovery { .. })
    }
}

/// Checks `input`, a code of the authenticator app or a recovery code, and
/// uses it up when it is right.
pub async fn check_code(db: &PgPool, user: Uuid, input: &str) -> sqlx::Result<Checked> {
    check_code_at(db, user, input, unix_now()).await
}

async fn check_code_at(db: &PgPool, user: Uuid, input: &str, now: u64) -> sqlx::Result<Checked> {
    if let Some(code) = totp::totp_input(input) {
        let secret: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT secret FROM user_totp WHERE user_id = $1 AND enabled_at IS NOT NULL",
        )
        .bind(user)
        .fetch_optional(db)
        .await?;
        let secret = secret
            .map(|s| secrets::open(Column::TotpSecret, &s))
            .transpose()?;
        let Some(step) = secret.and_then(|s| totp::matching_step(&s, &code, now)) else {
            return Ok(Checked::Wrong);
        };
        // One statement: of two requests with the same code, only one updates.
        let accepted = sqlx::query(
            "UPDATE user_totp SET last_step = $2 \
             WHERE user_id = $1 AND enabled_at IS NOT NULL \
             AND (last_step IS NULL OR last_step < $2)",
        )
        .bind(user)
        .bind(step)
        .execute(db)
        .await?
        .rows_affected();
        return Ok(if accepted == 1 {
            Checked::Totp
        } else {
            Checked::Replayed
        });
    }
    // A recovery code is 16 characters: anything much longer is not one.
    if input.len() > 64 {
        return Ok(Checked::Wrong);
    }
    let used = sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1 AND code_hash = $2")
        .bind(user)
        .bind(totp::hash_recovery_code(input))
        .execute(db)
        .await?
        .rows_affected();
    if used == 0 {
        return Ok(Checked::Wrong);
    }
    Ok(Checked::Recovery {
        left: recovery_codes_left(db, user).await?,
    })
}

async fn recovery_codes_left(db: &PgPool, user: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id = $1")
        .bind(user)
        .fetch_one(db)
        .await
}

/// The secret of an account whose setup is not confirmed yet, made now unless
/// a recent one waits. `None` when two-factor authentication is already on.
async fn start_setup(db: &PgPool, user: Uuid) -> sqlx::Result<Option<Vec<u8>>> {
    type Row = (Vec<u8>, Option<Timestamp>, Timestamp);
    let existing: Option<Row> =
        sqlx::query_as("SELECT secret, enabled_at, created_at FROM user_totp WHERE user_id = $1")
            .bind(user)
            .fetch_optional(db)
            .await?;
    match existing {
        Some((_, Some(_), _)) => return Ok(None),
        Some((secret, None, created)) if Timestamp::now() - created < UNCONFIRMED_TTL => {
            return Ok(Some(secrets::open(Column::TotpSecret, &secret)?));
        }
        _ => {}
    }
    let secret = totp::new_secret();
    let stored = sqlx::query(
        "INSERT INTO user_totp (user_id, secret) VALUES ($1, $2) \
         ON CONFLICT (user_id) DO UPDATE \
         SET secret = EXCLUDED.secret, last_step = NULL, created_at = now() \
         WHERE user_totp.enabled_at IS NULL",
    )
    .bind(user)
    .bind(secrets::seal(Column::TotpSecret, &secret))
    .execute(db)
    .await?
    .rows_affected();
    Ok((stored == 1).then_some(secret))
}

/// Turns two-factor authentication on when `code` is right for the secret set
/// up, and returns the first recovery codes. `None`: a wrong code.
async fn confirm_setup(
    db: &PgPool,
    user: Uuid,
    code: &str,
) -> Result<Option<Vec<String>>, ApiError> {
    let secret: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT secret FROM user_totp WHERE user_id = $1 AND enabled_at IS NULL",
    )
    .bind(user)
    .fetch_optional(db)
    .await?;
    let Some(secret) = secret else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two-factor authentication is not being set up",
        ));
    };
    let secret = secrets::open(Column::TotpSecret, &secret).map_err(sqlx::Error::from)?;
    let step = totp::totp_input(code).and_then(|c| totp::matching_step(&secret, &c, unix_now()));
    let Some(step) = step else {
        return Ok(None);
    };
    let mut tx = db.begin().await?;
    let enabled = sqlx::query(
        "UPDATE user_totp SET enabled_at = now(), last_step = $2 \
         WHERE user_id = $1 AND enabled_at IS NULL",
    )
    .bind(user)
    .bind(step)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if enabled != 1 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two-factor authentication is not being set up",
        ));
    }
    let codes = replace_recovery_codes(&mut tx, user).await?;
    tx.commit().await?;
    Ok(Some(codes))
}

/// Deletes the account's recovery codes and makes new ones, returned in clear
/// this once.
async fn replace_recovery_codes(
    tx: &mut sqlx::PgConnection,
    user: Uuid,
) -> sqlx::Result<Vec<String>> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let codes: Vec<String> = (0..totp::RECOVERY_CODES)
        .map(|_| totp::new_recovery_code())
        .collect();
    for code in &codes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user)
            .bind(totp::hash_recovery_code(code))
            .execute(&mut *tx)
            .await?;
    }
    Ok(codes)
}

/// Removes everything of an account's two-factor authentication, pending
/// sign-ins included; `true` when it was on.
async fn remove(db: &PgPool, user: Uuid) -> sqlx::Result<bool> {
    let mut tx = db.begin().await?;
    let was_on: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1 AND enabled_at IS NOT NULL)",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    for sql in [
        "DELETE FROM user_totp WHERE user_id = $1",
        "DELETE FROM recovery_codes WHERE user_id = $1",
        "DELETE FROM two_factor_pending WHERE user_id = $1",
    ] {
        sqlx::query(sql).bind(user).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(was_on)
}

/// `hinoko-hub user reset-2fa`: for when nobody can sign in. `None` when no
/// account has that name.
pub async fn reset_by_username(db: &PgPool, username: &str) -> sqlx::Result<Option<bool>> {
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(username)
        .fetch_optional(db)
        .await?;
    let Some(id) = id else {
        return Ok(None);
    };
    let was_on = remove(db, id).await?;
    if was_on {
        let entry = Entry::new(ActivityKind::TwoFactorReset)
            .detail("username", username)
            .detail("via", "cli");
        if let Err(err) = activity::insert(db, &entry).await {
            tracing::warn!(%err, "cannot record activity");
        }
    }
    Ok(Some(was_on))
}

// ------------------------------------------------------------ pending state

fn pending_cookie(token: &str, secure: bool, max_age_secs: i64) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{PENDING_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/api/auth; Max-Age={max_age_secs}{secure}"
    )
}

fn pending_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == PENDING_COOKIE).then_some(value))
        .filter(|v| !v.is_empty())
}

/// Called by `auth::login` once the password is right: `None` when the
/// sign-in goes on without a second step, else the answer that starts it (no
/// session is created).
pub async fn challenge(state: &AppState, user: Uuid) -> Result<Option<Response>, ApiError> {
    let step = if is_enabled(&state.db, user).await? {
        SecondFactorStep::Code
    } else if required(&state.db).await? {
        SecondFactorStep::Setup
    } else {
        return Ok(None);
    };
    let token = auth::new_token();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "DELETE FROM two_factor_pending WHERE user_id = $1 AND token_hash NOT IN \
         (SELECT token_hash FROM two_factor_pending WHERE user_id = $1 \
          ORDER BY created_at DESC LIMIT $2)",
    )
    .bind(user)
    .bind(MAX_PENDING_PER_USER - 1)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO two_factor_pending (token_hash, user_id, step, expires_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(auth::hash_token(&token))
    .bind(user)
    .bind(match step {
        SecondFactorStep::Code => "code",
        SecondFactorStep::Setup => "setup",
    })
    .bind(Timestamp::now() + PENDING_TTL)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(
        (
            StatusCode::ACCEPTED,
            [(
                header::SET_COOKIE,
                pending_cookie(&token, state.secure_cookie, PENDING_TTL.whole_seconds()),
            )],
            Json(SignInChallenge { step }),
        )
            .into_response(),
    ))
}

struct Pending {
    token_hash: Vec<u8>,
    user_id: Uuid,
    username: String,
    step: SecondFactorStep,
    enrolled: bool,
}

fn expired() -> ApiError {
    ApiError::new(StatusCode::GONE, "sign-in expired")
}

async fn load_pending(state: &AppState, headers: &HeaderMap) -> Result<Pending, ApiError> {
    let Some(token) = pending_token(headers) else {
        return Err(expired());
    };
    let row: Option<(Vec<u8>, Uuid, String, String, bool)> = sqlx::query_as(
        "SELECT p.token_hash, p.user_id, u.username, p.step, p.enrolled \
         FROM two_factor_pending p JOIN users u ON u.id = p.user_id \
         WHERE p.token_hash = $1 AND p.expires_at > now()",
    )
    .bind(auth::hash_token(token))
    .fetch_optional(&state.db)
    .await?;
    let Some((token_hash, user_id, username, step, enrolled)) = row else {
        return Err(expired());
    };
    Ok(Pending {
        token_hash,
        user_id,
        username,
        step: if step == "setup" {
            SecondFactorStep::Setup
        } else {
            SecondFactorStep::Code
        },
        enrolled,
    })
}

fn client_of(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
) -> IpAddr {
    let peer = peer.map(|Extension(ConnectInfo(ClientAddr(addr)))| addr.ip());
    auth::client_address(state.trust_proxy, headers, peer)
}

/// Adds an attempt of the second step to the sign-in journal.
async fn record_attempt(
    db: &PgPool,
    client: IpAddr,
    username: &str,
    headers: &HeaderMap,
    success: bool,
) {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|ua| auth::truncate(ua, auth::JOURNAL_USER_AGENT_LEN));
    let res = sqlx::query(
        "INSERT INTO sign_in_attempts (username, client, user_agent, success, step) \
         VALUES ($1, $2, $3, $4, 'second_factor')",
    )
    .bind(auth::truncate(username, auth::JOURNAL_USERNAME_LEN))
    .bind(client.to_string())
    .bind(user_agent)
    .bind(success)
    .execute(db)
    .await;
    if let Err(err) = res {
        tracing::warn!(%err, "could not record a sign-in attempt");
    }
}

/// 429 while the account's second factor was guessed wrong too often lately.
async fn check_account(state: &AppState, username: &str) -> Result<(), ApiError> {
    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sign_in_attempts \
         WHERE step = 'second_factor' AND NOT success AND username = $1 AND at > $2",
    )
    .bind(auth::truncate(username, auth::JOURNAL_USERNAME_LEN))
    .bind(Timestamp::now() - ACCOUNT_FAILURE_WINDOW)
    .fetch_one(&state.db)
    .await?;
    if failures >= MAX_ACCOUNT_FAILURES {
        tracing::warn!(%username, "second factor refused: too many failures");
        return Err(too_many());
    }
    Ok(())
}

fn too_many() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed sign-ins, try again later",
    )
}

/// A wrong second factor in a pending sign-in: counted against the pending
/// sign-in, the address and the account, and journaled.
async fn failed_second_factor(
    state: &AppState,
    pending: &Pending,
    client: IpAddr,
    headers: &HeaderMap,
    checked: Checked,
) -> ApiError {
    record_attempt(&state.db, client, &pending.username, headers, false).await;
    if state.sign_in_throttle.failed(client, &pending.username) {
        // Once per throttling, not per attempt.
        activity::record(
            state,
            Entry::new(ActivityKind::SignInsThrottled)
                .detail("client", client)
                .detail("failures", auth::MAX_SIGN_IN_FAILURES),
        )
        .await;
    }
    tracing::info!(%client, "failed second factor");
    let attempts: sqlx::Result<Option<i32>> = sqlx::query_scalar(
        "UPDATE two_factor_pending SET attempts = attempts + 1 WHERE token_hash = $1 \
         RETURNING attempts",
    )
    .bind(&pending.token_hash)
    .fetch_optional(&state.db)
    .await;
    match attempts {
        Ok(Some(n)) if n >= MAX_PENDING_ATTEMPTS => {
            let _ = sqlx::query("DELETE FROM two_factor_pending WHERE token_hash = $1")
                .bind(&pending.token_hash)
                .execute(&state.db)
                .await;
            return expired();
        }
        Ok(_) => {}
        Err(err) => return err.into(),
    }
    match checked {
        Checked::Replayed => ApiError::unauthorized_with("code already used"),
        _ => ApiError::unauthorized_with("wrong code"),
    }
}

/// Ends a pending sign-in: the same session and answer as a sign-in without a
/// second factor, plus the end of the pending cookie.
async fn finish(
    state: &AppState,
    pending: &Pending,
    client: IpAddr,
    headers: &HeaderMap,
    used: Checked,
) -> Result<Response, ApiError> {
    sqlx::query("DELETE FROM two_factor_pending WHERE token_hash = $1")
        .bind(&pending.token_hash)
        .execute(&state.db)
        .await?;
    record_attempt(&state.db, client, &pending.username, headers, true).await;
    state.sign_in_throttle.succeeded(client, &pending.username);
    if let Checked::Recovery { left } = used {
        activity::record(
            state,
            Entry::new(ActivityKind::RecoveryCodeUsed)
                .user(pending.user_id)
                .detail("remaining", left),
        )
        .await;
    }
    #[derive(sqlx::FromRow)]
    struct Row {
        role: String,
        #[sqlx(flatten)]
        preferences: PreferenceRow,
    }
    let row: Row = sqlx::query_as(
        "SELECT role, locale, time_zone, date_format, time_format FROM users WHERE id = $1",
    )
    .bind(pending.user_id)
    .fetch_one(&state.db)
    .await?;
    let token = auth::create_session_from(
        &state.db,
        pending.user_id,
        auth::device_from(headers),
        Some(client),
    )
    .await?;
    let mut response = auth::signed_in(
        state,
        &token,
        UserInfo {
            username: pending.username.clone(),
            role: auth::role_of(&row.role),
            preferences: Preferences::from(row.preferences),
        },
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        pending_cookie("", state.secure_cookie, 0)
            .parse()
            .expect("a valid header value"),
    );
    Ok(response)
}

// ------------------------------------------- second step of a sign-in (API)

/// `POST /api/auth/2fa/verify`: a code of the authenticator app or a recovery
/// code ends a sign-in with a second factor.
async fn verify(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    Json(input): Json<CodeInput>,
) -> Result<Response, ApiError> {
    let client = client_of(&state, &headers, peer);
    state.sign_in_throttle.check(client)?;
    let pending = load_pending(&state, &headers).await?;
    if pending.step != SecondFactorStep::Code {
        return Err(ApiError::bad_request("no second factor to check"));
    }
    check_account(&state, &pending.username).await?;
    let checked = check_code(&state.db, pending.user_id, &input.code).await?;
    if !checked.is_ok() {
        return Err(failed_second_factor(&state, &pending, client, &headers, checked).await);
    }
    finish(&state, &pending, client, &headers, checked).await
}

/// A pending sign-in that must set up the second factor first.
async fn load_enrolling(state: &AppState, headers: &HeaderMap) -> Result<Pending, ApiError> {
    let pending = load_pending(state, headers).await?;
    if pending.step != SecondFactorStep::Setup || pending.enrolled {
        return Err(ApiError::bad_request("no second factor to set up"));
    }
    Ok(pending)
}

fn setup_answer(secret: &[u8], username: &str) -> Result<Json<TwoFactorSetup>, ApiError> {
    let uri = totp::otpauth_uri(secret, username);
    let qr_svg = totp::qr_svg(&uri).map_err(ApiError::internal)?;
    Ok(Json(TwoFactorSetup {
        secret: totp::base32_encode(secret),
        uri,
        qr_svg,
    }))
}

/// `POST /api/auth/2fa/setup`: the secret to scan, while signing in to an
/// account that must set up two-factor authentication.
async fn pending_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TwoFactorSetup>, ApiError> {
    let pending = load_enrolling(&state, &headers).await?;
    let secret = start_setup(&state.db, pending.user_id)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "already set up"))?;
    setup_answer(&secret, &pending.username)
}

/// `POST /api/auth/2fa/enable`: a first code turns it on and gives the
/// recovery codes; the sign-in then waits for `complete`.
async fn pending_enable(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
    Json(input): Json<CodeInput>,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let client = client_of(&state, &headers, peer);
    state.sign_in_throttle.check(client)?;
    let pending = load_enrolling(&state, &headers).await?;
    check_account(&state, &pending.username).await?;
    let Some(codes) = confirm_setup(&state.db, pending.user_id, &input.code).await? else {
        return Err(failed_second_factor(&state, &pending, client, &headers, Checked::Wrong).await);
    };
    sqlx::query(
        "UPDATE two_factor_pending SET enrolled = true, attempts = 0, expires_at = $2 \
         WHERE token_hash = $1",
    )
    .bind(&pending.token_hash)
    .bind(Timestamp::now() + ENROLLED_TTL)
    .execute(&state.db)
    .await?;
    activity::record(
        &state,
        Entry::new(ActivityKind::TwoFactorEnabled).user(pending.user_id),
    )
    .await;
    Ok(Json(RecoveryCodes { codes }))
}

/// `POST /api/auth/2fa/complete`: the sign-in of an account that just set up
/// its second factor ends, once the recovery codes were saved.
async fn complete(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<ClientAddr>>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let client = client_of(&state, &headers, peer);
    state.sign_in_throttle.check(client)?;
    let pending = load_pending(&state, &headers).await?;
    if pending.step != SecondFactorStep::Setup || !pending.enrolled {
        return Err(ApiError::bad_request("the second factor is not set up"));
    }
    finish(&state, &pending, client, &headers, Checked::Totp).await
}

// ------------------------------------------------- account actions (API)

async fn status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<TwoFactorStatus>, ApiError> {
    let enabled_at: Option<Timestamp> =
        sqlx::query_scalar("SELECT enabled_at FROM user_totp WHERE user_id = $1")
            .bind(user.id)
            .fetch_optional(&state.db)
            .await?
            .flatten();
    Ok(Json(TwoFactorStatus {
        enabled: enabled_at.is_some(),
        enabled_at,
        recovery_codes_left: u32::try_from(recovery_codes_left(&state.db, user.id).await?)
            .unwrap_or(u32::MAX),
        required: required(&state.db).await?,
    }))
}

/// `POST /api/me/2fa/setup`: the secret and QR code to scan, for the account's
/// password. Nothing is protected until a first code confirms it (`enable`).
async fn setup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(input): Json<TwoFactorEnrollment>,
) -> Result<Json<TwoFactorSetup>, ApiError> {
    if is_enabled(&state.db, user.id).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two-factor authentication is already on",
        ));
    }
    auth::confirm_password(&state, &user, input.password).await?;
    let secret = start_setup(&state.db, user.id).await?.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "two-factor authentication is already on",
        )
    })?;
    setup_answer(&secret, &user.username)
}

/// Checks the password, then the code, of an account action: 403 when either
/// is wrong, 429 after too many wrong passwords or codes. The right password
/// leaves the wrong codes counted.
async fn confirm_password_and_code(
    state: &AppState,
    user: &CurrentUser,
    password: String,
    code: &str,
) -> Result<Checked, ApiError> {
    // Before the password check: a user out of code attempts costs no Argon2
    // work, and the code counts until its outcome is known. A wrong password
    // drops it uncounted.
    let attempt = state.password_throttle.begin(user.id, Factor::Code)?;
    auth::confirm_password(state, user, password).await?;
    let checked = check_code(&state.db, user.id, code).await?;
    if checked.is_ok() {
        attempt.succeeded();
        Ok(checked)
    } else {
        attempt.failed();
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            match checked {
                Checked::Replayed => "code already used",
                _ => "wrong code",
            },
        ))
    }
}

async fn enable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(input): Json<CodeInput>,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let attempt = state.password_throttle.begin(user.id, Factor::Code)?;
    let Some(codes) = confirm_setup(&state.db, user.id, &input.code).await? else {
        attempt.failed();
        return Err(ApiError::new(StatusCode::FORBIDDEN, "wrong code"));
    };
    attempt.succeeded();
    activity::record(
        &state,
        Entry::new(ActivityKind::TwoFactorEnabled).user(user.id),
    )
    .await;
    Ok(Json(RecoveryCodes { codes }))
}

async fn disable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(input): Json<PasswordAndCode>,
) -> Result<StatusCode, ApiError> {
    if required(&state.db).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the workspace requires two-factor authentication",
        ));
    }
    confirm_password_and_code(&state, &user, input.password, &input.code).await?;
    if remove(&state.db, user.id).await? {
        activity::record(
            &state,
            Entry::new(ActivityKind::TwoFactorDisabled).user(user.id),
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn regenerate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(input): Json<PasswordAndCode>,
) -> Result<Json<RecoveryCodes>, ApiError> {
    if !is_enabled(&state.db, user.id).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two-factor authentication is off",
        ));
    }
    confirm_password_and_code(&state, &user, input.password, &input.code).await?;
    let mut tx = state.db.begin().await?;
    let codes = replace_recovery_codes(&mut tx, user.id).await?;
    tx.commit().await?;
    activity::record(
        &state,
        Entry::new(ActivityKind::RecoveryCodesRegenerated).user(user.id),
    )
    .await;
    Ok(Json(RecoveryCodes { codes }))
}

/// Removes another account's two-factor authentication, for someone who lost
/// their authenticator and recovery codes. An administrator does it, with its
/// own password (as for deleting an account).
async fn reset_account(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(input): Json<TwoFactorReset>,
) -> Result<StatusCode, ApiError> {
    if id == user.id {
        return Err(ApiError::bad_request(
            "your own two-factor authentication is turned off from your profile",
        ));
    }
    auth::confirm_password(&state, &user, input.password).await?;
    let username: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let Some(username) = username else {
        return Err(ApiError::not_found());
    };
    if remove(&state.db, id).await? {
        tracing::info!(%username, by = %user.username, "two-factor authentication reset");
        activity::record(
            &state,
            Entry::new(ActivityKind::TwoFactorReset)
                .user(user.id)
                .detail("username", &username),
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The workspace setting, for `PATCH /api/settings`. Requiring it of everyone
/// is refused to an account that has none: it would lock itself out.
pub async fn set_required(
    state: &AppState,
    user: &CurrentUser,
    required_now: bool,
) -> Result<(), ApiError> {
    let before = required(&state.db).await?;
    if required_now == before {
        return Ok(());
    }
    if required_now && !is_enabled(&state.db, user.id).await? {
        return Err(ApiError::code(
            StatusCode::CONFLICT,
            "two_factor_needed_first",
        ));
    }
    sqlx::query("UPDATE settings SET require_two_factor = $1")
        .bind(required_now)
        .execute(&state.db)
        .await?;
    activity::record(
        state,
        Entry::new(ActivityKind::TwoFactorRequirementChanged)
            .user(user.id)
            .detail("required", required_now),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use axum::{
        body::Body,
        http::{Request, header},
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::api;

    const PASSWORD: &str = "correct horse";

    fn hub(pool: &PgPool) -> Router {
        let state = AppState::new(pool.clone(), false);
        Router::new()
            .nest("/api", api::router(state.clone()))
            .with_state(state)
    }

    async fn create_user(pool: &PgPool, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, $3, 'admin')",
        )
        .bind(id)
        .bind(username)
        .bind(auth::hash_password(PASSWORD).unwrap())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    /// Two-factor authentication on, with `secret`; returns two recovery codes.
    async fn enable_for(pool: &PgPool, user: Uuid, secret: &[u8]) -> Vec<String> {
        sqlx::query("INSERT INTO user_totp (user_id, secret, enabled_at) VALUES ($1, $2, now())")
            .bind(user)
            .bind(secrets::seal(Column::TotpSecret, secret))
            .execute(pool)
            .await
            .unwrap();
        let codes = vec![totp::new_recovery_code(), totp::new_recovery_code()];
        for code in &codes {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
                .bind(user)
                .bind(totp::hash_recovery_code(code))
                .execute(pool)
                .await
                .unwrap();
        }
        codes
    }

    /// The code of the step `offset` steps from now.
    fn code(secret: &[u8], offset: i64) -> String {
        totp::code_at(secret, totp::step_at(unix_now()) + offset)
    }

    /// The current step, with more than `secs` seconds of it left: waits for
    /// the next one when there are fewer. The hub reads the clock on its own,
    /// so a test that needs it on a given step takes its codes from this one.
    async fn step_lasting(secs: u64) -> i64 {
        let left = totp::STEP_SECS - unix_now() % totp::STEP_SECS;
        if left <= secs {
            tokio::time::sleep(Duration::from_secs(left)).await;
        }
        totp::step_at(unix_now())
    }

    struct Reply {
        status: StatusCode,
        body: Value,
        cookies: Vec<String>,
    }

    impl Reply {
        /// The `name=value` of a cookie set by the answer, to send it back.
        fn cookie(&self, name: &str) -> Option<String> {
            self.cookies
                .iter()
                .find(|c| c.starts_with(&format!("{name}=")))
                .map(|c| c.split(';').next().unwrap().to_owned())
                .filter(|c| !c.ends_with('='))
        }
    }

    async fn call(
        hub: &Router,
        client: &str,
        uri: &str,
        cookie: Option<&str>,
        body: Value,
    ) -> Reply {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            req = req.header(header::COOKIE, cookie);
        }
        let mut req = req.body(Body::from(body.to_string())).unwrap();
        let addr = SocketAddr::new(client.parse().unwrap(), 50_000);
        req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
        let res = hub.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let cookies = res
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            cookies,
        }
    }

    async fn login(hub: &Router, client: &str, username: &str) -> Reply {
        call(
            hub,
            client,
            "/api/auth/login",
            None,
            json!({ "username": username, "password": PASSWORD }),
        )
        .await
    }

    async fn sessions(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sessions")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    const CLIENT: &str = "198.51.100.2";

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_right_password_alone_does_not_sign_in(pool: PgPool) {
        let hub = hub(&pool);
        let secret = totp::new_secret();
        let alice = create_user(&pool, "alice").await;
        create_user(&pool, "bob").await;
        enable_for(&pool, alice, &secret).await;

        // An account without a second factor signs in as before.
        let bob = login(&hub, CLIENT, "bob").await;
        assert_eq!(bob.status, StatusCode::OK);
        assert!(bob.cookie(auth::COOKIE_NAME).is_some());
        assert_eq!(sessions(&pool).await, 1);

        // With one, the password gets a pending state and no session.
        let first = login(&hub, CLIENT, "alice").await;
        assert_eq!(first.status, StatusCode::ACCEPTED);
        assert_eq!(first.body, json!({ "step": "code" }));
        assert!(first.cookie(auth::COOKIE_NAME).is_none());
        assert!(
            first
                .cookies
                .iter()
                .any(|c| c.contains("HttpOnly") && c.contains("Path=/api/auth"))
        );
        assert_eq!(sessions(&pool).await, 1, "no session for alice yet");
        let pending = first.cookie(PENDING_COOKIE).unwrap();

        // Without or with a wrong pending token, nothing works.
        let body = json!({ "code": code(&secret, 0) });
        let none = call(&hub, CLIENT, "/api/auth/2fa/verify", None, body.clone()).await;
        assert_eq!(none.status, StatusCode::GONE);
        let forged = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            Some("hinoko_2fa=forged"),
            body.clone(),
        )
        .await;
        assert_eq!(forged.status, StatusCode::GONE);

        let wrong = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            Some(&pending),
            json!({ "code": "000000" }),
        )
        .await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
        assert_eq!(sessions(&pool).await, 1);

        // The right one ends the sign-in like an ordinary one.
        let ok = call(&hub, CLIENT, "/api/auth/2fa/verify", Some(&pending), body).await;
        assert_eq!(ok.status, StatusCode::OK);
        assert_eq!(ok.body["username"], "alice");
        assert!(ok.cookie(auth::COOKIE_NAME).is_some());
        assert_eq!(sessions(&pool).await, 2);

        // The pending state is gone.
        let again = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            Some(&pending),
            json!({ "code": code(&secret, 1) }),
        )
        .await;
        assert_eq!(again.status, StatusCode::GONE);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_code_works_once_and_within_one_step(pool: PgPool) {
        let hub = hub(&pool);
        let secret = totp::new_secret();
        let alice = create_user(&pool, "alice").await;
        enable_for(&pool, alice, &secret).await;

        let sign_in = |code: String| {
            let hub = hub.clone();
            async move {
                let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
                call(
                    &hub,
                    CLIENT,
                    "/api/auth/2fa/verify",
                    pending.as_deref(),
                    json!({ "code": code }),
                )
                .await
            }
        };
        // The steps are counted from one reading of the clock, which the hub
        // must still be on when it checks the replays of the previous step:
        // each sign-in checks a password first, which takes a while.
        let now = step_lasting(20).await;
        let code = |step: i64| totp::code_at(&secret, step);
        // Two steps back is too old, the previous one is fine.
        assert_eq!(
            sign_in(code(now - 2)).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(sign_in(code(now - 1)).await.status, StatusCode::OK);
        // The same code, and any older step, is a replay.
        let replay = sign_in(code(now - 1)).await;
        assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
        assert_eq!(replay.body["error"], "code already used");
        assert_eq!(
            sign_in(code(now - 1)).await.status,
            StatusCode::UNAUTHORIZED
        );
        // A later step is accepted, once.
        assert_eq!(sign_in(code(now + 1)).await.status, StatusCode::OK);
        assert_eq!(
            sign_in(code(now + 1)).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sign_in(code(now)).await.status,
            StatusCode::UNAUTHORIZED,
            "older than the last accepted step"
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_same_code_cannot_be_used_twice_at_once(pool: PgPool) {
        let secret = totp::new_secret();
        let alice = create_user(&pool, "alice").await;
        enable_for(&pool, alice, &secret).await;
        let now = unix_now();
        let code = totp::code_at(&secret, totp::step_at(now));
        let (a, b) = tokio::join!(
            check_code_at(&pool, alice, &code, now),
            check_code_at(&pool, alice, &code, now)
        );
        let results = [a.unwrap(), b.unwrap()];
        assert_eq!(results.iter().filter(|r| **r == Checked::Totp).count(), 1);
        assert_eq!(
            results.iter().filter(|r| **r == Checked::Replayed).count(),
            1
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_recovery_code_works_once(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let codes = enable_for(&pool, alice, &totp::new_secret()).await;

        // Typed in lower case, without the hyphens.
        let typed = codes[0].to_lowercase().replace('-', "");
        let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
        let ok = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            json!({ "code": typed }),
        )
        .await;
        assert_eq!(ok.status, StatusCode::OK);

        let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
        let again = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            json!({ "code": codes[0] }),
        )
        .await;
        assert_eq!(again.status, StatusCode::UNAUTHORIZED);
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 1);
        // Recorded in the activity journal.
        let used: i64 =
            sqlx::query_scalar("SELECT count(*) FROM activity WHERE kind = 'recovery_code_used'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(used, 1);
        // Only a hash is stored.
        let stored: Vec<u8> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored.len(), 32);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_pending_sign_in_expires(pool: PgPool) {
        let hub = hub(&pool);
        let secret = totp::new_secret();
        let alice = create_user(&pool, "alice").await;
        enable_for(&pool, alice, &secret).await;
        let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);

        sqlx::query("UPDATE two_factor_pending SET expires_at = now() - interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        let late = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            json!({ "code": code(&secret, 0) }),
        )
        .await;
        assert_eq!(late.status, StatusCode::GONE);
        assert_eq!(sessions(&pool).await, 0);
        assert_eq!(prune_pending(&pool, Timestamp::now()).await.unwrap(), 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn wrong_codes_are_limited_and_journaled(pool: PgPool) {
        let hub = hub(&pool);
        let secret = totp::new_secret();
        let alice = create_user(&pool, "alice").await;
        enable_for(&pool, alice, &secret).await;
        let wrong = json!({ "code": "000000" });

        // A pending sign-in is deleted after a few wrong codes, even the
        // right one then fails: the password must be entered again.
        let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
        for _ in 0..MAX_PENDING_ATTEMPTS - 1 {
            let res = call(
                &hub,
                CLIENT,
                "/api/auth/2fa/verify",
                pending.as_deref(),
                wrong.clone(),
            )
            .await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        }
        let last = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            wrong.clone(),
        )
        .await;
        assert_eq!(last.status, StatusCode::GONE);
        let right = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            json!({ "code": code(&secret, 0) }),
        )
        .await;
        assert_eq!(right.status, StatusCode::GONE);

        // The journal tells the second factor from the password.
        let steps: Vec<(String, bool)> =
            sqlx::query_as("SELECT step, success FROM sign_in_attempts ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(steps.len(), MAX_PENDING_ATTEMPTS as usize);
        assert!(steps.iter().all(|(s, ok)| s == "second_factor" && !ok));
        let bad_password = call(
            &hub,
            CLIENT,
            "/api/auth/login",
            None,
            json!({ "username": "alice", "password": "typo" }),
        )
        .await;
        assert_eq!(bad_password.status, StatusCode::UNAUTHORIZED);
        let last_step: String =
            sqlx::query_scalar("SELECT step FROM sign_in_attempts ORDER BY id DESC LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(last_step, "password");

        // Wrong codes count in the address throttle: past ten failures in all,
        // the address is refused, even before the password is looked at.
        for _ in 0..(auth::MAX_SIGN_IN_FAILURES as usize - MAX_PENDING_ATTEMPTS as usize - 1) {
            let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
            let res = call(
                &hub,
                CLIENT,
                "/api/auth/2fa/verify",
                pending.as_deref(),
                wrong.clone(),
            )
            .await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            login(&hub, CLIENT, "alice").await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Another address is not affected by that one...
        let other = login(&hub, "203.0.113.9", "alice").await;
        assert_eq!(other.status, StatusCode::ACCEPTED);
        // ... but the account itself is limited too: ten wrong second
        // factors lately close its second step to everyone.
        let pending = other.cookie(PENDING_COOKIE);
        sqlx::query(
            "INSERT INTO sign_in_attempts (username, client, success, step) \
             SELECT 'alice', '192.0.2.1', false, 'second_factor' FROM generate_series(1, $1)",
        )
        .bind(MAX_ACCOUNT_FAILURES)
        .execute(&pool)
        .await
        .unwrap();
        let locked = call(
            &hub,
            "203.0.113.9",
            "/api/auth/2fa/verify",
            pending.as_deref(),
            json!({ "code": code(&secret, 0) }),
        )
        .await;
        assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_workspace_can_require_a_second_factor(pool: PgPool) {
        let hub = hub(&pool);
        create_user(&pool, "alice").await;
        sqlx::query("UPDATE settings SET require_two_factor = true")
            .execute(&pool)
            .await
            .unwrap();

        let first = login(&hub, CLIENT, "alice").await;
        assert_eq!(first.status, StatusCode::ACCEPTED);
        assert_eq!(first.body, json!({ "step": "setup" }));
        let pending = first.cookie(PENDING_COOKIE).unwrap();

        // Nothing but the setup is possible meanwhile.
        let early = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/complete",
            Some(&pending),
            json!({}),
        )
        .await;
        assert_eq!(early.status, StatusCode::BAD_REQUEST);
        let verify = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            Some(&pending),
            json!({ "code": "123456" }),
        )
        .await;
        assert_eq!(verify.status, StatusCode::BAD_REQUEST);

        let setup = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/setup",
            Some(&pending),
            json!({}),
        )
        .await;
        assert_eq!(setup.status, StatusCode::OK);
        // The same secret until it is confirmed.
        let again = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/setup",
            Some(&pending),
            json!({}),
        )
        .await;
        assert_eq!(setup.body["secret"], again.body["secret"]);
        assert!(setup.body["qr_svg"].as_str().unwrap().contains("<svg"));
        let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM user_totp")
            .fetch_one(&pool)
            .await
            .unwrap();
        let secret = secrets::open(Column::TotpSecret, &secret).unwrap();
        assert_eq!(setup.body["secret"], totp::base32_encode(&secret));
        assert!(
            setup.body["uri"]
                .as_str()
                .unwrap()
                .starts_with("otpauth://totp/hinoko:alice?")
        );

        let wrong = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/enable",
            Some(&pending),
            json!({ "code": "000000" }),
        )
        .await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
        assert_eq!(sessions(&pool).await, 0);

        let enabled = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/enable",
            Some(&pending),
            json!({ "code": code(&secret, 0) }),
        )
        .await;
        assert_eq!(enabled.status, StatusCode::OK);
        assert_eq!(
            enabled.body["codes"].as_array().unwrap().len(),
            totp::RECOVERY_CODES
        );
        assert_eq!(sessions(&pool).await, 0, "the recovery codes come first");

        let done = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/complete",
            Some(&pending),
            json!({}),
        )
        .await;
        assert_eq!(done.status, StatusCode::OK);
        assert!(done.cookie(auth::COOKIE_NAME).is_some());
        assert_eq!(sessions(&pool).await, 1);

        // From now on it is the ordinary second step.
        let next = login(&hub, CLIENT, "alice").await;
        assert_eq!(next.body, json!({ "step": "code" }));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_requirement_applies_to_members_too(pool: PgPool) {
        let hub = hub(&pool);
        let bob = create_user(&pool, "bob").await;
        sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
            .bind(bob)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE settings SET require_two_factor = true")
            .execute(&pool)
            .await
            .unwrap();

        let first = login(&hub, CLIENT, "bob").await;
        assert_eq!(first.status, StatusCode::ACCEPTED);
        assert_eq!(first.body, json!({ "step": "setup" }));
        let pending = first.cookie(PENDING_COOKIE).unwrap();
        let setup = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/setup",
            Some(&pending),
            json!({}),
        )
        .await;
        assert_eq!(setup.status, StatusCode::OK);
        let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM user_totp WHERE user_id = $1")
            .bind(bob)
            .fetch_one(&pool)
            .await
            .unwrap();
        let secret = secrets::open(Column::TotpSecret, &secret).unwrap();
        let step = step_lasting(5).await;
        let enabled = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/enable",
            Some(&pending),
            json!({ "code": totp::code_at(&secret, step) }),
        )
        .await;
        assert_eq!(enabled.status, StatusCode::OK);
        let done = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/complete",
            Some(&pending),
            json!({}),
        )
        .await;
        assert_eq!(done.status, StatusCode::OK);
        assert_eq!(done.body["role"], "member");
        assert!(done.cookie(auth::COOKIE_NAME).is_some());

        // From now on it is the ordinary second step.
        let next = login(&hub, CLIENT, "bob").await;
        assert_eq!(next.body, json!({ "step": "code" }));
    }

    /// A signed-in request.
    async fn as_user(
        hub: &Router,
        token: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let res = hub.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn sets_up_and_turns_off_two_factor_authentication(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = auth::create_session(&pool, alice, None).await.unwrap();
        let (status, body) = as_user(&hub, &token, "GET", "/api/me/2fa", None).await;
        assert_eq!((status, &body["enabled"]), (StatusCode::OK, &json!(false)));

        // A stolen session alone cannot add its own authenticator.
        let (status, _) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", Some(json!({}))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let wrong = Some(json!({ "password": "wrong horse" }));
        let (status, body) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", wrong).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "wrong password");
        let none: Option<Vec<u8>> = sqlx::query_scalar("SELECT secret FROM user_totp")
            .fetch_optional(&pool)
            .await
            .unwrap();
        assert!(none.is_none(), "no secret made without the password");

        let password = || Some(json!({ "password": PASSWORD }));
        let (status, setup) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", password()).await;
        assert_eq!(status, StatusCode::OK);
        let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM user_totp")
            .fetch_one(&pool)
            .await
            .unwrap();
        let secret = secrets::open(Column::TotpSecret, &secret).unwrap();
        assert_eq!(setup["secret"], totp::base32_encode(&secret));
        // Not protected before a first code.
        assert!(!is_enabled(&pool, alice).await.unwrap());

        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/enable",
            Some(json!({ "code": "000000" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // One reading of the clock for all the codes below: read again, it
        // could give the next step, whose code is no replay of this one's.
        let now = totp::step_at(unix_now());
        let (status, body) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/enable",
            Some(json!({ "code": totp::code_at(&secret, now) })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["codes"].as_array().unwrap().len(), 10);
        assert!(is_enabled(&pool, alice).await.unwrap());
        let (status, _) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", password()).await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Turning it off, or new recovery codes, need the password and a code
        // that was not used yet (the first one was just used to turn it on).
        let attempt =
            |password: &'static str, code: String| json!({ "password": password, "code": code });
        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/disable",
            Some(attempt(PASSWORD, totp::code_at(&secret, now))),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "replay of the code used to enable"
        );
        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/disable",
            Some(attempt("wrong password", totp::code_at(&secret, now + 1))),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(is_enabled(&pool, alice).await.unwrap());
        let (status, regenerated) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/recovery-codes",
            Some(attempt(PASSWORD, totp::code_at(&secret, now + 1))),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(regenerated["codes"].as_array().unwrap().len(), 10);
        let (_, status_now) = as_user(&hub, &token, "GET", "/api/me/2fa", None).await;
        assert_eq!(status_now["recovery_codes_left"], 10);

        // A recovery code is a current code too.
        let recovery = regenerated["codes"][0].as_str().unwrap();
        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/disable",
            Some(attempt(PASSWORD, recovery.to_owned())),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!is_enabled(&pool, alice).await.unwrap());
        let journal: Vec<String> = sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            journal,
            [
                "two_factor_enabled",
                "recovery_codes_regenerated",
                "two_factor_disabled"
            ]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_right_password_does_not_clear_wrong_codes(pool: PgPool) {
        let hub = hub(&pool);
        let alice = create_user(&pool, "alice").await;
        let token = auth::create_session(&pool, alice, None).await.unwrap();
        let recovery = enable_for(&pool, alice, &totp::new_secret()).await;
        let attempt = |code: &str| json!({ "password": PASSWORD, "code": code });

        // Both account actions count against the same codes' limit.
        for uri in [
            "/api/me/2fa/disable",
            "/api/me/2fa/recovery-codes",
            "/api/me/2fa/disable",
            "/api/me/2fa/recovery-codes",
            "/api/me/2fa/disable",
        ] {
            let (status, body) = as_user(&hub, &token, "POST", uri, Some(attempt("000000"))).await;
            assert_eq!(
                (status, &body["error"]),
                (StatusCode::FORBIDDEN, &json!("wrong code"))
            );
        }
        // Even with the right password and a right code: refused, and the code
        // isn't used up.
        let (status, body) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/disable",
            Some(attempt(&recovery[0])),
        )
        .await;
        assert_eq!(
            (status, &body["error"]),
            (
                StatusCode::TOO_MANY_REQUESTS,
                &json!("too many wrong codes, try again later")
            )
        );
        assert!(is_enabled(&pool, alice).await.unwrap());
        assert_eq!(recovery_codes_left(&pool, alice).await.unwrap(), 2);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_requirement_locks_it_in_and_needs_it_first(pool: PgPool) {
        let hub = hub(&pool);
        let secret = totp::new_secret();
        let alice = create_user(&pool, "alice").await;
        let token = auth::create_session(&pool, alice, None).await.unwrap();

        // Requiring it of everyone without having it would lock alice out.
        let (status, body) = as_user(
            &hub,
            &token,
            "PATCH",
            "/api/settings",
            Some(json!({ "require_two_factor": true })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "two_factor_needed_first");

        enable_for(&pool, alice, &secret).await;
        let (status, body) = as_user(
            &hub,
            &token,
            "PATCH",
            "/api/settings",
            Some(json!({ "require_two_factor": true })),
        )
        .await;
        assert_eq!(
            (status, &body["require_two_factor"]),
            (StatusCode::OK, &json!(true))
        );
        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            "/api/me/2fa/disable",
            Some(json!({ "password": PASSWORD, "code": code(&secret, 1) })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (_, body) = as_user(&hub, &token, "GET", "/api/me/2fa", None).await;
        assert_eq!(body["required"], true);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn another_account_or_the_cli_can_reset_it(pool: PgPool) {
        let hub = hub(&pool);
        let (alice, bob) = (
            create_user(&pool, "alice").await,
            create_user(&pool, "bob").await,
        );
        let token = auth::create_session(&pool, alice, None).await.unwrap();
        enable_for(&pool, bob, &totp::new_secret()).await;
        let uri = format!("/api/users/{bob}/2fa/reset");

        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            &uri,
            Some(json!({ "password": "nope nope" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(is_enabled(&pool, bob).await.unwrap());
        let own = format!("/api/users/{alice}/2fa/reset");
        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            &own,
            Some(json!({ "password": PASSWORD })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = as_user(
            &hub,
            &token,
            "POST",
            &uri,
            Some(json!({ "password": PASSWORD })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!is_enabled(&pool, bob).await.unwrap());
        // bob signs in with his password alone again.
        assert_eq!(login(&hub, CLIENT, "bob").await.status, StatusCode::OK);

        // The CLI does the same, with no one signed in.
        enable_for(&pool, bob, &totp::new_secret()).await;
        assert_eq!(reset_by_username(&pool, "bob").await.unwrap(), Some(true));
        assert_eq!(reset_by_username(&pool, "bob").await.unwrap(), Some(false));
        assert_eq!(reset_by_username(&pool, "nobody").await.unwrap(), None);
        assert!(!is_enabled(&pool, bob).await.unwrap());
        let details: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT kind, username FROM activity WHERE kind = 'two_factor_reset' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            details,
            [
                ("two_factor_reset".to_owned(), Some("alice".to_owned())),
                ("two_factor_reset".to_owned(), None)
            ]
        );
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn lists_which_accounts_have_it(pool: PgPool) {
        let hub = hub(&pool);
        let (alice, bob) = (
            create_user(&pool, "alice").await,
            create_user(&pool, "bob").await,
        );
        enable_for(&pool, bob, &totp::new_secret()).await;
        let token = auth::create_session(&pool, alice, None).await.unwrap();
        let (_, members) = as_user(&hub, &token, "GET", "/api/users", None).await;
        let flags: Vec<(&str, bool)> = members
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["username"].as_str().unwrap(),
                    m["two_factor"].as_bool().unwrap(),
                )
            })
            .collect();
        assert!(flags.contains(&("alice", false)) && flags.contains(&("bob", true)));
    }
}
