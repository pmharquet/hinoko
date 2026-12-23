//! The cookie sessions, their tokens and the journal of sign-ins.

use std::net::IpAddr;

use axum::http::{HeaderMap, header};
use hinoko_protocol::Timestamp;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[cfg(doc)]
use crate::accounts::auth::client_address;
use crate::{
    accounts::{
        auth::{CurrentUser, PreferenceRow, role_of},
        revocations::{Credential, Standing},
    },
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
pub(super) const SESSION_TTL: time::Duration = time::Duration::days(30);
/// A session's last-seen time is written at most this often.
const LAST_SEEN_GRANULARITY: time::Duration = time::Duration::minutes(1);
/// Longest username and user agent kept in the sign-in journal.
pub(crate) const JOURNAL_USERNAME_LEN: usize = 64;
pub(crate) const JOURNAL_USER_AGENT_LEN: usize = 200;
/// How long the sign-in journal is kept.
const JOURNAL_RETENTION: time::Duration = time::Duration::days(90);

// ------------------------------------------------------------------- tokens

pub(crate) fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex(&bytes)
}

pub(super) fn hex(bytes: &[u8]) -> String {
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

pub fn session_cookie(token: &str, secure: bool, max_age_secs: i64) -> String {
    let name = cookie_name(secure);
    let secure = if secure { "; Secure" } else { "" };
    format!("{name}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure}")
}

// ----------------------------------------------------------------- database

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
pub(super) async fn record_sign_in(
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
