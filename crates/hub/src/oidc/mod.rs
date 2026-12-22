//! hinoko as an OpenID Connect provider: other apps sign in with hinoko
//! accounts (authorization code flow with PKCE).
//!
//! - [`router`]: the protocol endpoints apps and browsers call, at the root
//!   (`/.well-known/openid-configuration`, `/oidc/*`). They exist only with
//!   `HINOKO_PUBLIC_URL`, the issuer; without it they answer like any unknown
//!   path.
//! - [`api_router`]: the apps in the settings and the app tokens of the
//!   security page, under `/api` behind the session.
//!
//! The authorize endpoint reuses the hub's own sign-in: no session sends the
//! browser to the sign-in page, which comes back once signed in. There is no
//! consent screen: apps are registered by the workspace and trusted. Every
//! administrator may sign in to every app, a member only to the apps of the
//! projects it was given (`users::may_sign_in_to`); another app gets
//! `access_denied`. What an app gets in a hub session (a
//! grant) holds its tokens; ending the session, by signing out or revoking it,
//! revokes them, and tells the apps that asked for it ([`logout`]). So does
//! a member losing an app: the app moved to another project, or its project
//! removed ([`revoke_lost`]).

mod apps;
mod keys;
pub mod logout;
mod provider;
#[cfg(test)]
mod tests;

pub use apps::revoke_lost;

use std::time::Duration;

use axum::Router;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hinoko_protocol::Timestamp;

use crate::state::AppState;

/// Scopes the provider knows, in the order claims are added; others are ignored.
const SCOPES: [&str; 3] = ["openid", "profile", "email"];
/// How long an authorization code may wait for its exchange.
const CODE_TTL: time::Duration = time::Duration::seconds(60);
/// How long an access token (and an ID token) is valid.
const ACCESS_TTL: time::Duration = time::Duration::hours(1);
/// Last-use times are written at most this often.
const LAST_USED_GRANULARITY: time::Duration = time::Duration::minutes(1);

/// The protocol endpoints, when the provider is on (`HINOKO_PUBLIC_URL`).
pub fn router(state: &AppState) -> Router<AppState> {
    match state.public_url {
        Some(_) => provider::router(),
        None => Router::new(),
    }
}

/// The apps and app tokens, for the `/api` router behind the session.
pub fn api_router() -> Router<AppState> {
    apps::router()
}

/// The issuer: the public URL's origin, e.g. `https://hinoko.example.com`.
fn issuer(state: &AppState) -> Option<String> {
    state
        .public_url
        .as_ref()
        .map(|url| url.origin().ascii_serialization())
}

/// A random secret (client secret, code, token): 32 bytes, base64url.
fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// How secrets, codes and tokens are stored: they are random, a plain SHA-256 is enough.
fn hash(secret: &str) -> Vec<u8> {
    crate::accounts::auth::hash_token(secret)
}

/// The known scopes among `requested` (space-separated), in a stable order.
fn known_scopes(requested: &str) -> String {
    let requested: Vec<&str> = requested.split_ascii_whitespace().collect();
    SCOPES
        .iter()
        .filter(|s| requested.contains(s))
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Rotates the signing key when due and drops expired codes and tokens, every
/// hour while the provider is on.
pub async fn maintain(state: AppState) {
    if state.public_url.is_none() {
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(3_600));
    loop {
        tick.tick().await;
        match keys::rotate(&state.db, false).await {
            Ok(true) => tracing::info!("OpenID Connect signing key rotated"),
            Ok(false) => {}
            Err(err) => tracing::warn!(%err, "OpenID Connect key rotation failed"),
        }
        let now = Timestamp::now();
        for (what, query) in [
            ("codes", "DELETE FROM oidc_codes WHERE expires_at <= $1"),
            ("tokens", "DELETE FROM oidc_tokens WHERE expires_at <= $1"),
        ] {
            match sqlx::query(query).bind(now).execute(&state.db).await {
                Ok(done) if done.rows_affected() > 0 => {
                    tracing::info!(
                        rows = done.rows_affected(),
                        "pruned expired OpenID Connect {what}"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(%err, "OpenID Connect pruning failed"),
            }
        }
    }
}
