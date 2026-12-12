//! OpenID Connect Back-Channel Logout 1.0: when a hub session ends, the apps
//! signed in from it are told, so they can end their own session.
//!
//! Every place that ends a hub session (sign-out, revocation, an app's own
//! sign-out, account removal, expiry) does the same two steps around its
//! `DELETE`: [`collect`] the grants of the sessions about to end, in the same
//! transaction (the grants go with the session), then [`notify`] once it has
//! committed. Deliveries run in the background: they never delay an answer.

use std::{sync::Arc, sync::OnceLock, time::Duration};

use chrono::{DateTime, Utc};
use rustls::{ClientConfig, pki_types::ServerName};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use url::Url;
use uuid::Uuid;

use super::{issuer, keys, random_secret};
use crate::state::AppState;

/// How long a logout token is valid; apps check `exp`.
const TOKEN_TTL: chrono::Duration = chrono::Duration::minutes(2);
/// Connecting, sending and reading the status line, per attempt.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Waits before the second and the third attempt; all within the token's life.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(8)];
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The hub sessions about to end.
pub enum Ended {
    /// One session, by id.
    Session(Uuid),
    /// One session, by the hash of its cookie token.
    Token(Vec<u8>),
    /// Every session of a user except one.
    OthersOf { user: Uuid, keep: Uuid },
    /// Every session of a user.
    User(Uuid),
    /// The sessions that expired by this time.
    Expired(DateTime<Utc>),
}

/// An app to tell, and what it was signed in with. The `sid` goes in the
/// token whether or not the app requires it.
#[derive(Debug, sqlx::FromRow)]
pub struct Notice {
    app_id: Uuid,
    /// The grant id: the `sid` of the app's ID tokens.
    grant_id: Uuid,
    /// The account: the `sub` of the app's ID tokens.
    user_id: Uuid,
    uri: String,
}

#[cfg(test)]
impl Notice {
    pub(super) fn for_test(app_id: Uuid, grant_id: Uuid, user_id: Uuid, uri: &str) -> Self {
        Self {
            app_id,
            grant_id,
            user_id,
            uri: uri.to_owned(),
        }
    }
}

/// The apps with a back-channel logout URI that were signed in from the
/// sessions in `ended`. Call it before deleting them, in the same transaction.
pub async fn collect<'e>(
    db: impl sqlx::PgExecutor<'e>,
    ended: &Ended,
) -> sqlx::Result<Vec<Notice>> {
    /// The grants of the sessions matching `$cond`, of apps with a URI.
    macro_rules! grants {
        ($cond:literal) => {
            concat!(
                "SELECT g.app_id, g.id AS grant_id, s.user_id, \
                 a.backchannel_logout_uri AS uri \
                 FROM oidc_grants g \
                 JOIN oidc_apps a ON a.id = g.app_id \
                 JOIN sessions s ON s.id = g.session_id \
                 WHERE a.backchannel_logout_uri IS NOT NULL AND ",
                $cond
            )
        };
    }
    match ended {
        Ended::Session(id) => {
            sqlx::query_as(grants!("s.id = $1"))
                .bind(id)
                .fetch_all(db)
                .await
        }
        Ended::Token(hash) => {
            sqlx::query_as(grants!("s.token_hash = $1"))
                .bind(hash)
                .fetch_all(db)
                .await
        }
        Ended::OthersOf { user, keep } => {
            sqlx::query_as(grants!("s.user_id = $1 AND s.id <> $2"))
                .bind(user)
                .bind(keep)
                .fetch_all(db)
                .await
        }
        Ended::User(id) => {
            sqlx::query_as(grants!("s.user_id = $1"))
                .bind(id)
                .fetch_all(db)
                .await
        }
        Ended::Expired(now) => {
            sqlx::query_as(grants!("s.expires_at <= $1"))
                .bind(now)
                .fetch_all(db)
                .await
        }
    }
}

/// Sends the logout tokens in the background, once the sessions have ended.
/// Nothing happens while the provider is off.
pub fn notify(state: &AppState, notices: Vec<Notice>) {
    if notices.is_empty() || state.public_url.is_none() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let Some(issuer) = issuer(&state) else {
            return;
        };
        let key = match keys::signing_key(&state.db).await {
            Ok(key) => key,
            Err(err) => {
                tracing::warn!(%err, "back-channel logout: no signing key");
                return;
            }
        };
        for notice in notices {
            let token = match logout_token(&key, &issuer, &notice) {
                Ok(token) => token,
                Err(err) => {
                    tracing::warn!(app = %notice.app_id, %err, "back-channel logout: signing failed");
                    continue;
                }
            };
            // One task per app: a slow one does not hold up the others.
            tokio::spawn(async move {
                if let Err(err) = deliver(&notice.uri, &token, &RETRY_DELAYS).await {
                    tracing::warn!(app = %notice.app_id, uri = %notice.uri, %err,
                        "back-channel logout failed");
                }
            });
        }
    });
}

/// The logout token of the OpenID Connect Back-Channel Logout specification:
/// signed like ID tokens, with `typ` `logout+jwt`, and never a `nonce`.
pub fn logout_token(
    key: &keys::SigningKey,
    issuer: &str,
    notice: &Notice,
) -> anyhow::Result<String> {
    let now = Utc::now();
    key.sign_typed(
        "logout+jwt",
        &json!({
            "iss": issuer,
            "aud": notice.app_id.to_string(),
            "iat": now.timestamp(),
            "exp": (now + TOKEN_TTL).timestamp(),
            "jti": random_secret(),
            "events": { EVENT: {} },
            "sub": notice.user_id.to_string(),
            "sid": notice.grant_id.to_string(),
        }),
    )
}

/// Posts the token, retrying after each delay while the failure may pass
/// (no answer, a server error, too many requests).
async fn deliver(uri: &str, token: &str, delays: &[Duration]) -> anyhow::Result<()> {
    let url = Url::parse(uri)?;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("logout_token", token)
        .finish();
    let mut delays = delays.iter();
    loop {
        let failure = match tokio::time::timeout(ATTEMPT_TIMEOUT, post(&url, &body)).await {
            Ok(Ok(status)) if (200..300).contains(&status) => return Ok(()),
            Ok(Ok(status)) if status < 500 && status != 429 => {
                anyhow::bail!("the app answered {status}")
            }
            Ok(Ok(status)) => anyhow::anyhow!("the app answered {status}"),
            Ok(Err(err)) => err,
            Err(_) => anyhow::anyhow!("no answer within {} s", ATTEMPT_TIMEOUT.as_secs()),
        };
        match delays.next() {
            Some(delay) => tokio::time::sleep(*delay).await,
            None => return Err(failure),
        }
    }
}

/// One `POST` with a form body; the status of the answer. Redirects are not
/// followed: the logout URI is registered as it is.
async fn post(url: &Url, body: &str) -> anyhow::Result<u16> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("no host in the URI"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("no port for the URI"))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: {authority}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let tcp = TcpStream::connect((bare, port)).await?;
    match url.scheme() {
        "https" => {
            let name = ServerName::try_from(bare.to_owned())?;
            let tls = TlsConnector::from(tls_config()).connect(name, tcp).await?;
            exchange(tls, &request).await
        }
        _ => exchange(tcp, &request).await,
    }
}

/// Sends the request and reads the status line of the answer.
async fn exchange<S>(mut stream: S, request: &str) -> anyhow::Result<u16>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 512];
    while !head.contains(&b'\n') && head.len() < 4096 {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    let line = String::from_utf8_lossy(&head);
    line.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("no HTTP answer"))
}

fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let config = ClientConfig::builder_with_provider(crate::domain_check::provider())
                .with_safe_default_protocol_versions()
                .expect("ring supports the default protocol versions")
                .with_root_certificates(crate::domain_check::roots())
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

#[cfg(test)]
pub(super) async fn deliver_for_test(
    uri: &str,
    token: &str,
    delays: &[Duration],
) -> anyhow::Result<()> {
    deliver(uri, token, delays).await
}
