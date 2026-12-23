//! The sign-in gate of the reverse proxy: Caddy asks it about each request
//! for a protected domain (see `proxy::config::caddy_config`), on a unix
//! socket in the proxy's folder that root alone can open (`gate/gate.sock`,
//! mode 0600).
//!
//! - `GET /check`, for each request (Caddy's `forward_auth`): 200 with
//!   `X-Hinoko-User` for a visitor whose gate cookie the hub knows, or for a
//!   request with an access token of the project in `X-Hinoko-Token` (the
//!   user is then `token:<name>`); else a redirect to the hub's sign-in for a
//!   page (GET or HEAD), 401 otherwise.
//! - `GET /callback?code=…`, the callback path of the domain: redeems the
//!   hub's single-use code for the domain's own cookie, then goes back to the
//!   page asked for.
//!
//! Both ask the hub over the agent's connection (`AgentMessage::Gate`); its
//! answers about a cookie or a token are kept a few seconds. Without the hub, nothing
//! goes through (503).
//!
//! A request turned away is an attempt to get in (`attacks`): a wrong access
//! token, a call that is not a page without a session, a wrong sign-in code.
//! A page sent to sign in is not: that is how a visitor signs in.
// The socket's server is unix only.
#![cfg_attr(not(unix), allow(dead_code))]

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use hinoko_protocol::{
    AgentMessage, AttackKind, GATE_CALLBACK, GATE_COOKIE, GATE_TOKEN_HEADER, GATE_TOKEN_PREFIX,
    GATE_USER_HEADER, GateAnswer, GateQuery, Timestamp,
};
use http_body_util::Full;
use hyper::{HeaderMap, Response, StatusCode, header};
use tokio::sync::{mpsc, oneshot};

use crate::attacks::{self, Attacks, Target};

/// Where the socket is, under the proxy's folder.
pub const SOCKET: &str = "gate/gate.sock";
/// How long an answer about a cookie or a token is kept: how long a
/// signed-out visitor, or a revoked token, may still go through.
const CACHE_TTL: Duration = Duration::from_secs(5);
/// Answers kept at most; past it, they are all forgotten.
const CACHE_MAX: usize = 10_000;
/// How long the hub has to answer.
const HUB_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest page address sent to the hub's sign-in.
const MAX_URI: usize = 2000;

/// What a request shows the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Credential {
    /// The token of a browser's gate cookie.
    Cookie,
    /// An access token of the project, sent by a script.
    Token,
}

/// The hub's answers: (what, host, token) → the user, if allowed, and when
/// the hub said so.
type Answers = HashMap<(Credential, String, String), (Option<String>, Instant)>;

/// The gate, across the connections to the hub.
#[derive(Default)]
pub struct Gate {
    /// Where visitors who are not signed in go: the hub's, from the last
    /// configuration of the proxy.
    entry: Mutex<Option<String>>,
    /// The connection to the hub, when there is one.
    hub: Mutex<Option<mpsc::UnboundedSender<AgentMessage>>>,
    /// Questions waiting for the hub's answer.
    pending: Mutex<HashMap<u64, oneshot::Sender<GateAnswer>>>,
    next_id: AtomicU64,
    cache: Mutex<Answers>,
    /// Where the requests turned away go.
    attacks: Arc<Attacks>,
    /// The socket's server.
    #[cfg(unix)]
    server: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// The parts of a request the gate reads.
pub struct Asked<'a> {
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a HeaderMap,
}

impl Gate {
    /// A gate telling the requests it turns away to `attacks`.
    pub fn new(attacks: Arc<Attacks>) -> Self {
        Self {
            attacks,
            ..Self::default()
        }
    }

    /// A connection to the hub opened: questions go there.
    pub fn connected(&self, out: mpsc::UnboundedSender<AgentMessage>) {
        *self.hub.lock().expect("gate lock poisoned") = Some(out);
    }

    /// The connection closed: questions left fail.
    pub fn disconnected(&self) {
        *self.hub.lock().expect("gate lock poisoned") = None;
        self.pending.lock().expect("gate lock poisoned").clear();
    }

    /// The hub answered question `id`.
    pub fn answered(&self, id: u64, answer: GateAnswer) {
        let waiting = self.pending.lock().expect("gate lock poisoned").remove(&id);
        if let Some(waiting) = waiting {
            let _ = waiting.send(answer);
        }
    }

    /// Where visitors who are not signed in go, from the proxy's configuration.
    pub fn set_entry(&self, entry: Option<String>) {
        *self.entry.lock().expect("gate lock poisoned") = entry;
    }

    /// Asks the hub; none when it is not connected or does not answer.
    async fn ask(&self, query: GateQuery) -> Option<GateAnswer> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .expect("gate lock poisoned")
            .insert(id, tx);
        let sent = self
            .hub
            .lock()
            .expect("gate lock poisoned")
            .as_ref()
            .is_some_and(|out| out.send(AgentMessage::Gate { id, query }).is_ok());
        let answer = if sent {
            tokio::time::timeout(HUB_TIMEOUT, rx)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        self.pending.lock().expect("gate lock poisoned").remove(&id);
        answer
    }

    /// The user a cookie or an access token of `host` stands for, if the hub
    /// lets them through; `Err` when the hub cannot say.
    async fn user(
        &self,
        credential: Credential,
        host: &str,
        token: &str,
    ) -> Result<Option<String>, ()> {
        let key = (credential, host.to_owned(), token.to_owned());
        if let Some((user, at)) = self.cache.lock().expect("gate lock poisoned").get(&key)
            && at.elapsed() < CACHE_TTL
        {
            return Ok(user.clone());
        }
        let (host, token) = (key.1.clone(), key.2.clone());
        let query = match credential {
            Credential::Cookie => GateQuery::Check { host, token },
            Credential::Token => GateQuery::Token { host, token },
        };
        let user = match self.ask(query).await.ok_or(())? {
            GateAnswer::Allowed { username } => Some(username),
            _ => None,
        };
        let mut cache = self.cache.lock().expect("gate lock poisoned");
        if cache.len() >= CACHE_MAX {
            cache.clear();
        }
        cache.insert(key, (user.clone(), Instant::now()));
        Ok(user)
    }

    /// Answers a request of Caddy's.
    pub async fn respond(&self, asked: &Asked<'_>) -> Response<Full<Bytes>> {
        let Some(host) = host(asked.headers) else {
            return status(StatusCode::FORBIDDEN);
        };
        match asked.path {
            "/check" => self.check(&host, asked.headers).await,
            "/callback" => self.callback(&host, asked).await,
            _ => status(StatusCode::NOT_FOUND),
        }
    }

    async fn check(&self, host: &str, headers: &HeaderMap) -> Response<Full<Bytes>> {
        // A browser's cookie first, then a script's token: either lets the
        // request through, whatever its method.
        let cookie = cookie(headers, GATE_COOKIE)
            .filter(|t| is_token(t))
            .map(|t| (Credential::Cookie, t));
        let token = header_str(headers, GATE_TOKEN_HEADER)
            .filter(|t| is_access_token(t))
            .map(|t| (Credential::Token, t));
        let mut wrong_token = false;
        for (credential, token) in cookie.into_iter().chain(token) {
            match self.user(credential, host, token).await {
                Ok(Some(user)) => {
                    let mut response = status(StatusCode::OK);
                    if let Ok(value) = encode_user(&user).parse() {
                        response.headers_mut().insert(GATE_USER_HEADER, value);
                    }
                    return response;
                }
                Ok(None) => wrong_token |= credential == Credential::Token,
                Err(()) => return status(StatusCode::SERVICE_UNAVAILABLE),
            }
        }
        // A page: off to sign in. Anything else (a form, a script's call)
        // could not come back to where it was.
        let method = header_str(headers, "x-forwarded-method").unwrap_or("GET");
        let uri = header_str(headers, "x-forwarded-uri")
            .filter(|u| u.starts_with('/') && u.len() <= MAX_URI)
            .unwrap_or("/");
        let entry = self.entry.lock().expect("gate lock poisoned").clone();
        let page = matches!(method, "GET" | "HEAD") && entry.is_some();
        if wrong_token || !page {
            self.refused(host, headers, uri);
        }
        match entry {
            Some(entry) if page => {
                let page = format!("https://{host}{uri}");
                redirect(&format!("{entry}?url={}", encode(&page)))
            }
            _ => status(StatusCode::UNAUTHORIZED),
        }
    }

    async fn callback(&self, host: &str, asked: &Asked<'_>) -> Response<Full<Bytes>> {
        let code = asked
            .query
            .unwrap_or_default()
            .split('&')
            .find_map(|pair| pair.strip_prefix("code="))
            .filter(|c| is_token(c));
        let Some(code) = code else {
            self.refused(host, asked.headers, GATE_CALLBACK);
            return status(StatusCode::FORBIDDEN);
        };
        let client = header_str(asked.headers, "x-forwarded-for")
            .and_then(|f| f.rsplit(',').next())
            .map(|c| c.trim().to_owned());
        let user_agent = header_str(asked.headers, header::USER_AGENT.as_str()).map(str::to_owned);
        let query = GateQuery::Redeem {
            host: host.to_owned(),
            code: code.to_owned(),
            client,
            user_agent,
        };
        match self.ask(query).await {
            Some(GateAnswer::Redeemed {
                token,
                max_age_secs,
                path,
            }) if is_token(&token) => {
                let mut response = redirect(if is_local_path(&path) { &path } else { "/" });
                let cookie = format!(
                    "{GATE_COOKIE}={token}; Path=/; Max-Age={max_age_secs}; Secure; HttpOnly; SameSite=Lax"
                );
                if let Ok(value) = cookie.parse() {
                    response.headers_mut().insert(header::SET_COOKIE, value);
                }
                response
            }
            Some(_) => {
                self.refused(host, asked.headers, GATE_CALLBACK);
                status(StatusCode::FORBIDDEN)
            }
            None => status(StatusCode::SERVICE_UNAVAILABLE),
        }
    }

    /// Tells a request turned away, from the visitor Caddy names.
    fn refused(&self, host: &str, headers: &HeaderMap, uri: &str) {
        let Some(address) = header_str(headers, "x-forwarded-for")
            .and_then(|f| f.rsplit(',').next())
            .and_then(attacks::address)
        else {
            return;
        };
        let target = Target {
            path: uri.split(['?', '#']).next(),
            host: Some(host),
            ..Target::default()
        };
        let now = Timestamp::now();
        self.attacks
            .record(now, AttackKind::GateRefused, address, target, 1);
    }
}

#[cfg(unix)]
mod server {
    use std::{path::Path, sync::Arc};

    use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixListener;

    use super::{Asked, Gate, SOCKET};

    impl Gate {
        /// Listens on the socket under the proxy's folder `dir`, unless it
        /// already does.
        pub fn listen(self: &Arc<Self>, dir: &Path) -> std::io::Result<()> {
            let socket = dir.join(SOCKET);
            let mut server = self.server.lock().expect("gate lock poisoned");
            if server.as_ref().is_some_and(|s| !s.is_finished()) && socket.exists() {
                return Ok(());
            }
            if let Some(old) = server.take() {
                old.abort();
            }
            let folder = socket.parent().expect("the socket is in a folder");
            std::fs::create_dir_all(folder)?;
            crate::proxy::restrict(folder);
            match std::fs::remove_file(&socket) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
                _ => {}
            }
            let listener = UnixListener::bind(&socket)?;
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
            }
            tracing::info!(socket = %socket.display(), "sign-in gate listening");
            let gate = Arc::clone(self);
            *server = Some(tokio::spawn(async move {
                loop {
                    let stream = match listener.accept().await {
                        Ok((stream, _)) => stream,
                        Err(err) => {
                            tracing::warn!(%err, "sign-in gate cannot accept");
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let gate = Arc::clone(&gate);
                    tokio::spawn(async move {
                        let service = service_fn(move |request: Request<Incoming>| {
                            let gate = Arc::clone(&gate);
                            async move {
                                let asked = Asked {
                                    path: request.uri().path(),
                                    query: request.uri().query(),
                                    headers: request.headers(),
                                };
                                Ok::<_, std::convert::Infallible>(gate.respond(&asked).await)
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }));
            Ok(())
        }
    }
}

#[cfg(not(unix))]
impl Gate {
    /// Unix sockets only: the agent runs on Linux.
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    pub fn listen(self: &std::sync::Arc<Self>, _dir: &std::path::Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// The host asked for, lowercase, without port: what Caddy matched on.
fn host(headers: &HeaderMap) -> Option<String> {
    let host = header_str(headers, "x-forwarded-host")?;
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid.then(|| host.to_ascii_lowercase())
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// The value of the cookie `name`, from every `Cookie` header.
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name).then_some(value)
        })
}

/// A token or code as the hub makes them.
fn is_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// An access token as the hub makes them: `hk_` and a token.
fn is_access_token(value: &str) -> bool {
    value.strip_prefix(GATE_TOKEN_PREFIX).is_some_and(is_token)
}

/// A path of the same site: `/…`, but neither `//…` nor with a backslash.
fn is_local_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.bytes().any(|b| b.is_ascii_control())
}

/// A username as a header holds it: printable ASCII as is, anything else
/// (and `%`) percent-encoded as UTF-8.
fn encode_user(user: &str) -> String {
    let mut out = String::with_capacity(user.len());
    for b in user.bytes() {
        if b.is_ascii_graphic() && b != b'%' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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

/// An empty answer that no cache keeps.
fn status(code: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = code;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn redirect(location: &str) -> Response<Full<Bytes>> {
    let mut response = status(StatusCode::FOUND);
    if let Ok(value) = location.parse() {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

#[cfg(test)]
mod tests;
