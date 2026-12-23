//! Caddy's admin API, over its unix socket.

use std::{path::Path, time::Duration};

use super::Load;

/// Why an answer of Caddy's was not read.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub enum Unread {
    /// It is longer than the limit.
    TooLarge,
    /// Caddy did not answer, or refused: why.
    Failed(String),
}

impl From<Unread> for Load {
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::TooLarge => Load::Unreachable("Caddy's answer is too long".into()),
            Unread::Failed(message) => Load::Unreachable(message),
        }
    }
}

/// Sends `body` to `path`. With `force`, Caddy loads a configuration
/// even when it runs the same one already (`Cache-Control:
/// must-revalidate`).
#[cfg(unix)]
pub async fn post(
    socket: &Path,
    path: &str,
    body: &serde_json::Value,
    timeout: Duration,
    force: bool,
) -> Result<(), Load> {
    let body = bytes::Bytes::from(body.to_string());
    let answer = tokio::time::timeout(
        timeout,
        send_limited(socket, hyper::Method::POST, path, body, 1 << 20, force),
    )
    .await
    .map_err(|_| Load::Unreachable("Caddy did not answer in time".into()))??;
    let (status, body) = answer;
    if status.is_success() {
        return Ok(());
    }
    Err(Load::Refused(refusal(&body)))
}

#[cfg(unix)]
pub async fn get(socket: &Path, path: &str) -> Result<(), Load> {
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        send(socket, hyper::Method::GET, path, bytes::Bytes::new()),
    )
    .await
    .map_err(|_| Load::Unreachable("Caddy did not answer in time".into()))??;
    if answer.0.is_success() {
        Ok(())
    } else {
        Err(Load::Refused(refusal(&answer.1)))
    }
}

/// The text Caddy answers to `GET path`, up to `limit` bytes.
#[cfg(unix)]
pub async fn read(
    socket: &Path,
    path: &str,
    timeout: Duration,
    limit: usize,
) -> Result<String, Unread> {
    let (status, body) = tokio::time::timeout(
        timeout,
        send_limited(
            socket,
            hyper::Method::GET,
            path,
            bytes::Bytes::new(),
            limit,
            false,
        ),
    )
    .await
    .map_err(|_| Unread::Failed("Caddy did not answer in time".into()))??;
    if !status.is_success() {
        return Err(Unread::Failed(refusal(&body)));
    }
    String::from_utf8(body.to_vec()).map_err(|e| Unread::Failed(e.to_string()))
}

#[cfg(unix)]
async fn send(
    socket: &Path,
    method: hyper::Method,
    path: &str,
    body: bytes::Bytes,
) -> Result<(hyper::StatusCode, bytes::Bytes), Load> {
    send_limited(socket, method, path, body, 1 << 20, false)
        .await
        .map_err(Load::from)
}

#[cfg(unix)]
async fn send_limited(
    socket: &Path,
    method: hyper::Method,
    path: &str,
    body: bytes::Bytes,
    limit: usize,
    force: bool,
) -> Result<(hyper::StatusCode, bytes::Bytes), Unread> {
    use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
    use hyper_util::rt::TokioIo;

    let unreachable = |err: &dyn std::fmt::Display| Unread::Failed(err.to_string());
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| unreachable(&e))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| unreachable(&e))?;
    let connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    // The socket checks no origin; an empty Host is still refused.
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(hyper::header::HOST, "localhost")
        .header(hyper::header::CONTENT_TYPE, "application/json");
    if force {
        request = request.header(hyper::header::CACHE_CONTROL, "must-revalidate");
    }
    let request = request.body(Full::new(body)).map_err(|e| unreachable(&e))?;
    let result = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| unreachable(&e))?;
        let status = response.status();
        let body = Limited::new(response.into_body(), limit)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<LengthLimitError>() {
                    Unread::TooLarge
                } else {
                    unreachable(&e)
                }
            })?
            .to_bytes();
        Ok((status, body))
    }
    .await;
    connection.abort();
    result
}

#[cfg(not(unix))]
pub async fn post(
    _socket: &Path,
    _path: &str,
    _body: &serde_json::Value,
    _timeout: Duration,
    _force: bool,
) -> Result<(), Load> {
    Err(Load::Unreachable(
        "Caddy is reached through a unix socket".into(),
    ))
}

#[cfg(not(unix))]
pub async fn get(_socket: &Path, _path: &str) -> Result<(), Load> {
    Err(Load::Unreachable(
        "Caddy is reached through a unix socket".into(),
    ))
}

#[cfg(not(unix))]
pub async fn read(
    _socket: &Path,
    _path: &str,
    _timeout: Duration,
    _limit: usize,
) -> Result<String, Unread> {
    Err(Unread::Failed(
        "Caddy is reached through a unix socket".into(),
    ))
}

/// What Caddy said when refusing: its `error`, or its answer.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn refusal(body: &[u8]) -> String {
    #[derive(serde::Deserialize)]
    struct Refusal {
        error: String,
    }
    match serde_json::from_slice::<Refusal>(body) {
        Ok(r) => r.error,
        Err(_) => String::from_utf8_lossy(body).trim().to_owned(),
    }
}
