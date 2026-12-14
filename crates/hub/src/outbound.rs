//! Requests the hub sends to other services (an app's back-channel logout, a
//! notification channel): one `POST` over HTTP or HTTPS, and the status of
//! the answer. Redirects are not followed.

use std::sync::{Arc, OnceLock};

use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use url::Url;

/// Posts `body` to `url` with these extra headers; the status of the answer.
/// No timeout: the caller sets one.
pub async fn post(
    url: &Url,
    content_type: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> anyhow::Result<u16> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("no host in the URL"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("no port for the URL"))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let mut request = format!(
        "POST {target} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        // A line break would start another header, or the body.
        if [name, value].iter().any(|s| s.contains(['\r', '\n'])) {
            anyhow::bail!("a header holds a line break");
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    let mut request = request.into_bytes();
    request.extend_from_slice(body);

    let tcp = TcpStream::connect((bare, port)).await?;
    match url.scheme() {
        "https" => {
            let name = ServerName::try_from(bare.to_owned())?;
            let tls = TlsConnector::from(tls_config()).connect(name, tcp).await?;
            exchange(tls, &request).await
        }
        "http" => exchange(tcp, &request).await,
        other => anyhow::bail!("unsupported scheme {other}"),
    }
}

/// Sends the request and reads the status line of the answer.
async fn exchange<S>(mut stream: S, request: &[u8]) -> anyhow::Result<u16>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    stream.write_all(request).await?;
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
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// A server answering one request with `status`; what it received.
    async fn one_shot(status: u16) -> (Url, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "http://{}/hook?a=1",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let received = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                seen.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&seen);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|l| l.parse().ok())
                        .unwrap_or(0);
                    if body.len() >= length {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n");
            socket.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&seen).into_owned()
        });
        (url, received)
    }

    #[tokio::test]
    async fn posts_the_body_with_its_headers() {
        let (url, received) = one_shot(204).await;
        let status = post(&url, "application/json", &[("Title", "Disk")], b"{\"a\":1}")
            .await
            .unwrap();
        assert_eq!(status, 204);
        let request = received.await.unwrap();
        assert!(
            request.starts_with("POST /hook?a=1 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("\r\nContent-Type: application/json\r\n"));
        assert!(request.contains("\r\nContent-Length: 7\r\n"));
        assert!(request.contains("\r\nTitle: Disk\r\n"));
        assert!(request.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[tokio::test]
    async fn refuses_a_header_with_a_line_break() {
        let url = Url::parse("http://127.0.0.1:9/").unwrap();
        let err = post(&url, "text/plain", &[("Title", "a\r\nX: b")], b"")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("line break"));
    }
}
