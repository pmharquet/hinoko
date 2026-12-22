//! Serves the hub's HTTP connections, as `axum::serve` does, with one more
//! rule: once the hub has a public URL (`HINOKO_PUBLIC_URL`), a request for
//! another host gets no answer at all, its connection is closed. A page of
//! another site whose name was pointed at the hub (DNS rebinding) cannot talk
//! to it, and the hub does not tell what it is. A route may refuse a request
//! the same way with [`unanswered`].

use std::{
    convert::Infallible,
    fmt,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::pin,
    sync::Arc,
};

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Request, Uri},
    response::Response,
    serve::Listener,
};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::sync::watch;
use tower::ServiceExt;
use url::Host;

use crate::accounts::auth::{ClientAddr, request_host};

/// The hosts a request may name when the hub has a public URL.
#[derive(Debug, Clone)]
pub struct Hosts {
    /// The public URL's host.
    public: Host<String>,
    /// The hub's tunnel address, in VPN mode: devices and agents reach it there.
    tunnel: Option<Ipv4Addr>,
    /// Read the host a reverse proxy received (`X-Forwarded-Host`).
    trust_proxy: bool,
}

impl Hosts {
    pub fn new(public_url: &url::Url, tunnel: Option<Ipv4Addr>, trust_proxy: bool) -> Option<Self> {
        Some(Self {
            public: public_url.host()?.to_owned(),
            tunnel,
            trust_proxy,
        })
    }

    /// Whether the hub answers a request with these headers and URI: every
    /// host it names (its `Host` or the proxy's `X-Forwarded-Host`, and the
    /// URI's authority) must be one of the hub's, whatever the port:
    /// - the public URL's;
    /// - a loopback address or `localhost` (a tunnel such as `ssh -L`, a
    ///   reverse proxy on the same machine);
    /// - a name without a dot, such as the Compose service `hub` the bundled
    ///   agent and apps in the same Compose network use; DNS rebinding needs
    ///   a public name;
    /// - the hub's tunnel address, in VPN mode.
    pub fn allow(&self, headers: &HeaderMap, uri: &Uri) -> bool {
        let names = [
            request_host(headers, self.trust_proxy),
            uri.authority().map(|a| a.as_str()),
        ];
        names.iter().any(Option::is_some)
            && names
                .into_iter()
                .flatten()
                .all(|name| host_of(name).is_some_and(|host| self.allows(&host)))
    }

    fn allows(&self, host: &Host<String>) -> bool {
        if *host == self.public {
            return true;
        }
        match host {
            Host::Domain(name) => !name.contains('.') || name.ends_with(".localhost"),
            Host::Ipv4(ip) => ip.is_loopback() || Some(*ip) == self.tunnel,
            Host::Ipv6(ip) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        }
    }
}

/// The host of `host[:port]`, without the dot that may end a full name.
fn host_of(authority: &str) -> Option<Host<String>> {
    let authority = authority.trim();
    let host = match authority.strip_prefix('[') {
        Some(rest) => &authority[..rest.find(']')? + 2],
        None => authority.split(':').next()?,
    };
    Host::parse(host.strip_suffix('.').unwrap_or(host)).ok()
}

/// What the service answers hyper for a request it refuses: hyper then
/// closes the connection without writing anything.
#[derive(Debug)]
struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("request refused")
    }
}

impl std::error::Error for Refused {}

/// Marks a response never to be sent: its connection is closed instead.
#[derive(Debug, Clone, Copy)]
pub struct Unanswered;

/// What a route answers to refuse a request without a word: [`serve`]
/// closes the connection, and sends neither this empty response nor
/// anything else.
pub fn unanswered() -> Response {
    let mut response = Response::new(Body::empty());
    response.extensions_mut().insert(Unanswered);
    response
}

/// Serves `app` on the connections of `listener` until `signal`, then waits
/// for the requests in progress. Each request carries its TCP peer
/// ([`ClientAddr`]); with `hosts`, those for another host are closed
/// unanswered.
pub async fn serve<L>(
    mut listener: L,
    app: Router,
    hosts: Option<Hosts>,
    signal: impl Future<Output = ()>,
) where
    L: Listener<Addr = SocketAddr>,
{
    let hosts = hosts.map(Arc::new);
    // Dropping `stop_rx` tells the connections to finish; each holds a
    // `running_rx` until it is done.
    let (stop_tx, stop_rx) = watch::channel(());
    let (running_tx, running_rx) = watch::channel(());
    let mut signal = pin!(signal);
    loop {
        let (io, addr) = tokio::select! {
            conn = listener.accept() => conn,
            () = &mut signal => break,
        };
        let app = app.clone();
        let hosts = hosts.clone();
        let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
            let refused = hosts
                .as_deref()
                .is_some_and(|hosts| !hosts.allow(req.headers(), req.uri()));
            if refused {
                tracing::debug!(%addr, "connection closed: request for another host");
            }
            req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
            let app = app.clone();
            async move {
                if refused {
                    return Err(Refused);
                }
                let response = app
                    .oneshot(req)
                    .await
                    .unwrap_or_else(|err: Infallible| match err {});
                if response.extensions().get::<Unanswered>().is_some() {
                    tracing::debug!(%addr, "connection closed: request refused");
                    return Err(Refused);
                }
                Ok(response)
            }
        });
        let stop_tx = stop_tx.clone();
        let running_rx = running_rx.clone();
        tokio::spawn(async move {
            let builder = hyper::server::conn::http1::Builder::new();
            let mut conn = pin!(
                builder
                    .serve_connection(TokioIo::new(io), service)
                    .with_upgrades()
            );
            let mut stopping = false;
            loop {
                tokio::select! {
                    result = conn.as_mut() => {
                        if let Err(err) = result {
                            tracing::trace!(%addr, %err, "connection ended");
                        }
                        break;
                    }
                    () = stop_tx.closed(), if !stopping => {
                        stopping = true;
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(running_rx);
        });
    }
    drop(listener);
    drop(stop_rx);
    drop(running_rx);
    running_tx.closed().await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::{http::header, routing::get};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::oneshot,
    };

    use super::*;

    fn hosts(public: &str, tunnel: Option<Ipv4Addr>, trust_proxy: bool) -> Hosts {
        Hosts::new(&url::Url::parse(public).unwrap(), tunnel, trust_proxy).unwrap()
    }

    fn allowed(hosts: &Hosts, host: &str) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, host.parse().unwrap());
        hosts.allow(&headers, &Uri::from_static("/api/auth/status"))
    }

    #[test]
    fn answers_only_the_hubs_own_hosts() {
        let tunnel = Ipv4Addr::new(10, 73, 0, 1);
        let h = hosts("https://hinoko.example.com", Some(tunnel), false);
        for host in [
            "hinoko.example.com",
            "HINOKO.example.com:443",
            "hinoko.example.com.",
            "hinoko.example.com:8080",
            "localhost:8080",
            "app.localhost",
            "127.0.0.1:8080",
            "127.0.0.2",
            "[::1]:8080",
            "[::ffff:127.0.0.1]",
            "hub:8080",
            "10.73.0.1:8080",
        ] {
            assert!(allowed(&h, host), "{host}");
        }
        for host in [
            "other.example.com",
            "example.com",
            "hinoko.example.com.evil.test",
            "evil.test@hinoko.example.com",
            "203.0.113.7:8080",
            "10.73.0.2:8080",
            "[2001:db8::1]:8080",
            "",
        ] {
            assert!(!allowed(&h, host), "{host}");
        }
        // No host at all.
        assert!(!h.allow(&HeaderMap::new(), &Uri::from_static("/")));
        // An absolute URI must name the hub too.
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "hinoko.example.com".parse().unwrap());
        assert!(!h.allow(&headers, &Uri::from_static("http://evil.test/")));
        assert!(h.allow(&headers, &Uri::from_static("http://hinoko.example.com/")));
        // Without VPN mode the tunnel address is not the hub's.
        let h = hosts("https://hinoko.example.com", None, false);
        assert!(!allowed(&h, "10.73.0.1:8080"));
        // A public URL may be an address.
        let h = hosts("http://192.168.1.10:8080", None, false);
        assert!(allowed(&h, "192.168.1.10:8080"));
        assert!(!allowed(&h, "192.168.1.11:8080"));
    }

    #[test]
    fn reads_the_host_the_proxy_received_only_when_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "127.0.0.1:8080".parse().unwrap());
        headers.insert("x-forwarded-host", "evil.test".parse().unwrap());
        let uri = Uri::from_static("/");
        assert!(hosts("https://hinoko.example.com", None, false).allow(&headers, &uri));
        assert!(!hosts("https://hinoko.example.com", None, true).allow(&headers, &uri));
        headers.insert("x-forwarded-host", "hinoko.example.com".parse().unwrap());
        assert!(hosts("https://hinoko.example.com", None, true).allow(&headers, &uri));
    }

    /// Sends `request` to `addr` and returns everything it answers.
    async fn exchange(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        // A reset connection reads as an error: nothing was answered either.
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
            .await
            .expect("the hub neither answered nor closed the connection");
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn closes_requests_for_another_host_unanswered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/peer",
            get(
                |ConnectInfo(ClientAddr(peer)): ConnectInfo<ClientAddr>| async move {
                    peer.ip().to_string()
                },
            ),
        );
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve(
            listener,
            app,
            Some(hosts("https://hinoko.example.com", None, false)),
            async {
                stopped.await.ok();
            },
        ));

        let answer = exchange(
            addr,
            "GET /peer HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(answer, "");
        let answer = exchange(
            addr,
            "GET /peer HTTP/1.1\r\nHost: hinoko.example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        // The handler sees the TCP peer.
        assert!(answer.ends_with("127.0.0.1"), "{answer}");

        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server did not stop")
            .unwrap();
    }

    #[tokio::test]
    async fn closes_a_refused_request_unanswered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/refused", get(|| async { unanswered() }))
            .route("/", get(|| async { "ok" }));
        tokio::spawn(serve(listener, app, None, std::future::pending()));
        let answer = exchange(
            addr,
            "GET /refused HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(answer, "");
        let answer = exchange(
            addr,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }

    #[tokio::test]
    async fn answers_any_host_without_a_public_url() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/", get(|| async { "ok" }));
        tokio::spawn(serve(listener, app, None, std::future::pending()));
        let answer = exchange(
            addr,
            "GET / HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
}
