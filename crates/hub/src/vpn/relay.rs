//! Protected domains inside the tunnel (`HINOKO_VPN_ONLY`): the hub relays
//! the HTTPS connections that devices of the tunnel open to its own tunnel
//! address (where the tunnel's DNS sends those names, see `dns`) to the
//! reverse proxy of the domain's server, which serves them to the hub's
//! connections alone (`ProxyConfig::tunnel`).
//!
//! The relay reads the name the browser asks for in its TLS hello, without
//! decrypting anything, and passes the connection on as it is, behind a
//! PROXY protocol header that tells the proxy who the visitor is. A name it
//! does not relay, or anything but a TLS hello, is closed without an answer.
//!
//! Devices keep routing only the hub's address through the tunnel: the
//! servers are reached by the hub, through the tunnel (their peer address)
//! or, for the hub's own machine, through its container's gateway.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, RwLock},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use uuid::Uuid;

use super::{net::Ipv4Net, zones::Zones};

/// The port the relay listens on, and the one it reaches proxies on.
pub const HTTPS_PORT: u16 = 443;
/// How long a client has to send its TLS hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest TLS hello read; a real one is a few kilobytes at most.
const MAX_HELLO: usize = 64 * 1024;
/// Connections relayed at once; more are closed.
const MAX_CONNECTIONS: usize = 1_024;

/// Where the relay sends each name: the names a server's proxy serves inside
/// the tunnel, and how the hub reaches that proxy. Only names under the
/// tunnel's zones, whatever a server serves.
#[derive(Default)]
pub struct Routes {
    servers: RwLock<HashMap<Uuid, Target>>,
    zones: RwLock<Zones>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Where the hub reaches the server's proxy.
    pub dial: Ipv4Addr,
    /// Names, and wildcards covering one label below them.
    pub hostnames: Vec<String>,
}

impl Routes {
    /// What the server's proxy serves inside the tunnel now; none: nothing.
    pub fn set(&self, server_id: Uuid, target: Option<Target>) {
        let mut servers = self.servers.write().expect("tunnel routes lock poisoned");
        match target.filter(|t| !t.hostnames.is_empty()) {
            Some(target) => servers.insert(server_id, target),
            None => servers.remove(&server_id),
        };
    }

    /// The tunnel's zones, as the operator declared them now.
    pub fn set_zones(&self, zones: Zones) {
        *self.zones.write().expect("tunnel zones lock poisoned") = zones;
    }

    /// Whether `hostname` is under the tunnel's zones.
    pub fn covers(&self, hostname: &str) -> bool {
        self.zones
            .read()
            .expect("tunnel zones lock poisoned")
            .covers(hostname)
    }

    /// Whether the server's proxy serves names inside the tunnel.
    pub fn serves(&self, server_id: Uuid) -> bool {
        self.servers
            .read()
            .expect("tunnel routes lock poisoned")
            .contains_key(&server_id)
    }

    /// Where to relay `name`: a server naming it outright, else one with a
    /// wildcard right above it; nowhere when it is outside the zones.
    pub fn dial(&self, name: &str) -> Option<Ipv4Addr> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        // A wildcard is a pattern, not a name anyone may ask for.
        if name.contains('*') || !self.covers(&name) {
            return None;
        }
        let servers = self.servers.read().expect("tunnel routes lock poisoned");
        let exact = servers.values().find(|t| t.hostnames.contains(&name));
        if let Some(target) = exact {
            return Some(target.dial);
        }
        let (label, base) = name.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        let wildcard = format!("*.{base}");
        servers
            .values()
            .find(|t| t.hostnames.contains(&wildcard))
            .map(|t| t.dial)
    }
}

/// Accepts connections on the hub's tunnel address and relays them, for as
/// long as the hub runs. Only peers of the tunnel (and the hub itself) are
/// served.
pub async fn serve(listener: TcpListener, tunnel: Ipv4Net, routes: Arc<Routes>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                tracing::debug!(%err, "tunnel relay: accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !tunnel.contains_ip(peer.ip()) && !peer.ip().is_loopback() {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            tracing::debug!(%peer, "tunnel relay: too many connections");
            continue;
        };
        let routes = routes.clone();
        tokio::spawn(async move {
            if let Err(err) = relay(stream, peer, &routes, HTTPS_PORT).await {
                tracing::debug!(%err, %peer, "tunnel relay: connection ended");
            }
            drop(slot);
        });
    }
}

/// Relays one connection to `port` of the proxy serving the name it asks for.
async fn relay(
    mut inbound: TcpStream,
    peer: SocketAddr,
    routes: &Routes,
    port: u16,
) -> anyhow::Result<()> {
    let local = inbound.local_addr()?;
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (unmapped(peer), unmapped(local)) else {
        return Ok(());
    };
    let Ok(Ok(Some((hello, name)))) = timeout(HELLO_TIMEOUT, read_hello(&mut inbound)).await else {
        return Ok(());
    };
    let Some(dial) = routes.dial(&name) else {
        return Ok(());
    };
    let mut outbound = timeout(CONNECT_TIMEOUT, TcpStream::connect((dial, port))).await??;
    let mut head = proxy_header(peer, local).to_vec();
    head.extend_from_slice(&hello);
    outbound.write_all(&head).await?;
    tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await?;
    Ok(())
}

fn unmapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        v4 => v4,
    }
}

/// The PROXY protocol (version 2) header of a TCP connection over IPv4 from
/// `source` to `destination`.
pub fn proxy_header(source: SocketAddrV4, destination: SocketAddrV4) -> [u8; 28] {
    let mut header = [0u8; 28];
    header[..12].copy_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    // Version 2, PROXY command; TCP over IPv4; 12 bytes of addresses.
    header[12] = 0x21;
    header[13] = 0x11;
    header[14..16].copy_from_slice(&12u16.to_be_bytes());
    header[16..20].copy_from_slice(&source.ip().octets());
    header[20..24].copy_from_slice(&destination.ip().octets());
    header[24..26].copy_from_slice(&source.port().to_be_bytes());
    header[26..28].copy_from_slice(&destination.port().to_be_bytes());
    header
}

/// Reads the client's TLS hello, which may span several records: the bytes
/// read, to pass on as they are, and the name it asks for. None when the
/// client sends anything else, or no name.
async fn read_hello(stream: &mut TcpStream) -> anyhow::Result<Option<(Vec<u8>, String)>> {
    let mut raw = Vec::new();
    let mut handshake = Vec::new();
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        // A handshake record, of a sensible size.
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != 22 || header[1] != 3 || len == 0 || len > 16_384 + 256 {
            return Ok(None);
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        raw.extend_from_slice(&header);
        raw.extend_from_slice(&body);
        handshake.extend_from_slice(&body);
        if raw.len() > MAX_HELLO {
            return Ok(None);
        }
        if handshake.len() < 4 {
            continue;
        }
        // A client hello.
        if handshake[0] != 1 {
            return Ok(None);
        }
        let hello_len = usize::from(handshake[1]) << 16
            | usize::from(handshake[2]) << 8
            | usize::from(handshake[3]);
        if handshake.len() >= 4 + hello_len {
            return Ok(server_name(&handshake[4..4 + hello_len]).map(|name| (raw, name)));
        }
    }
}

/// The host name of a client hello's `server_name` extension, lowercase.
pub fn server_name(hello: &[u8]) -> Option<String> {
    let mut r = Reader(hello);
    r.skip(2 + 32)?; // version, random
    let session = r.u8()?;
    r.skip(usize::from(session))?;
    let suites = r.u16()?;
    r.skip(usize::from(suites))?;
    let compression = r.u8()?;
    r.skip(usize::from(compression))?;
    let len = r.u16()?;
    let mut extensions = Reader(r.take(usize::from(len))?);
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let len = extensions.u16()?;
        let mut data = Reader(extensions.take(usize::from(len))?);
        if kind != 0 {
            continue;
        }
        let len = data.u16()?;
        let mut names = Reader(data.take(usize::from(len))?);
        while !names.0.is_empty() {
            let name_type = names.u8()?;
            let len = names.u16()?;
            let name = names.take(usize::from(len))?;
            if name_type == 0 {
                let name = std::str::from_utf8(name).ok()?;
                let valid = !name.is_empty()
                    && name.len() <= 253
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
                return valid.then(|| name.to_ascii_lowercase());
            }
        }
        return None;
    }
    None
}

/// Reads big-endian fields off the front of a byte slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::{ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName};

    use super::*;
    use crate::vpn::zones;

    /// The first flight of a real TLS client asking for `name`.
    #[allow(deprecated)] // `ring` without post-quantum key exchange: enough for a hello
    fn client_hello(name: &str) -> Vec<u8> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut conn = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from(name.to_owned()).unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    /// Routes under the zone `example.com`.
    fn zoned() -> Routes {
        let routes = Routes::default();
        routes.set_zones(zones::for_tests(&["example.com"]));
        routes
    }

    fn routes() -> Routes {
        let routes = zoned();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        routes.set(
            a,
            Some(Target {
                dial: Ipv4Addr::new(10, 73, 0, 2),
                hostnames: vec!["*.apps.example.com".into(), "admin.example.com".into()],
            }),
        );
        routes.set(
            b,
            Some(Target {
                dial: Ipv4Addr::new(10, 73, 0, 3),
                hostnames: vec!["one.apps.example.com".into()],
            }),
        );
        routes
    }

    #[test]
    fn reads_the_name_of_a_real_client_hello() {
        let flight = client_hello("Admin.Example.com");
        // Past the record header and the handshake header.
        let len =
            usize::from(flight[6]) << 16 | usize::from(flight[7]) << 8 | usize::from(flight[8]);
        assert_eq!(
            server_name(&flight[9..9 + len]).as_deref(),
            Some("admin.example.com")
        );
        assert_eq!(server_name(&flight[9..20]), None, "cut short");
    }

    #[tokio::test]
    async fn reads_a_hello_split_over_records_and_refuses_anything_else() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let flight = client_hello("app.example.com");
        // The same hello in two records.
        let body = &flight[5..];
        let (first, second) = body.split_at(40);
        let mut split = Vec::new();
        for part in [first, second] {
            split.extend_from_slice(&[22, 3, 1]);
            split.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            split.extend_from_slice(part);
        }
        for (sent, expected) in [
            (split.clone(), Some("app.example.com")),
            (
                b"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n".to_vec(),
                None,
            ),
        ] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&sent).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            let read = read_hello(&mut server).await.unwrap();
            assert_eq!(read.as_ref().map(|(_, n)| n.as_str()), expected);
            if let Some((raw, _)) = read {
                assert_eq!(raw, split, "passed on as received");
            }
        }
    }

    #[test]
    fn relays_a_name_to_the_server_naming_it_before_a_wildcard() {
        let routes = routes();
        assert_eq!(
            routes.dial("admin.example.com."),
            Some(Ipv4Addr::new(10, 73, 0, 2))
        );
        assert_eq!(
            routes.dial("one.apps.example.com"),
            Some(Ipv4Addr::new(10, 73, 0, 3))
        );
        assert_eq!(
            routes.dial("TWO.apps.example.com"),
            Some(Ipv4Addr::new(10, 73, 0, 2))
        );
        assert_eq!(
            routes.dial("a.two.apps.example.com"),
            None,
            "one label only"
        );
        assert_eq!(routes.dial("apps.example.com"), None);
        assert_eq!(routes.dial("*.apps.example.com"), None);
        assert_eq!(routes.dial("other.example.com"), None);
    }

    #[test]
    fn relays_no_name_outside_the_zones() {
        let routes = routes();
        routes.set(
            Uuid::new_v4(),
            Some(Target {
                dial: Ipv4Addr::new(10, 73, 0, 4),
                hostnames: vec!["github.com".into(), "*.github.io".into()],
            }),
        );
        assert_eq!(routes.dial("github.com"), None);
        assert_eq!(routes.dial("pages.github.io"), None);
        assert!(routes.dial("admin.example.com").is_some());
        assert!(routes.covers("*.apps.example.com"));
        assert!(!routes.covers("github.com"));

        // Without zones, nothing at all.
        routes.set_zones(Zones::default());
        assert_eq!(routes.dial("admin.example.com"), None);
    }

    #[test]
    fn forgets_a_server_without_names() {
        let routes = zoned();
        let id = Uuid::new_v4();
        let target = Target {
            dial: Ipv4Addr::new(10, 73, 0, 2),
            hostnames: vec!["a.example.com".into()],
        };
        routes.set(id, Some(target.clone()));
        assert!(routes.dial("a.example.com").is_some());
        routes.set(
            id,
            Some(Target {
                hostnames: Vec::new(),
                ..target
            }),
        );
        assert!(routes.dial("a.example.com").is_none());
    }

    #[test]
    fn writes_a_proxy_protocol_v2_header() {
        let header = proxy_header(
            "10.73.0.5:51000".parse().unwrap(),
            "10.73.0.1:443".parse().unwrap(),
        );
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(
            &header[12..],
            &[
                0x21, 0x11, 0, 12, 10, 73, 0, 5, 10, 73, 0, 1, 0xc7, 0x38, 0x01, 0xbb
            ]
        );
    }

    #[tokio::test]
    async fn relays_a_tunnel_visitor_behind_a_proxy_header() {
        // The server's proxy: records what reaches it, then answers.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = Arc::new(zoned());
        routes.set(
            Uuid::new_v4(),
            Some(Target {
                dial: Ipv4Addr::LOCALHOST,
                hostnames: vec!["app.example.com".into()],
            }),
        );
        let port = proxy.local_addr().unwrap().port();
        let relay_at = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut inbound_client = TcpStream::connect(relay_at.local_addr().unwrap())
            .await
            .unwrap();
        let (inbound, peer) = relay_at.accept().await.unwrap();
        tokio::spawn(async move { relay(inbound, peer, &routes, port).await });
        let flight = client_hello("app.example.com");
        inbound_client.write_all(&flight).await.unwrap();
        let (mut at_proxy, _) = proxy.accept().await.unwrap();
        let mut received = vec![0u8; 28 + flight.len()];
        at_proxy.read_exact(&mut received).await.unwrap();
        assert_eq!(&received[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&received[28..], &flight[..]);
        at_proxy.write_all(b"answer").await.unwrap();
        let mut answer = [0u8; 6];
        inbound_client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer");
    }
}
