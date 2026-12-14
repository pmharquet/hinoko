//! The tunnel's DNS resolver, on the hub's tunnel address: the configs of
//! devices point at it (`DNS =`). It answers the names the hub relays (see
//! `relay`), all under the tunnel's zones, with the hub's own tunnel address,
//! and passes every other question on to the resolver of the hub's
//! container, as it is.
//!
//! Questions come over UDP, and over TCP after a truncated answer. Only
//! tunnel peers and the hub itself are answered.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

use super::{net::Ipv4Net, relay::Routes};

pub const PORT: u16 = 53;
/// How long the upstream resolver has to answer.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a TCP client may stay idle between questions.
const TCP_IDLE: Duration = Duration::from_secs(10);
/// Time to live of the answers the hub makes.
const TTL: u32 = 60;
/// Questions handled at once; more are dropped (clients ask again).
const MAX_PENDING: usize = 256;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
/// A server failure answer: there is no upstream resolver.
const SERVFAIL: u8 = 2;

/// What the resolver needs to answer.
pub struct Resolver {
    /// The hub's tunnel address: the answer for the names it relays.
    pub hub: Ipv4Addr,
    pub tunnel: Ipv4Net,
    pub routes: Arc<Routes>,
    /// The container's resolver; none: other names fail.
    pub upstream: Option<SocketAddr>,
}

impl Resolver {
    /// The answer to a question about a name the hub relays; none for
    /// any other question, which goes upstream.
    fn local_answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let question = Question::parse(packet)?;
        if question.class != CLASS_IN || self.routes.dial(&question.name).is_none() {
            return None;
        }
        // An address, and only IPv4: the tunnel has no other.
        let address = (question.kind == TYPE_A).then_some(self.hub);
        Some(question.answer(packet, address, 0))
    }

    fn allows(&self, ip: IpAddr) -> bool {
        self.tunnel.contains_ip(ip) || ip.is_loopback()
    }
}

/// The resolver of the hub's container, from its `/etc/resolv.conf`.
pub fn upstream() -> Option<SocketAddr> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    upstream_of(&conf)
}

fn upstream_of(conf: &str) -> Option<SocketAddr> {
    conf.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, PORT))
        .next()
}

/// Answers over UDP for as long as the hub runs.
pub async fn serve_udp(socket: UdpSocket, resolver: Arc<Resolver>) {
    let socket = Arc::new(socket);
    let slots = Arc::new(Semaphore::new(MAX_PENDING));
    let mut buf = vec![0u8; 4_096];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(err) => {
                tracing::debug!(%err, "tunnel DNS: receive failed");
                continue;
            }
        };
        if !resolver.allows(peer.ip()) {
            continue;
        }
        let packet = buf[..len].to_vec();
        if let Some(answer) = resolver.local_answer(&packet) {
            let _ = socket.send_to(&answer, peer).await;
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (socket, resolver) = (socket.clone(), resolver.clone());
        tokio::spawn(async move {
            let answer = match resolver.upstream {
                Some(upstream) => ask_udp(upstream, &packet).await,
                None => None,
            };
            let answer = answer.or_else(|| failure(&packet));
            if let Some(answer) = answer {
                let _ = socket.send_to(&answer, peer).await;
            }
            drop(slot);
        });
    }
}

async fn ask_udp(upstream: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let bind: SocketAddr = match upstream {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(bind).await.ok()?;
    socket.connect(upstream).await.ok()?;
    socket.send(packet).await.ok()?;
    let mut buf = vec![0u8; 65_535];
    let read = async {
        loop {
            let len = socket.recv(&mut buf).await.ok()?;
            // The answer to this question, not a stray one.
            if len >= 2 && buf[..2] == packet[..2] {
                return Some(buf[..len].to_vec());
            }
        }
    };
    timeout(UPSTREAM_TIMEOUT, read).await.ok().flatten()
}

/// Answers over TCP for as long as the hub runs.
pub async fn serve_tcp(listener: TcpListener, resolver: Arc<Resolver>) {
    let slots = Arc::new(Semaphore::new(MAX_PENDING));
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        if !resolver.allows(peer.ip()) {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _ = answer_tcp(stream, &resolver).await;
            drop(slot);
        });
    }
}

/// Answers each question of a TCP client (two bytes of length, then the
/// message), until it goes quiet.
async fn answer_tcp(mut stream: TcpStream, resolver: &Resolver) -> anyhow::Result<()> {
    loop {
        let Ok(packet) = timeout(TCP_IDLE, read_framed(&mut stream)).await else {
            return Ok(());
        };
        let packet = packet?;
        let answer = match resolver.local_answer(&packet) {
            Some(answer) => Some(answer),
            None => match resolver.upstream {
                Some(upstream) => timeout(UPSTREAM_TIMEOUT, ask_tcp(upstream, &packet))
                    .await
                    .ok()
                    .and_then(Result::ok),
                None => None,
            },
        };
        let Some(answer) = answer.or_else(|| failure(&packet)) else {
            return Ok(());
        };
        write_framed(&mut stream, &answer).await?;
    }
}

async fn ask_tcp(upstream: SocketAddr, packet: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(upstream).await?;
    write_framed(&mut stream, packet).await?;
    read_framed(&mut stream).await
}

async fn read_framed(stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut packet = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

async fn write_framed(stream: &mut TcpStream, packet: &[u8]) -> anyhow::Result<()> {
    let len = u16::try_from(packet.len())?;
    let mut framed = Vec::with_capacity(packet.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(packet);
    stream.write_all(&framed).await?;
    Ok(())
}

/// A server failure for a question that could not be passed on.
fn failure(packet: &[u8]) -> Option<Vec<u8>> {
    let question = Question::parse(packet)?;
    Some(question.answer(packet, None, SERVFAIL))
}

/// The one question of a standard query.
#[derive(Debug, PartialEq, Eq)]
struct Question {
    /// Lowercase, without the final dot.
    name: String,
    kind: u16,
    class: u16,
    /// Where the question ends in the packet.
    end: usize,
}

impl Question {
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        let query = flags & 0x8000 == 0;
        let opcode = (flags >> 11) & 0xf;
        let questions = u16::from_be_bytes([packet[4], packet[5]]);
        if !query || opcode != 0 || questions != 1 {
            return None;
        }
        let mut at = 12;
        let mut labels = Vec::new();
        loop {
            let len = usize::from(*packet.get(at)?);
            at += 1;
            if len == 0 {
                break;
            }
            // No compression in a question, and labels of 63 bytes at most.
            if len > 63 {
                return None;
            }
            let label = packet.get(at..at + len)?;
            labels.push(std::str::from_utf8(label).ok()?.to_ascii_lowercase());
            at += len;
        }
        let name = labels.join(".");
        if name.len() > 253 {
            return None;
        }
        let field = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
        Some(Self {
            name,
            kind: field(at)?,
            class: field(at + 2)?,
            end: at + 4,
        })
    }

    /// The answer to this question of `packet`: with `address` when given,
    /// else empty; `rcode` 0 for success.
    fn answer(&self, packet: &[u8], address: Option<Ipv4Addr>, rcode: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.end + 16);
        out.extend_from_slice(&packet[..2]);
        // An authoritative answer, recursion desired as asked and available.
        let desired = packet[2] & 0x01;
        out.push(0x84 | desired);
        out.push(0x80 | (rcode & 0x0f));
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&u16::from(address.is_some()).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&packet[12..self.end]);
        if let Some(address) = address {
            // The name, by a pointer to the question's.
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&address.octets());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::vpn::{
        relay::Target,
        zones::{self, Zones},
    };

    /// A standard query for `name`, of `kind`, with an EDNS record after it.
    fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&[0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1]);
        for label in name.split('.') {
            packet.push(u8::try_from(label.len()).unwrap());
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        // OPT pseudo-record.
        packet.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        packet
    }

    fn resolver(upstream: Option<SocketAddr>) -> Resolver {
        let routes = Arc::new(Routes::default());
        routes.set_zones(zones::for_tests(&["example.com"]));
        routes.set(
            Uuid::new_v4(),
            Some(Target {
                dial: Ipv4Addr::new(10, 73, 0, 2),
                hostnames: vec![
                    "app.example.com".into(),
                    "*.apps.example.com".into(),
                    // Declared on a project, but outside the zones.
                    "github.com".into(),
                ],
            }),
        );
        Resolver {
            hub: Ipv4Addr::new(10, 73, 0, 1),
            tunnel: "10.73.0.1/24".parse().unwrap(),
            routes,
            upstream,
        }
    }

    #[test]
    fn answers_relayed_names_with_the_hub_address() {
        let resolver = resolver(None);
        let packet = query(0xbeef, "App.Example.com", TYPE_A);
        let answer = resolver.local_answer(&packet).unwrap();
        assert_eq!(&answer[..2], &[0xbe, 0xef]);
        assert_eq!(answer[2] & 0x80, 0x80, "an answer");
        assert_eq!(answer[3] & 0x0f, 0, "no error");
        assert_eq!(&answer[6..8], &[0, 1], "one answer");
        assert_eq!(&answer[answer.len() - 4..], &[10, 73, 0, 1]);

        // A name under a wildcard; no IPv6 address, but the name exists.
        let aaaa = resolver
            .local_answer(&query(7, "x.apps.example.com", 28))
            .unwrap();
        assert_eq!(&aaaa[6..8], &[0, 0]);
        assert_eq!(aaaa[3] & 0x0f, 0);

        // Anything else goes upstream.
        assert!(
            resolver
                .local_answer(&query(8, "example.com", TYPE_A))
                .is_none()
        );
        assert!(
            resolver
                .local_answer(&query(9, "a.b.apps.example.com", TYPE_A))
                .is_none()
        );
    }

    #[test]
    fn leaves_names_outside_the_zones_to_the_upstream_resolver() {
        let resolver = resolver(None);
        for kind in [TYPE_A, 28] {
            assert!(
                resolver
                    .local_answer(&query(10, "github.com", kind))
                    .is_none()
            );
        }
        resolver.routes.set_zones(Zones::default());
        assert!(
            resolver
                .local_answer(&query(11, "app.example.com", TYPE_A))
                .is_none(),
            "no zone, no answer"
        );
    }

    #[test]
    fn reads_only_standard_queries() {
        assert!(Question::parse(&[0; 5]).is_none());
        let mut answer = query(1, "app.example.com", TYPE_A);
        answer[2] |= 0x80;
        assert!(
            Question::parse(&answer).is_none(),
            "an answer is no question"
        );
        let parsed = Question::parse(&query(1, "app.example.com", TYPE_A)).unwrap();
        assert_eq!(parsed.name, "app.example.com");
        assert_eq!(parsed.kind, TYPE_A);
    }

    #[test]
    fn finds_the_containers_resolver() {
        let conf = "# generated\nsearch example\nnameserver 127.0.0.11\nnameserver 1.1.1.1\noptions ndots:0\n";
        assert_eq!(upstream_of(conf), Some("127.0.0.11:53".parse().unwrap()));
        assert_eq!(upstream_of("search x\n"), None);
    }

    #[tokio::test]
    async fn passes_other_questions_on_and_fails_without_upstream() {
        // An upstream that answers with a recognizable byte.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = upstream.recv_from(&mut buf).await.unwrap();
            let mut answer = buf[..len].to_vec();
            answer[2] |= 0x80;
            answer.push(0x42);
            upstream.send_to(&answer, from).await.unwrap();
        });
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(serve_udp(socket, Arc::new(resolver(Some(upstream_addr)))));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let mut buf = [0u8; 512];
        client.send(&query(3, "example.com", TYPE_A)).await.unwrap();
        let len = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[len - 1], 0x42, "the upstream's answer");

        let failing = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = failing.local_addr().unwrap();
        tokio::spawn(serve_udp(failing, Arc::new(resolver(None))));
        client.connect(addr).await.unwrap();
        client.send(&query(4, "example.com", TYPE_A)).await.unwrap();
        let len = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0f, SERVFAIL);
        assert!(len > 12);

        // Over TCP, a relayed name.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_tcp(listener, Arc::new(resolver(None))));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_framed(&mut stream, &query(5, "app.example.com", TYPE_A))
            .await
            .unwrap();
        let answer = read_framed(&mut stream).await.unwrap();
        assert_eq!(&answer[answer.len() - 4..], &[10, 73, 0, 1]);
    }
}
