//! Name resolution for the commands the agent runs in a chroot into the server
//! (git, ssh, deployment commands).
//!
//! In the chroot, they read the server's `/etc/resolv.conf`. When it names a
//! resolver on loopback, such as systemd-resolved's `127.0.0.53`, that address
//! only answers in the server's network namespace. The agent's container has
//! its own, so every lookup failed ("Temporary failure in name resolution").
//! The agent then listens on those addresses itself, in its own namespace, and
//! passes each query on to its own resolvers (Docker's `127.0.0.11`). Being on
//! loopback, only the agent and the commands it runs can reach them.
//!
//! When something already listens there (the agent shares the server's
//! network, or runs on the server itself), the address is left alone.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

use crate::{deploy, files::HostFs, host};

/// How long one resolver gets to answer a query.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a query over TCP may keep its connection.
const STREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// Queries over UDP waiting for an answer: past it, a query is dropped and its
/// client asks again.
const MAX_QUERIES: usize = 256;
/// Connections over TCP open at once: past it, a new one is closed.
const MAX_STREAMS: usize = 32;
/// The largest DNS message over UDP.
const MAX_MESSAGE: usize = 65_535;

/// Starts relaying the server's loopback resolvers to the agent's own, when
/// commands run in a chroot into the server.
pub async fn relay(fs: &HostFs) {
    let root = fs.root();
    if !deploy::use_chroot(root) {
        return;
    }
    let server = read_nameservers(host::resolve(root, "/etc/resolv.conf").as_deref());
    let own = read_nameservers(Some(Path::new("/etc/resolv.conf")));
    let Some((listen, upstreams)) = plan(&server, &own) else {
        return;
    };
    let relay = Arc::new(Relay::new(upstreams));
    for ip in listen {
        let addr = SocketAddr::new(ip, 53);
        match UdpSocket::bind(addr).await {
            Ok(socket) => {
                tokio::spawn(relay.clone().serve_udp(socket));
            }
            Err(e) => {
                tracing::debug!(%addr, error = %e, "server's resolver left alone");
                continue;
            }
        }
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                tokio::spawn(relay.clone().serve_tcp(listener));
            }
            Err(e) => tracing::debug!(%addr, error = %e, "no DNS over TCP"),
        }
        tracing::info!(%addr, "relaying the server's resolver for commands run on it");
    }
}

fn read_nameservers(path: Option<&Path>) -> Vec<IpAddr> {
    path.and_then(|p| std::fs::read_to_string(p).ok())
        .map(|text| nameservers(&text))
        .unwrap_or_default()
}

/// The resolvers a `resolv.conf` names.
fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then(|| words.next()?.parse().ok())?
        })
        .collect()
}

/// The server's resolvers to listen on, those on loopback, and the agent's own
/// to pass their queries to; `None` when there is nothing to relay.
fn plan(server: &[IpAddr], own: &[IpAddr]) -> Option<(Vec<IpAddr>, Vec<SocketAddr>)> {
    let mut listen: Vec<IpAddr> = server
        .iter()
        .copied()
        .filter(|ip| ip.is_loopback() && !own.contains(ip))
        .collect();
    listen.sort();
    listen.dedup();
    let upstreams: Vec<SocketAddr> = own
        .iter()
        .filter(|ip| !listen.contains(ip))
        .map(|&ip| SocketAddr::new(ip, 53))
        .collect();
    (!listen.is_empty() && !upstreams.is_empty()).then_some((listen, upstreams))
}

struct Relay {
    upstreams: Vec<SocketAddr>,
    queries: Arc<Semaphore>,
    streams: Arc<Semaphore>,
}

impl Relay {
    fn new(upstreams: Vec<SocketAddr>) -> Self {
        Self {
            upstreams,
            queries: Arc::new(Semaphore::new(MAX_QUERIES)),
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        }
    }

    async fn serve_udp(self: Arc<Self>, socket: UdpSocket) {
        let socket = Arc::new(socket);
        let mut buf = vec![0; MAX_MESSAGE];
        loop {
            let (len, client) = match socket.recv_from(&mut buf).await {
                Ok(got) => got,
                Err(e) => {
                    tracing::debug!(error = %e, "DNS relay receive failed");
                    continue;
                }
            };
            let Ok(permit) = self.queries.clone().try_acquire_owned() else {
                continue;
            };
            let query = buf[..len].to_vec();
            let (relay, socket) = (self.clone(), socket.clone());
            tokio::spawn(async move {
                if let Some(answer) = relay.ask(&query).await {
                    let _ = socket.send_to(&answer, client).await;
                }
                drop(permit);
            });
        }
    }

    /// The first answer of the resolvers, in order, to `query`.
    async fn ask(&self, query: &[u8]) -> Option<Vec<u8>> {
        let id = query.get(..2)?;
        for &upstream in &self.upstreams {
            let local: SocketAddr = if upstream.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                ([0u16; 8], 0).into()
            };
            let Ok(socket) = UdpSocket::bind(local).await else {
                continue;
            };
            if socket.connect(upstream).await.is_err() || socket.send(query).await.is_err() {
                continue;
            }
            let mut buf = vec![0; MAX_MESSAGE];
            let answer = timeout(ANSWER_TIMEOUT, async {
                loop {
                    let len = socket.recv(&mut buf).await.ok()?;
                    if len >= 2 && buf[..2] == *id {
                        return Some(buf[..len].to_vec());
                    }
                }
            });
            if let Ok(Some(answer)) = answer.await {
                return Some(answer);
            }
        }
        None
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) {
        loop {
            let mut client = match listener.accept().await {
                Ok((client, _)) => client,
                Err(e) => {
                    tracing::debug!(error = %e, "DNS relay accept failed");
                    continue;
                }
            };
            let Ok(permit) = self.streams.clone().try_acquire_owned() else {
                continue;
            };
            let relay = self.clone();
            tokio::spawn(async move {
                if let Some(mut upstream) = relay.connect().await {
                    let _ = timeout(
                        STREAM_TIMEOUT,
                        copy_bidirectional(&mut client, &mut upstream),
                    )
                    .await;
                }
                drop(permit);
            });
        }
    }

    async fn connect(&self) -> Option<TcpStream> {
        for &upstream in &self.upstreams {
            if let Ok(Ok(stream)) = timeout(ANSWER_TIMEOUT, TcpStream::connect(upstream)).await {
                return Some(stream);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn reads_the_nameservers() {
        let text = "# managed by systemd-resolved\nnameserver 127.0.0.53\n\
                    options edns0 trust-ad\nsearch .\n;nameserver 9.9.9.9\n\
                    nameserver ::1\nnameserver fe80::1%eth0\nnameserver\n";
        assert_eq!(nameservers(text), ips(&["127.0.0.53", "::1"]));
    }

    #[test]
    fn relays_only_the_servers_loopback_resolvers() {
        let (listen, upstreams) =
            plan(&ips(&["127.0.0.53", "1.1.1.1"]), &ips(&["127.0.0.11"])).unwrap();
        assert_eq!(listen, ips(&["127.0.0.53"]));
        assert_eq!(upstreams, vec!["127.0.0.11:53".parse().unwrap()]);
    }

    #[test]
    fn relays_nothing_without_a_loopback_resolver() {
        assert!(plan(&ips(&["192.168.1.1"]), &ips(&["127.0.0.11"])).is_none());
        assert!(plan(&[], &ips(&["127.0.0.11"])).is_none());
    }

    #[test]
    fn never_relays_a_resolver_to_itself() {
        // The agent shares the server's resolvers: nothing to do.
        assert!(plan(&ips(&["127.0.0.53"]), &ips(&["127.0.0.53"])).is_none());
        // Nowhere to pass the queries on to.
        assert!(plan(&ips(&["127.0.0.53"]), &[]).is_none());
    }

    #[tokio::test]
    async fn passes_a_udp_query_on_and_back() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            // A stray answer first, which the relay must not take for the answer.
            let (len, from) = upstream.recv_from(&mut buf).await.unwrap();
            upstream.send_to(&[0xff, 0xff, 9], from).await.unwrap();
            let mut answer = buf[..len].to_vec();
            answer.extend_from_slice(b"answer");
            upstream.send_to(&answer, from).await.unwrap();
        });
        let relay = Arc::new(Relay::new(vec![upstream_addr]));
        let listen = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        tokio::spawn(relay.serve_udp(listen));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&[0x12, 0x34, 1], listen_addr).await.unwrap();
        let mut buf = [0; 512];
        let len = timeout(Duration::from_secs(5), client.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], b"\x12\x34\x01answer");
    }

    #[tokio::test]
    async fn tries_the_next_resolver_when_one_fails() {
        // Nothing listens on the first one: its connection is refused.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            let (len, from) = upstream.recv_from(&mut buf).await.unwrap();
            upstream.send_to(&buf[..len], from).await.unwrap();
        });
        let relay = Relay::new(vec![dead_addr, upstream_addr]);
        let answer = timeout(Duration::from_secs(10), relay.ask(&[7, 7, 1]))
            .await
            .unwrap();
        assert_eq!(answer.as_deref(), Some(&[7, 7, 1][..]));
    }

    #[tokio::test]
    async fn drops_udp_queries_past_the_bound() {
        let relay = Arc::new(Relay::new(vec!["127.0.0.1:9".parse().unwrap()]));
        let held: Vec<_> = (0..MAX_QUERIES)
            .map(|_| relay.queries.clone().try_acquire_owned().unwrap())
            .collect();
        assert!(relay.queries.clone().try_acquire_owned().is_err());
        drop(held);
        assert_eq!(relay.queries.available_permits(), MAX_QUERIES);
    }

    #[tokio::test]
    async fn passes_a_tcp_stream_on_and_back() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut buf = [0; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });
        let relay = Arc::new(Relay::new(vec![upstream_addr]));
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        tokio::spawn(relay.serve_tcp(listen));

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client.write_all(b"\x00\x03abc").await.unwrap();
        let mut buf = [0; 5];
        timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"\x00\x03abc");
    }
}
