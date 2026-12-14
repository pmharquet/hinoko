//! Optional VPN mode: an embedded WireGuard interface managed by the hub.
//!
//! Off by default (`HINOKO_VPN`). When on, the hub creates a kernel WireGuard
//! interface with `ip` and `wg` (wireguard-tools), applies the peers stored in
//! Postgres, and re-applies them every few seconds so that peers added or
//! removed by the CLI (another process, often another container) take effect
//! without a restart. With `HINOKO_VPN_ONLY`, connections that do not come
//! through the tunnel are closed without an answer.
//!
//! The hub also resolves names for its devices (`dns`) and, in VPN-only
//! mode, relays the protected domains of its servers to them (`relay`),
//! with certificates of its own authority (`ca`): only names under the
//! zones the operator declares (`zones`).

pub mod ca;
pub mod dns;
pub mod keys;
pub mod net;
pub mod relay;
pub mod store;
pub mod wg;
pub mod zones;

use std::{
    collections::HashMap,
    env, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, bail};
use axum::serve::Listener;
use chrono::{DateTime, Utc};
use hinoko_protocol::VpnStatus;
use sqlx::PgPool;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub use self::net::Ipv4Net;
use self::store::PeerKind;

/// Name of the hub's WireGuard interface.
pub const INTERFACE: &str = "hinoko0";
/// How often peers are re-applied and handshakes read.
const SYNC_EVERY: Duration = Duration::from_secs(5);
/// A tunnel whose latest handshake is older than this is reported down.
/// WireGuard re-handshakes every 2 minutes on an active tunnel, and the
/// generated peer configs keep it active.
const HANDSHAKE_FRESH: chrono::Duration = chrono::Duration::seconds(180);
const DEFAULT_ADDRESS: &str = "10.73.0.1/24";
const DEFAULT_PORT: u16 = 51820;

#[derive(Debug, Clone)]
pub struct Config {
    /// UDP port WireGuard listens on, inside the container.
    pub listen_port: u16,
    /// The hub's tunnel address, with the prefix of the peers' subnet.
    pub address: Ipv4Net,
    /// Public `host:port` written into generated peer configs.
    pub endpoint: Option<String>,
    /// Refuse requests from outside the tunnel.
    pub only: bool,
    /// Extra networks let through when `only` is set (loopback always is).
    pub allow: Vec<Ipv4Net>,
    /// Port of the hub's HTTP listener, for the URLs printed by the CLI.
    pub http_port: u16,
}

impl Config {
    /// Reads the `HINOKO_VPN*` variables; `None` when VPN mode is off.
    pub fn from_env(http_port: u16) -> anyhow::Result<Option<Self>> {
        Self::from_lookup(http_port, |name| env::var(name).ok())
    }

    fn from_lookup(
        http_port: u16,
        var: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let flag = |name: &str| crate::parse_flag(name, &var(name).unwrap_or_default());
        let only = flag("HINOKO_VPN_ONLY")?;
        if !flag("HINOKO_VPN")? {
            if only {
                bail!("HINOKO_VPN_ONLY needs HINOKO_VPN=true");
            }
            return Ok(None);
        }
        let set = |name: &str| var(name).filter(|v| !v.trim().is_empty());
        let listen_port = match set("HINOKO_VPN_LISTEN_PORT") {
            Some(p) => p
                .trim()
                .parse()
                .ok()
                .filter(|p| *p != 0)
                .context("HINOKO_VPN_LISTEN_PORT must be a port number")?,
            None => DEFAULT_PORT,
        };
        let address: Ipv4Net = set("HINOKO_VPN_ADDRESS")
            .as_deref()
            .unwrap_or(DEFAULT_ADDRESS)
            .parse()
            .map_err(|err| anyhow::anyhow!("HINOKO_VPN_ADDRESS: {err}"))?;
        if !(8..=30).contains(&address.prefix)
            || address.addr == address.network()
            || address.addr == address.broadcast()
        {
            bail!(
                "HINOKO_VPN_ADDRESS must be a host address with a /8 to /30 prefix, such as {DEFAULT_ADDRESS}"
            );
        }
        let allow = set("HINOKO_VPN_ALLOW")
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|err| anyhow::anyhow!("HINOKO_VPN_ALLOW: {err}"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Some(Self {
            listen_port,
            address,
            endpoint: set("HINOKO_VPN_ENDPOINT").map(|e| e.trim().to_owned()),
            only,
            allow,
            http_port,
        }))
    }

    /// Whether a request from `ip` may reach the hub in VPN-only mode.
    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        ip.is_loopback()
            || self.address.contains_ip(ip)
            || self.allow.iter().any(|net| net.contains_ip(ip))
    }
}

/// The running VPN, shared with the API.
pub struct Vpn {
    pub config: Config,
    /// Latest handshake of each peer, by peer name.
    handshakes: RwLock<HashMap<String, Option<DateTime<Utc>>>>,
    /// The protected domains relayed inside the tunnel, by server.
    pub routes: Arc<relay::Routes>,
    /// How the hub reaches the reverse proxy of its own machine, whose agent
    /// is not a peer: none when the container has no gateway.
    pub local: Option<LocalPath>,
}

/// How the hub reaches its own machine: through its container's gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPath {
    /// The gateway, an address of the machine.
    pub dial: Ipv4Addr,
    /// The hub's address on that network, which the machine sees.
    pub source: Ipv4Addr,
}

impl LocalPath {
    /// From the default route of the hub's container.
    fn find() -> Option<Self> {
        let routes = std::fs::read_to_string("/proc/net/route").ok()?;
        let dial = default_gateway(&routes)?;
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect((dial, relay::HTTPS_PORT)).ok()?;
        match socket.local_addr().ok()?.ip() {
            IpAddr::V4(source) => Some(Self { dial, source }),
            IpAddr::V6(_) => None,
        }
    }
}

/// The gateway of the default route, from `/proc/net/route` (addresses in
/// hexadecimal, in the machine's byte order).
fn default_gateway(routes: &str) -> Option<Ipv4Addr> {
    routes.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[1] != "00000000" {
            return None;
        }
        let gateway = u32::from_str_radix(fields[2], 16).ok()?;
        (gateway != 0).then(|| Ipv4Addr::from(gateway.to_le_bytes()))
    })
}

impl Vpn {
    /// Whether `name`'s tunnel is up; `None` when it has no peer.
    pub fn tunnel_up(&self, name: &str) -> Option<bool> {
        let handshakes = self.handshakes.read().expect("handshakes lock poisoned");
        let latest = handshakes.get(name)?;
        Some(latest.is_some_and(|t| Utc::now() - t < HANDSHAKE_FRESH))
    }

    /// A VPN with no interface behind it, tunnel-only or not, for tests of
    /// what uses it.
    #[cfg(test)]
    pub fn for_tests(only: bool) -> Self {
        let only = only.to_string();
        let config = Config::from_lookup(8080, |name| match name {
            "HINOKO_VPN" => Some("true".into()),
            "HINOKO_VPN_ONLY" => Some(only.clone()),
            _ => None,
        })
        .expect("a valid test config")
        .expect("VPN mode on");
        Self {
            config,
            handshakes: RwLock::default(),
            routes: Arc::default(),
            local: None,
        }
    }

    pub fn status(this: Option<&Self>) -> VpnStatus {
        VpnStatus {
            enabled: this.is_some(),
            vpn_only: this.is_some_and(|v| v.config.only),
            hub_address: this.map(|v| v.config.address.addr.to_string()),
        }
    }
}

/// Brings the interface up with the stored peers and keeps it in sync.
pub async fn start(db: PgPool, config: Config) -> anyhow::Result<Arc<Vpn>> {
    let private_key = store::hub_private_key(&db).await?;
    let conf = hub_conf(&db, &private_key, config.listen_port).await?;
    wg::create_interface(INTERFACE, config.address, &conf).await?;
    tracing::info!(
        interface = INTERFACE,
        address = %config.address,
        port = config.listen_port,
        only = config.only,
        "VPN up"
    );
    let vpn = Arc::new(Vpn {
        config,
        handshakes: RwLock::default(),
        routes: Arc::default(),
        local: LocalPath::find(),
    });
    vpn.routes.set_zones(zones::load(&db).await?);
    tokio::spawn(sync_loop(db, vpn.clone(), private_key, conf));
    serve_tunnel(&vpn).await;
    Ok(vpn)
}

/// The tunnel's resolver, and in VPN-only mode the relay of protected
/// domains, on the hub's tunnel address. Without them the hub still runs:
/// devices then resolve nothing through the tunnel, which is logged.
async fn serve_tunnel(vpn: &Arc<Vpn>) {
    let hub = vpn.config.address.addr;
    let resolver = Arc::new(dns::Resolver {
        hub,
        tunnel: vpn.config.address,
        routes: vpn.routes.clone(),
        upstream: dns::upstream(),
    });
    match (
        UdpSocket::bind((hub, dns::PORT)).await,
        TcpListener::bind((hub, dns::PORT)).await,
    ) {
        (Ok(udp), Ok(tcp)) => {
            tokio::spawn(dns::serve_udp(udp, resolver.clone()));
            tokio::spawn(dns::serve_tcp(tcp, resolver));
        }
        (Err(err), _) | (_, Err(err)) => tracing::error!(
            %err,
            "the tunnel's DNS resolver cannot listen on {hub}:{} (the hub needs NET_BIND_SERVICE)",
            dns::PORT
        ),
    }
    if !vpn.config.only {
        return;
    }
    match TcpListener::bind((hub, relay::HTTPS_PORT)).await {
        Ok(listener) => {
            tokio::spawn(relay::serve(
                listener,
                vpn.config.address,
                vpn.routes.clone(),
            ));
        }
        Err(err) => tracing::error!(
            %err,
            "protected domains cannot be relayed on {hub}:{} (the hub needs NET_BIND_SERVICE)",
            relay::HTTPS_PORT
        ),
    }
}

async fn hub_conf(db: &PgPool, private_key: &str, listen_port: u16) -> anyhow::Result<String> {
    let peers = store::peers(db).await?;
    let entries: Vec<wg::PeerEntry<'_>> = peers
        .iter()
        .filter_map(|p| {
            p.ip().map(|address| wg::PeerEntry {
                public_key: &p.public_key,
                address,
            })
        })
        .collect();
    Ok(wg::hub_conf(private_key, listen_port, &entries))
}

async fn sync_loop(db: PgPool, vpn: Arc<Vpn>, private_key: String, mut applied: String) {
    let mut tick = tokio::time::interval(SYNC_EVERY);
    loop {
        tick.tick().await;
        if let Err(err) = sync_once(&db, &vpn, &private_key, &mut applied).await {
            tracing::warn!(%err, "VPN sync failed");
        }
    }
}

async fn sync_once(
    db: &PgPool,
    vpn: &Vpn,
    private_key: &str,
    applied: &mut String,
) -> anyhow::Result<()> {
    let conf = hub_conf(db, private_key, vpn.config.listen_port).await?;
    if conf != *applied {
        wg::set_conf(INTERFACE, &conf).await?;
        tracing::info!("VPN peers updated");
        *applied = conf;
    }
    let by_key = wg::parse_dump(&wg::dump(INTERFACE).await?);
    let by_name = store::peers(db)
        .await?
        .into_iter()
        .map(|p| {
            let latest = by_key.get(&p.public_key).copied().flatten();
            (p.name, latest)
        })
        .collect();
    *vpn.handshakes.write().expect("handshakes lock poisoned") = by_name;
    Ok(())
}

/// Listener of VPN-only mode: a connection from outside the tunnel is closed
/// as soon as it is accepted, before anything is read or written, so the port
/// reveals nothing about what listens behind it (no status, no banner).
/// It looks at the TCP peer address, so a reverse proxy in front of the hub
/// must itself reach it through an allowed network.
pub struct TunnelOnly {
    inner: TcpListener,
    config: Arc<Config>,
}

impl TunnelOnly {
    pub fn new(inner: TcpListener, config: Arc<Config>) -> Self {
        Self { inner, config }
    }
}

impl Listener for TunnelOnly {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        loop {
            let (stream, addr) = Listener::accept(&mut self.inner).await;
            if self.config.allows(addr.ip()) {
                return (stream, addr);
            }
            tracing::debug!(%addr, "connection closed: not through the VPN");
            drop(stream);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Listener::local_addr(&self.inner)
    }
}

/// A peer's freshly issued config, to print once.
pub struct IssuedPeer {
    pub address: std::net::Ipv4Addr,
    pub conf: String,
}

/// Generates a key pair for `name`, stores its public half (allocating an
/// address if needed) and renders its `wg-quick` config.
pub async fn issue_peer(
    db: &PgPool,
    config: &Config,
    name: &str,
    kind: PeerKind,
) -> anyhow::Result<IssuedPeer> {
    let hub_public = keys::public_key(&store::hub_private_key(db).await?)?;
    let pair = keys::generate()?;
    let address = store::enroll(db, config.address, name, kind, &pair.public).await?;
    let endpoint = config
        .endpoint
        .clone()
        .unwrap_or_else(|| format!("<public-host-of-the-hub>:{}", config.listen_port));
    let conf = wg::peer_conf(&wg::PeerConf {
        private_key: &pair.private,
        address,
        hub_public_key: &hub_public,
        hub_address: config.address.addr,
        endpoint: &endpoint,
        // A server keeps its own resolver: it does not depend on the tunnel.
        dns: kind == PeerKind::Device,
    });
    Ok(IssuedPeer { address, conf })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn config(vars: &[(&str, &str)]) -> anyhow::Result<Option<Config>> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(8080, |name| vars.get(name).cloned())
    }

    #[test]
    fn off_by_default() {
        assert!(config(&[]).unwrap().is_none());
        assert!(config(&[("HINOKO_VPN", "false")]).unwrap().is_none());
        assert!(config(&[("HINOKO_VPN_ONLY", "true")]).is_err());
    }

    #[test]
    fn defaults_when_enabled() {
        let c = config(&[("HINOKO_VPN", "true")]).unwrap().unwrap();
        assert_eq!(c.listen_port, 51820);
        assert_eq!(c.address.to_string(), "10.73.0.1/24");
        assert_eq!(c.endpoint, None);
        assert!(!c.only);
        assert!(c.allow.is_empty());
    }

    #[test]
    fn reads_every_setting() {
        let c = config(&[
            ("HINOKO_VPN", "1"),
            ("HINOKO_VPN_LISTEN_PORT", "51000"),
            ("HINOKO_VPN_ADDRESS", "10.99.0.1/16"),
            ("HINOKO_VPN_ENDPOINT", " hub.example.com:51000 "),
            ("HINOKO_VPN_ONLY", "true"),
            ("HINOKO_VPN_ALLOW", "172.30.73.0/29, 192.168.1.10"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.listen_port, 51000);
        assert_eq!(c.address.to_string(), "10.99.0.1/16");
        assert_eq!(c.endpoint.as_deref(), Some("hub.example.com:51000"));
        assert!(c.only);
        assert_eq!(c.allow.len(), 2);
    }

    #[test]
    fn rejects_bad_settings() {
        for (name, value) in [
            ("HINOKO_VPN_LISTEN_PORT", "0"),
            ("HINOKO_VPN_LISTEN_PORT", "udp"),
            ("HINOKO_VPN_ADDRESS", "10.73.0.0/24"),
            ("HINOKO_VPN_ADDRESS", "10.73.0.255/24"),
            ("HINOKO_VPN_ADDRESS", "10.73.0.1/32"),
            ("HINOKO_VPN_ADDRESS", "fd00::1/64"),
            ("HINOKO_VPN_ALLOW", "nope"),
        ] {
            assert!(
                config(&[("HINOKO_VPN", "true"), (name, value)]).is_err(),
                "{name}={value}"
            );
        }
    }

    #[test]
    fn filter_lets_through_tunnel_loopback_and_allowed() {
        let c = config(&[
            ("HINOKO_VPN", "true"),
            ("HINOKO_VPN_ALLOW", "172.30.73.0/29"),
        ])
        .unwrap()
        .unwrap();
        for ok in [
            "10.73.0.2",
            "10.73.0.254",
            "127.0.0.1",
            "::1",
            "::ffff:10.73.0.5",
            "172.30.73.3",
        ] {
            assert!(c.allows(ok.parse().unwrap()), "{ok}");
        }
        for refused in [
            "10.73.1.2",
            "172.18.0.1",
            "203.0.113.7",
            "::ffff:203.0.113.7",
            "2001:db8::1",
        ] {
            assert!(!c.allows(refused.parse().unwrap()), "{refused}");
        }
    }

    #[tokio::test]
    async fn listener_serves_allowed_peers() {
        let c = Arc::new(config(&[("HINOKO_VPN", "true")]).unwrap().unwrap());
        let mut listener = TunnelOnly::new(TcpListener::bind("127.0.0.1:0").await.unwrap(), c);
        let addr = Listener::local_addr(&listener).unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            reply
        });
        // Loopback is allowed: the connection is handed to the server.
        let (mut stream, peer) = Listener::accept(&mut listener).await;
        assert!(peer.ip().is_loopback());
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(b"pong").await.unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(&client.await.unwrap(), b"pong");
    }

    #[test]
    fn tunnel_state_from_handshakes() {
        let vpn = Vpn {
            config: config(&[("HINOKO_VPN", "true")]).unwrap().unwrap(),
            handshakes: RwLock::new(HashMap::from([
                (
                    "fresh".to_owned(),
                    Some(Utc::now() - chrono::Duration::seconds(30)),
                ),
                (
                    "stale".to_owned(),
                    Some(Utc::now() - chrono::Duration::minutes(10)),
                ),
                ("never".to_owned(), None),
            ])),
            routes: Arc::default(),
            local: None,
        };
        assert_eq!(vpn.tunnel_up("fresh"), Some(true));
        assert_eq!(vpn.tunnel_up("stale"), Some(false));
        assert_eq!(vpn.tunnel_up("never"), Some(false));
        assert_eq!(vpn.tunnel_up("unknown"), None);

        let status = Vpn::status(Some(&vpn));
        assert!(status.enabled && !status.vpn_only);
        assert_eq!(status.hub_address.as_deref(), Some("10.73.0.1"));
        assert!(!Vpn::status(None).enabled);
    }

    #[test]
    fn finds_the_default_gateway() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                      eth1\t0049C70A\t00000000\t0001\t0\t0\t0\tF8FFFFFF\n\
                      eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(default_gateway(routes), Some(Ipv4Addr::new(172, 18, 0, 1)));
        assert_eq!(default_gateway("Iface\tDestination\tGateway\n"), None);
    }
}
