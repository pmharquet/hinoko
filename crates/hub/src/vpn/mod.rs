//! Optional VPN mode: an embedded WireGuard interface managed by the hub.
//!
//! Off by default (`HINOKO_VPN`). When on, the hub creates a kernel WireGuard
//! interface with `ip` and `wg` (wireguard-tools), applies the peers stored in
//! Postgres, and re-applies them every few seconds so that peers added or
//! removed by the CLI (another process, often another container) take effect
//! without a restart. With `HINOKO_VPN_ONLY`, connections that do not come
//! through the tunnel are closed without an answer.

pub mod keys;
pub mod net;
pub mod store;
pub mod wg;

use std::{
    collections::HashMap,
    env, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, bail};
use axum::serve::Listener;
use chrono::{DateTime, Utc};
use hinoko_protocol::VpnStatus;
use sqlx::PgPool;
use tokio::net::{TcpListener, TcpStream};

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
}

impl Vpn {
    /// Whether `name`'s tunnel is up; `None` when it has no peer.
    pub fn tunnel_up(&self, name: &str) -> Option<bool> {
        let handshakes = self.handshakes.read().expect("handshakes lock poisoned");
        let latest = handshakes.get(name)?;
        Some(latest.is_some_and(|t| Utc::now() - t < HANDSHAKE_FRESH))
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
    });
    tokio::spawn(sync_loop(db, vpn.clone(), private_key, conf));
    Ok(vpn)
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
}
