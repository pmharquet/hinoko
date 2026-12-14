//! WireGuard configuration files, and the `ip` / `wg` commands that apply them.

use std::{
    collections::HashMap,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Stdio,
};

use anyhow::{Context, bail};
use chrono::{DateTime, Utc};
use tokio::{io::AsyncWriteExt, process::Command};

use super::net::Ipv4Net;

/// What the hub's interface needs to know about a peer.
pub struct PeerEntry<'a> {
    pub public_key: &'a str,
    pub address: Ipv4Addr,
}

/// Configuration of the hub's interface in `wg setconf` format (not
/// `wg-quick`: the address is set with `ip`). Peers have no endpoint: they
/// connect to the hub and keep the path open themselves.
pub fn hub_conf(private_key: &str, listen_port: u16, peers: &[PeerEntry<'_>]) -> String {
    let mut conf = format!("[Interface]\nPrivateKey = {private_key}\nListenPort = {listen_port}\n");
    for peer in peers {
        let _ = write!(
            conf,
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n",
            peer.public_key, peer.address
        );
    }
    conf
}

/// What a peer needs to reach the hub, rendered as a `wg-quick` config.
pub struct PeerConf<'a> {
    pub private_key: &'a str,
    pub address: Ipv4Addr,
    pub hub_public_key: &'a str,
    pub hub_address: Ipv4Addr,
    /// Public `host:port` of the hub's WireGuard port.
    pub endpoint: &'a str,
    /// The peer resolves names with the hub (devices: it answers the
    /// protected domains it relays, and passes the rest on).
    pub dns: bool,
}

/// Only the hub's address is routed through the tunnel: the peer's other
/// traffic is untouched.
pub fn peer_conf(c: &PeerConf<'_>) -> String {
    let dns = if c.dns {
        format!("DNS = {}\n", c.hub_address)
    } else {
        String::new()
    };
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32\n{dns}\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = {}/32\nPersistentKeepalive = 25\n",
        c.private_key, c.address, c.hub_public_key, c.endpoint, c.hub_address
    )
}

/// Latest handshake per peer public key, from `wg show <iface> dump`
/// (`None`: never). The first line describes the interface itself.
pub fn parse_dump(dump: &str) -> HashMap<String, Option<DateTime<Utc>>> {
    dump.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 8 {
                return None;
            }
            let handshake = fields[4]
                .parse::<i64>()
                .ok()
                .filter(|secs| *secs > 0)
                .and_then(|secs| DateTime::from_timestamp(secs, 0));
            Some((fields[0].to_owned(), handshake))
        })
        .collect()
}

/// Where a peer's packets last came from, in `wg show <iface> dump`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerEndpoint {
    /// The peer's address in the tunnel: its first allowed IP.
    pub tunnel: Option<Ipv4Addr>,
    /// The public address its tunnel comes from.
    pub endpoint: IpAddr,
}

/// The endpoint of every peer that has one, from `wg show <iface> dump`
/// (`203.0.113.7:40123`, `[2001:db8::7]:51820`; `(none)` before its first
/// handshake).
pub fn parse_endpoints(dump: &str) -> Vec<PeerEndpoint> {
    dump.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 8 {
                return None;
            }
            let endpoint = fields[2].parse::<SocketAddr>().ok()?.ip().to_canonical();
            let tunnel = fields[3]
                .split(',')
                .next()
                .and_then(|net| net.split('/').next())
                .and_then(|addr| addr.trim().parse().ok());
            Some(PeerEndpoint { tunnel, endpoint })
        })
        .collect()
}

/// Creates the interface (replacing a leftover one), applies `conf`, sets its address and brings it up.
pub async fn create_interface(iface: &str, address: Ipv4Net, conf: &str) -> anyhow::Result<()> {
    // A leftover interface from a previous run of this container: start clean.
    let _ = run("ip", &["link", "del", "dev", iface], None).await;
    run(
        "ip",
        &["link", "add", "dev", iface, "type", "wireguard"],
        None,
    )
    .await
    .context(
        "cannot create the WireGuard interface: the container needs `cap_add: [NET_ADMIN]` \
         and the host kernel needs WireGuard (Linux 5.6+, or `modprobe wireguard`)",
    )?;
    set_conf(iface, conf).await?;
    run(
        "ip",
        &["address", "add", &address.to_string(), "dev", iface],
        None,
    )
    .await?;
    run("ip", &["link", "set", "up", "dev", iface], None).await?;
    Ok(())
}

/// Replaces the interface's keys and peers without disturbing live sessions.
pub async fn set_conf(iface: &str, conf: &str) -> anyhow::Result<()> {
    // Through stdin, so the private key never lands on disk.
    run("wg", &["syncconf", iface, "/dev/stdin"], Some(conf)).await?;
    Ok(())
}

pub async fn dump(iface: &str) -> anyhow::Result<String> {
    run("wg", &["show", iface, "dump"], None).await
}

async fn run(program: &str, args: &[&str], stdin: Option<&str>) -> anyhow::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("cannot run `{program}` (is wireguard-tools installed?)"))?;
    if let Some(input) = stdin {
        let mut pipe = child.stdin.take().context("no stdin pipe")?;
        pipe.write_all(input.as_bytes()).await?;
        drop(pipe);
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "`{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_hub_interface() {
        let conf = hub_conf(
            "hubpriv=",
            51820,
            &[
                PeerEntry {
                    public_key: "peerA=",
                    address: Ipv4Addr::new(10, 73, 0, 2),
                },
                PeerEntry {
                    public_key: "peerB=",
                    address: Ipv4Addr::new(10, 73, 0, 3),
                },
            ],
        );
        assert_eq!(
            conf,
            "[Interface]\nPrivateKey = hubpriv=\nListenPort = 51820\n\
             \n[Peer]\nPublicKey = peerA=\nAllowedIPs = 10.73.0.2/32\n\
             \n[Peer]\nPublicKey = peerB=\nAllowedIPs = 10.73.0.3/32\n"
        );
        assert!(!hub_conf("k", 1, &[]).contains("[Peer]"));
    }

    #[test]
    fn renders_a_wg_quick_peer_config() {
        let conf = peer_conf(&PeerConf {
            private_key: "peerpriv=",
            address: Ipv4Addr::new(10, 73, 0, 2),
            hub_public_key: "hubpub=",
            hub_address: Ipv4Addr::new(10, 73, 0, 1),
            endpoint: "hub.example.com:51820",
            dns: false,
        });
        assert_eq!(
            conf,
            "[Interface]\nPrivateKey = peerpriv=\nAddress = 10.73.0.2/32\n\
             \n[Peer]\nPublicKey = hubpub=\nEndpoint = hub.example.com:51820\n\
             AllowedIPs = 10.73.0.1/32\nPersistentKeepalive = 25\n"
        );
    }

    #[test]
    fn points_a_device_at_the_hubs_resolver() {
        let conf = peer_conf(&PeerConf {
            private_key: "peerpriv=",
            address: Ipv4Addr::new(10, 73, 0, 4),
            hub_public_key: "hubpub=",
            hub_address: Ipv4Addr::new(10, 73, 0, 1),
            endpoint: "hub.example.com:51820",
            dns: true,
        });
        assert!(conf.starts_with(
            "[Interface]\nPrivateKey = peerpriv=\nAddress = 10.73.0.4/32\nDNS = 10.73.0.1\n\n[Peer]\n"
        ));
    }

    #[test]
    fn parses_wg_show_dump() {
        let dump = "hubpriv=\thubpub=\t51820\toff\n\
                    peerA=\t(none)\t203.0.113.7:40123\t10.73.0.2/32\t1765000000\t1200\t3400\toff\n\
                    peerB=\t(none)\t(none)\t10.73.0.3/32\t0\t0\t0\toff\n";
        let hs = parse_dump(dump);
        assert_eq!(hs.len(), 2);
        assert_eq!(
            hs["peerA="],
            Some(DateTime::from_timestamp(1_765_000_000, 0).unwrap())
        );
        assert_eq!(hs["peerB="], None);
        assert!(parse_dump("").is_empty());
    }

    #[test]
    fn reads_where_each_peer_comes_from() {
        let dump = "hubpriv=\thubpub=\t51820\toff\n\
                    peerA=\t(none)\t203.0.113.7:40123\t10.73.0.2/32\t1765000000\t1200\t3400\toff\n\
                    peerB=\t(none)\t(none)\t10.73.0.3/32\t0\t0\t0\toff\n\
                    peerC=\t(none)\t[2001:db8::7]:51820\t10.73.0.4/32,10.99.0.0/24\t1765000000\t1\t1\t25\n\
                    peerD=\t(none)\t[::ffff:198.51.100.9]:9\t(none)\t1765000000\t1\t1\toff\n";
        assert_eq!(
            parse_endpoints(dump),
            [
                PeerEndpoint {
                    tunnel: Some(Ipv4Addr::new(10, 73, 0, 2)),
                    endpoint: "203.0.113.7".parse().unwrap(),
                },
                PeerEndpoint {
                    tunnel: Some(Ipv4Addr::new(10, 73, 0, 4)),
                    endpoint: "2001:db8::7".parse().unwrap(),
                },
                PeerEndpoint {
                    tunnel: None,
                    endpoint: "198.51.100.9".parse().unwrap(),
                },
            ]
        );
        assert!(parse_endpoints("").is_empty());
    }
}
