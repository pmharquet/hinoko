//! Where the hub is, and whether a clear-text `ws://` connection to it is
//! acceptable: the agent's bearer token and every request cross the link.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio_tungstenite::tungstenite::http::Uri;

/// Opt-in to `ws://` towards a public hub.
const ALLOW_ENV: &str = "HINOKO_ALLOW_INSECURE_HUB";

/// True for loopback, private (RFC 1918, unique local), link-local, shared
/// address space (100.64.0.0/10). The tunnel's default range (10.73.0.0/24) is
/// private; a tunnel on another, public range needs the opt-in.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_private_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => is_private_v4(v4),
            None => is_private_v6(ip),
        },
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (o[0] == 100 && (64..128).contains(&o[1]))
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// How a hub host is judged without resolving it.
#[derive(Debug, PartialEq, Eq)]
pub enum Host {
    /// Trusted: a private IP or `localhost`.
    Private,
    /// A public IP.
    Public,
    /// Any other name: it must be resolved to tell, whatever its shape (a
    /// short name or a `.lan` suffix can be mapped to a public address by a
    /// search domain, `/etc/hosts` or `--add-host`).
    Name,
}

/// `host` is the URI's host: an IPv6 literal comes in brackets.
pub fn classify(host: &str) -> Host {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if is_private_ip(ip) {
            Host::Private
        } else {
            Host::Public
        };
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        Host::Private
    } else {
        Host::Name
    }
}

/// The first address to connect to, when every address of a name is private.
fn approve(ips: &[IpAddr]) -> Option<IpAddr> {
    if ips.is_empty() || !ips.iter().all(|ip| is_private_ip(*ip)) {
        return None;
    }
    ips.first().copied()
}

fn insecure_allowed() -> bool {
    std::env::var(ALLOW_ENV).is_ok_and(|v| v.eq_ignore_ascii_case("true"))
}

/// Refuses a `ws://` hub that is not on a trusted network, unless
/// `HINOKO_ALLOW_INSECURE_HUB=true`. `wss://` always passes.
///
/// For a name that was resolved to approve it, returns the address approved:
/// connect to it, not to the name again, which could resolve elsewhere.
pub async fn check(url: &str) -> anyhow::Result<Option<SocketAddr>> {
    check_with(url, insecure_allowed()).await
}

async fn check_with(url: &str, allowed: bool) -> anyhow::Result<Option<SocketAddr>> {
    let uri: Uri = url.parse()?;
    if uri.scheme_str() != Some("ws") {
        return Ok(None);
    }
    if allowed {
        tracing::warn!(
            "{ALLOW_ENV} is set: the token and every request cross the network in clear"
        );
        return Ok(None);
    }
    let host = uri.host().unwrap_or_default();
    let refuse = |why: &str| {
        anyhow::anyhow!(
            "refusing the clear-text connection to {host}: {why}. Use a wss:// hub URL (HTTPS on the hub), or set {ALLOW_ENV}=true to accept the risk"
        )
    };
    match classify(host) {
        Host::Private => Ok(None),
        Host::Public => Err(refuse("it is not on a private network or the VPN")),
        Host::Name => {
            let port = uri.port_u16().unwrap_or(80);
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|err| refuse(&format!("cannot resolve it ({err})")))?
                .collect();
            let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
            match approve(&ips) {
                Some(ip) => Ok(addrs.into_iter().find(|a| a.ip() == ip)),
                None => Err(refuse("it is not on a private network or the VPN")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_addresses() {
        for host in [
            "127.0.0.1",
            "[::1]",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.10",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "10.73.0.1",
            "[fd00::1]",
            "[fe80::1]",
            "[::ffff:192.168.0.1]",
            "localhost",
            "Localhost.",
            "app.localhost",
        ] {
            assert_eq!(classify(host), Host::Private, "{host}");
        }
    }

    #[test]
    fn public_addresses() {
        for host in [
            "8.8.8.8",
            "203.0.113.5",
            "172.32.0.1",
            "100.128.0.1",
            "192.169.0.1",
            "[2001:db8::1]",
            "[::ffff:8.8.8.8]",
        ] {
            assert_eq!(classify(host), Host::Public, "{host}");
        }
    }

    #[test]
    fn names_are_resolved() {
        for host in [
            "hinoko.example.com",
            "hub",
            "db.internal",
            "nas.local",
            "Hub.",
        ] {
            assert_eq!(classify(host), Host::Name, "{host}");
        }
    }

    #[test]
    fn a_name_is_approved_only_if_every_address_is_private() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(approve(&[ip("172.18.0.2")]), Some(ip("172.18.0.2")));
        assert_eq!(
            approve(&[ip("10.0.0.1"), ip("fd00::1")]),
            Some(ip("10.0.0.1"))
        );
        assert_eq!(approve(&[ip("10.0.0.1"), ip("203.0.113.5")]), None);
        assert_eq!(approve(&[ip("203.0.113.5")]), None);
        assert_eq!(approve(&[]), None);
    }

    #[tokio::test]
    async fn check_by_scheme() {
        for url in [
            "wss://203.0.113.5/api/agent",
            "ws://10.73.0.1:8080/api/agent",
            "ws://[::1]:8080/api/agent",
            "ws://localhost:8080/api/agent",
        ] {
            assert_eq!(check_with(url, false).await.unwrap(), None, "{url}");
        }
        for url in [
            "ws://203.0.113.5:8080/api/agent",
            "ws://[2001:db8::1]:8080/api/agent",
        ] {
            assert!(check_with(url, false).await.is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn opt_in_accepts_a_public_hub() {
        let url = "ws://203.0.113.5:8080/api/agent";
        assert!(check_with(url, false).await.is_err());
        assert_eq!(check_with(url, true).await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_unresolvable_name_says_so() {
        let err = check_with("ws://does-not-exist.invalid/api/agent", false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot resolve"), "{err}");
    }
}
