//! Where the hub is, and whether a clear-text `ws://` connection to it is
//! acceptable: the agent's bearer token and every request cross the link.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::bail;
use tokio_tungstenite::tungstenite::http::Uri;

/// Opt-in to `ws://` towards a public hub.
const ALLOW_ENV: &str = "HINOKO_ALLOW_INSECURE_HUB";

/// Name suffixes that only exist on a private network.
const PRIVATE_SUFFIXES: [&str; 5] = [".internal", ".local", ".localhost", ".lan", ".home.arpa"];

/// True for loopback, private (RFC 1918, unique local), link-local, shared
/// address space (100.64.0.0/10, which holds the hinoko tunnel's range too).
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
    /// Trusted: a private IP, or a name that is private by nature.
    Private,
    /// A public IP.
    Public,
    /// A name that must be resolved to tell.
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
    // A single label ("hub", a Compose service) never resolves outside a private network.
    if !name.contains('.')
        || name == "localhost"
        || PRIVATE_SUFFIXES.iter().any(|s| name.ends_with(s))
    {
        Host::Private
    } else {
        Host::Name
    }
}

/// Refuses a `ws://` hub that is not on a trusted network, unless
/// `HINOKO_ALLOW_INSECURE_HUB=true`. `wss://` always passes.
pub async fn check(url: &str) -> anyhow::Result<()> {
    let uri: Uri = url.parse()?;
    if uri.scheme_str() != Some("ws") {
        return Ok(());
    }
    if std::env::var(ALLOW_ENV).is_ok_and(|v| v.eq_ignore_ascii_case("true")) {
        tracing::warn!(
            "{ALLOW_ENV} is set: the token and every request cross the network in clear"
        );
        return Ok(());
    }
    let host = uri.host().unwrap_or_default();
    let trusted = match classify(host) {
        Host::Private => true,
        Host::Public => false,
        Host::Name => {
            let port = uri.port_u16().unwrap_or(80);
            match tokio::net::lookup_host((host, port)).await {
                Ok(addrs) => {
                    let ips: Vec<_> = addrs.map(|a| a.ip()).collect();
                    !ips.is_empty() && ips.into_iter().all(is_private_ip)
                }
                Err(_) => false,
            }
        }
    };
    if !trusted {
        bail!(
            "refusing the clear-text connection to {host}: it is not on a private network or the VPN. Use a wss:// hub URL (HTTPS on the hub), or set {ALLOW_ENV}=true to accept the risk"
        );
    }
    Ok(())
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
            "hub",
            "localhost",
            "db.internal",
            "nas.local",
            "Hub.",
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
    fn public_names_are_resolved() {
        assert_eq!(classify("hinoko.example.com"), Host::Name);
    }

    #[tokio::test]
    async fn check_by_scheme() {
        assert!(check("wss://203.0.113.5/api/agent").await.is_ok());
        assert!(check("ws://hub:8080/api/agent").await.is_ok());
        assert!(check("ws://10.73.0.1:8080/api/agent").await.is_ok());
        assert!(check("ws://[::1]:8080/api/agent").await.is_ok());
        assert!(check("ws://203.0.113.5:8080/api/agent").await.is_err());
        assert!(check("ws://[2001:db8::1]:8080/api/agent").await.is_err());
    }
}
