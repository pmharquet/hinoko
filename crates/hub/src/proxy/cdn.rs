//! Content delivery networks a domain can be served through: for now
//! Cloudflare, recognised by the address ranges it publishes.
//!
//! The ranges are built in, as Cloudflare published them; the hub downloads
//! them again at start, then every day, and an hour after a failure
//! (`maintain`). A failed download, or a list that does not read in full,
//! keeps the ranges in use.
//!
//! Behind a CDN, a domain's own check only meets the CDN's edge: its origin,
//! the project's server, is checked at the server's public addresses
//! (`origin_addresses`), never at an address a DNS answer gave.
//!
//! The proxies trust the same ranges to name the visitor of a domain with
//! allowed addresses (`trusted_proxies`): when they change, the proxies get
//! them at once.

use std::{
    net::IpAddr,
    str::FromStr,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use hinoko_protocol::Cdn;
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{proxy, state::AppState};

/// Cloudflare's IPv4 ranges, as published at `https://www.cloudflare.com/ips-v4` on 2026-12-13.
const CLOUDFLARE_V4: &str = "173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22";

/// Cloudflare's IPv6 ranges, as published at `https://www.cloudflare.com/ips-v6` on 2026-12-13.
const CLOUDFLARE_V6: &str = "2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32";

/// Where Cloudflare publishes its ranges, and the lists there (IPv6 or not).
const CLOUDFLARE_HOST: &str = "www.cloudflare.com";
const CLOUDFLARE_LISTS: [(&str, bool); 2] = [("/ips-v4", false), ("/ips-v6", true)];

const REFRESH_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest answer read: the lists are a few hundred bytes.
const MAX_ANSWER: usize = 64 * 1024;
/// Broadest range a downloaded list may hold: a broader one would take in a
/// good part of the internet, so the list is not believed.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

/// Addresses that are not public: never an origin to check. IPv6 ones are
/// in `2000::/3` (global unicast), apart from those listed.
const NOT_PUBLIC: [&str; 17] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
];

/// A network in CIDR notation, IPv4 or IPv6 (`104.16.0.0/13`, `2606:4700::/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    /// Whether `ip` is inside, an IPv4-mapped IPv6 address as its IPv4 one.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Net {
    type Err = ();

    /// `address/prefix`; the prefix is required.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s.trim().split_once('/').ok_or(())?;
        let addr: IpAddr = addr.parse().map_err(|_| ())?;
        let prefix: u8 = prefix.parse().map_err(|_| ())?;
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > bits {
            return Err(());
        }
        Ok(Self { addr, prefix })
    }
}

/// Reads a list of ranges, one per line, all of one family (IPv6 or not);
/// none unless every line reads, and none from an empty list or one with a
/// range broader than `MIN_PREFIX_V4` / `MIN_PREFIX_V6`.
fn parse_list(text: &str, v6: bool) -> Option<Vec<Net>> {
    let mut nets = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let net: Net = line.parse().ok()?;
        let min = if v6 { MIN_PREFIX_V6 } else { MIN_PREFIX_V4 };
        if net.addr.is_ipv6() != v6 || net.prefix < min {
            return None;
        }
        nets.push(net);
    }
    (!nets.is_empty()).then_some(nets)
}

/// The ranges of a CDN in use.
struct Ranges(RwLock<Vec<Net>>);

impl Ranges {
    fn cloudflare_built_in() -> Self {
        let mut nets = parse_list(CLOUDFLARE_V4, false).expect("the built-in IPv4 ranges read");
        nets.extend(parse_list(CLOUDFLARE_V6, true).expect("the built-in IPv6 ranges read"));
        Self(RwLock::new(nets))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let nets = self.0.read().expect("ranges lock poisoned");
        nets.iter().any(|n| n.contains(ip))
    }

    fn list(&self) -> Vec<String> {
        let nets = self.0.read().expect("ranges lock poisoned");
        nets.iter().map(ToString::to_string).collect()
    }

    /// Puts the ranges of a download in use, or keeps those in use when it
    /// failed; how long until the next one, and whether they changed.
    fn update(&self, downloaded: anyhow::Result<Vec<Net>>) -> (Duration, bool) {
        match downloaded {
            Ok(nets) => {
                let mut current = self.0.write().expect("ranges lock poisoned");
                let changed = *current != nets;
                if changed {
                    tracing::info!(ranges = nets.len(), "Cloudflare's address ranges updated");
                    *current = nets;
                }
                (REFRESH_EVERY, changed)
            }
            Err(err) => {
                tracing::warn!(
                    err = format!("{err:#}"),
                    "cannot update Cloudflare's address ranges; keeping those in use"
                );
                (RETRY_AFTER, false)
            }
        }
    }
}

fn cloudflare() -> &'static Ranges {
    static CLOUDFLARE: OnceLock<Ranges> = OnceLock::new();
    CLOUDFLARE.get_or_init(Ranges::cloudflare_built_in)
}

/// The CDN a name whose addresses are `addresses` is served through, the
/// server's being `server`: Cloudflare when each address is Cloudflare's or
/// the server's, and one at least is Cloudflare's. An address that is
/// neither is a record left pointing elsewhere: no CDN then.
pub fn serving(addresses: &[IpAddr], server: &[IpAddr]) -> Option<Cdn> {
    serving_with(cloudflare(), addresses, server)
}

/// Whether `ip` is one of Cloudflare's addresses.
pub fn is_cloudflare(ip: IpAddr) -> bool {
    cloudflare().contains(ip)
}

/// The ranges a proxy trusts to name the visitor of a request (Cloudflare's,
/// in its `CF-Connecting-IP` header), those in use: the proxies get a new
/// list as soon as it is downloaded (`maintain`).
pub fn trusted_proxies() -> Vec<String> {
    cloudflare().list()
}

fn serving_with(cloudflare: &Ranges, addresses: &[IpAddr], server: &[IpAddr]) -> Option<Cdn> {
    let behind = addresses.iter().any(|a| cloudflare.contains(*a));
    let all_known = addresses
        .iter()
        .all(|a| cloudflare.contains(*a) || server.contains(a));
    (behind && all_known).then_some(Cdn::Cloudflare)
}

/// Where the origin of a domain behind a CDN is checked: the server's own
/// public addresses, IPv4 first, never an address a DNS answer gave, so a
/// name cannot send the hub to another host.
pub fn origin_addresses(server: &[IpAddr]) -> Vec<IpAddr> {
    let mut public: Vec<IpAddr> = Vec::new();
    for addr in server.iter().map(|a| a.to_canonical()) {
        if is_public(addr) && !public.contains(&addr) {
            public.push(addr);
        }
    }
    public.sort_by_key(IpAddr::is_ipv6);
    public
}

/// Neither private, loopback, link-local, shared, reserved, multicast nor
/// for documentation.
fn is_public(ip: IpAddr) -> bool {
    static NETS: OnceLock<Vec<Net>> = OnceLock::new();
    let not_public = NETS.get_or_init(|| {
        NOT_PUBLIC
            .iter()
            .map(|n| n.parse().expect("the special ranges read"))
            .collect()
    });
    let global_unicast = Net {
        addr: IpAddr::V6(std::net::Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0)),
        prefix: 3,
    };
    (ip.is_ipv4() || global_unicast.contains(ip)) && !not_public.iter().any(|n| n.contains(ip))
}

// ------------------------------------------------------------- download

/// Keeps Cloudflare's ranges up to date: at start, then every day; an hour
/// after a failure. New ranges reach the proxies that trust them.
pub async fn maintain(state: AppState) {
    let mut unsent = Unsent::default();
    loop {
        let downloaded = match timeout(DOWNLOAD_TIMEOUT, download_cloudflare()).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!(
                "no answer from {CLOUDFLARE_HOST} within {} s",
                DOWNLOAD_TIMEOUT.as_secs()
            )),
        };
        let (mut wait, changed) = cloudflare().update(downloaded);
        // Sent only where they are in use: domains with allowed addresses.
        if unsent.downloaded(changed) {
            let sent = proxy::sync_all(&state).await;
            if let Err(err) = &sent {
                tracing::warn!(%err, "cannot send Cloudflare's new ranges to the proxies");
            }
            wait = unsent.sent(sent.is_ok(), wait);
        }
        tokio::time::sleep(wait).await;
    }
}

/// New ranges that some proxy may lack: sent again at the next round, an
/// hour later at most, until every proxy got them.
#[derive(Debug, Default)]
struct Unsent(bool);

impl Unsent {
    /// The ranges were downloaded, `changed` or not: whether to send them.
    fn downloaded(&mut self, changed: bool) -> bool {
        self.0 |= changed;
        self.0
    }

    /// They were sent, to every proxy or not: how long until the next round,
    /// `wait` at most.
    fn sent(&mut self, everywhere: bool, wait: Duration) -> Duration {
        self.0 = !everywhere;
        if everywhere {
            wait
        } else {
            wait.min(RETRY_AFTER)
        }
    }
}

/// Both of Cloudflare's lists, each read in full.
async fn download_cloudflare() -> anyhow::Result<Vec<Net>> {
    let mut nets = Vec::new();
    for (path, v6) in CLOUDFLARE_LISTS {
        let text = get(CLOUDFLARE_HOST, path)
            .await
            .with_context(|| format!("https://{CLOUDFLARE_HOST}{path}"))?;
        let list = parse_list(&text, v6)
            .ok_or_else(|| anyhow!("https://{CLOUDFLARE_HOST}{path} is not a list of ranges"))?;
        nets.extend(list);
    }
    Ok(nets)
}

/// `GET https://{host}{path}`, its body when the answer is `200`.
async fn get(host: &str, path: &str) -> anyhow::Result<String> {
    let tcp = TcpStream::connect((host, 443)).await?;
    let name = ServerName::try_from(host.to_owned())?;
    let mut tls = TlsConnector::from(tls_config()).connect(name, tcp).await?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: hinoko\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    let mut chunk = [0u8; 4096];
    let complete = loop {
        match tls.read(&mut chunk).await {
            Ok(0) => break true,
            Ok(n) => answer.extend_from_slice(&chunk[..n]),
            // Closed without a TLS goodbye: only a body that says its length counts.
            Err(_) => break false,
        }
        if answer.len() > MAX_ANSWER {
            bail!("the answer is over {MAX_ANSWER} bytes");
        }
    };
    body(&answer, complete)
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

/// The body of an HTTP answer, which must be `200`: as long as its
/// `Content-Length` says, chunked, or up to the end when the connection
/// closed cleanly (`complete`). An answer cut short is an error.
fn body(answer: &[u8], complete: bool) -> anyhow::Result<String> {
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("no complete answer"))?;
    let head = std::str::from_utf8(&answer[..end])?;
    let rest = &answer[end + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| anyhow!("no HTTP answer"))?;
    if status != "200" {
        bail!("answered {status}");
    }
    let headers: Vec<(&str, &str)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    };
    let chunked = header("transfer-encoding").is_some_and(|v| {
        v.split(',')
            .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
    });
    let body = if chunked {
        dechunk(rest).ok_or_else(|| anyhow!("the answer is cut short"))?
    } else if let Some(length) = header("content-length") {
        let length: usize = length.parse()?;
        rest.get(..length)
            .ok_or_else(|| anyhow!("the answer is cut short"))?
            .to_vec()
    } else if complete {
        rest.to_vec()
    } else {
        bail!("the connection closed before the end of the answer");
    };
    Ok(String::from_utf8(body)?)
}

/// A chunked body put back together; none when it stops before its last,
/// empty, chunk.
pub(crate) fn dechunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size..)?.strip_prefix(b"\r\n")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> Net {
        s.parse().unwrap()
    }

    #[test]
    fn reads_networks_and_tells_what_they_contain() {
        assert!(net("104.16.0.0/13").contains(ip("104.21.3.4")));
        assert!(!net("104.16.0.0/13").contains(ip("104.24.0.1")));
        assert!(net("2606:4700::/32").contains(ip("2606:4700:3030::ac43:a1b2")));
        assert!(!net("2606:4700::/32").contains(ip("2606:4701::1")));
        assert!(
            net("104.16.0.0/13").contains(ip("::ffff:104.21.3.4")),
            "an IPv4-mapped address is its IPv4 one"
        );
        assert!(!net("104.16.0.0/13").contains(ip("2606:4700::1")));
        assert!(net("0.0.0.0/0").contains(ip("203.0.113.5")));
        assert!(net("203.0.113.5/32").contains(ip("203.0.113.5")));
        for bad in [
            "104.16.0.0",
            "104.16.0.0/33",
            "2606:4700::/129",
            "a/8",
            "1.2.3.4/x",
        ] {
            assert!(bad.parse::<Net>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_built_in_ranges_read() {
        assert_eq!(parse_list(CLOUDFLARE_V4, false).map(|l| l.len()), Some(15));
        assert_eq!(parse_list(CLOUDFLARE_V6, true).map(|l| l.len()), Some(7));
    }

    #[test]
    fn the_proxies_trust_the_ranges_in_use_as_written() {
        let ranges = Ranges::cloudflare_built_in();
        let list = ranges.list();
        assert_eq!(list.len(), 22);
        assert_eq!(list[0], "173.245.48.0/20");
        assert_eq!(list[15], "2400:cb00::/32");
        assert_eq!(
            ranges.update(Ok(vec![net("198.51.100.0/24")])),
            (REFRESH_EVERY, true)
        );
        assert_eq!(ranges.list(), ["198.51.100.0/24"]);
    }

    #[test]
    fn a_list_reads_in_full_or_not_at_all() {
        assert_eq!(
            parse_list("173.245.48.0/20\r\n103.21.244.0/22\n\n", false),
            Some(vec![net("173.245.48.0/20"), net("103.21.244.0/22")]),
            "line ends and blank lines"
        );
        for (list, v6) in [
            ("", false),
            ("\n", false),
            ("173.245.48.0/20\n103.21.244.0/2", false),
            ("173.245.48.0/20\n<html>", false),
            ("173.245.48.0/20\n103.21.244.", false),
            ("2400:cb00::/32", false),
            ("173.245.48.0/20", true),
            ("0.0.0.0/0", false),
            ("2000::/3", true),
        ] {
            assert_eq!(parse_list(list, v6), None, "{list:?}");
        }
    }

    #[test]
    fn tells_a_name_behind_cloudflare() {
        let cloudflare = Ranges::cloudflare_built_in();
        let server = [ip("198.51.100.7"), ip("2001:db8::7")];
        let serving = |addresses: &[&str]| {
            let addresses: Vec<IpAddr> = addresses.iter().map(|a| ip(a)).collect();
            serving_with(&cloudflare, &addresses, &server)
        };
        assert_eq!(
            serving(&["104.21.3.4", "172.67.1.2", "2606:4700:3030::1"]),
            Some(Cdn::Cloudflare)
        );
        assert_eq!(
            serving(&["104.21.3.4", "198.51.100.7"]),
            Some(Cdn::Cloudflare),
            "Cloudflare's and the server's"
        );
        assert_eq!(serving(&["198.51.100.7"]), None, "the server alone");
        assert_eq!(
            serving(&["104.21.3.4", "192.0.2.80"]),
            None,
            "a record left pointing elsewhere"
        );
        assert_eq!(serving(&["192.0.2.80"]), None);
        assert_eq!(serving(&[]), None);
        assert_eq!(
            serving_with(&cloudflare, &[ip("104.21.3.4")], &[]),
            Some(Cdn::Cloudflare),
            "the server's addresses unknown"
        );
    }

    #[test]
    fn a_failed_download_keeps_the_ranges_in_use() {
        let ranges = Ranges::cloudflare_built_in();
        assert!(ranges.contains(ip("104.21.3.4")));

        assert_eq!(ranges.update(Err(anyhow!("refused"))), (RETRY_AFTER, false));
        assert!(ranges.contains(ip("104.21.3.4")), "kept");

        let newer = vec![net("104.16.0.0/12"), net("2606:4700::/32")];
        assert_eq!(ranges.update(Ok(newer.clone())), (REFRESH_EVERY, true));
        assert!(ranges.contains(ip("104.31.0.1")), "a new range");
        assert!(!ranges.contains(ip("173.245.48.1")), "a range gone");
        assert_eq!(
            ranges.update(Ok(newer)),
            (REFRESH_EVERY, false),
            "the same again: the proxies have them"
        );
    }

    #[test]
    fn sends_new_ranges_again_until_every_proxy_has_them() {
        let mut unsent = Unsent::default();
        assert!(!unsent.downloaded(false), "nothing new");

        assert!(unsent.downloaded(true), "new ranges");
        assert_eq!(
            unsent.sent(false, REFRESH_EVERY),
            RETRY_AFTER,
            "a proxy missed them: again within the hour"
        );
        assert!(unsent.downloaded(false), "the same ranges, still unsent");
        assert_eq!(unsent.sent(false, RETRY_AFTER), RETRY_AFTER);
        assert!(unsent.downloaded(false));
        assert_eq!(unsent.sent(true, REFRESH_EVERY), REFRESH_EVERY, "sent");
        assert!(!unsent.downloaded(false), "every proxy has them");
    }

    #[test]
    fn checks_the_origin_at_public_addresses_of_the_server_only() {
        let server = [
            ip("10.0.0.4"),
            ip("2a01:4f8:c17:1::1"),
            ip("172.17.0.1"),
            ip("127.0.0.1"),
            ip("100.64.0.9"),
            ip("169.254.1.1"),
            ip("192.168.1.10"),
            ip("fd00::1"),
            ip("fe80::1"),
            ip("::1"),
            ip("2001:db8::7"),
            ip("203.0.113.5"),
            ip("224.0.0.1"),
            ip("255.255.255.255"),
            ip("0.0.0.0"),
            ip("::ffff:95.217.1.2"),
            ip("95.217.1.2"),
        ];
        assert_eq!(
            origin_addresses(&server),
            [ip("95.217.1.2"), ip("2a01:4f8:c17:1::1")],
            "public ones, once, IPv4 first"
        );
        assert!(origin_addresses(&[]).is_empty());
    }

    #[test]
    fn reads_the_body_of_an_answer() {
        let text = "173.245.48.0/20\n103.21.244.0/22";
        let sized = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\ncontent-length: {}\r\n\r\n{text}",
            text.len()
        );
        assert_eq!(body(sized.as_bytes(), true).unwrap(), text);
        assert_eq!(
            body(sized.as_bytes(), false).unwrap(),
            text,
            "its length says it is all there"
        );
        let cut = &sized.as_bytes()[..sized.len() - 3];
        assert!(body(cut, true).is_err(), "shorter than its length");

        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n173.245.48.0/20\n\r\nf;x=1\r\n103.21.244.0/22\r\n0\r\n\r\n";
        assert_eq!(body(chunked.as_bytes(), true).unwrap(), text);
        let no_last = chunked.strip_suffix("0\r\n\r\n").unwrap();
        assert!(body(no_last.as_bytes(), true).is_err(), "no last chunk");

        let until_closed = format!("HTTP/1.1 200 OK\r\n\r\n{text}");
        assert_eq!(body(until_closed.as_bytes(), true).unwrap(), text);
        assert!(
            body(until_closed.as_bytes(), false).is_err(),
            "closed without a goodbye: maybe cut short"
        );

        for answer in [
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 301 Moved Permanently\r\nLocation: /\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3",
            "",
        ] {
            assert!(body(answer.as_bytes(), true).is_err(), "{answer:?}");
        }
    }
}
