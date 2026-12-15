//! Limits of a domain: what the body of `PUT /api/domains/{id}/limits` may
//! hold. The allowed addresses go into a matcher of the domain's reverse
//! proxy, so only IPs and CIDR ranges get there, written the way the hub
//! reads them: nothing else, braces included, reaches Caddy's config.

use std::net::IpAddr;

use axum::http::{HeaderMap, StatusCode};
use hinoko_protocol::{DomainLimits, MAX_ALLOWED_ADDRESSES, MAX_REQUEST_MB};

use crate::{api::ApiError, auth::request_host};

/// Longest list of refused entries quoted back in an error's `detail`.
const DETAIL_LEN: usize = 200;

/// Why the limits were refused; the web quotes `detail`.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    /// The entries refused, comma-separated, cut to `DETAIL_LEN` characters.
    pub detail: Option<String>,
}

impl Refused {
    fn new(code: &'static str, detail: &str) -> Self {
        let detail = detail.chars().take(DETAIL_LEN).collect::<String>();
        Self {
            code,
            detail: (!detail.is_empty()).then_some(detail),
        }
    }
}

impl From<Refused> for ApiError {
    fn from(refused: Refused) -> Self {
        let error = ApiError::code(StatusCode::UNPROCESSABLE_ENTITY, refused.code);
        match refused.detail {
            Some(detail) => error.with_detail(detail),
            None => error,
        }
    }
}

/// The limits as they are stored: blank entries skipped, each address or
/// range once, written by `normalize`, in order. Every entry that is neither
/// an IP nor a CIDR range is named in one refusal.
pub fn validate(body: &DomainLimits) -> Result<DomainLimits, Refused> {
    let mut allowed: Vec<String> = Vec::new();
    let mut invalid: Vec<&str> = Vec::new();
    for entry in body
        .allowed
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
    {
        match normalize(entry) {
            Some(range) if !allowed.contains(&range) => allowed.push(range),
            Some(_) => {}
            None => invalid.push(entry),
        }
    }
    if !invalid.is_empty() {
        return Err(Refused::new("invalid_addresses", &invalid.join(", ")));
    }
    if allowed.len() > MAX_ALLOWED_ADDRESSES {
        return Err(Refused::new("too_many_addresses", ""));
    }
    if body
        .max_request_mb
        .is_some_and(|mb| !(1..=MAX_REQUEST_MB).contains(&mb))
    {
        return Err(Refused::new("invalid_request_size", ""));
    }
    Ok(DomainLimits {
        allowed,
        max_request_mb: body.max_request_mb,
    })
}

/// An IP (`203.0.113.7`, `2001:db8::1`) as Rust writes it, an IPv4 one
/// mapped in IPv6 as IPv4; or a CIDR range (`203.0.113.0/24`), its address
/// cut to the prefix (`203.0.113.9/24` is `203.0.113.0/24`), a single
/// address alone (`203.0.113.7/32` is `203.0.113.7`). None for anything
/// else: a name, a zone (`fe80::1%eth0`), a prefix too long.
pub fn normalize(entry: &str) -> Option<String> {
    let Some((addr, prefix)) = entry.split_once('/') else {
        let ip: IpAddr = entry.parse().ok()?;
        return Some(ip.to_canonical().to_string());
    };
    let addr: IpAddr = addr.parse().ok()?;
    // Digits alone: `+8` and ` 8` are no prefix.
    if !(1..=3).contains(&prefix.len()) || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let (addr, prefix) = match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) if (96..=128).contains(&prefix) => (IpAddr::V4(v4), prefix - 96),
            _ => (addr, prefix),
        },
        IpAddr::V4(_) => (addr, prefix),
    };
    let net = match addr {
        IpAddr::V4(v4) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
        _ => return None,
    };
    let bits = if net.is_ipv4() { 32 } else { 128 };
    Some(if prefix == bits {
        net.to_string()
    } else {
        format!("{net}/{prefix}")
    })
}

/// The address the domain's proxy checks for this request, when the hub can
/// tell it: the request came to the domain itself, through the hub's own
/// proxy (`HINOKO_TRUST_PROXY`), which names the visitor last in
/// `X-Forwarded-For`. `direct`: the domain is served by the proxy of its
/// server, not behind a CDN (or before its check says so), with no tunnel on.
/// None in any doubt.
pub fn checked_address(
    hostname: &str,
    direct: bool,
    headers: &HeaderMap,
    trust_proxy: bool,
) -> Option<IpAddr> {
    if !direct || !trust_proxy {
        return None;
    }
    if bare_host(request_host(headers, trust_proxy)?) != bare_host(hostname) {
        return None;
    }
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .next_back()?;
    let ip: IpAddr = forwarded.trim().parse().ok()?;
    Some(ip.to_canonical())
}

/// A host without its port and the dot that may end a full name, in lowercase.
fn bare_host(host: &str) -> String {
    let host = host.trim();
    let host = if host.starts_with('[') {
        host
    } else {
        host.split(':').next().unwrap_or_default()
    };
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// The address the list would refuse: `address` when the list has entries
/// and none covers it; None for an empty list, a covered address, no address,
/// or entries that are not valid.
pub fn lockout(allowed: &[String], address: Option<IpAddr>) -> Option<IpAddr> {
    let address = address?;
    let ranges = validate(&DomainLimits {
        allowed: allowed.to_vec(),
        max_request_mb: None,
    })
    .ok()?
    .allowed;
    (!ranges.is_empty() && !ranges.iter().any(|range| covers(range, address))).then_some(address)
}

/// Whether a stored entry (see `normalize`) is the address or holds it.
fn covers(entry: &str, address: IpAddr) -> bool {
    let Some((net, prefix)) = entry.split_once('/') else {
        return entry.parse::<IpAddr>().is_ok_and(|ip| ip == address);
    };
    let (Ok(net), Ok(prefix)) = (net.parse::<IpAddr>(), prefix.parse::<u32>()) else {
        return false;
    };
    match (net, address) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let mask = u32::MAX.checked_shl(32 - prefix.min(32)).unwrap_or(0);
            u32::from(net) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let mask = u128::MAX.checked_shl(128 - prefix.min(128)).unwrap_or(0);
            u128::from(net) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(allowed: &[&str], max_request_mb: Option<u32>) -> DomainLimits {
        DomainLimits {
            allowed: allowed.iter().map(|a| (*a).to_owned()).collect(),
            max_request_mb,
        }
    }

    fn refused(body: &DomainLimits) -> (&'static str, Option<String>) {
        let refused = validate(body).unwrap_err();
        (refused.code, refused.detail)
    }

    #[test]
    fn keeps_addresses_and_ranges_of_both_families_in_order() {
        let body = limits(
            &[
                " 203.0.113.7 ",
                "",
                "198.51.100.0/24",
                "2001:db8::1",
                "2001:DB8:0:0::/32",
                "   ",
            ],
            Some(25),
        );
        assert_eq!(
            validate(&body).unwrap(),
            limits(
                &[
                    "203.0.113.7",
                    "198.51.100.0/24",
                    "2001:db8::1",
                    "2001:db8::/32"
                ],
                Some(25)
            )
        );
        assert_eq!(
            validate(&DomainLimits::default()).unwrap(),
            DomainLimits::default()
        );
    }

    #[test]
    fn cuts_a_range_to_its_prefix_and_reads_mapped_addresses_as_ipv4() {
        for (entry, stored) in [
            ("203.0.113.9/24", "203.0.113.0/24"),
            ("10.1.2.3/8", "10.0.0.0/8"),
            ("10.1.2.3/32", "10.1.2.3"),
            ("2001:db8::1/128", "2001:db8::1"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("2001:db8::ff/64", "2001:db8::/64"),
            ("::/0", "::/0"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.1/120", "192.0.2.0/24"),
            ("::ffff:192.0.2.1/128", "192.0.2.1"),
        ] {
            assert_eq!(normalize(entry).as_deref(), Some(stored), "{entry}");
        }
    }

    #[test]
    fn names_every_entry_that_is_no_address() {
        let body = limits(
            &[
                "203.0.113.7",
                "example.com",
                "203.0.113.0/33",
                "2001:db8::/129",
                "1.2.3",
                "fe80::1%eth0",
                "{env.SECRET}",
                "10.0.0.0/ 8",
                "10.0.0.0/+8",
                "10.0.0.0/",
                "/8",
                "010.0.0.1",
                "10.0.0.0/0008",
            ],
            None,
        );
        assert_eq!(
            refused(&body),
            (
                "invalid_addresses",
                Some(
                    "example.com, 203.0.113.0/33, 2001:db8::/129, 1.2.3, fe80::1%eth0, \
                     {env.SECRET}, 10.0.0.0/ 8, 10.0.0.0/+8, 10.0.0.0/, /8, 010.0.0.1, \
                     10.0.0.0/0008"
                        .into()
                )
            )
        );
    }

    #[test]
    fn quotes_a_long_list_cut() {
        let many: Vec<String> = (0..100).map(|i| format!("host-{i}.example.com")).collect();
        let body = DomainLimits {
            allowed: many,
            max_request_mb: None,
        };
        let (_, detail) = refused(&body);
        assert_eq!(detail.unwrap().chars().count(), DETAIL_LEN);
    }

    #[test]
    fn counts_each_address_once_against_the_limit() {
        let mut allowed: Vec<String> = (0..MAX_ALLOWED_ADDRESSES)
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        // The same addresses again, written another way.
        allowed.push("10.0.0.0/32".into());
        allowed.push("::ffff:10.0.0.1".into());
        let body = DomainLimits {
            allowed: allowed.clone(),
            max_request_mb: None,
        };
        assert_eq!(
            validate(&body).unwrap().allowed.len(),
            MAX_ALLOWED_ADDRESSES
        );
        allowed.push("10.0.1.0".into());
        let body = DomainLimits {
            allowed,
            max_request_mb: None,
        };
        assert_eq!(refused(&body), ("too_many_addresses", None));
    }

    #[test]
    fn takes_a_request_size_of_1_mib_to_the_most() {
        for mb in [1, 100, MAX_REQUEST_MB] {
            assert_eq!(
                validate(&limits(&[], Some(mb))).unwrap().max_request_mb,
                Some(mb)
            );
        }
        for mb in [0, MAX_REQUEST_MB + 1, u32::MAX] {
            assert_eq!(
                refused(&limits(&[], Some(mb))),
                ("invalid_request_size", None)
            );
        }
    }

    fn headers(host: &str, forwarded: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert("host", host.parse().unwrap());
        for value in forwarded {
            map.append("x-forwarded-for", value.parse().unwrap());
        }
        map
    }

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| (*e).to_owned()).collect()
    }

    #[test]
    fn names_the_visitor_of_the_domain_itself() {
        let h = headers("hinoko.example.com:443", &["10.0.0.9", "203.0.113.7"]);
        assert_eq!(
            checked_address("Hinoko.Example.com.", true, &h, true),
            ip("203.0.113.7")
        );
        let h = headers("hinoko.example.com", &["::ffff:203.0.113.7"]);
        assert_eq!(
            checked_address("hinoko.example.com", true, &h, true),
            ip("203.0.113.7")
        );
    }

    #[test]
    fn names_no_visitor_when_it_cannot_tell() {
        let h = headers("hinoko.example.com", &["203.0.113.7"]);
        // Another domain than the page's.
        assert_eq!(checked_address("app.example.com", true, &h, true), None);
        // Behind a CDN, through the tunnel, not served by the proxy.
        assert_eq!(checked_address("hinoko.example.com", false, &h, true), None);
        // The proxy's address, not the visitor's.
        assert_eq!(checked_address("hinoko.example.com", true, &h, false), None);
        // No or unreadable forwarded address.
        let h = headers("hinoko.example.com", &[]);
        assert_eq!(checked_address("hinoko.example.com", true, &h, true), None);
        let h = headers("hinoko.example.com", &["unknown"]);
        assert_eq!(checked_address("hinoko.example.com", true, &h, true), None);
    }

    #[test]
    fn refuses_only_an_address_no_entry_covers() {
        let visitor = ip("203.0.113.7");
        let refused = |entries: &[&str]| lockout(&list(entries), visitor);
        assert_eq!(refused(&["198.51.100.0/24"]), visitor);
        assert_eq!(refused(&["2001:db8::/32", "203.0.113.8"]), visitor);
        assert_eq!(refused(&["203.0.113.7"]), None);
        assert_eq!(refused(&["198.51.100.1", "203.0.113.0/24"]), None);
        assert_eq!(refused(&["::ffff:203.0.113.7"]), None);
        assert_eq!(refused(&["0.0.0.0/0"]), None);
        // Empty, or not a list the hub accepts.
        assert_eq!(refused(&[]), None);
        assert_eq!(refused(&["", " "]), None);
        assert_eq!(refused(&["example.com"]), None);
        assert_eq!(lockout(&list(&["198.51.100.1"]), None), None);
    }

    #[test]
    fn matches_ipv6_ranges() {
        let visitor = ip("2001:db8:1::5");
        assert_eq!(lockout(&list(&["2001:db8::/32"]), visitor), None);
        assert_eq!(lockout(&list(&["2001:db8:2::/48"]), visitor), visitor);
        assert_eq!(lockout(&list(&["2001:db8:1::5"]), visitor), None);
    }
}
