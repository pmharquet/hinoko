//! IPv4 networks in CIDR notation, and tunnel address allocation.

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
};

/// An address with its prefix length, such as `10.73.0.1/24`. The address
/// part is kept as given, so the hub's own tunnel address and its subnet are
/// one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Net {
    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }

    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !self.mask())
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.network())
    }

    /// Whether `ip` (v4, or v4-mapped v6) is inside this network.
    pub fn contains_ip(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| self.contains(v4)),
        }
    }

    /// The lowest host address of the network that is neither `reserved` nor
    /// in `used`; `None` when the network is full.
    pub fn first_free(self, reserved: Ipv4Addr, used: &HashSet<Ipv4Addr>) -> Option<Ipv4Addr> {
        let first = u32::from(self.network()).checked_add(1)?;
        let last = u32::from(self.broadcast()).checked_sub(1)?;
        (first..=last)
            .map(Ipv4Addr::from)
            .find(|ip| *ip != reserved && !used.contains(ip))
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv4Net {
    type Err = String;

    /// `a.b.c.d/n`, or a bare address meaning `/32`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (addr, prefix) = s.split_once('/').unwrap_or((s, "32"));
        let addr = addr
            .parse()
            .map_err(|_| format!("{s:?} is not an IPv4 address"))?;
        let prefix = prefix
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?;
        Ok(Self { addr, prefix })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_cidr_and_bare_addresses() {
        assert_eq!(
            net("10.73.0.1/24"),
            Ipv4Net {
                addr: ip("10.73.0.1"),
                prefix: 24
            }
        );
        assert_eq!(net(" 192.168.1.5 ").prefix, 32);
        assert!("10.73.0.1/33".parse::<Ipv4Net>().is_err());
        assert!("10.73.0/24".parse::<Ipv4Net>().is_err());
        assert!("fd00::1/64".parse::<Ipv4Net>().is_err());
        assert_eq!(net("10.73.0.1/24").to_string(), "10.73.0.1/24");
    }

    #[test]
    fn network_bounds_and_membership() {
        let n = net("10.73.0.1/24");
        assert_eq!(n.network(), ip("10.73.0.0"));
        assert_eq!(n.broadcast(), ip("10.73.0.255"));
        assert!(n.contains(ip("10.73.0.200")));
        assert!(!n.contains(ip("10.73.1.1")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(net("172.30.73.2").contains(ip("172.30.73.2")));
        assert!(!net("172.30.73.2").contains(ip("172.30.73.3")));
        assert!(n.contains_ip("::ffff:10.73.0.9".parse().unwrap()));
        assert!(!n.contains_ip("::1".parse().unwrap()));
    }

    #[test]
    fn allocates_the_lowest_free_host() {
        let n = net("10.73.0.1/24");
        let hub = n.addr;
        let mut used = HashSet::new();
        assert_eq!(n.first_free(hub, &used), Some(ip("10.73.0.2")));
        used.insert(ip("10.73.0.2"));
        used.insert(ip("10.73.0.4"));
        assert_eq!(n.first_free(hub, &used), Some(ip("10.73.0.3")));
    }

    #[test]
    fn never_allocates_network_broadcast_or_hub() {
        // A /30 has two hosts: the hub and one peer.
        let n = net("10.0.0.1/30");
        let mut used = HashSet::new();
        assert_eq!(n.first_free(n.addr, &used), Some(ip("10.0.0.2")));
        used.insert(ip("10.0.0.2"));
        assert_eq!(n.first_free(n.addr, &used), None);
    }
}
