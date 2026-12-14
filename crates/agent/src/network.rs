//! The host's network: its addresses and the sockets it listens on.
//!
//! Read from the host's network namespace, `/proc/1/net`, which is the host's
//! when the agent shares its process namespace (`pid: host`). The host's
//! root, when mounted (`HINOKO_HOST_ROOT`), is looked at first: its `/proc` is
//! the host's whatever the agent's own namespaces are. Without either, the
//! facts are those of the agent's container, or empty off Linux.

use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

use hinoko_protocol::{ListeningPort, NetInterface, NetworkFacts, TransportProtocol};

/// The sockets of one `/proc/net/{tcp,udp}{,6}` file.
#[derive(Debug, PartialEq, Eq)]
struct Socket {
    address: IpAddr,
    port: u16,
    inode: u64,
}

/// The host's addresses and listening ports, empty when they cannot be read; blocking.
pub fn collect(host_root: &Path) -> NetworkFacts {
    read(host_root).unwrap_or_default()
}

/// The `/proc` whose process 1 is in the host's network namespace, if any.
#[cfg(target_os = "linux")]
fn host_proc(host_root: &Path) -> Option<std::path::PathBuf> {
    [host_root.join("proc"), std::path::PathBuf::from("/proc")]
        .into_iter()
        .find(|p| std::fs::read_to_string(p.join("1/net/tcp")).is_ok())
}

/// The host's addresses and listening ports; none when they cannot be read; blocking.
#[cfg(target_os = "linux")]
pub fn read(host_root: &Path) -> Option<NetworkFacts> {
    let proc = host_proc(host_root)?;
    let net = proc.join("1/net");
    let read = |name: &str| std::fs::read_to_string(net.join(name)).unwrap_or_default();

    let mut sockets: Vec<(TransportProtocol, Socket)> = Vec::new();
    for (file, protocol, v6) in [
        ("tcp", TransportProtocol::Tcp, false),
        ("tcp6", TransportProtocol::Tcp, true),
        ("udp", TransportProtocol::Udp, false),
        ("udp6", TransportProtocol::Udp, true),
    ] {
        sockets.extend(
            parse_sockets(&read(file), protocol, v6)
                .into_iter()
                .map(|s| (protocol, s)),
        );
    }
    let wanted: HashSet<u64> = sockets.iter().map(|(_, s)| s.inode).collect();
    let owners = socket_owners(&proc, &wanted);
    let listening = sockets
        .into_iter()
        .map(|(protocol, s)| {
            let owner = owners.get(&s.inode);
            ListeningPort {
                protocol,
                address: s.address.to_string(),
                port: s.port,
                process: owner.map(|(_, name)| name.clone()),
                pid: owner.map(|(pid, _)| *pid),
            }
        })
        .collect();

    Some(NetworkFacts {
        interfaces: interfaces(
            &parse_fib_trie(&read("fib_trie")),
            &parse_routes(&read("route")),
            &parse_if_inet6(&read("if_inet6")),
        ),
        listening: tidy(listening),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn read(_host_root: &Path) -> Option<NetworkFacts> {
    None
}

/// Whether the host has IPv6 turned off: not even loopback has an IPv6
/// address (`disable_ipv6`, or `ipv6.disable=1` at boot). False when its
/// network cannot be read; blocking.
#[cfg(target_os = "linux")]
pub fn ipv6_off(host_root: &Path) -> bool {
    host_proc(host_root).is_some_and(|proc| {
        std::fs::read_to_string(proc.join("1/net/if_inet6"))
            .ok()
            .is_none_or(|text| text.trim().is_empty())
    })
}

#[cfg(not(target_os = "linux"))]
pub fn ipv6_off(_host_root: &Path) -> bool {
    false
}

/// The listening TCP sockets (state `0A`) or bound UDP sockets (state `07`).
fn parse_sockets(text: &str, protocol: TransportProtocol, v6: bool) -> Vec<Socket> {
    let wanted = match protocol {
        TransportProtocol::Tcp => "0A",
        TransportProtocol::Udp => "07",
    };
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.get(3).copied() != Some(wanted) {
                return None;
            }
            let (address, port) = f.get(1)?.split_once(':')?;
            Some(Socket {
                address: parse_address(address, v6)?,
                port: u16::from_str_radix(port, 16).ok()?,
                inode: f.get(9)?.parse().ok().filter(|i| *i != 0)?,
            })
        })
        .collect()
}

/// An address as `/proc/net` prints it: 32-bit words in the machine's byte order.
fn parse_address(hex: &str, v6: bool) -> Option<IpAddr> {
    let word = |i: usize| -> Option<[u8; 4]> {
        let part = hex.get(i * 8..i * 8 + 8)?;
        Some(u32::from_str_radix(part, 16).ok()?.to_ne_bytes())
    };
    if v6 {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
        }
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else if hex.len() == 8 {
        Some(IpAddr::V4(Ipv4Addr::from(word(0)?)))
    } else {
        None
    }
}

/// Sorts, and drops the `::` socket next to the `0.0.0.0` one of the same program (one dual-stack listener).
fn tidy(mut ports: Vec<ListeningPort>) -> Vec<ListeningPort> {
    ports.sort_by(|a, b| {
        (a.port, a.protocol as u8, &a.address).cmp(&(b.port, b.protocol as u8, &b.address))
    });
    ports.dedup();
    let v4_wildcards: HashSet<(u8, u16, Option<u32>)> = ports
        .iter()
        .filter(|p| p.address == "0.0.0.0")
        .map(|p| (p.protocol as u8, p.port, p.pid))
        .collect();
    ports.retain(|p| {
        p.address != "::" || !v4_wildcards.contains(&(p.protocol as u8, p.port, p.pid))
    });
    ports
}

/// The addresses marked `/32 host LOCAL` in `/proc/net/fib_trie`, loopback left out.
fn parse_fib_trie(text: &str) -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    let mut last = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(addr) = line.strip_prefix("|-- ") {
            last = addr.parse::<Ipv4Addr>().ok();
        } else if line.starts_with("/32 host LOCAL")
            && let Some(addr) = last.take()
            && !addr.is_loopback()
            && !found.contains(&addr)
        {
            found.push(addr);
        }
    }
    found
}

/// `(interface, network, mask)` of the routes to directly connected networks.
fn parse_routes(text: &str) -> Vec<(String, u32, u32)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
            let (dest, gateway, mask) = (hex(1)?, hex(2)?, hex(7)?);
            (gateway == 0 && mask != 0).then(|| (f[0].to_string(), dest, mask))
        })
        .collect()
}

/// Global IPv6 addresses (scope 0) of `/proc/net/if_inet6`, with their interface.
fn parse_if_inet6(text: &str) -> Vec<(String, Ipv6Addr)> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 6 || f[3] != "00" {
                return None;
            }
            let addr = u128::from_str_radix(f[0], 16).ok()?;
            Some((f[5].to_string(), Ipv6Addr::from(addr)))
        })
        .collect()
}

/// Puts each IPv4 address on the interface whose connected network is the most specific match.
fn interfaces(
    v4: &[Ipv4Addr],
    routes: &[(String, u32, u32)],
    v6: &[(String, Ipv6Addr)],
) -> Vec<NetInterface> {
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for addr in v4 {
        let ip = u32::from_ne_bytes(addr.octets());
        let name = routes
            .iter()
            .filter(|(_, dest, mask)| ip & mask == *dest)
            .max_by_key(|(_, _, mask)| mask.count_ones())
            .map_or_else(String::new, |(name, _, _)| name.clone());
        by_name.entry(name).or_default().push(addr.to_string());
    }
    for (name, addr) in v6 {
        by_name
            .entry(name.clone())
            .or_default()
            .push(addr.to_string());
    }
    // The interface that could not be told comes last.
    let mut list: Vec<NetInterface> = by_name
        .into_iter()
        .map(|(name, addresses)| NetInterface { name, addresses })
        .collect();
    list.sort_by_key(|i| i.name.is_empty());
    list
}

/// The program (pid and name) holding each of the `wanted` socket inodes, found through `<proc>/<pid>/fd`.
#[cfg(target_os = "linux")]
fn socket_owners(
    proc: &Path,
    wanted: &HashSet<u64>,
) -> std::collections::HashMap<u64, (u32, String)> {
    let mut owners = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir(proc) else {
        return owners;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let mut name = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let inode = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse::<u64>().ok());
            if let Some(inode) = inode.filter(|i| wanted.contains(i)) {
                let name = name.get_or_insert_with(|| {
                    std::fs::read_to_string(entry.path().join("comm"))
                        .map(|c| c.trim().to_string())
                        .unwrap_or_default()
                });
                owners.entry(inode).or_insert_with(|| (pid, name.clone()));
            }
        }
        if owners.len() == wanted.len() {
            break;
        }
    }
    owners
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 4243 1 0000000000000000 100 0 0 10 0
   2: 0F01A8C0:D2A0 0101A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 4244 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn reads_listening_tcp_sockets_only() {
        let sockets = parse_sockets(TCP, TransportProtocol::Tcp, false);
        assert_eq!(sockets.len(), 2, "the established connection is left out");
        assert_eq!(sockets[0].address, IpAddr::from([0, 0, 0, 0]));
        assert_eq!(sockets[0].port, 8080);
        assert_eq!(sockets[0].inode, 4242);
        assert_eq!(sockets[1].address, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(sockets[1].port, 53);
    }

    #[test]
    fn reads_ipv6_and_udp_sockets() {
        let udp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0044 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77 2 0000000000000000 0
";
        let sockets = parse_sockets(udp6, TransportProtocol::Udp, true);
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].address, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(sockets[0].port, 68);
        assert!(parse_sockets(udp6, TransportProtocol::Tcp, true).is_empty());
    }

    #[test]
    fn drops_the_v6_twin_of_a_v4_wildcard() {
        let port = |address: &str, port, pid| ListeningPort {
            protocol: TransportProtocol::Tcp,
            address: address.into(),
            port,
            process: None,
            pid,
        };
        let tidied = tidy(vec![
            port("::", 80, Some(7)),
            port("0.0.0.0", 80, Some(7)),
            port("::", 22, Some(8)),
            port("::", 80, Some(9)),
        ]);
        let list: Vec<_> = tidied.iter().map(|p| (p.port, p.pid)).collect();
        assert_eq!(list, [(22, Some(8)), (80, Some(7)), (80, Some(9))]);
    }

    #[test]
    fn puts_addresses_on_their_interface() {
        let trie = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
     |-- 172.17.0.1
        /32 host LOCAL
     |-- 192.168.1.15
        /32 host LOCAL
        |-- 192.168.1.255
           /32 link BROADCAST
";
        let route =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";
        let v4 = parse_fib_trie(trie);
        assert_eq!(v4.len(), 2, "loopback and broadcast are left out");
        let v6 = parse_if_inet6(
            "20010db8000000000000000000000001 02 40 00 80 eth0\nfe800000000000000000000000000001 02 40 20 80 eth0\n",
        );
        assert_eq!(v6.len(), 1, "link-local is left out");
        let list = interfaces(&v4, &parse_routes(route), &v6);
        let find = |name: &str| {
            list.iter()
                .find(|i| i.name == name)
                .unwrap()
                .addresses
                .clone()
        };
        assert_eq!(find("docker0"), ["172.17.0.1"]);
        assert_eq!(find("eth0"), ["192.168.1.15", "2001:db8::1"]);
    }
}
