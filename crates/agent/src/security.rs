//! The server's security checklist (`SecurityReport`): its firewall, SSH,
//! the ports open to the network, and its updates. Read from the server's
//! files through its mounted root and from read-only commands run on it
//! (`sshd -T`, `apt-get -s`); nothing is changed on the server.
//!
//! The firewall is read from its configuration: the agent's container has
//! its own network, where `ufw status` or `nft list ruleset` would show that
//! network's rules, not the server's. Debian and Ubuntu come first: a check
//! the agent cannot do on another system is `not_checked`, never passed.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use hinoko_protocol::{
    ContainerInfo, ContainerState, ExposedPort, NetworkFacts, SecurityCheck, SecurityCheckId,
    SecurityFinding, SecurityReport, SecurityStatus, Timestamp, TransportProtocol,
};

use crate::{docker::Docker, files::HostFs, host, network};

/// Time between two checks while connected; the first runs on connect.
pub const CHECK_EVERY: Duration = Duration::from_secs(3_600);
const SSHD_TIMEOUT: Duration = Duration::from_secs(20);
const APT_TIMEOUT: Duration = Duration::from_secs(120);
/// Packages named at most in the reason for a reboot.
const MAX_PACKAGES: usize = 10;
/// Days after which package lists are too old to tell that no security
/// update waits.
const LISTS_MAX_AGE: u64 = 7;

use SecurityCheckId as Id;
use SecurityFinding as Finding;

/// The checks the agent makes, in the order the checklist shows them.
const AGENT_CHECKS: [Id; 7] = [
    Id::Firewall,
    Id::SshPassword,
    Id::SshRoot,
    Id::ExposedPorts,
    Id::SecurityUpdates,
    Id::RebootRequired,
    Id::AutomaticUpdates,
];

fn check(id: Id, status: SecurityStatus, finding: Finding) -> SecurityCheck {
    SecurityCheck::new(id, status, finding)
}

fn passed(id: Id, finding: Finding) -> SecurityCheck {
    check(id, SecurityStatus::Passed, finding)
}

fn warning(id: Id, finding: Finding) -> SecurityCheck {
    check(id, SecurityStatus::Warning, finding)
}

fn failed(id: Id, finding: Finding) -> SecurityCheck {
    check(id, SecurityStatus::Failed, finding)
}

fn not_checked(id: Id, finding: Finding) -> SecurityCheck {
    check(id, SecurityStatus::NotChecked, finding)
}

/// Checks the server now. `own_compose` is the Compose project of hinoko's
/// own containers on this server, whose `hub` service publishes the hub's
/// port and its VPN tunnel's. `next_to_hub`: the agent runs next to the hub
/// (it shares a local key with it).
pub async fn report(
    fs: &HostFs,
    docker: &Docker,
    own_compose: Option<&str>,
    next_to_hub: bool,
) -> SecurityReport {
    let root = fs.root().to_path_buf();
    let checked_at = Timestamp::now();
    let containers = docker.list().await.ok();
    let hub = hub_port(containers.as_deref(), own_compose, next_to_hub);
    if host::sees_own_container(&root) {
        let mut checks = AGENT_CHECKS
            .map(|id| not_checked(id, Finding::NoHostAccess))
            .to_vec();
        checks.extend(hub);
        return SecurityReport { checked_at, checks };
    }
    let files = {
        let root = root.clone();
        tokio::task::spawn_blocking(move || {
            let mut files = HostFiles::read(&root);
            files.firewall.ipv6_off = network::ipv6_off(&root);
            files
        })
        .await
        .unwrap_or_default()
    };
    let debian = files.os.as_deref().is_some_and(is_debian_like);

    let mut checks = vec![firewall(&files.firewall, debian)];
    checks.extend(ssh(sshd(&root).await.as_ref()));
    let facts = {
        let root = root.clone();
        tokio::task::spawn_blocking(move || network::read(&root))
            .await
            .ok()
            .flatten()
    };
    checks.push(exposed_ports(
        facts.as_ref(),
        containers.as_deref(),
        own_compose,
    ));
    checks.extend(updates(&root, &files, debian).await);
    checks.extend(hub);
    SecurityReport { checked_at, checks }
}

// ---------------------------------------------------------------- the server's files

/// The files the checks read, read once.
#[derive(Debug, Default)]
struct HostFiles {
    /// `/etc/os-release`.
    os: Option<String>,
    firewall: FirewallFiles,
    /// `/run/reboot-required` exists: the packages that asked for it.
    reboot: Option<Vec<String>>,
    /// `unattended-upgrade` is installed.
    unattended: bool,
    /// `/etc/apt/apt.conf.d`, in the order apt reads it.
    apt_conf: Vec<String>,
    /// When the package lists were last refreshed.
    lists_refreshed: Option<SystemTime>,
}

/// What says whether a firewall runs.
#[derive(Debug, Default)]
struct FirewallFiles {
    /// `/etc/ufw/ufw.conf`.
    ufw: Option<String>,
    /// `/etc/default/ufw`, its default policies.
    ufw_defaults: Option<String>,
    /// `/etc/nftables.conf`, when the `nftables` service starts at boot.
    nftables: Option<String>,
    /// `/etc/iptables/rules.v4`, when `netfilter-persistent` restores it at boot.
    iptables: Option<String>,
    /// `/etc/iptables/rules.v6`, the same for IPv6.
    ip6tables: Option<String>,
    /// The server has IPv6 turned off: a firewall for IPv4 is enough.
    ipv6_off: bool,
}

impl HostFiles {
    fn read(root: &Path) -> Self {
        let at_boot = |service: &str| enabled(root, service);
        let persistent = at_boot("netfilter-persistent.service");
        Self {
            os: host::read(root, "/etc/os-release")
                .or_else(|| host::read(root, "/usr/lib/os-release")),
            firewall: FirewallFiles {
                ufw: host::read(root, "/etc/ufw/ufw.conf"),
                ufw_defaults: host::read(root, "/etc/default/ufw"),
                nftables: at_boot("nftables.service")
                    .then(|| host::read(root, "/etc/nftables.conf"))
                    .flatten(),
                iptables: persistent
                    .then(|| host::read(root, "/etc/iptables/rules.v4"))
                    .flatten(),
                ip6tables: persistent
                    .then(|| host::read(root, "/etc/iptables/rules.v6"))
                    .flatten(),
                ipv6_off: false,
            },
            // `/var/run` is a link to `/run` on current systems.
            reboot: ["/run/reboot-required", "/var/run/reboot-required"]
                .into_iter()
                .find(|file| host::exists(root, file))
                .map(|file| {
                    let mut packages: Vec<String> = host::read(root, &format!("{file}.pkgs"))
                        .unwrap_or_default()
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect();
                    packages.dedup();
                    packages
                }),
            unattended: host::exists(root, "/usr/bin/unattended-upgrade"),
            apt_conf: host::list(root, "/etc/apt/apt.conf.d")
                .into_iter()
                .filter(|name| apt_reads(name))
                .filter_map(|name| host::read(root, &format!("/etc/apt/apt.conf.d/{name}")))
                .collect(),
            lists_refreshed: lists_refreshed(root),
        }
    }
}

/// Whether systemd starts `service` at boot: a link to it in one of the
/// `.wants` folders of `/etc/systemd/system` (the link itself, its target
/// being a path of the server).
fn enabled(root: &Path, service: &str) -> bool {
    let Some(dir) = host::resolve(root, "/etc/systemd/system") else {
        return false;
    };
    host::list(root, "/etc/systemd/system")
        .iter()
        .filter(|name| name.ends_with(".wants"))
        .any(|wants| dir.join(wants).join(service).symlink_metadata().is_ok())
}

/// Whether apt reads this file of `apt.conf.d` (it skips backups and
/// leftovers of package upgrades).
fn apt_reads(name: &str) -> bool {
    let skipped = [".disabled", ".bak", ".save", ".orig", ".distUpgrade"];
    !name.starts_with('.')
        && !name.ends_with('~')
        && !skipped.iter().any(|s| name.ends_with(s))
        && !name.contains(".dpkg-")
        && !name.contains(".ucf-")
}

/// Whether `/etc/os-release` names Debian, Ubuntu, or a system derived from them.
fn is_debian_like(os_release: &str) -> bool {
    let value = |key: &str| {
        os_release.lines().find_map(|line| {
            let (k, v) = line.split_once('=')?;
            (k.trim() == key).then(|| v.trim().trim_matches(['"', '\'']).to_ascii_lowercase())
        })
    };
    let known = |word: &str| matches!(word, "debian" | "ubuntu");
    value("ID").is_some_and(|id| known(&id))
        || value("ID_LIKE").is_some_and(|like| like.split_whitespace().any(known))
}

// ---------------------------------------------------------------- firewall

/// The IP versions whose incoming connections a firewall drops by default.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Drops {
    v4: bool,
    v6: bool,
}

/// Passed only when the firewall drops both IPv4 and IPv6, or IPv4 on a
/// server without IPv6: a port it leaves open over IPv6 is as reachable.
fn firewall(files: &FirewallFiles, debian: bool) -> SecurityCheck {
    let verdict = |tool: &str, drops: Drops| {
        let check = if drops.v4 && (drops.v6 || files.ipv6_off) {
            passed(Id::Firewall, Finding::FirewallOn)
        } else if drops.v4 {
            failed(Id::Firewall, Finding::FirewallIpv4Only)
        } else {
            failed(Id::Firewall, Finding::FirewallAccepts)
        };
        check.fact("tool", tool)
    };
    if files.ufw.as_deref().is_some_and(ufw_enabled) {
        return verdict("ufw", ufw_drops(files.ufw_defaults.as_deref()));
    }
    if let Some(conf) = &files.nftables {
        return verdict("nftables", nft_drops_input(conf));
    }
    if files.iptables.is_some() || files.ip6tables.is_some() {
        let drops = |rules: &Option<String>| rules.as_deref().is_some_and(iptables_drops_input);
        return verdict(
            "iptables",
            Drops {
                v4: drops(&files.iptables),
                v6: drops(&files.ip6tables),
            },
        );
    }
    if debian {
        failed(Id::Firewall, Finding::NoFirewall)
    } else {
        // firewalld and others are not read yet.
        not_checked(Id::Firewall, Finding::UnsupportedSystem)
    }
}

/// A `KEY=value` of a shell-style file, its quotes removed.
fn shell_value(text: &str, key: &str) -> Option<String> {
    text.lines().rev().find_map(|line| {
        let line = line.trim();
        let (k, v) = line.split_once('=')?;
        (!line.starts_with('#') && k.trim() == key)
            .then(|| v.trim().trim_matches(['"', '\'']).to_owned())
    })
}

/// `ENABLED=yes` in `/etc/ufw/ufw.conf`: `ufw enable` writes it, `ufw disable` turns it to `no`.
fn ufw_enabled(conf: &str) -> bool {
    shell_value(conf, "ENABLED").is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

/// What ufw drops, from `/etc/default/ufw`: `DEFAULT_INPUT_POLICY`, which
/// `ufw default deny incoming` sets, applies to IPv6 only with `IPV6=yes`.
fn ufw_drops(defaults: Option<&str>) -> Drops {
    let Some(defaults) = defaults else {
        return Drops::default();
    };
    let drops = shell_value(defaults, "DEFAULT_INPUT_POLICY")
        .is_some_and(|p| p.eq_ignore_ascii_case("DROP") || p.eq_ignore_ascii_case("REJECT"));
    let ipv6 = shell_value(defaults, "IPV6").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
    Drops {
        v4: drops,
        v6: drops && ipv6,
    }
}

/// What the nftables configuration drops: a chain hooked on input with
/// `policy drop`, in an `inet` table (both versions), an `ip` one (IPv4, the
/// family of a table that names none) or an `ip6` one.
fn nft_drops_input(conf: &str) -> Drops {
    let text: String = conf
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    // `table [family] name {`: where each table's block runs.
    let mut tables: Vec<(std::ops::Range<usize>, &str)> = Vec::new();
    let mut from = 0;
    while let Some(at) = find_word(&text[from..], "table").map(|i| from + i) {
        from = at + "table".len();
        let Some((header, start)) = opens_block(&text, from) else {
            continue;
        };
        let words: Vec<&str> = header.split_whitespace().collect();
        let family = if words.len() >= 2 { words[0] } else { "ip" };
        tables.push((start..start + block(&text[start..]).len(), family));
    }
    let mut drops = Drops::default();
    let mut from = 0;
    while let Some(at) = find_word(&text[from..], "chain").map(|i| from + i) {
        from = at + "chain".len();
        let Some((header, start)) = opens_block(&text, from) else {
            continue;
        };
        let body = block(&text[start..]);
        from = start + body.len();
        // `chain name {` in a table's block, or `add chain [family] table name {`.
        let named: Vec<&str> = header.split_whitespace().collect();
        let family = match named.len() {
            0 => continue,
            1 => tables
                .iter()
                .find(|(range, _)| range.contains(&at))
                .map_or("ip", |(_, family)| family),
            2 => "ip",
            _ => named[0],
        };
        let words: Vec<&str> = body
            .split(|c: char| c.is_whitespace() || c == ';')
            .filter(|w| !w.is_empty())
            .collect();
        let has = |a: &str, b: &str| words.windows(2).any(|w| w[0] == a && w[1] == b);
        if has("hook", "input") && has("policy", "drop") {
            match family {
                "inet" => drops = Drops { v4: true, v6: true },
                "ip" => drops.v4 = true,
                "ip6" => drops.v6 = true,
                _ => {}
            }
        }
    }
    drops
}

/// The words of a statement from `from` up to the `{` that opens its block on
/// the same line, and where the block's text starts; none for a statement
/// without a block (`flush table inet filter`).
fn opens_block(text: &str, from: usize) -> Option<(&str, usize)> {
    let rest = &text[from..];
    let end = rest.find(['{', '}', ';', '\n'])?;
    rest[end..]
        .starts_with('{')
        .then(|| (&rest[..end], from + end + 1))
}

/// Where `word` first stands alone in `text`.
fn find_word(text: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = text[from..].find(word) {
        let at = from + i;
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        let apart =
            |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-'));
        if apart(before) && apart(after) {
            return Some(at);
        }
        from = at + word.len();
    }
    None
}

/// The text up to the brace that closes the one just before it.
fn block(text: &str) -> &str {
    let mut depth = 1;
    for (i, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..i];
                }
            }
            _ => {}
        }
    }
    text
}

/// Whether the `filter` table of `iptables-save` rules drops input: its
/// policy, or a last rule dropping everything.
fn iptables_drops_input(rules: &str) -> bool {
    let mut filter = false;
    let mut policy = None;
    let mut last = None;
    for line in rules.lines().map(str::trim) {
        if let Some(table) = line.strip_prefix('*') {
            filter = table == "filter";
        } else if !filter {
        } else if let Some(chain) = line.strip_prefix(":INPUT ") {
            policy = chain.split_whitespace().next().map(str::to_owned);
        } else if let Some(rule) = line.strip_prefix("-A INPUT ") {
            last = Some(rule.trim().to_owned());
        }
    }
    let drops_all = |rule: &str| {
        let words: Vec<&str> = rule.split_whitespace().collect();
        words.len() >= 2 && words[0] == "-j" && matches!(words[1], "DROP" | "REJECT")
    };
    policy.as_deref() == Some("DROP") || last.as_deref().is_some_and(drops_all)
}

// ---------------------------------------------------------------- SSH

/// The SSH server's settings: keyword (lowercase) to value.
#[derive(Debug, Default, PartialEq, Eq)]
struct Sshd(HashMap<String, String>);

impl Sshd {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// `sshd -T`: every setting, one `keyword value` per line.
    fn from_dump(text: &str) -> Self {
        let mut values = HashMap::new();
        for line in text.lines() {
            if let Some((key, value)) = line.trim().split_once(' ') {
                values
                    .entry(key.to_ascii_lowercase())
                    .or_insert_with(|| value.trim().to_ascii_lowercase());
            }
        }
        Self(values)
    }

    /// `sshd_config` read as sshd does for its global settings: the first
    /// value of a keyword wins, `Include` reads its files in place (sorted),
    /// and a `Match` block, which applies to some connections only, runs to
    /// the end of its file. `include` gives the text of the files a pattern
    /// of `Include` names.
    fn from_config(text: &str, include: &dyn Fn(&str) -> Vec<String>) -> Self {
        fn read(
            text: &str,
            include: &dyn Fn(&str) -> Vec<String>,
            depth: u8,
            values: &mut HashMap<String, String>,
        ) {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or_default().trim();
                let Some((key, value)) = line
                    .split_once(|c: char| c.is_whitespace() || c == '=')
                    .map(|(k, v)| {
                        (
                            k.to_ascii_lowercase(),
                            v.trim_start_matches([' ', '\t', '=']).trim(),
                        )
                    })
                else {
                    continue;
                };
                match key.as_str() {
                    "match" => return,
                    "include" if depth < 8 => {
                        for pattern in value.split_whitespace() {
                            for file in include(pattern.trim_matches('"')) {
                                read(&file, include, depth + 1, values);
                            }
                        }
                    }
                    _ => {
                        values
                            .entry(key)
                            .or_insert_with(|| value.trim_matches('"').to_ascii_lowercase());
                    }
                }
            }
        }
        let mut values = HashMap::new();
        read(text, include, 0, &mut values);
        Self(values)
    }
}

/// The SSH server's settings: from `sshd -T` when it runs on the server,
/// else from its configuration files; none without an SSH server. Both are
/// the global settings: a `Match` block that lets some users or addresses
/// in with a password is not seen (documented under "SSH sign-in").
async fn sshd(root: &Path) -> Option<Sshd> {
    if let Ok(dump) = host::output(root, "sshd", &["-T"], SSHD_TIMEOUT).await
        && !dump.trim().is_empty()
    {
        return Some(Sshd::from_dump(&dump));
    }
    let root: PathBuf = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let main = host::read(&root, "/etc/ssh/sshd_config")?;
        let include = |pattern: &str| {
            let path = if pattern.starts_with('/') {
                pattern.to_owned()
            } else {
                format!("/etc/ssh/{pattern}")
            };
            host::glob(&root, &path)
                .into_iter()
                .map(|(_, text)| text)
                .collect()
        };
        Some(Sshd::from_config(&main, &include))
    })
    .await
    .ok()
    .flatten()
}

/// The password and root checks.
fn ssh(sshd: Option<&Sshd>) -> [SecurityCheck; 2] {
    let Some(sshd) = sshd else {
        return [Id::SshPassword, Id::SshRoot].map(|id| not_checked(id, Finding::NoSshServer));
    };
    let on = |key: &str, default: &str| sshd.get(key).unwrap_or(default) == "yes";
    // A list of `AuthenticationMethods` with password methods only lets a
    // password in on its own; one that also needs a key does not.
    let methods = sshd.get("authenticationmethods").unwrap_or("any");
    let password_alone = methods == "any"
        || methods.split_whitespace().any(|list| {
            list.split(',')
                .all(|m| m == "password" || m.starts_with("keyboard-interactive"))
        });
    let password = password_alone && on("passwordauthentication", "yes");
    // Keyboard-interactive asks PAM, which asks for the password.
    let keyboard = password_alone
        && sshd
            .get("kbdinteractiveauthentication")
            .or_else(|| sshd.get("challengeresponseauthentication"))
            .unwrap_or("yes")
            == "yes"
        && on("usepam", "no");
    let password_check = if password {
        failed(Id::SshPassword, Finding::Passwords)
    } else if keyboard {
        failed(Id::SshPassword, Finding::KeyboardInteractive)
    } else {
        passed(Id::SshPassword, Finding::KeysOnly)
    };
    let root_check = match sshd.get("permitrootlogin").unwrap_or("prohibit-password") {
        "no" => passed(Id::SshRoot, Finding::RootRefused),
        "yes" if password || keyboard => failed(Id::SshRoot, Finding::RootPassword),
        _ => warning(Id::SshRoot, Finding::RootKeysOnly),
    };
    [password_check, root_check]
}

// ---------------------------------------------------------------- open ports

/// The ports open to the network: TCP sockets listening on every address or
/// a public one, and the ports Docker publishes there. SSH, the web's ports
/// and hinoko's own are expected; the others are listed.
fn exposed_ports(
    facts: Option<&NetworkFacts>,
    containers: Option<&[ContainerInfo]>,
    own_compose: Option<&str>,
) -> SecurityCheck {
    let Some(facts) = facts else {
        return not_checked(Id::ExposedPorts, Finding::CannotRun);
    };
    let mut open = Vec::new();
    for c in containers
        .unwrap_or_default()
        .iter()
        .filter(|c| c.state == ContainerState::Running)
    {
        for p in &c.ports {
            let protocol = match p.protocol.as_str() {
                "tcp" => TransportProtocol::Tcp,
                "udp" => TransportProtocol::Udp,
                _ => continue,
            };
            let Some(port) = p.public else { continue };
            let address =
                p.ip.clone()
                    .filter(|ip| !ip.is_empty())
                    .unwrap_or_else(|| "0.0.0.0".into());
            if is_public(&address) {
                open.push(ExposedPort {
                    protocol,
                    port,
                    address,
                    process: None,
                    container: Some(c.name.clone()),
                    compose_project: c.compose_project.clone(),
                    compose_service: c.compose_service.clone(),
                });
            }
        }
    }
    for socket in &facts.listening {
        // Docker's own list tells the container behind its proxy.
        let docker_proxy =
            containers.is_some() && socket.process.as_deref() == Some("docker-proxy");
        if socket.protocol == TransportProtocol::Tcp && is_public(&socket.address) && !docker_proxy
        {
            open.push(ExposedPort {
                protocol: TransportProtocol::Tcp,
                port: socket.port,
                address: socket.address.clone(),
                process: socket.process.clone(),
                container: None,
                compose_project: None,
                compose_service: None,
            });
        }
    }
    // One per port, a container's first.
    open.sort_by_key(|p| (p.port, p.protocol as u8));
    open.dedup_by(|a, b| a.port == b.port && a.protocol == b.protocol);
    let unexpected: Vec<ExposedPort> = open
        .into_iter()
        .filter(|p| !expected(p, own_compose))
        .collect();
    if unexpected.is_empty() {
        return passed(Id::ExposedPorts, Finding::OnlyExpectedPorts);
    }
    let mut check =
        warning(Id::ExposedPorts, Finding::UnexpectedPorts).fact("count", unexpected.len());
    check.ports = unexpected;
    check
}

/// The ports of hinoko's hub, when it runs on this server: the `hub` service
/// of the agent's own Compose project. Its TCP port belongs on loopback, a
/// reverse proxy or the tunnel in front. Not checked when Docker cannot be
/// read or the hub is not running at that moment; none on another server.
fn hub_port(
    containers: Option<&[ContainerInfo]>,
    own_compose: Option<&str>,
    next_to_hub: bool,
) -> Option<SecurityCheck> {
    let ours: Vec<&ContainerInfo> = containers
        .unwrap_or_default()
        .iter()
        .filter(|c| is_own_hub(c, own_compose))
        .collect();
    let hubs: Vec<&ContainerInfo> = ours
        .iter()
        .copied()
        .filter(|c| c.state == ContainerState::Running)
        .collect();
    if hubs.is_empty() {
        let here = next_to_hub || !ours.is_empty();
        return here.then(|| not_checked(Id::HubPort, Finding::CannotRun));
    }
    let mut public: Vec<ExposedPort> = hubs
        .iter()
        .flat_map(|c| {
            c.ports.iter().filter_map(|p| {
                let address =
                    p.ip.clone()
                        .filter(|ip| !ip.is_empty())
                        .unwrap_or_else(|| "0.0.0.0".into());
                if p.protocol != "tcp" || !is_public(&address) {
                    return None;
                }
                Some(ExposedPort {
                    protocol: TransportProtocol::Tcp,
                    port: p.public?,
                    address,
                    process: None,
                    container: Some(c.name.clone()),
                    compose_project: c.compose_project.clone(),
                    compose_service: c.compose_service.clone(),
                })
            })
        })
        .collect();
    public.sort_by_key(|p| p.port);
    public.dedup_by_key(|p| p.port);
    if public.is_empty() {
        return Some(passed(Id::HubPort, Finding::HubPortPrivate));
    }
    let mut check = failed(Id::HubPort, Finding::HubPortPublic);
    check.ports = public;
    Some(check)
}

/// The `hub` service of hinoko's own Compose project.
fn is_own_hub(container: &ContainerInfo, own_compose: Option<&str>) -> bool {
    own_compose.is_some_and(|own| container.compose_project.as_deref() == Some(own))
        && container.compose_service.as_deref() == Some("hub")
}

/// SSH, HTTP and HTTPS (with HTTP/3), and the ports of hinoko's hub: its
/// VPN tunnel's UDP port, and its TCP port, which `hub_port` checks. Other
/// services of hinoko's project, such as its database, are listed.
fn expected(port: &ExposedPort, own_compose: Option<&str>) -> bool {
    use TransportProtocol::{Tcp, Udp};
    matches!(
        (port.protocol, port.port),
        (Tcp, 22 | 80 | 443) | (Udp, 443)
    ) || port.process.as_deref() == Some("sshd")
        || own_compose.is_some_and(|own| {
            port.compose_project.as_deref() == Some(own)
                && port.compose_service.as_deref() == Some("hub")
        })
}

/// Whether an address reaches beyond the server and its private networks:
/// every address (`0.0.0.0`, `::`) or a public one.
fn is_public(address: &str) -> bool {
    let Ok(ip) = address.trim_matches(['[', ']']).parse::<IpAddr>() else {
        return true;
    };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || shared)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let unique_local = first & 0xfe00 == 0xfc00;
            let link_local = first & 0xffc0 == 0xfe80;
            !(v6.is_loopback() || unique_local || link_local)
        }
    }
}

// ---------------------------------------------------------------- updates

async fn updates(root: &Path, files: &HostFiles, debian: bool) -> [SecurityCheck; 3] {
    if !debian {
        return [
            Id::SecurityUpdates,
            Id::RebootRequired,
            Id::AutomaticUpdates,
        ]
        .map(|id| not_checked(id, Finding::UnsupportedSystem));
    }
    // A simulation, with no lock, from the package lists the server already
    // has. It writes nothing: no cache of the lists either.
    let simulated = host::output(
        root,
        "apt-get",
        &[
            "-s",
            "-q",
            "-o",
            "Debug::NoLocking=true",
            "-o",
            "Dir::Cache::pkgcache=",
            "-o",
            "Dir::Cache::srcpkgcache=",
            "dist-upgrade",
        ],
        APT_TIMEOUT,
    )
    .await;
    let pending = match simulated {
        Ok(out) => pending_upgrades(
            security_upgrades(&out),
            files.lists_refreshed,
            SystemTime::now(),
        ),
        Err(err) => {
            tracing::debug!(?err, "security: cannot simulate an upgrade");
            not_checked(Id::SecurityUpdates, Finding::CannotRun)
        }
    };
    let reboot = match &files.reboot {
        None => passed(Id::RebootRequired, Finding::NoRebootNeeded),
        Some(packages) if packages.is_empty() => warning(Id::RebootRequired, Finding::RebootNeeded),
        Some(packages) => warning(Id::RebootRequired, Finding::RebootNeeded).fact(
            "packages",
            packages
                .iter()
                .take(MAX_PACKAGES)
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
        ),
    };
    let automatic = if files.unattended && unattended_upgrades_on(&files.apt_conf) {
        passed(Id::AutomaticUpdates, Finding::AutomaticUpdatesOn)
    } else {
        warning(Id::AutomaticUpdates, Finding::AutomaticUpdatesOff)
    };
    [pending, reboot, automatic]
}

/// The security updates check, from the upgrades waiting: none is a pass
/// only with package lists refreshed in the last `LISTS_MAX_AGE` days, or
/// updates published since are missed.
fn pending_upgrades(
    security: usize,
    lists_refreshed: Option<SystemTime>,
    now: SystemTime,
) -> SecurityCheck {
    if security > 0 {
        return warning(Id::SecurityUpdates, Finding::UpdatesPending).fact("count", security);
    }
    let Some(refreshed) = lists_refreshed else {
        // No package list: apt knows of no update at all.
        return not_checked(Id::SecurityUpdates, Finding::CannotRun);
    };
    let days = now
        .duration_since(refreshed)
        .map_or(0, |age| age.as_secs() / 86_400);
    if days >= LISTS_MAX_AGE {
        warning(Id::SecurityUpdates, Finding::PackageListsOld).fact("count", days)
    } else {
        passed(Id::SecurityUpdates, Finding::UpToDate)
    }
}

/// When the package lists were last refreshed, as far as their files tell:
/// the newest file of `/var/lib/apt/lists` (apt dates each as the archive's
/// copy, and the security archives republish theirs every day), or the
/// stamp of the daily refresh. None without any list.
fn lists_refreshed(root: &Path) -> Option<SystemTime> {
    let modified = |path: PathBuf| -> Option<SystemTime> {
        let meta = path.symlink_metadata().ok()?;
        meta.is_file().then(|| meta.modified().ok()).flatten()
    };
    let lists = host::resolve(root, "/var/lib/apt/lists")?;
    let newest = std::fs::read_dir(lists)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name() != "lock")
        .filter_map(|e| modified(e.path()))
        .max()?;
    let stamp =
        host::resolve(root, "/var/lib/apt/periodic/update-success-stamp").and_then(modified);
    Some(stamp.map_or(newest, |stamp| stamp.max(newest)))
}

/// The upgrades of `apt-get -s dist-upgrade` coming from a security archive
/// (`Debian-Security:12/stable-security`, `Ubuntu:24.04/noble-security`).
fn security_upgrades(simulation: &str) -> usize {
    simulation
        .lines()
        .filter(|line| line.starts_with("Inst "))
        .filter(|line| {
            line.split_once('(')
                .is_some_and(|(_, origin)| origin.to_ascii_lowercase().contains("security"))
        })
        .count()
}

/// Whether `APT::Periodic::Unattended-Upgrade` is on, the last file read
/// winning: `"1"` (every day) or more, as `dpkg-reconfigure unattended-upgrades` writes it.
fn unattended_upgrades_on(conf: &[String]) -> bool {
    const KEY: &str = "apt::periodic::unattended-upgrade";
    let mut value = None;
    for line in conf.iter().flat_map(|file| file.lines()) {
        let line = line.split("//").next().unwrap_or_default().trim();
        let lower = line.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix(KEY) else {
            continue;
        };
        if let Some(quoted) = rest.split('"').nth(1) {
            value = Some(quoted.trim().to_owned());
        }
    }
    value.is_some_and(|v| !v.is_empty() && v != "0")
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::{ContainerPort, ListeningPort};

    use super::*;

    fn status(check: &SecurityCheck) -> (Id, SecurityStatus, Finding) {
        (check.id, check.status, check.finding)
    }

    #[test]
    fn tells_debian_and_ubuntu() {
        let debian =
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n";
        let ubuntu = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n";
        let mint = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n";
        let fedora = "ID=fedora\nVERSION_ID=41\n";
        let alpine = "ID=alpine\n";
        assert!(is_debian_like(debian) && is_debian_like(ubuntu) && is_debian_like(mint));
        assert!(!is_debian_like(fedora) && !is_debian_like(alpine) && !is_debian_like(""));
    }

    fn firewall_of(
        files: FirewallFiles,
        debian: bool,
    ) -> (SecurityStatus, Finding, Option<String>) {
        let check = firewall(&files, debian);
        (
            check.status,
            check.finding,
            check.facts.get("tool").cloned(),
        )
    }

    #[test]
    fn reads_ufw() {
        let on = FirewallFiles {
            ufw: Some("# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n".into()),
            ufw_defaults: Some(
                "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n"
                    .into(),
            ),
            ..FirewallFiles::default()
        };
        assert_eq!(
            firewall_of(on, true),
            (
                SecurityStatus::Passed,
                Finding::FirewallOn,
                Some("ufw".into())
            )
        );
        let accepting = FirewallFiles {
            ufw: Some("ENABLED=yes\n".into()),
            ufw_defaults: Some("DEFAULT_INPUT_POLICY=\"ACCEPT\"\n".into()),
            ..FirewallFiles::default()
        };
        assert_eq!(
            firewall_of(accepting, true),
            (
                SecurityStatus::Failed,
                Finding::FirewallAccepts,
                Some("ufw".into())
            )
        );
        // Installed, as on the VPS of the issue, but never enabled.
        let off = FirewallFiles {
            ufw: Some("ENABLED=no\n".into()),
            ufw_defaults: Some("DEFAULT_INPUT_POLICY=\"DROP\"\n".into()),
            ..FirewallFiles::default()
        };
        assert_eq!(
            firewall_of(off, true),
            (SecurityStatus::Failed, Finding::NoFirewall, None)
        );
        // `IPV6=no`: IPv6 goes through, unless the server has none.
        let ipv4_only = || FirewallFiles {
            ufw: Some("ENABLED=yes\n".into()),
            ufw_defaults: Some("IPV6=no\nDEFAULT_INPUT_POLICY=\"DROP\"\n".into()),
            ..FirewallFiles::default()
        };
        assert_eq!(
            firewall_of(ipv4_only(), true),
            (
                SecurityStatus::Failed,
                Finding::FirewallIpv4Only,
                Some("ufw".into())
            )
        );
        assert_eq!(
            firewall_of(
                FirewallFiles {
                    ipv6_off: true,
                    ..ipv4_only()
                },
                true
            )
            .1,
            Finding::FirewallOn
        );
        assert_eq!(
            ufw_drops(Some("DEFAULT_INPUT_POLICY=\"REJECT\"\n")),
            Drops {
                v4: true,
                v6: false
            },
            "IPv6 is filtered only when ufw says so"
        );
    }

    #[test]
    fn reads_nftables_and_iptables() {
        let nft = "#!/usr/sbin/nft -f\nflush ruleset\n\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept\n\t\tiif lo accept\n\t\ttcp dport { 22, 80, 443 } accept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter;\n\t}\n}\n";
        let both = Drops { v4: true, v6: true };
        let v4 = Drops {
            v4: true,
            v6: false,
        };
        assert_eq!(nft_drops_input(nft), both);
        // Debian's default: an input chain that accepts everything.
        let default = "flush ruleset\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n";
        assert_eq!(nft_drops_input(default), Drops::default());
        // A comment does not count.
        assert_eq!(
            nft_drops_input(
                "table ip t {\n chain input {\n type filter hook input priority 0; # policy drop;\n }\n}\n"
            ),
            Drops::default()
        );
        // An `ip` table, named or not, filters IPv4 only; with an `ip6` one, both.
        let ip = "table ip filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n";
        assert_eq!(nft_drops_input(ip), v4);
        assert_eq!(nft_drops_input(&ip.replace("ip filter", "filter")), v4);
        let ip6 = ip.replace("table ip ", "table ip6 ");
        assert_eq!(nft_drops_input(&format!("{ip}{ip6}")), both);
        // A table's family does not leak into the next one's chains.
        let accepting_ip6 =
            "table ip6 filter {\n chain input {\n type filter hook input priority 0;\n }\n}\n";
        assert_eq!(nft_drops_input(&format!("{accepting_ip6}{ip}")), v4);
        // Statements that name the family and table of their chain.
        let added = "add table inet filter\nflush table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\n";
        assert_eq!(nft_drops_input(added), both);
        assert_eq!(
            nft_drops_input(
                "add chain filter input { type filter hook input priority 0; policy drop; }\n"
            ),
            v4
        );
        assert_eq!(
            firewall_of(
                FirewallFiles {
                    nftables: Some(ip.into()),
                    ..FirewallFiles::default()
                },
                true
            ),
            (
                SecurityStatus::Failed,
                Finding::FirewallIpv4Only,
                Some("nftables".into())
            )
        );
        assert_eq!(
            firewall_of(
                FirewallFiles {
                    nftables: Some(nft.into()),
                    ..FirewallFiles::default()
                },
                false
            ),
            (
                SecurityStatus::Passed,
                Finding::FirewallOn,
                Some("nftables".into())
            )
        );

        let policy = "*nat\n:INPUT ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n";
        assert!(iptables_drops_input(policy));
        let last_rule = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\nCOMMIT\n";
        assert!(iptables_drops_input(last_rule));
        let open = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -j DROP\nCOMMIT\n*nat\n:INPUT DROP [0:0]\nCOMMIT\n";
        assert!(!iptables_drops_input(open));
        assert_eq!(
            firewall_of(
                FirewallFiles {
                    iptables: Some(open.into()),
                    ip6tables: Some(policy.into()),
                    ..FirewallFiles::default()
                },
                true
            ),
            (
                SecurityStatus::Failed,
                Finding::FirewallAccepts,
                Some("iptables".into())
            )
        );
        // rules.v4 drops, but rules.v6 keeps Debian's `:INPUT ACCEPT`, or is missing.
        let v6_open =
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
        for ip6tables in [Some(v6_open.to_owned()), None] {
            assert_eq!(
                firewall_of(
                    FirewallFiles {
                        iptables: Some(policy.into()),
                        ip6tables,
                        ..FirewallFiles::default()
                    },
                    true
                ),
                (
                    SecurityStatus::Failed,
                    Finding::FirewallIpv4Only,
                    Some("iptables".into())
                )
            );
        }
        let v6_drop = "*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p ipv6-icmp -j ACCEPT\nCOMMIT\n";
        assert_eq!(
            firewall_of(
                FirewallFiles {
                    iptables: Some(policy.into()),
                    ip6tables: Some(v6_drop.into()),
                    ..FirewallFiles::default()
                },
                true
            ),
            (
                SecurityStatus::Passed,
                Finding::FirewallOn,
                Some("iptables".into())
            )
        );
    }

    #[test]
    fn no_firewall_fails_on_debian_only() {
        assert_eq!(
            firewall_of(FirewallFiles::default(), true).1,
            Finding::NoFirewall
        );
        assert_eq!(
            firewall_of(FirewallFiles::default(), false),
            (SecurityStatus::NotChecked, Finding::UnsupportedSystem, None)
        );
    }

    /// `sshd -T` on a Debian 12 VPS as it came: passwords on, root with a key.
    const SSHD_T: &str = "port 22\naddressfamily any\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\nusepam yes\npermitrootlogin without-password\npasswordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods any\nsubsystem sftp /usr/lib/openssh/sftp-server\n";

    #[test]
    fn reads_sshd_t() {
        let sshd = Sshd::from_dump(SSHD_T);
        assert_eq!(sshd.get("permitrootlogin"), Some("without-password"));
        assert_eq!(
            sshd.get("subsystem"),
            Some("sftp /usr/lib/openssh/sftp-server")
        );
        assert_eq!(
            ssh(Some(&sshd)).map(|c| status(&c)),
            [
                (Id::SshPassword, SecurityStatus::Failed, Finding::Passwords),
                (Id::SshRoot, SecurityStatus::Warning, Finding::RootKeysOnly),
            ]
        );

        let hardened = SSHD_T
            .replace("passwordauthentication yes", "passwordauthentication no")
            .replace("permitrootlogin without-password", "permitrootlogin no");
        assert_eq!(
            ssh(Some(&Sshd::from_dump(&hardened))).map(|c| c.finding),
            [Finding::KeysOnly, Finding::RootRefused]
        );

        // Passwords off, but keyboard-interactive asks PAM for one.
        let keyboard = SSHD_T
            .replace("passwordauthentication yes", "passwordauthentication no")
            .replace(
                "kbdinteractiveauthentication no",
                "kbdinteractiveauthentication yes",
            )
            .replace("permitrootlogin without-password", "permitrootlogin yes");
        assert_eq!(
            ssh(Some(&Sshd::from_dump(&keyboard))).map(|c| status(&c)),
            [
                (
                    Id::SshPassword,
                    SecurityStatus::Failed,
                    Finding::KeyboardInteractive
                ),
                (Id::SshRoot, SecurityStatus::Failed, Finding::RootPassword),
            ]
        );

        // A password counts only where it is enough on its own.
        let both = SSHD_T.replace(
            "authenticationmethods any",
            "authenticationmethods publickey,password",
        );
        assert_eq!(
            ssh(Some(&Sshd::from_dump(&both)))[0].finding,
            Finding::KeysOnly
        );
        let either = SSHD_T.replace(
            "authenticationmethods any",
            "authenticationmethods publickey password",
        );
        assert_eq!(
            ssh(Some(&Sshd::from_dump(&either)))[0].finding,
            Finding::Passwords
        );
    }

    #[test]
    fn reads_sshd_config_and_its_includes() {
        let main = "# Debian's default\nInclude /etc/ssh/sshd_config.d/*.conf\n\nKbdInteractiveAuthentication no\nUsePAM yes\nPasswordAuthentication yes\n\nMatch User backup\n\tPasswordAuthentication yes\n\tPermitRootLogin yes\n";
        // Included first: its value wins, as with sshd.
        let cloud = "PasswordAuthentication no\nPermitRootLogin=prohibit-password\n";
        let include = |pattern: &str| {
            assert_eq!(pattern, "/etc/ssh/sshd_config.d/*.conf");
            vec![cloud.to_owned()]
        };
        let sshd = Sshd::from_config(main, &include);
        assert_eq!(sshd.get("passwordauthentication"), Some("no"));
        assert_eq!(sshd.get("permitrootlogin"), Some("prohibit-password"));
        assert_eq!(sshd.get("usepam"), Some("yes"));
        assert_eq!(
            ssh(Some(&sshd)).map(|c| c.finding),
            [Finding::KeysOnly, Finding::RootKeysOnly]
        );

        // Nothing set: sshd's defaults let passwords in.
        let nothing = Sshd::from_config("# empty\n", &|_| Vec::new());
        assert_eq!(
            ssh(Some(&nothing)).map(|c| status(&c)),
            [
                (Id::SshPassword, SecurityStatus::Failed, Finding::Passwords),
                (Id::SshRoot, SecurityStatus::Warning, Finding::RootKeysOnly),
            ]
        );
        assert_eq!(
            ssh(None).map(|c| status(&c)),
            [
                (
                    Id::SshPassword,
                    SecurityStatus::NotChecked,
                    Finding::NoSshServer
                ),
                (
                    Id::SshRoot,
                    SecurityStatus::NotChecked,
                    Finding::NoSshServer
                ),
            ]
        );
    }

    fn socket(address: &str, port: u16, process: &str) -> ListeningPort {
        ListeningPort {
            protocol: TransportProtocol::Tcp,
            address: address.into(),
            port,
            process: Some(process.into()),
            pid: Some(1),
        }
    }

    fn container(name: &str, project: &str, ports: &[(&str, u16, &str)]) -> ContainerInfo {
        ContainerInfo {
            id: name.into(),
            name: name.into(),
            image: "img".into(),
            state: ContainerState::Running,
            health: None,
            exit_code: None,
            ports: ports
                .iter()
                .map(|(ip, public, protocol)| ContainerPort {
                    private: *public,
                    public: Some(*public),
                    ip: Some((*ip).into()),
                    protocol: (*protocol).into(),
                })
                .collect(),
            compose_project: Some(project.into()),
            compose_service: Some(name.into()),
            working_dir: None,
            restart_count: 0,
            created_at: "2026-12-01T00:00:00Z".parse().unwrap(),
            started_at: None,
            finished_at: None,
        }
    }

    #[test]
    fn lists_the_ports_open_to_the_network() {
        // The `ss -tlnp` of the issue's VPS, as the agent reads it from /proc.
        let facts = NetworkFacts {
            interfaces: vec![],
            listening: vec![
                socket("0.0.0.0", 22, "sshd"),
                socket("0.0.0.0", 80, "docker-proxy"),
                socket("0.0.0.0", 5432, "docker-proxy"),
                socket("127.0.0.1", 8080, "docker-proxy"),
                socket("127.0.0.53", 53, "systemd-resolve"),
                socket("::", 3000, "node"),
                socket("10.0.0.5", 9100, "node_exporter"),
                socket("203.0.113.7", 2222, "sshd"),
            ],
        };
        let containers = [
            container(
                "proxy",
                "hinoko",
                &[("0.0.0.0", 80, "tcp"), ("::", 80, "tcp")],
            ),
            container(
                "hub",
                "hinoko",
                // Its TCP port is `hub_port`'s to tell.
                &[("0.0.0.0", 51820, "udp"), ("0.0.0.0", 8080, "tcp")],
            ),
            container(
                "db",
                "shop",
                &[("0.0.0.0", 5432, "tcp"), ("::", 5432, "tcp")],
            ),
            container("dns", "other", &[("", 53, "udp")]),
            // hinoko's own database: only its hub's ports are expected.
            ContainerInfo {
                compose_service: Some("db".into()),
                ..container("hinoko-db-1", "hinoko", &[("0.0.0.0", 5433, "tcp")])
            },
        ];
        let check = exposed_ports(Some(&facts), Some(&containers), Some("hinoko"));
        assert_eq!(
            status(&check),
            (
                Id::ExposedPorts,
                SecurityStatus::Warning,
                Finding::UnexpectedPorts
            )
        );
        let listed: Vec<_> = check
            .ports
            .iter()
            .map(|p| {
                (
                    p.port,
                    p.protocol,
                    p.container.as_deref(),
                    p.process.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (53, TransportProtocol::Udp, Some("dns"), None),
                (3000, TransportProtocol::Tcp, None, Some("node")),
                (5432, TransportProtocol::Tcp, Some("db"), None),
                (5433, TransportProtocol::Tcp, Some("hinoko-db-1"), None),
            ]
        );
        assert_eq!(check.facts["count"], "4");
        assert_eq!(check.ports[2].compose_project.as_deref(), Some("shop"));

        // Without Docker, its proxy is listed as the program it is.
        let check = exposed_ports(Some(&facts), None, None);
        let ports: Vec<_> = check.ports.iter().map(|p| p.port).collect();
        assert_eq!(ports, [3000, 5432]);

        let quiet = NetworkFacts {
            interfaces: vec![],
            listening: vec![
                socket("0.0.0.0", 22, "sshd"),
                socket("127.0.0.1", 5432, "postgres"),
            ],
        };
        assert_eq!(
            exposed_ports(Some(&quiet), Some(&[]), None).finding,
            Finding::OnlyExpectedPorts
        );
        assert_eq!(
            exposed_ports(None, Some(&[]), None).status,
            SecurityStatus::NotChecked
        );
    }

    #[test]
    fn tells_whether_the_hub_port_is_public() {
        let hub = |ip: &str| {
            container(
                "hinoko-hub-1",
                "hinoko",
                &[(ip, 8080, "tcp"), ("0.0.0.0", 51820, "udp")],
            )
        };
        let mut public = hub("0.0.0.0");
        public.compose_service = Some("hub".into());
        let check = hub_port(Some(&[public.clone()]), Some("hinoko"), true).unwrap();
        assert_eq!(
            status(&check),
            (Id::HubPort, SecurityStatus::Failed, Finding::HubPortPublic)
        );
        assert_eq!(
            check.ports.len(),
            1,
            "the tunnel's UDP port is not the hub's"
        );
        assert_eq!(check.ports[0].port, 8080);

        let mut private = hub("127.0.0.1");
        private.compose_service = Some("hub".into());
        assert_eq!(
            hub_port(Some(&[private]), Some("hinoko"), false)
                .unwrap()
                .finding,
            Finding::HubPortPrivate
        );
        // Another server: nothing to tell.
        assert!(hub_port(Some(&[public.clone()]), Some("other"), false).is_none());
        assert!(hub_port(Some(&[public.clone()]), None, false).is_none());
        assert!(hub_port(None, Some("hinoko"), false).is_none());
        // The hub's server, while Docker is out of reach or the hub restarts:
        // not checked, which keeps an alert open.
        let unknown = (Id::HubPort, SecurityStatus::NotChecked, Finding::CannotRun);
        assert_eq!(
            status(&hub_port(None, Some("hinoko"), true).unwrap()),
            unknown
        );
        assert_eq!(status(&hub_port(Some(&[]), None, true).unwrap()), unknown);
        let restarting = ContainerInfo {
            state: ContainerState::Restarting,
            ..public
        };
        assert_eq!(
            status(&hub_port(Some(&[restarting]), Some("hinoko"), false).unwrap()),
            unknown
        );
    }

    #[test]
    fn tells_public_addresses() {
        for public in [
            "0.0.0.0",
            "::",
            "203.0.113.7",
            "2001:db8::1",
            "[::]",
            "::ffff:203.0.113.7",
        ] {
            assert!(is_public(public), "{public}");
        }
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.17.0.1",
            "192.168.1.15",
            "100.100.1.1",
            "169.254.1.1",
            "::1",
            "fd12::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(private), "{private}");
        }
    }

    /// `apt-get -s dist-upgrade` on Debian 12 and Ubuntu 24.04.
    const APT_DEBIAN: &str = "Reading package lists...\nBuilding dependency tree...\nCalculating upgrade...\nThe following packages will be upgraded:\n  libssl3 openssl tzdata\n3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst libssl3 [3.0.14-1~deb12u1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst openssl [3.0.14-1~deb12u1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.8/stable [all])\nConf libssl3 (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n";
    const APT_UBUNTU: &str = "Inst libsecurity-utils [1.0-1] (1.0-2 Ubuntu:24.04/noble-updates [amd64])\nInst linux-image-generic [6.8.0.45.45] (6.8.0.48.48 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n";

    #[test]
    fn counts_security_upgrades() {
        assert_eq!(security_upgrades(APT_DEBIAN), 2);
        assert_eq!(
            security_upgrades(APT_UBUNTU),
            1,
            "a package name is not an archive"
        );
        assert_eq!(
            security_upgrades("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"),
            0
        );
    }

    #[test]
    fn old_package_lists_do_not_pass() {
        let now = SystemTime::now();
        let ago = |days: u64| Some(now - Duration::from_secs(days * 86_400 + 60));
        assert_eq!(
            status(&pending_upgrades(0, ago(1), now)),
            (
                Id::SecurityUpdates,
                SecurityStatus::Passed,
                Finding::UpToDate
            )
        );
        let old = pending_upgrades(0, ago(30), now);
        assert_eq!(
            status(&old),
            (
                Id::SecurityUpdates,
                SecurityStatus::Warning,
                Finding::PackageListsOld
            )
        );
        assert_eq!(old.facts["count"], "30");
        // Updates found in old lists still wait.
        assert_eq!(
            pending_upgrades(2, ago(30), now).finding,
            Finding::UpdatesPending
        );
        assert_eq!(
            pending_upgrades(0, None, now).status,
            SecurityStatus::NotChecked
        );
    }

    #[test]
    fn reads_unattended_upgrades() {
        let auto = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n".to_owned();
        assert!(unattended_upgrades_on(std::slice::from_ref(&auto)));
        let off_later = [
            auto.clone(),
            "// turned off\nAPT::Periodic::Unattended-Upgrade \"0\";\n".into(),
        ];
        assert!(!unattended_upgrades_on(&off_later));
        assert!(!unattended_upgrades_on(&[
            "// APT::Periodic::Unattended-Upgrade \"1\";\n".into()
        ]));
        assert!(!unattended_upgrades_on(&[]));
        assert!(apt_reads("20auto-upgrades") && apt_reads("50unattended-upgrades"));
        assert!(!apt_reads("20auto-upgrades.dpkg-old") && !apt_reads("20auto-upgrades~"));
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("hinoko-security-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn write(root: &Path, path: &str, text: &str) {
        let file = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }

    #[tokio::test]
    async fn checks_a_debian_server_from_its_files() {
        let root = scratch("debian");
        write(&root, "/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
        write(&root, "/etc/ufw/ufw.conf", "ENABLED=no\n");
        write(
            &root,
            "/etc/ssh/sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\nKbdInteractiveAuthentication no\n",
        );
        write(
            &root,
            "/etc/ssh/sshd_config.d/50-hardening.conf",
            "PasswordAuthentication no\nPermitRootLogin no\n",
        );
        write(
            &root,
            "/run/reboot-required",
            "*** System restart required ***\n",
        );
        write(
            &root,
            "/run/reboot-required.pkgs",
            "linux-image-6.1.0-28-amd64\nlinux-image-6.1.0-28-amd64\nlibc6\n",
        );
        write(&root, "/usr/bin/unattended-upgrade", "#!/usr/bin/python3\n");
        write(
            &root,
            "/etc/apt/apt.conf.d/20auto-upgrades",
            "APT::Periodic::Unattended-Upgrade \"1\";\n",
        );
        let lists = "/var/lib/apt/lists";
        write(&root, &format!("{lists}/lock"), "");
        write(&root, &format!("{lists}/partial/x"), "");
        let dated = |path: &str, days: u64| {
            let at = SystemTime::now() - Duration::from_secs(days * 86_400);
            std::fs::File::options()
                .write(true)
                .open(root.join(path.trim_start_matches('/')))
                .unwrap()
                .set_modified(at)
                .unwrap();
            at
        };
        for (file, days) in [
            ("deb.debian.org_debian_dists_bookworm_InRelease", 40),
            (
                "security.debian.org_debian-security_dists_bookworm-security_InRelease",
                9,
            ),
        ] {
            write(&root, &format!("{lists}/{file}"), "");
            dated(&format!("{lists}/{file}"), days);
        }
        let files = HostFiles::read(&root);
        let days = |at: Option<SystemTime>| {
            SystemTime::now()
                .duration_since(at.unwrap())
                .unwrap()
                .as_secs()
                / 86_400
        };
        assert_eq!(
            days(files.lists_refreshed),
            9,
            "the newest list, folders left out"
        );
        write(&root, "/var/lib/apt/periodic/update-success-stamp", "");
        dated("/var/lib/apt/periodic/update-success-stamp", 2);
        assert_eq!(days(HostFiles::read(&root).lists_refreshed), 2);
        assert!(files.os.as_deref().is_some_and(is_debian_like));
        assert_eq!(firewall(&files.firewall, true).finding, Finding::NoFirewall);

        // No command runs on a volume: SSH is read from its files.
        let sshd = sshd(&root).await;
        assert_eq!(
            ssh(sshd.as_ref()).map(|c| c.finding),
            [Finding::KeysOnly, Finding::RootRefused]
        );
        let [pending, reboot, automatic] = updates(&root, &files, true).await;
        // apt-get cannot run there: not checked, never passed.
        assert_eq!(
            status(&pending),
            (
                Id::SecurityUpdates,
                SecurityStatus::NotChecked,
                Finding::CannotRun
            )
        );
        assert_eq!(reboot.finding, Finding::RebootNeeded);
        assert_eq!(
            reboot.facts["packages"],
            "linux-image-6.1.0-28-amd64, libc6"
        );
        assert_eq!(automatic.finding, Finding::AutomaticUpdatesOn);

        let [_, _, automatic] = updates(&root, &HostFiles::default(), true).await;
        assert_eq!(automatic.status, SecurityStatus::Warning);
        let others = updates(&root, &files, false).await;
        assert!(
            others
                .iter()
                .all(|c| c.finding == Finding::UnsupportedSystem)
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reads_the_services_started_at_boot() {
        let root = scratch("systemd");
        write(
            &root,
            "/etc/nftables.conf",
            "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        std::fs::create_dir_all(root.join("etc/systemd/system/sysinit.target.wants")).unwrap();
        let files = HostFiles::read(&root);
        assert!(files.firewall.nftables.is_none(), "not started at boot");
        // A link to a unit of the server, absent from the agent's container.
        std::os::unix::fs::symlink(
            "/lib/systemd/system/nftables.service",
            root.join("etc/systemd/system/sysinit.target.wants/nftables.service"),
        )
        .unwrap();
        let files = HostFiles::read(&root);
        assert_eq!(firewall(&files.firewall, true).finding, Finding::FirewallOn);
        assert!(files.firewall.iptables.is_none() && files.firewall.ip6tables.is_none());

        write(
            &root,
            "/etc/iptables/rules.v4",
            "*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
        );
        write(
            &root,
            "/etc/iptables/rules.v6",
            "*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
        );
        std::os::unix::fs::symlink(
            "/lib/systemd/system/netfilter-persistent.service",
            root.join("etc/systemd/system/sysinit.target.wants/netfilter-persistent.service"),
        )
        .unwrap();
        let files = HostFiles::read(&root);
        assert!(files.firewall.iptables.is_some() && files.firewall.ip6tables.is_some());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
