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
            os: host::os_release(root),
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

/// `ENABLED=yes` in `/etc/ufw/ufw.conf`: `ufw enable` writes it, `ufw disable` turns it to `no`.
fn ufw_enabled(conf: &str) -> bool {
    host::shell_value(conf, "ENABLED").is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

/// What ufw drops, from `/etc/default/ufw`: `DEFAULT_INPUT_POLICY`, which
/// `ufw default deny incoming` sets, applies to IPv6 only with `IPV6=yes`.
fn ufw_drops(defaults: Option<&str>) -> Drops {
    let Some(defaults) = defaults else {
        return Drops::default();
    };
    let drops = host::shell_value(defaults, "DEFAULT_INPUT_POLICY")
        .is_some_and(|p| p.eq_ignore_ascii_case("DROP") || p.eq_ignore_ascii_case("REJECT"));
    let ipv6 = host::shell_value(defaults, "IPV6").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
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
mod tests;
