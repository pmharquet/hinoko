//! The server's firewall: the banned addresses of the hub
//! (`AgentRequest::Bans`), dropped by nftables in a table of hinoko's own,
//! `inet hinoko`.
//!
//! The table holds a set of addresses per family, each address with its own
//! timeout, whatever the server's clock says (see `bans`): the kernel
//! forgets a ban at its end, without the agent. Two
//! chains drop the packets of those addresses: `input`, for SSH and every
//! service of the server, and `forward`, for what Docker's published ports
//! send on to containers once Docker translated their address (where its
//! `DOCKER-USER` chain sits). Their priority runs them before the filters of
//! ufw, iptables and Docker, and an `accept` of another table never undoes
//! a `drop`. The whole table is replaced at once (`nft -f` is one
//! transaction); with no ban left, it is deleted.
//!
//! The agent's container has a network of its own: `nft` runs in a
//! short-lived container of the agent's own image, `hinoko-firewall`, on the
//! server's network, with no capability but `NET_ADMIN`. It reads the rules
//! the agent wrote in the server's `/var/lib/hinoko/firewall`, mounted read
//! only. An agent that runs on the server itself, outside a container, runs
//! `nft` there.
//!
//! The address the agent reaches the hub at is never dropped, by the
//! firewall or the reverse proxy ([`spare_hub`]): banned, it would cut the
//! agent off from the hub, which could then not lift the ban.
//!
//! `HINOKO_FIREWALL=false` leaves the firewall alone: the reverse proxy still
//! refuses banned addresses. A table left from before is deleted once.

use std::{fmt::Write as _, net::IpAddr, path::Path, time::Duration};

use hinoko_protocol::{AgentMessage, AgentReply, BannedAddress, FirewallStatus, Timestamp};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::{
    bans,
    docker::Docker,
    files::HostFs,
    install,
    proxy::{self, DataMount},
};

/// The variable that turns the firewall off.
const ENABLED_VAR: &str = "HINOKO_FIREWALL";
/// The table of hinoko's own.
const TABLE: &str = "hinoko";
/// The container running `nft`.
const NAME: &str = "hinoko-firewall";
const ROLE_LABEL: &str = "hinoko.role";
const ROLE: &str = "firewall";
/// The rules' folder, relative to the server's root.
const DATA_DIR: &str = "var/lib/hinoko/firewall";
/// The rules' file in that folder.
const RULES: &str = "bans.nft";
/// The rules of AI workspaces' network, in that folder.
const WORKSPACE_RULES: &str = "workspaces.nft";
/// Their table.
const WORKSPACE_TABLE: &str = "hinoko_workspaces";
/// The cloud's metadata addresses: the link-local range most clouds answer
/// on (169.254.169.254), Alibaba's, and AWS's IPv6 one.
const METADATA_V4: &str = "169.254.0.0/16, 100.100.100.200";
const METADATA_V6: &str = "fd00:ec2::254";
/// Where that folder is in the container.
const MOUNTED_AT: &str = "/hinoko";
/// Longest wait for `nft` to apply the rules.
const RUN_TIMEOUT: Duration = Duration::from_secs(60);
/// Lines of `nft`'s output told when it fails.
const OUTPUT_LINES: u32 = 20;
/// Longest failure message sent to the hub.
const MAX_MESSAGE: usize = 1_000;
/// Before the filters of ufw, iptables and Docker (`filter`, 0).
const PRIORITY: i32 = -10;

/// The firewall, across the connections to the hub.
pub struct Firewall {
    docker: Docker,
    fs: HostFs,
    enabled: bool,
    /// One change at a time.
    busy: tokio::sync::Mutex<()>,
}

impl Firewall {
    pub fn new(docker: Docker, fs: HostFs) -> Self {
        let enabled = crate::settings::is_on(ENABLED_VAR);
        if !enabled {
            tracing::info!(
                var = ENABLED_VAR,
                "the firewall is left alone: banned addresses are refused by the reverse proxy only"
            );
        }
        Self {
            docker,
            fs,
            enabled,
            busy: tokio::sync::Mutex::new(()),
        }
    }

    /// Applies the hub's requests in the order they come, each answered once
    /// applied; requests that pile up meanwhile are applied as one, the last.
    /// For one connection.
    pub async fn run(
        self: std::sync::Arc<Self>,
        mut requests: mpsc::UnboundedReceiver<(u64, Vec<BannedAddress>)>,
        out: mpsc::UnboundedSender<AgentMessage>,
    ) {
        while let Some((id, bans)) = requests.recv().await {
            let mut ids = vec![id];
            let mut bans = bans;
            while let Ok((id, next)) = requests.try_recv() {
                ids.push(id);
                bans = next;
            }
            let firewall = self.apply(&bans).await;
            for id in ids {
                let reply = AgentReply::Bans {
                    firewall: firewall.clone(),
                };
                let _ = out.send(AgentMessage::reply(id, reply));
            }
        }
    }

    /// Makes the firewall drop `banned` and no other address: how it is then.
    /// Turned off, it drops none.
    async fn apply(&self, banned: &[BannedAddress]) -> FirewallStatus {
        let _busy = self.busy.lock().await;
        let dir = self.fs.root().join(DATA_DIR);
        let file = dir.join(RULES);
        let banned = if self.enabled { banned } else { &[] };
        // Never written: no table to take away, and no container to run.
        if banned.is_empty() && !file.exists() {
            return self.state();
        }
        let rules = ruleset(banned, bans::now());
        if let Err(err) = write_rules(&dir, &file, &rules) {
            return failed(format!("{}: {err}", file.display()));
        }
        match self.run_nft(RULES).await {
            Ok(()) => {
                tracing::info!(bans = banned.len(), "firewall applied");
                if banned.is_empty() {
                    let _ = std::fs::remove_file(&file);
                }
                self.state()
            }
            Err(message) => {
                tracing::warn!(%message, "cannot apply the firewall");
                failed(message)
            }
        }
    }

    /// How the firewall holds the bans once applied.
    fn state(&self) -> FirewallStatus {
        if self.enabled {
            FirewallStatus::Applied
        } else {
            FirewallStatus::Off
        }
    }

    /// Keeps the containers of AI workspaces, on the bridge `bridge`, from
    /// the cloud's metadata addresses, which hand out the server's
    /// credentials: a table of its own, `inet hinoko_workspaces`, replaced
    /// whole. Refused when the firewall is left alone (`HINOKO_FIREWALL`).
    pub async fn guard_workspaces(&self, bridge: &str) -> Result<(), String> {
        if !self.enabled {
            return Err(format!(
                "{ENABLED_VAR} is false: the agent cannot keep AI workspaces from the cloud's metadata address"
            ));
        }
        let _busy = self.busy.lock().await;
        let dir = self.fs.root().join(DATA_DIR);
        let file = dir.join(WORKSPACE_RULES);
        write_rules(&dir, &file, &workspace_ruleset(bridge))
            .map_err(|err| format!("{}: {err}", file.display()))?;
        self.run_nft(WORKSPACE_RULES).await
    }

    /// Runs `nft -f` on the rules' file `rules`, on the server's network.
    async fn run_nft(&self, rules: &str) -> Result<(), String> {
        let own = match install::own_id() {
            Some(id) => self.docker.details(&id).await.ok().flatten(),
            None => None,
        };
        let Some(own) = own else {
            // On the server itself, outside a container.
            if self.fs.root() == Path::new("/") && !Path::new("/.dockerenv").exists() {
                return run_here(rules).await;
            }
            return Err("the agent cannot find its own container in Docker".into());
        };
        let data = self.fs.root().join(DATA_DIR);
        let mount = proxy::mount_for(&data, &own.mounts)
            .ok_or("the server's root is not mounted into the agent's container")?;
        let docker_error = |failure: crate::files::Failure| failure.message;
        if let Some(old) = self.docker.details(NAME).await.map_err(docker_error)? {
            if old.labels.get(ROLE_LABEL).map(String::as_str) != Some(ROLE) {
                return Err(format!("a container named {NAME} already exists"));
            }
            self.docker.remove(&old.id).await.map_err(docker_error)?;
        }
        let spec = container_spec(&own.image_id, &mount, rules);
        let id = self
            .docker
            .create(NAME, &spec)
            .await
            .map_err(docker_error)?;
        let result = self.run_container(&id).await;
        if let Err(failure) = self.docker.remove(&id).await {
            tracing::warn!(message = %failure.message, "cannot remove {NAME}");
        }
        result
    }

    /// Starts the container `id` and waits for it: an error with its output
    /// when it fails.
    async fn run_container(&self, id: &str) -> Result<(), String> {
        self.docker.start(id).await.map_err(|f| f.message)?;
        let code = self
            .docker
            .wait(id, RUN_TIMEOUT)
            .await
            .map_err(|f| f.message)?;
        if code == 0 {
            return Ok(());
        }
        let output = match self.docker.tail(id, OUTPUT_LINES).await {
            Ok(lines) => lines
                .into_iter()
                .map(|l| l.text)
                .collect::<Vec<_>>()
                .join("\n"),
            Err(failure) => failure.message,
        };
        Err(if output.trim().is_empty() {
            format!("nft exited with code {code}")
        } else {
            output
        })
    }
}

/// `nft -f` on the rules' file `rules` of this server's root.
async fn run_here(rules: &str) -> Result<(), String> {
    let output = tokio::process::Command::new("nft")
        .arg("-f")
        .arg(Path::new("/").join(DATA_DIR).join(rules))
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(RUN_TIMEOUT, output)
        .await
        .map_err(|_| "nft did not end in time".to_owned())?
        .map_err(|err| format!("nft: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(if stderr.is_empty() {
        format!("nft failed: {}", output.status)
    } else {
        stderr
    })
}

fn failed(message: String) -> FirewallStatus {
    let message = match message.char_indices().nth(MAX_MESSAGE) {
        Some((end, _)) => format!("{}…", &message[..end]),
        None => message,
    };
    FirewallStatus::Failed { message }
}

/// Writes the rules where the container reads them, readable by root alone.
fn write_rules(dir: &Path, file: &Path, rules: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    proxy::restrict(dir);
    std::fs::write(file, rules)?;
    proxy::restrict(file);
    Ok(())
}

/// What `docker create` gets: see the module's comment.
fn container_spec(image: &str, mount: &DataMount, rules: &str) -> Value {
    let mut mount = mount.spec(MOUNTED_AT);
    mount["ReadOnly"] = json!(true);
    json!({
        "Image": image,
        "Entrypoint": ["nft"],
        "Cmd": ["-f", format!("{MOUNTED_AT}/{rules}")],
        "Labels": { ROLE_LABEL: ROLE },
        "HostConfig": {
            "NetworkMode": "host",
            "SecurityOpt": ["no-new-privileges:true"],
            "CapDrop": ["ALL"],
            "CapAdd": ["NET_ADMIN"],
            "ReadonlyRootfs": true,
            "LogConfig": { "Type": "json-file", "Config": { "max-size": "1m", "max-file": "1" } },
            "Mounts": [mount],
        },
    })
}

/// Leaves the address of `hub`, the hub this agent reaches, out of `bans`,
/// with its /64 for IPv6, like the hub protects its servers'. The agent
/// knows it from its connection, whatever NAT the hub sits behind.
pub fn spare_hub(bans: &mut Vec<BannedAddress>, hub: Option<IpAddr>) {
    let Some(hub) = hub.map(group) else {
        return;
    };
    bans.retain(|ban| {
        ban.address
            .parse::<IpAddr>()
            .map_or(true, |address| group(address) != hub)
    });
}

/// An address, an IPv6 one as its /64.
fn group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// The rules making the table drop the packets of `bans` and nothing else,
/// each address until its end, as of `now` on the clock of `bans`: the table replaced whole, or
/// deleted without bans. Those already ended, and anything but an address
/// (the hub sends none), are left out.
pub fn ruleset(bans: &[BannedAddress], now: Timestamp) -> String {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ban in bans {
        let Ok(address) = ban.address.parse::<IpAddr>() else {
            continue;
        };
        let left = (ban.until - now).whole_seconds();
        if left <= 0 {
            continue;
        }
        let element = format!("{} timeout {left}s", address.to_canonical());
        match address.to_canonical() {
            IpAddr::V4(_) => v4.push(element),
            IpAddr::V6(_) => v6.push(element),
        }
    }
    // Created when missing, so that deleting it never fails.
    let mut rules = format!("table inet {TABLE} {{}}\ndelete table inet {TABLE}\n");
    if v4.is_empty() && v6.is_empty() {
        return rules;
    }
    let set = |rules: &mut String, name: &str, kind: &str, elements: &[String]| {
        let _ = writeln!(rules, "\tset {name} {{\n\t\ttype {kind}\n\t\tflags timeout");
        if !elements.is_empty() {
            let _ = writeln!(rules, "\t\telements = {{ {} }}", elements.join(", "));
        }
        rules.push_str("\t}\n");
    };
    let _ = writeln!(rules, "table inet {TABLE} {{");
    set(&mut rules, "banned_ipv4", "ipv4_addr", &v4);
    set(&mut rules, "banned_ipv6", "ipv6_addr", &v6);
    for (chain, hook) in [("input", "input"), ("forward", "forward")] {
        let _ = writeln!(
            rules,
            "\tchain {chain} {{\n\t\ttype filter hook {hook} priority {PRIORITY}; policy accept;\n\t\tip saddr @banned_ipv4 drop\n\t\tip6 saddr @banned_ipv6 drop\n\t}}"
        );
    }
    rules.push_str("}\n");
    rules
}

/// The rules dropping what comes in on `bridge`, AI workspaces' network, for
/// the cloud's metadata addresses, routed or to the server itself.
fn workspace_ruleset(bridge: &str) -> String {
    let mut rules = format!(
        "table inet {WORKSPACE_TABLE} {{}}\ndelete table inet {WORKSPACE_TABLE}\ntable inet {WORKSPACE_TABLE} {{\n"
    );
    for (chain, hook) in [("input", "input"), ("forward", "forward")] {
        let _ = writeln!(
            rules,
            "\tchain {chain} {{\n\t\ttype filter hook {hook} priority {PRIORITY}; policy accept;\n\t\tiifname \"{bridge}\" ip daddr {{ {METADATA_V4} }} drop\n\t\tiifname \"{bridge}\" ip6 daddr {{ {METADATA_V6} }} drop\n\t}}"
        );
    }
    rules.push_str("}\n");
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ban(address: &str, minutes: i64, now: Timestamp) -> BannedAddress {
        BannedAddress {
            address: address.into(),
            until: now + time::Duration::minutes(minutes),
            left_ms: None,
        }
    }

    #[test]
    fn drops_banned_addresses_on_input_and_forward_until_their_end() {
        let now: Timestamp = "2026-12-14T10:00:00Z".parse().unwrap();
        let rules = ruleset(
            &[
                ban("203.0.113.7", 60, now),
                ban("2001:db8::7", 1, now),
                ban("198.51.100.9", 24 * 60, now),
            ],
            now,
        );
        assert_eq!(
            rules,
            "table inet hinoko {}\n\
             delete table inet hinoko\n\
             table inet hinoko {\n\
             \tset banned_ipv4 {\n\
             \t\ttype ipv4_addr\n\
             \t\tflags timeout\n\
             \t\telements = { 203.0.113.7 timeout 3600s, 198.51.100.9 timeout 86400s }\n\
             \t}\n\
             \tset banned_ipv6 {\n\
             \t\ttype ipv6_addr\n\
             \t\tflags timeout\n\
             \t\telements = { 2001:db8::7 timeout 60s }\n\
             \t}\n\
             \tchain input {\n\
             \t\ttype filter hook input priority -10; policy accept;\n\
             \t\tip saddr @banned_ipv4 drop\n\
             \t\tip6 saddr @banned_ipv6 drop\n\
             \t}\n\
             \tchain forward {\n\
             \t\ttype filter hook forward priority -10; policy accept;\n\
             \t\tip saddr @banned_ipv4 drop\n\
             \t\tip6 saddr @banned_ipv6 drop\n\
             \t}\n\
             }\n"
        );
    }

    #[test]
    fn deletes_the_table_when_no_ban_is_left() {
        let now: Timestamp = "2026-12-14T10:00:00Z".parse().unwrap();
        let only_delete = "table inet hinoko {}\ndelete table inet hinoko\n";
        assert_eq!(ruleset(&[], now), only_delete);
        // Ended, or not an address: nothing to drop.
        let left = [
            ban("203.0.113.7", 0, now),
            ban("203.0.113.8", -5, now),
            ban("203.0.113.0/24", 60, now),
            ban("example.com", 60, now),
            ban("203.0.113.9 timeout 1s, 0.0.0.0/0", 60, now),
        ];
        assert_eq!(ruleset(&left, now), only_delete);
    }

    #[test]
    fn keeps_an_empty_set_for_the_family_without_bans() {
        let now: Timestamp = "2026-12-14T10:00:00Z".parse().unwrap();
        let rules = ruleset(&[ban("::ffff:203.0.113.7", 1, now)], now);
        // An IPv4 address mapped in IPv6 is the IPv4 one.
        assert!(rules.contains("elements = { 203.0.113.7 timeout 60s }"));
        assert!(
            rules.contains("\tset banned_ipv6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n")
        );
        assert_eq!(rules.matches("elements").count(), 1);
    }

    #[test]
    fn never_drops_the_hub_s_own_address() {
        let now: Timestamp = "2026-12-14T10:00:00Z".parse().unwrap();
        let all = vec![
            ban("203.0.113.7", 60, now),
            ban("::ffff:198.51.100.5", 60, now),
            ban("2001:db8:1:2::9", 60, now),
            ban("2001:db8:1:3::9", 60, now),
        ];
        let left = |hub: Option<&str>| {
            let mut bans = all.clone();
            spare_hub(&mut bans, hub.map(|h| h.parse().unwrap()));
            bans.into_iter().map(|b| b.address).collect::<Vec<_>>()
        };
        assert_eq!(
            left(Some("198.51.100.5")),
            ["203.0.113.7", "2001:db8:1:2::9", "2001:db8:1:3::9"]
        );
        // The hub's /64.
        assert_eq!(
            left(Some("2001:db8:1:2::1")),
            ["203.0.113.7", "::ffff:198.51.100.5", "2001:db8:1:3::9"]
        );
        // Unknown, or private (through Docker or the tunnel): nothing spared.
        assert_eq!(left(None).len(), 4);
        assert_eq!(left(Some("10.73.0.1")).len(), 4);
        let mut bans = all;
        spare_hub(&mut bans, Some("203.0.113.7".parse().unwrap()));
        assert!(!ruleset(&bans, now).contains("203.0.113.7"));
    }

    #[test]
    fn runs_nft_on_the_servers_network_with_net_admin_alone() {
        let spec = container_spec(
            "sha256:a9e1",
            &DataMount::Bind("/var/lib/hinoko/firewall".into()),
            RULES,
        );
        assert_eq!(spec["Image"], "sha256:a9e1");
        assert_eq!(spec["Entrypoint"], json!(["nft"]));
        assert_eq!(spec["Cmd"], json!(["-f", "/hinoko/bans.nft"]));
        assert_eq!(spec["Labels"]["hinoko.role"], "firewall");
        let host = &spec["HostConfig"];
        assert_eq!(host["NetworkMode"], "host");
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["CapAdd"], json!(["NET_ADMIN"]));
        assert_eq!(host["ReadonlyRootfs"], true);
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges:true"]));
        assert!(host.get("RestartPolicy").is_none());
        assert_eq!(
            host["Mounts"],
            json!([{
                "Type": "bind",
                "Source": "/var/lib/hinoko/firewall",
                "Target": "/hinoko",
                "ReadOnly": true,
            }])
        );
    }

    #[test]
    fn keeps_workspaces_from_the_cloud_s_metadata() {
        assert_eq!(
            workspace_ruleset("hinoko-ws"),
            "table inet hinoko_workspaces {}\n\
             delete table inet hinoko_workspaces\n\
             table inet hinoko_workspaces {\n\
             \tchain input {\n\
             \t\ttype filter hook input priority -10; policy accept;\n\
             \t\tiifname \"hinoko-ws\" ip daddr { 169.254.0.0/16, 100.100.100.200 } drop\n\
             \t\tiifname \"hinoko-ws\" ip6 daddr { fd00:ec2::254 } drop\n\
             \t}\n\
             \tchain forward {\n\
             \t\ttype filter hook forward priority -10; policy accept;\n\
             \t\tiifname \"hinoko-ws\" ip daddr { 169.254.0.0/16, 100.100.100.200 } drop\n\
             \t\tiifname \"hinoko-ws\" ip6 daddr { fd00:ec2::254 } drop\n\
             \t}\n\
             }\n"
        );
        let spec = container_spec(
            "sha256:a9e1",
            &DataMount::Bind("/var/lib/hinoko/firewall".into()),
            WORKSPACE_RULES,
        );
        assert_eq!(spec["Cmd"], json!(["-f", "/hinoko/workspaces.nft"]));
    }

    #[tokio::test]
    async fn a_firewall_left_alone_guards_no_workspace() {
        let fs = HostFs::new(std::env::temp_dir());
        let firewall = Firewall {
            docker: Docker::new(fs.clone()),
            fs,
            enabled: false,
            busy: tokio::sync::Mutex::new(()),
        };
        let refused = firewall.guard_workspaces("hinoko-ws").await.unwrap_err();
        assert!(refused.contains("HINOKO_FIREWALL"), "{refused}");
    }

    #[test]
    fn cuts_a_long_failure() {
        let FirewallStatus::Failed { message } = failed("é".repeat(MAX_MESSAGE + 10)) else {
            panic!("a failure");
        };
        assert_eq!(message.chars().count(), MAX_MESSAGE + 1);
        assert!(message.ends_with('…'));
    }
}
