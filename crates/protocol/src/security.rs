//! Wire types of a server's security checklist: what its agent checks on the
//! host (`SecurityReport`), and what the web shows with the hub's own checks
//! added (`ServerSecurity`). hinoko only reports: it changes nothing on the
//! server.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::TransportProtocol;

/// What a check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum SecurityCheckId {
    /// ufw, nftables or iptables drops incoming connections by default,
    /// over IPv4 and IPv6.
    Firewall,
    /// SSH refuses passwords.
    SshPassword,
    /// SSH refuses root, or lets it in with a key only.
    SshRoot,
    /// What listens on a public address, Docker's published ports included.
    ExposedPorts,
    /// Security updates waiting to be installed.
    SecurityUpdates,
    /// The server waits for a reboot to finish an update.
    RebootRequired,
    /// Security updates install on their own.
    AutomaticUpdates,
    /// On the hub's server: the hub's port is published on loopback only.
    /// Its agent tells, from Docker: the `hub` service of its own Compose
    /// project.
    HubPort,
    /// On the hub's server: every account uses two-factor authentication.
    TwoFactor,
}

impl SecurityCheckId {
    pub const ALL: [Self; 9] = [
        Self::Firewall,
        Self::SshPassword,
        Self::SshRoot,
        Self::ExposedPorts,
        Self::SecurityUpdates,
        Self::RebootRequired,
        Self::AutomaticUpdates,
        Self::HubPort,
        Self::TwoFactor,
    ];

    /// The name sent over the wire and kept in an alert's details.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firewall => "firewall",
            Self::SshPassword => "ssh_password",
            Self::SshRoot => "ssh_root",
            Self::ExposedPorts => "exposed_ports",
            Self::SecurityUpdates => "security_updates",
            Self::RebootRequired => "reboot_required",
            Self::AutomaticUpdates => "automatic_updates",
            Self::HubPort => "hub_port",
            Self::TwoFactor => "two_factor",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }
}

/// A check's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum SecurityStatus {
    Passed,
    /// Worth a look, but no alert.
    Warning,
    /// Opens an alert until it passes.
    Failed,
    /// The agent could not tell, on this server or this system: never a pass.
    NotChecked,
}

/// What a check found: the reason for its status, which the UI words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum SecurityFinding {
    /// `firewall`, passed: the firewall (`facts.tool`) drops incoming connections by default.
    FirewallOn,
    /// `firewall`, failed: the firewall (`facts.tool`) is on but accepts them.
    FirewallAccepts,
    /// `firewall`, failed: the firewall (`facts.tool`) drops them over IPv4
    /// only, on a server with IPv6.
    FirewallIpv4Only,
    /// `firewall`, failed: no firewall is on.
    NoFirewall,
    /// `ssh_password`, passed: only keys sign in.
    KeysOnly,
    /// `ssh_password`, failed: `PasswordAuthentication` is on.
    Passwords,
    /// `ssh_password`, failed: keyboard-interactive sign-in asks PAM for the
    /// password.
    KeyboardInteractive,
    /// `ssh_root`, passed: `PermitRootLogin no`.
    RootRefused,
    /// `ssh_root`, warning: root signs in with a key.
    RootKeysOnly,
    /// `ssh_root`, failed: root signs in with a password.
    RootPassword,
    /// SSH checks, not checked: no SSH server configuration on the server.
    NoSshServer,
    /// `exposed_ports`, passed: only SSH and the web's ports are open to the network.
    OnlyExpectedPorts,
    /// `exposed_ports`, warning: other ports are (`ports`, `facts.count`).
    UnexpectedPorts,
    /// `security_updates`, passed.
    UpToDate,
    /// `security_updates`, warning: `facts.count` of them wait.
    UpdatesPending,
    /// `security_updates`, warning: none waits, but the package lists are
    /// `facts.count` days old.
    PackageListsOld,
    /// `reboot_required`, passed.
    NoRebootNeeded,
    /// `reboot_required`, warning: `facts.packages` asked for it, when known.
    RebootNeeded,
    /// `automatic_updates`, passed: unattended-upgrades runs.
    AutomaticUpdatesOn,
    /// `automatic_updates`, warning.
    AutomaticUpdatesOff,
    /// `hub_port`, passed: published on loopback only, or not at all.
    HubPortPrivate,
    /// `hub_port`, failed: published on a public address (`ports`).
    HubPortPublic,
    /// `two_factor`, passed: every account uses it.
    AllAccounts,
    /// `two_factor`, passed: the workspace requires it, and every account
    /// has set it up.
    Required,
    /// `two_factor`, warning: the workspace requires it, but `facts.count`
    /// accounts have not set it up yet. Their password alone sets it up.
    NotSetUp,
    /// `two_factor`, warning: `facts.count` accounts do not.
    AccountsWithout,
    /// Not checked: the agent checks Debian and Ubuntu only.
    UnsupportedSystem,
    /// Not checked: the agent could not read it on the server.
    CannotRun,
    /// Not checked: the agent does not see the server's files (no `-v /:/host`).
    NoHostAccess,
}

/// A port open to the network: listening on, or published on, every address
/// or a public one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ExposedPort {
    pub protocol: TransportProtocol,
    pub port: u16,
    /// `0.0.0.0`, `::` or a public address.
    pub address: String,
    /// The program listening, when known.
    pub process: Option<String>,
    /// The Docker container publishing it. Docker's own rules let its
    /// connections in, whatever ufw says.
    pub container: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
}

/// One check of the checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SecurityCheck {
    pub id: SecurityCheckId,
    pub status: SecurityStatus,
    pub finding: SecurityFinding,
    /// What the finding's message names: `tool`, `count`, `packages`.
    #[serde(default)]
    pub facts: BTreeMap<String, String>,
    /// The ports it is about: for `exposed_ports`, those open to the network
    /// besides SSH and the web's; for `hub_port`, the hub's.
    #[serde(default)]
    pub ports: Vec<ExposedPort>,
}

impl SecurityCheck {
    pub fn new(id: SecurityCheckId, status: SecurityStatus, finding: SecurityFinding) -> Self {
        Self {
            id,
            status,
            finding,
            facts: BTreeMap::new(),
            ports: Vec::new(),
        }
    }

    pub fn fact(mut self, key: &str, value: impl ToString) -> Self {
        self.facts.insert(key.to_owned(), value.to_string());
        self
    }
}

/// What an agent found on its server, on connect, every hour and when asked
/// (`AgentRequest::Security`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReport {
    pub checked_at: DateTime<Utc>,
    /// A check this version does not know (from a newer agent) is left out.
    #[serde(deserialize_with = "known_only")]
    pub checks: Vec<SecurityCheck>,
}

/// A server's checklist, in `GET /api/servers/{id}/security`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerSecurity {
    pub server_id: Uuid,
    /// When its agent last checked; none before its first report.
    pub checked_at: Option<DateTime<Utc>>,
    /// Its agent's checks, then, on the hub's server, the hub's own.
    pub checks: Vec<SecurityCheck>,
    /// Its agent is connected and checks when asked
    /// (`POST /api/servers/{id}/security`).
    pub can_check: bool,
}

/// The items of a list that read as `T`; the others are skipped.
fn known_only<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Item<T> {
        Known(T),
        Unknown(serde::de::IgnoredAny),
    }
    Ok(Vec::<Item<T>>::deserialize(deserializer)?
        .into_iter()
        .filter_map(|item| match item {
            Item::Known(value) => Some(value),
            Item::Unknown(_) => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_skips_the_checks_it_does_not_know() {
        let json = r#"{"checked_at":"2026-12-14T10:00:00Z","checks":[
            {"id":"firewall","status":"failed","finding":"no_firewall"},
            {"id":"kernel_lockdown","status":"passed","finding":"on"},
            {"id":"ssh_root","status":"warning","finding":"root_keys_only","facts":{},"ports":[]}
        ]}"#;
        let report: SecurityReport = serde_json::from_str(json).unwrap();
        let ids: Vec<_> = report.checks.iter().map(|c| c.id).collect();
        assert_eq!(ids, [SecurityCheckId::Firewall, SecurityCheckId::SshRoot]);
        assert_eq!(report.checks[0].status, SecurityStatus::Failed);
    }

    #[test]
    fn reports_travel_between_agent_and_hub() {
        let report = SecurityReport {
            checked_at: "2026-12-14T10:00:00Z".parse().unwrap(),
            checks: vec![
                SecurityCheck::new(
                    SecurityCheckId::SecurityUpdates,
                    SecurityStatus::Warning,
                    SecurityFinding::UpdatesPending,
                )
                .fact("count", 3),
            ],
        };
        let json = serde_json::to_string(&crate::AgentMessage::Security(report.clone())).unwrap();
        assert!(
            json.starts_with(r#"{"type":"security","checked_at":"#),
            "{json}"
        );
        let crate::AgentMessage::Security(back) = serde_json::from_str(&json).unwrap() else {
            panic!("not a security report: {json}");
        };
        assert_eq!(back, report);
        assert_eq!(
            serde_json::to_string(&crate::AgentRequest::Security).unwrap(),
            r#"{"kind":"security"}"#
        );
        // An older agent does not say it checks.
        let hello: crate::AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#,
        )
        .unwrap();
        assert!(!hello.security);
    }

    #[test]
    fn check_ids_read_back() {
        for id in SecurityCheckId::ALL {
            assert_eq!(SecurityCheckId::parse(id.as_str()), Some(id));
            assert_eq!(
                serde_json::to_string(&id).unwrap(),
                format!("\"{}\"", id.as_str())
            );
        }
        assert_eq!(SecurityCheckId::parse("nope"), None);
    }
}
