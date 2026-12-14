//! Wire types of the attempts to get into the servers and the hub: what an
//! agent collects (`AttackEvent`, sent in `AgentMessage::Attacks`), where it
//! reads its server's SSH attempts from (`SshLog`), and what the attacks
//! page shows (`AttackReport`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

/// Most events in one `AgentMessage::Attacks`: an agent sends the rest in
/// the next ones, a hub drops those past it.
pub const MAX_ATTACK_EVENTS: usize = 2_000;
/// Longest username kept, in characters.
pub const MAX_ATTACK_USERNAME: usize = 64;
/// Longest path kept, in characters, without its query.
pub const MAX_ATTACK_PATH: usize = 200;
/// Longest host name kept.
pub const MAX_ATTACK_HOST: usize = 253;

/// What an attempt to get in was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AttackKind {
    /// SSH: a wrong password for an account of the server.
    SshPassword,
    /// SSH: a username the server does not have.
    SshInvalidUser,
    /// SSH: a connection closed before signing in, without a password tried.
    SshPreauth,
    /// HTTP: a request for a path that scanners probe (`/.env`, `/wp-login.php`).
    HttpScanner,
    /// HTTP: a burst of client errors (`4xx`) answered to one address.
    HttpErrors,
    /// HTTP: the sign-in protection of a project's domain turned a request
    /// away: a wrong access token or sign-in code, or a call without either.
    GateRefused,
    /// The hub: a wrong username or password at its sign-in.
    HubSignIn,
    /// The hub, in tunnel-only mode: a connection from outside the tunnel,
    /// closed.
    TunnelClosed,
}

impl AttackKind {
    pub const ALL: [Self; 8] = [
        Self::SshPassword,
        Self::SshInvalidUser,
        Self::SshPreauth,
        Self::HttpScanner,
        Self::HttpErrors,
        Self::GateRefused,
        Self::HubSignIn,
        Self::TunnelClosed,
    ];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SshPassword => "ssh_password",
            Self::SshInvalidUser => "ssh_invalid_user",
            Self::SshPreauth => "ssh_preauth",
            Self::HttpScanner => "http_scanner",
            Self::HttpErrors => "http_errors",
            Self::GateRefused => "gate_refused",
            Self::HubSignIn => "hub_sign_in",
            Self::TunnelClosed => "tunnel_closed",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }

    /// Where it was seen.
    pub fn source(self) -> AttackSource {
        match self {
            Self::SshPassword | Self::SshInvalidUser | Self::SshPreauth => AttackSource::Ssh,
            Self::HttpScanner | Self::HttpErrors | Self::GateRefused => AttackSource::Http,
            Self::HubSignIn | Self::TunnelClosed => AttackSource::Hub,
        }
    }
}

/// Where attempts are seen: a server's SSH, its reverse proxy, the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AttackSource {
    Ssh,
    Http,
    Hub,
}

fn one() -> u32 {
    1
}

fn is_one(count: &u32) -> bool {
    *count == 1
}

/// An attempt to get in, or `count` alike: of the same kind, from the same
/// address, at the same target, `at` being the first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackEvent {
    pub at: DateTime<Utc>,
    pub kind: AttackKind,
    /// The client's IP address.
    pub address: String,
    /// The username tried (SSH, the hub's sign-in).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The path asked for, without its query (HTTP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The domain asked for (HTTP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub count: u32,
}

/// Where an agent reads its server's SSH attempts from, in
/// `AgentMessage::AttackSources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum SshLog {
    /// The systemd journal, through `journalctl`.
    Journal,
    /// A syslog file, such as `/var/log/auth.log`.
    File { path: String },
    /// Neither can be read.
    Unreadable,
}

/// The period of `GET /api/attacks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AttackRange {
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
}

impl AttackRange {
    pub fn hours(self) -> i64 {
        match self {
            Self::Day => 24,
            Self::Week => 7 * 24,
            Self::Month => 30 * 24,
        }
    }

    /// The hours of one bar of its timeline.
    pub fn bucket_hours(self) -> i64 {
        match self {
            Self::Day => 1,
            Self::Week => 6,
            Self::Month => 24,
        }
    }
}

/// The attempts of one kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackKindCount {
    pub kind: AttackKind,
    #[ts(type = "number")]
    pub count: u64,
}

/// One bar of the timeline: the attempts from `ts` to the next bar's, by source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackBucket {
    pub ts: DateTime<Utc>,
    #[ts(type = "number")]
    pub ssh: u64,
    #[ts(type = "number")]
    pub http: u64,
    #[ts(type = "number")]
    pub hub: u64,
}

/// The attempts from one country, and where on the map: the mean position
/// of its addresses, weighted by their attempts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackCountry {
    /// ISO 3166-1 alpha-2, such as `FR`.
    pub code: String,
    #[ts(type = "number")]
    pub count: u64,
    pub addresses: u32,
    pub latitude: Option<f32>,
    pub longitude: Option<f32>,
}

/// Where an address is, as the hub's offline databases tell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackPlace {
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    /// Approximate.
    pub city: Option<String>,
    /// The autonomous system (network operator) it belongs to.
    pub asn: Option<u32>,
    pub network: Option<String>,
    /// The network is a hosting provider's: the mark of a bot.
    pub hosting: bool,
}

/// One address of the top ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackAddress {
    pub address: String,
    #[ts(type = "number")]
    pub count: u64,
    pub last_seen: DateTime<Utc>,
    /// What it tried, sorted.
    pub kinds: Vec<AttackKind>,
    /// None until the databases are there.
    pub place: Option<AttackPlace>,
}

/// One network (autonomous system) of the top ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackNetwork {
    pub asn: u32,
    pub name: Option<String>,
    #[ts(type = "number")]
    pub count: u64,
    pub addresses: u32,
    pub hosting: bool,
}

/// A username tried or a path probed, among the top ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackTarget {
    pub value: String,
    #[ts(type = "number")]
    pub count: u64,
}

/// What is collected on a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackServer {
    pub server_id: Uuid,
    /// Where its agent reads SSH attempts from; none while it is offline, or
    /// from an agent too old to tell.
    pub ssh: Option<SshLog>,
    /// Its reverse proxy runs with the access log on: scanner requests are
    /// collected.
    pub access_log: bool,
}

/// The offline databases that place addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct GeoIpStatus {
    /// Countries and cities can be told.
    pub cities: bool,
    /// Networks can be told.
    pub networks: bool,
    /// When the oldest database loaded was built.
    pub built_at: Option<DateTime<Utc>>,
    /// The hub downloads them every month (`HINOKO_GEOIP`).
    pub updates: bool,
}

/// Answer of `GET /api/attacks`: the attempts of a period, on every server
/// and the hub, or on one server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AttackReport {
    pub range: AttackRange,
    #[ts(type = "number")]
    pub total: u64,
    /// Distinct addresses.
    pub addresses: u32,
    /// By kind, the most first; kinds without attempts left out.
    pub kinds: Vec<AttackKindCount>,
    /// Every bar of the period, the oldest first.
    pub timeline: Vec<AttackBucket>,
    /// The most first; none until the databases are there.
    pub countries: Vec<AttackCountry>,
    pub top_addresses: Vec<AttackAddress>,
    pub top_networks: Vec<AttackNetwork>,
    pub top_usernames: Vec<AttackTarget>,
    pub top_paths: Vec<AttackTarget>,
    /// The share of attempts from hosting providers' networks, 0–100; none
    /// without the networks' database or attempts.
    pub hosting_percent: Option<f32>,
    pub geoip: GeoIpStatus,
    /// The servers it covers.
    pub servers: Vec<AttackServer>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentMessage;

    #[test]
    fn kinds_have_one_name_each() {
        for kind in AttackKind::ALL {
            assert_eq!(AttackKind::parse(kind.as_str()), Some(kind));
            assert_eq!(
                serde_json::to_string(&kind).unwrap(),
                format!("\"{}\"", kind.as_str())
            );
        }
        assert_eq!(AttackKind::parse("ssh"), None);
        assert_eq!(AttackKind::SshPreauth.source(), AttackSource::Ssh);
        assert_eq!(AttackKind::GateRefused.source(), AttackSource::Http);
        assert_eq!(AttackKind::TunnelClosed.source(), AttackSource::Hub);
    }

    #[test]
    fn events_travel_without_what_they_lack() {
        let at = DateTime::from_timestamp(1_765_530_000, 0).unwrap();
        let message = AgentMessage::Attacks {
            events: vec![AttackEvent {
                at,
                kind: AttackKind::SshInvalidUser,
                address: "203.0.113.7".into(),
                username: Some("admin".into()),
                path: None,
                host: None,
                count: 1,
            }],
        };
        let json = serde_json::to_string(&message).unwrap();
        assert_eq!(
            json,
            r#"{"type":"attacks","events":[{"at":"2025-12-12T09:00:00Z","kind":"ssh_invalid_user","address":"203.0.113.7","username":"admin"}]}"#
        );
        let AgentMessage::Attacks { events } = serde_json::from_str(&json).unwrap() else {
            panic!("not attacks");
        };
        assert_eq!(events[0].count, 1);

        let sources = AgentMessage::AttackSources {
            ssh: SshLog::File {
                path: "/var/log/auth.log".into(),
            },
        };
        assert_eq!(
            serde_json::to_string(&sources).unwrap(),
            r#"{"type":"attack_sources","ssh":{"kind":"file","path":"/var/log/auth.log"}}"#
        );
    }

    #[test]
    fn ranges_use_short_names() {
        assert_eq!(
            serde_json::to_string(&AttackRange::Month).unwrap(),
            r#""30d""#
        );
        for range in [AttackRange::Day, AttackRange::Week, AttackRange::Month] {
            assert_eq!(range.hours() % range.bucket_hours(), 0);
        }
    }
}
