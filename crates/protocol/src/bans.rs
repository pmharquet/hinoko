//! Wire types of banned addresses: what the hub sends an agent to apply at
//! its server's firewall (`AgentRequest::Bans`) and reverse proxy
//! (`ProxyConfig::banned`), and what the security page shows and sends.
//!
//! Every ban ends (`MAX_BAN_MINUTES`). Some addresses can never be banned:
//! private and loopback ones, the tunnel's and where its peers come from,
//! the allowlist's, those accounts are signed in from, and those of hinoko's
//! servers and hub (see the hub's `bans`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

/// Longest a ban lasts, in minutes: 30 days.
pub const MAX_BAN_MINUTES: u32 = 30 * 24 * 60;
/// Most addresses banned at once: the firewall and the proxy get them all.
pub const MAX_BANS: usize = 5_000;
/// Most entries of the allowlist.
pub const MAX_BAN_ALLOWLIST: usize = 100;

/// An address banned until `until`, as an agent applies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BannedAddress {
    /// One IPv4 or IPv6 address, as the hub writes it.
    pub address: String,
    pub until: DateTime<Utc>,
}

/// How a server's firewall holds the bans, as its agent said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "state", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum FirewallStatus {
    /// The firewall drops every packet of a banned address, on every port,
    /// Docker's published ones included.
    Applied,
    /// The agent leaves the firewall alone (`HINOKO_FIREWALL=false`): the
    /// proxy still refuses banned addresses.
    Off,
    /// The bans could not be applied: what failed.
    Failed { message: String },
}

/// A banned address, as the security page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Ban {
    pub address: String,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    /// The account that banned it; none once that account is gone.
    pub by: Option<String>,
}

/// How a server applies the bans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BanServer {
    pub server_id: Uuid,
    pub name: String,
    /// Its agent is connected. Offline, its firewall keeps the bans it had,
    /// each until its end.
    pub online: bool,
    /// Its agent is too old to apply bans.
    pub outdated: bool,
    /// Its agent has not answered the last change yet.
    pub applying: bool,
    /// What its agent last said of its firewall; none before it answered.
    pub firewall: Option<FirewallStatus>,
}

/// The bans and the addresses kept from them: `GET /api/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BanOverview {
    /// Those ending soonest first.
    pub bans: Vec<Ban>,
    /// Addresses and CIDR ranges never banned, as the hub wrote them.
    pub allowlist: Vec<String>,
    pub servers: Vec<BanServer>,
    /// The public address this request came from, which can't be banned:
    /// through the tunnel, the one the caller's tunnel comes from. None when
    /// the hub cannot tell it, behind a reverse proxy it doesn't trust or an
    /// SSH tunnel.
    pub your_address: Option<String>,
}

/// Bans one address for `minutes`, at most `MAX_BAN_MINUTES`: `POST /api/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewBan {
    pub address: String,
    pub minutes: u32,
}

/// The whole allowlist, replacing the previous one: `PUT /api/bans/allowlist`.
/// Bans of the addresses it covers are lifted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BanAllowlist {
    pub entries: Vec<String>,
}
