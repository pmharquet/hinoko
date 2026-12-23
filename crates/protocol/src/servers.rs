//! Wire types of the servers, their metrics and their VPN tunnel.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{Timestamp, enabled};

/// Interval between two metric samples sent by an agent, in seconds.
pub const SAMPLE_INTERVAL_SECS: u64 = 5;

/// One measurement of a server's resources.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricSample {
    pub ts: Timestamp,
    /// Global CPU usage, 0–100.
    pub cpu: f32,
    #[ts(type = "number")]
    pub mem_used: u64,
    #[ts(type = "number")]
    pub disk_used: u64,
    /// Received bytes per second.
    #[ts(type = "number")]
    pub net_rx: u64,
    /// Sent bytes per second.
    #[ts(type = "number")]
    pub net_tx: u64,
    #[ts(type = "number")]
    pub uptime_secs: u64,
    /// Load average over 1, 5 and 15 minutes. None from an older agent, like
    /// every field below, or when the system does not tell.
    #[serde(default)]
    pub load1: Option<f32>,
    #[serde(default)]
    pub load5: Option<f32>,
    #[serde(default)]
    pub load15: Option<f32>,
    /// Share of CPU time the hypervisor gave to other machines since the
    /// previous sample, 0–100.
    #[serde(default)]
    pub steal: Option<f32>,
    /// Share of CPU time spent idle waiting for the disk since the previous
    /// sample, 0–100.
    #[serde(default)]
    pub iowait: Option<f32>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub swap_used: Option<u64>,
    /// 0 when the server has no swap.
    #[serde(default)]
    #[ts(type = "number | null")]
    pub swap_total: Option<u64>,
}

/// A server as listed by the hub API.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerSummary {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub os: String,
    pub ip: Option<String>,
    pub cpu_cores: u32,
    #[ts(type = "number")]
    pub memory_total: u64,
    #[ts(type = "number")]
    pub disk_total: u64,
    pub agent_version: String,
    pub online: bool,
    pub last_seen: Timestamp,
    pub latest: Option<MetricSample>,
    /// Whether the server's WireGuard tunnel to the hub is up (recent
    /// handshake). Absent when VPN mode is off or the server has no peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tunnel_up: Option<bool>,
    /// Whether the server's agent opens terminals (`AgentHello::terminal`);
    /// true while it is offline, since nothing says otherwise.
    #[serde(default = "enabled")]
    pub terminal: bool,
    /// Whether the server's agent runs AI workspaces
    /// (`AgentHello::workspaces`); false while it is offline.
    #[serde(default)]
    pub workspaces: bool,
}

/// A server whose token is issued but whose agent never connected yet.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PendingServer {
    pub name: String,
    pub created_at: Timestamp,
}

/// Body of `POST /api/servers` (add) and `PATCH /api/servers/{id}` (rename).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerName {
    pub name: String,
}

/// What a server's agent needs to connect, shown once: at creation or when
/// its token is replaced. The hub keeps neither the token nor the private key.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerCredentials {
    pub name: String,
    pub token: String,
    /// The agent endpoint through the tunnel, when the server has a VPN peer;
    /// otherwise the agent uses the hub's public address.
    pub hub_url: Option<String>,
    pub vpn: Option<VpnPeerConfig>,
    /// The hub's version: the agent runs the release image of the same
    /// version (tag `v<version>`), so both speak the same protocol.
    pub hub_version: String,
}

/// A freshly issued WireGuard config for a server.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VpnPeerConfig {
    /// The server's address inside the tunnel.
    pub address: String,
    /// The `wg-quick` config, private key included.
    pub config: String,
    /// Whether the config still holds a placeholder for the hub's public
    /// endpoint (`HINOKO_VPN_ENDPOINT` is not set).
    pub endpoint_missing: bool,
}

/// A server's metrics over a period, for its charts.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricHistory {
    /// End of the period, on the clock that dates the points: the server's.
    pub until: Timestamp,
    /// Oldest first: only the slots with a sample.
    pub points: Vec<MetricPoint>,
}

/// One bucket of aggregated metrics, used by charts.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricPoint {
    pub ts: Timestamp,
    pub cpu: f64,
    pub mem_used: f64,
    pub disk_used: f64,
    /// Received + sent bytes per second.
    pub net: f64,
    /// Load average over 1 minute. None without samples of a recent agent,
    /// like the fields below.
    pub load: Option<f64>,
    /// Shares of CPU time, 0–100 (see `MetricSample`).
    pub steal: Option<f64>,
    pub iowait: Option<f64>,
    /// Swap in use, as a percentage of the swap; none without swap.
    pub swap: Option<f64>,
}

/// Time window of a metrics query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum MetricRange {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "6h")]
    SixHours,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

impl MetricRange {
    pub fn seconds(self) -> i64 {
        match self {
            Self::Hour => 3_600,
            Self::SixHours => 6 * 3_600,
            Self::Day => 24 * 3_600,
            Self::Week => 7 * 24 * 3_600,
        }
    }
}

/// Answer of `GET /api/vpn`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VpnStatus {
    /// The hub runs its embedded WireGuard interface.
    pub enabled: bool,
    /// The hub refuses requests that do not come through the tunnel.
    pub vpn_only: bool,
    /// The hub's address inside the tunnel, when enabled.
    pub hub_address: Option<String>,
}

/// The tunnel's zones: `GET` and `PUT /api/vpn/zones`, in VPN mode. The
/// tunnel's root certificate vouches only for names under them, and inside the
/// tunnel the hub serves no protected domain outside them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TunnelZones {
    /// Domains such as `example.com`, sorted.
    pub zones: Vec<String>,
    /// When the hub replaces the root that vouches for them: devices then
    /// install the new one. None without zones, when there is no root.
    pub root_replaced_at: Option<Timestamp>,
}

/// Body of `PUT /api/vpn/zones`: every zone, in place of the current ones.
/// Other zones make a new root certificate.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TunnelZonesUpdate {
    pub zones: Vec<String>,
}

/// The agent token of a server, in `GET /api/security/tokens`. The token
/// itself is never stored, only its hash.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AgentTokenInfo {
    pub server_name: String,
    pub created_at: Timestamp,
    pub rotated_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    /// The last time an agent connected with it; `None` if never since issued or rotated.
    pub last_used: Option<Timestamp>,
}
