//! Wire types shared by the hub, the agents and the web client.
//!
//! TypeScript bindings are generated into `web/src/api/types` by
//! `cargo test -p hinoko-protocol`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

/// Interval between two metric samples sent by an agent, in seconds.
pub const SAMPLE_INTERVAL_SECS: u64 = 5;

/// Static facts an agent reports once, right after connecting.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AgentHello {
    /// Stable, human-chosen server name (unique per hub).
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
}

/// One measurement of a server's resources.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricSample {
    pub ts: DateTime<Utc>,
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
}

/// Messages an agent sends to the hub over its WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello(AgentHello),
    Metrics(MetricSample),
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
    pub last_seen: DateTime<Utc>,
    pub latest: Option<MetricSample>,
    /// Whether the server's WireGuard tunnel to the hub is up (recent
    /// handshake). Absent when VPN mode is off or the server has no peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tunnel_up: Option<bool>,
}

/// One bucket of aggregated metrics, used by charts.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricPoint {
    pub ts: DateTime<Utc>,
    pub cpu: f64,
    pub mem_used: f64,
    pub disk_used: f64,
    /// Received + sent bytes per second.
    pub net: f64,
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

/// Events the hub pushes to web clients over `/api/live`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LiveEvent {
    Metrics {
        server_id: Uuid,
        sample: MetricSample,
    },
    ServerOnline {
        server: ServerSummary,
    },
    ServerOffline {
        server_id: Uuid,
    },
}

/// The signed-in user, as shown by the web UI.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct UserInfo {
    pub username: String,
}

/// Answer of `GET /api/auth/status`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AuthStatus {
    /// No account exists yet: the first-run setup form must be shown.
    pub setup_required: bool,
    /// The user behind the session cookie, if any.
    pub user: Option<UserInfo>,
}

/// Body of `POST /api/auth/setup` and `POST /api/auth/login`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Credentials {
    pub username: String,
    pub password: String,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_message_is_tagged() {
        let msg = AgentMessage::Metrics(MetricSample {
            ts: DateTime::from_timestamp(0, 0).unwrap(),
            cpu: 12.5,
            mem_used: 1,
            disk_used: 2,
            net_rx: 3,
            net_tx: 4,
            uptime_secs: 5,
        });
        let json = serde_json_like(&msg);
        assert!(json.contains(r#""type":"metrics""#), "{json}");
    }

    #[test]
    fn range_uses_short_names() {
        assert_eq!(serde_json_like(&MetricRange::Day), r#""24h""#);
    }

    fn serde_json_like<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }
}
