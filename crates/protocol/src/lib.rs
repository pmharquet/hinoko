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
    pub preferences: Preferences,
}

/// Display preferences saved on the account. `None` follows the browser
/// (language, time zone) or the language (date and time formats).
///
/// Timestamps always travel and are stored in UTC; these only change how the
/// web UI displays them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Preferences {
    /// UI language, one of the web UI's locales.
    pub locale: Option<String>,
    /// IANA time zone, e.g. `Europe/Paris`.
    pub time_zone: Option<String>,
    pub date_format: Option<DateFormat>,
    pub time_format: Option<TimeFormat>,
}

/// Order of a numeric date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DateFormat {
    /// 31/01/2026
    Dmy,
    /// 01/31/2026
    Mdy,
    /// 2026-01-31
    Ymd,
}

/// 12- or 24-hour clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TimeFormat {
    H12,
    H24,
}

impl DateFormat {
    pub const ALL: [Self; 3] = [Self::Dmy, Self::Mdy, Self::Ymd];

    /// The value stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dmy => "dmy",
            Self::Mdy => "mdy",
            Self::Ymd => "ymd",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == value)
    }
}

impl TimeFormat {
    pub const ALL: [Self; 2] = [Self::H12, Self::H24];

    /// The value stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::H12 => "h12",
            Self::H24 => "h24",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == value)
    }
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

/// Answer of `GET /api/me` and `PATCH /api/me`: the signed-in user's account.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Profile {
    pub username: String,
    pub preferences: Preferences,
    pub created_at: DateTime<Utc>,
    /// This is the hub's only account: deleting it is refused, since the hub
    /// would go back to first-run setup and be claimable by anyone.
    pub last_account: bool,
}

/// Body of `PATCH /api/me`: only the fields present change.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProfileUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub username: Option<String>,
    /// `null` goes back to the browser's language.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub locale: Option<Option<String>>,
    /// `null` goes back to the browser's time zone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub time_zone: Option<Option<String>>,
    /// `null` goes back to the language's format.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub date_format: Option<Option<DateFormat>>,
    /// `null` goes back to the language's format.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub time_format: Option<Option<TimeFormat>>,
}

/// Tells a field sent as `null` (`Some(None)`) from a missing one (`None`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Body of `POST /api/me/password`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
}

/// Body of `DELETE /api/me`: the password, and the username typed again.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AccountDeletion {
    pub password: String,
    pub username: String,
}

/// One of the signed-in user's sessions, in `GET /api/me/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SessionInfo {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Browser and OS, e.g. "Firefox · Windows"; `None` when unknown.
    pub device: Option<String>,
    /// The session making this request.
    pub current: bool,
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

    #[test]
    fn profile_update_tells_null_from_missing() {
        let update: ProfileUpdate = serde_json::from_str(r#"{"locale":null}"#).unwrap();
        assert_eq!(update.locale, Some(None));
        assert_eq!(update.username, None);
        let update: ProfileUpdate = serde_json::from_str(r#"{"username":"a"}"#).unwrap();
        assert_eq!(update.locale, None);
        let update: ProfileUpdate = serde_json::from_str(r#"{"locale":"fr"}"#).unwrap();
        assert_eq!(update.locale, Some(Some("fr".into())));
        let update: ProfileUpdate =
            serde_json::from_str(r#"{"date_format":"ymd","time_format":null}"#).unwrap();
        assert_eq!(update.date_format, Some(Some(DateFormat::Ymd)));
        assert_eq!(update.time_format, Some(None));
        assert!(serde_json::from_str::<ProfileUpdate>(r#"{"time_format":"h36"}"#).is_err());
    }

    fn serde_json_like<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }
}
