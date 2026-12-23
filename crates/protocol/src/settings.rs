//! Wire types of the hub's settings.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::present;

/// Answer of `GET /api/security/hardening`: how the hub is configured.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Hardening {
    /// The session cookie is only sent over HTTPS: `HINOKO_SECURE_COOKIE`,
    /// on by default with an `https` `HINOKO_PUBLIC_URL`.
    pub secure_cookie: bool,
    /// `HINOKO_TRUST_PROXY`: the client address is read from `X-Forwarded-For`.
    pub trust_proxy: bool,
}

/// Answer of `GET /api/settings`: hub-wide settings.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Settings {
    /// `None` until one is chosen: the UI shows its own default.
    pub workspace_name: Option<String>,
    /// How long metrics are kept before being deleted.
    pub metrics_retention_days: u32,
    pub metrics_retention_min_days: u32,
    pub metrics_retention_max_days: u32,
    /// Every account must have two-factor authentication.
    pub require_two_factor: bool,
    /// Thresholds of the alerts (`AlertThresholds`).
    pub alerts: AlertThresholds,
}

/// When the alerts that have a threshold open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AlertThresholds {
    /// A server is offline for longer than this many minutes.
    pub offline_minutes: u32,
    /// A server's disk is fuller than this percentage.
    pub disk_percent: u32,
    /// More than this percentage of a domain's requests are answered with a
    /// server error (5xx).
    #[serde(default = "default_error_percent")]
    pub error_percent: u32,
    /// A server had no successful vulnerability scan for longer than this
    /// many days; none turns that alert off.
    #[serde(default = "default_scan_overdue_days")]
    pub scan_overdue_days: Option<u32>,
}

fn default_error_percent() -> u32 {
    5
}

fn default_scan_overdue_days() -> Option<u32> {
    Some(30)
}

/// Body of `PATCH /api/settings`: only the fields present change.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SettingsUpdate {
    /// `null` (or blank) goes back to the default name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub workspace_name: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub metrics_retention_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub require_two_factor: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub alerts: Option<AlertThresholds>,
}

/// An agent's version, in `GET /api/settings/about`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AgentVersion {
    pub server_id: Uuid,
    pub name: String,
    pub version: String,
    pub online: bool,
    /// Older than the hub.
    pub outdated: bool,
}

/// Answer of `GET /api/settings/about`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct About {
    pub hub_version: String,
    pub agents: Vec<AgentVersion>,
}
