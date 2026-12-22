//! Wire types of the alerts and the channels that notify them.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

/// How serious an alert is, from the least: a notification channel gets the
/// alerts from its minimum severity up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub const ALL: [Self; 3] = [Self::Info, Self::Warning, Self::Critical];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

/// A condition the hub watches for. An alert opens when it starts and
/// resolves when it ends; there is one open alert per kind and subject.
///
/// The `details` of an alert, per kind:
/// - `ServerOffline`: `last_seen`, when the hub last heard from its agent;
/// - `DiskFull`: `percent`, how full the disk is (whole number);
/// - `CertExpiring`: `expires_at`;
/// - `DeploymentFailed`: `deployment_id`, and `error` when there is one;
/// - `BackupStale`: `frequency` (`daily` or `weekly`), and `last_success`
///   when the project was ever backed up;
/// - `SecurityCheckFailed`: `check`, the `SecurityCheckId` that failed;
/// - `DiskFilling`: `days`, the days left before it is full (at least 1);
/// - `OomKill`: `count`, the kills within the hour, and of the last one
///   `at`, and `process` and `container` when known;
/// - `CpuSteal`: `percent`, the average share stolen (whole number);
/// - `AttackSpike`: `count`, the attempts of the last hour, and `usual`, the
///   hourly average of the 7 days before (whole numbers).
///
/// Times are RFC 3339, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AlertKind {
    /// About a server: its agent is disconnected for longer than the threshold.
    ServerOffline,
    /// About a server: its disk is fuller than the threshold.
    DiskFull,
    /// About a domain: its last check found it down.
    DomainDown,
    /// About a domain: its certificate, or its origin's behind a CDN,
    /// expires within 14 days.
    CertExpiring,
    /// About a project: its last deployment failed.
    DeploymentFailed,
    /// About a project with a backup schedule: no backup succeeded for
    /// twice its interval.
    BackupStale,
    /// About a check of a server's security checklist: it failed. One alert
    /// per server and check.
    SecurityCheckFailed,
    /// About a server: its disk is full within 7 days, at the trend of the
    /// last 7.
    DiskFilling,
    /// About a server: its kernel killed a process for lack of memory
    /// within the hour.
    OomKill,
    /// About a server: the hypervisor took a large share of its CPU time
    /// over the last 15 minutes.
    CpuSteal,
    /// About a domain: more of its requests than the threshold were answered
    /// with a server error (5xx) over the last minutes.
    DomainErrors,
    /// About a location of a server (its system, an image, a project): a
    /// vulnerability there is in CISA's catalog of exploited ones.
    VulnerabilityExploited,
    /// About a location of a server: a critical vulnerability there has a
    /// fixed version out.
    VulnerabilityCritical,
    /// About a server: far more attempts to get in within the last hour than
    /// usual.
    AttackSpike,
    /// About a server: no vulnerability scan succeeded there for longer than
    /// the threshold.
    ScanOverdue,
}

impl AlertKind {
    pub const ALL: [Self; 15] = [
        Self::ServerOffline,
        Self::DiskFull,
        Self::DomainDown,
        Self::CertExpiring,
        Self::DeploymentFailed,
        Self::BackupStale,
        Self::SecurityCheckFailed,
        Self::DiskFilling,
        Self::OomKill,
        Self::CpuSteal,
        Self::DomainErrors,
        Self::VulnerabilityExploited,
        Self::VulnerabilityCritical,
        Self::AttackSpike,
        Self::ScanOverdue,
    ];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerOffline => "server_offline",
            Self::DiskFull => "disk_full",
            Self::DomainDown => "domain_down",
            Self::CertExpiring => "cert_expiring",
            Self::DeploymentFailed => "deployment_failed",
            Self::BackupStale => "backup_stale",
            Self::SecurityCheckFailed => "security_check_failed",
            Self::DiskFilling => "disk_filling",
            Self::OomKill => "oom_kill",
            Self::CpuSteal => "cpu_steal",
            Self::DomainErrors => "domain_errors",
            Self::VulnerabilityExploited => "vulnerability_exploited",
            Self::VulnerabilityCritical => "vulnerability_critical",
            Self::AttackSpike => "attack_spike",
            Self::ScanOverdue => "scan_overdue",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }

    pub fn severity(self) -> AlertSeverity {
        match self {
            Self::ServerOffline | Self::DomainDown | Self::VulnerabilityExploited => {
                AlertSeverity::Critical
            }
            Self::DiskFull
            | Self::CertExpiring
            | Self::DeploymentFailed
            | Self::BackupStale
            | Self::SecurityCheckFailed
            | Self::DiskFilling
            | Self::OomKill
            | Self::CpuSteal
            | Self::DomainErrors
            | Self::VulnerabilityCritical
            | Self::AttackSpike
            | Self::ScanOverdue => AlertSeverity::Warning,
        }
    }

    /// Whether the hub keeps a context when it opens (`IncidentContext`),
    /// and it may be analyzed: the hub knows where to look for its cause.
    pub fn investigated(self) -> bool {
        matches!(
            self,
            Self::DeploymentFailed
                | Self::DomainErrors
                | Self::DomainDown
                | Self::OomKill
                | Self::DiskFull
                | Self::DiskFilling
                | Self::ServerOffline
        )
    }
}

/// An alert, in `GET /api/alerts` and the live event stream. Names are kept
/// as they were when it opened, like in the activity journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Alert {
    pub id: Uuid,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    /// The server it is about, or the server of its project.
    pub server_id: Option<Uuid>,
    pub server: Option<String>,
    /// The project it is about, or the project of its domain.
    pub project_id: Option<Uuid>,
    pub project: Option<String>,
    /// The domain it is about.
    pub domain_id: Option<Uuid>,
    pub domain: Option<String>,
    /// What the message needs, per kind (see `AlertKind`).
    pub details: std::collections::BTreeMap<String, String>,
    pub opened_at: Timestamp,
    /// None while it is open.
    pub resolved_at: Option<Timestamp>,
}

/// Where a notification channel sends alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ChannelKind {
    /// A JSON `POST` to a URL.
    Webhook,
    /// A topic of an ntfy server.
    Ntfy,
    /// A Discord webhook.
    Discord,
    /// A Telegram chat, through a bot.
    Telegram,
}

impl ChannelKind {
    pub const ALL: [Self; 4] = [Self::Webhook, Self::Ntfy, Self::Discord, Self::Telegram];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Ntfy => "ntfy",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }
}

/// A workspace's notification channel, in `GET /api/notification-channels`.
/// Its secrets (URL, token) are never sent back once saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NotificationChannel {
    pub id: Uuid,
    pub name: String,
    pub kind: ChannelKind,
    /// It gets the alerts of this severity and above.
    pub min_severity: AlertSeverity,
    /// Where it sends, without its secrets: the host of its URL, or the
    /// Telegram chat.
    pub target: String,
    pub created_at: Timestamp,
}

/// Body of `POST /api/notification-channels`. Which fields a kind needs:
/// `url` for a webhook, ntfy (the topic's URL) and Discord; `token` for
/// Telegram (the bot's token) and, optional, ntfy (an access token);
/// `chat_id` for Telegram.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewNotificationChannel {
    pub name: String,
    pub kind: ChannelKind,
    pub min_severity: AlertSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub chat_id: Option<String>,
}

/// Body of `PATCH /api/notification-channels/{id}`: only the fields present
/// change. Its secrets cannot: delete it and add it again.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NotificationChannelUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub min_severity: Option<AlertSeverity>,
}
