//! Wire types of the vulnerability watch: what a server's scanner (Trivy, in
//! the optional `hinoko-scanner` container) finds in its system packages, the
//! images its containers use and its projects' lockfiles
//! (`VulnerabilityScan`), and what the web shows once the hub added the
//! exploited vulnerabilities (CISA KEV), the EPSS scores and the end of life
//! of the software found (`VulnerabilityOverview`).

use serde::{Deserialize, Serialize};
use time::Date;
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

/// How severe a vulnerability is, as the scanner rates it; ordered from the
/// least severe.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS,
)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum VulnSeverity {
    #[default]
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl VulnSeverity {
    pub const ALL: [Self; 5] = [
        Self::Unknown,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

/// Where a package is installed on a server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum VulnLocation {
    /// The server's own system packages.
    Host,
    /// An image that running containers use, as they name it.
    Image { image: String },
    /// A project's folder: its dependency lockfiles.
    Project { project_id: Uuid },
}

/// A vulnerable package, as the scanner found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnFinding {
    /// `CVE-2024-3094`, or an advisory's id when there is no CVE (`GHSA-…`).
    pub id: String,
    pub package: String,
    pub installed: String,
    /// The first version without it; none when no fix is out.
    pub fixed: Option<String>,
    pub severity: VulnSeverity,
    pub title: Option<String>,
    /// The lockfile it was found in, relative to the project's folder, or
    /// the file holding a library in an image.
    pub file: Option<String>,
}

/// A runtime, a server or a system whose releases reach an end of life: a
/// product of endoflife.date (`php`, `nodejs`, `debian`…) and its version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InstalledSoftware {
    pub product: String,
    pub version: String,
}

/// What the scan of one location found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedLocation {
    pub location: VulnLocation,
    /// The scan of this location failed: the end of what the scanner said.
    /// The hub then keeps what the last scan found there.
    pub error: Option<String>,
    /// Its system, as the scanner names it (`debian 12.5`).
    pub os: Option<String>,
    /// The scanner says that system gets no security fixes anymore.
    #[serde(default)]
    pub os_end_of_life: bool,
    /// The packages inventoried.
    pub packages: u32,
    /// The lockfiles read, for a project.
    #[serde(default)]
    pub files: Vec<String>,
    /// The running containers that use it, for an image.
    #[serde(default)]
    pub containers: Vec<String>,
    /// The software whose end of life is watched.
    #[serde(default)]
    pub software: Vec<InstalledSoftware>,
    pub findings: Vec<VulnFinding>,
    /// How many more findings the agent left out: a location keeps so many,
    /// and a message holds so much. An older agent does not say.
    #[serde(default)]
    pub left_out: u32,
}

/// What a server's scanner found, sent by its agent once a scan ends
/// (`AgentMessage::Vulnerabilities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityScan {
    /// When the scan started.
    pub scanned_at: Timestamp,
    /// The scanner's version.
    pub scanner_version: Option<String>,
    pub locations: Vec<ScannedLocation>,
    /// The images in use could not be listed: why. The hub keeps the images
    /// of the last scan, as failed, rather than dropping them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images_error: Option<String>,
}

/// Whether a server's scanner runs, and scans now, as its agent tells
/// (`AgentMessage::Scanner`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ScannerStatus {
    /// The scanner's container runs on the server.
    pub available: bool,
    pub scanning: bool,
}

/// A project the scanner reads the lockfiles of: its folder on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProject {
    pub id: Uuid,
    pub path: String,
}

// ---------------------------------------------------------------- the web's view

/// `GET /api/vulnerabilities`: every server's last scan, with what the hub
/// knows of each vulnerability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VulnerabilityOverview {
    pub servers: Vec<ServerVulnerabilities>,
    pub feeds: Vec<VulnFeedStatus>,
}

/// A server's scanner and what its last scan found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerVulnerabilities {
    pub server_id: Uuid,
    /// Its agent can run scans: false for an older agent, or while the
    /// server is offline.
    pub supported: bool,
    /// What its agent says of its scanner; none while it is offline.
    pub scanner: Option<ScannerStatus>,
    /// Its agent can scan in a temporary scanner when none runs
    /// (`ScanRequest::one_off`).
    pub one_off: bool,
    /// The **Scan overdue** alert watches it.
    pub reminder: bool,
    /// When its last scan started; none before the first.
    pub scanned_at: Option<Timestamp>,
    pub scanner_version: Option<String>,
    pub locations: Vec<LocationVulnerabilities>,
}

/// What the last scan found in one location of a server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct LocationVulnerabilities {
    pub location: VulnLocation,
    /// The last scan of this location failed: the end of what the scanner
    /// said. The rest is what the scan before found there, if any.
    pub error: Option<String>,
    pub os: Option<String>,
    pub packages: u32,
    pub files: Vec<String>,
    pub containers: Vec<String>,
    /// The software found there that is past its end of life.
    pub end_of_life: Vec<EndOfLife>,
    /// Exploited ones first, then the most severe, then the likeliest to be
    /// exploited.
    pub vulnerabilities: Vec<Vulnerability>,
    /// How many more the scan found, left out as the least severe; 0 from an
    /// older agent, which does not say.
    pub left_out: u32,
}

/// Software past its end of life: it gets no fixes anymore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct EndOfLife {
    pub product: String,
    pub version: String,
    /// The release cycle it belongs to (`8.1`), when known.
    pub cycle: Option<String>,
    /// When its support ended, when known.
    #[serde(default, with = "crate::iso_date::option")]
    #[ts(as = "Option<String>")]
    pub ended_on: Option<Date>,
}

/// A vulnerable package, with what the hub knows of the vulnerability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Vulnerability {
    pub id: String,
    pub package: String,
    pub installed: String,
    pub fixed: Option<String>,
    pub severity: VulnSeverity,
    pub title: Option<String>,
    pub file: Option<String>,
    /// In CISA's catalog of vulnerabilities exploited in the wild: since when.
    #[serde(default, with = "crate::iso_date::option")]
    #[ts(as = "Option<String>")]
    pub exploited_since: Option<Date>,
    /// EPSS: the probability of an exploitation within 30 days, 0 to 1.
    pub epss: Option<f32>,
    /// An account marked it as needing no action: it opens no alert.
    pub dismissal: Option<VulnDismissal>,
}

/// Why a finding needs no action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DismissalReason {
    /// The scanner is wrong: the package is not vulnerable.
    FalsePositive,
    /// The flaw cannot be reached there: the code is not used, the feature
    /// is off.
    NotAffected,
    /// The risk is known and accepted.
    AcceptedRisk,
}

impl DismissalReason {
    pub const ALL: [Self; 3] = [Self::FalsePositive, Self::NotAffected, Self::AcceptedRisk];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FalsePositive => "false_positive",
            Self::NotAffected => "not_affected",
            Self::AcceptedRisk => "accepted_risk",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == name)
    }
}

/// A mark an account put on a vulnerability of a package: at one location
/// of one server, or everywhere. It outlives the scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VulnDismissal {
    pub id: Uuid,
    pub reason: DismissalReason,
    pub note: Option<String>,
    /// For every location of every server, not only this one.
    pub everywhere: bool,
    /// The account that marked it; none once it is gone.
    pub by: Option<String>,
    pub at: Timestamp,
}

/// A location of a server, which a dismissal is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct FindingPlace {
    pub server_id: Uuid,
    pub location: VulnLocation,
}

/// `POST /api/vulnerabilities/dismissals`: marks a vulnerability of a
/// package as needing no action, replacing the mark already there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DismissalRequest {
    pub vulnerability: String,
    pub package: String,
    /// The location it is for; none for every location of every server.
    pub place: Option<FindingPlace>,
    pub reason: DismissalReason,
    pub note: Option<String>,
}

/// A source the hub downloads every day to rate vulnerabilities and software.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum VulnFeed {
    /// CISA's Known Exploited Vulnerabilities catalog.
    Kev,
    /// FIRST's Exploit Prediction Scoring System.
    Epss,
    /// endoflife.date's release cycles.
    EndOfLife,
}

impl VulnFeed {
    pub const ALL: [Self; 3] = [Self::Kev, Self::Epss, Self::EndOfLife];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kev => "kev",
            Self::Epss => "epss",
            Self::EndOfLife => "end_of_life",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == name)
    }
}

/// When a feed was last downloaded, and why the last try failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VulnFeedStatus {
    pub feed: VulnFeed,
    pub refreshed_at: Option<Timestamp>,
    pub error: Option<String>,
}

/// `POST /api/vulnerabilities/scan`: the server to scan now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ScanRequest {
    pub server_id: Uuid,
    /// When no scanner runs, scan in a temporary one, removed afterwards.
    #[serde(default)]
    #[ts(optional)]
    pub one_off: Option<bool>,
}

/// `PUT /api/vulnerabilities/reminder`: whether the **Scan overdue** alert
/// watches a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ScanReminderUpdate {
    pub server_id: Uuid,
    pub enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_order_from_the_least_severe() {
        assert!(VulnSeverity::Critical > VulnSeverity::High);
        assert!(VulnSeverity::Low > VulnSeverity::Unknown);
        for severity in VulnSeverity::ALL {
            assert_eq!(VulnSeverity::parse(severity.as_str()), Some(severity));
        }
        for feed in VulnFeed::ALL {
            assert_eq!(VulnFeed::parse(feed.as_str()), Some(feed));
        }
        for reason in DismissalReason::ALL {
            assert_eq!(DismissalReason::parse(reason.as_str()), Some(reason));
            assert_eq!(
                serde_json::to_value(reason).unwrap(),
                serde_json::json!(reason.as_str())
            );
        }
    }

    #[test]
    fn locations_say_their_kind() {
        let image = VulnLocation::Image {
            image: "nginx:1.25".into(),
        };
        assert_eq!(
            serde_json::to_value(&image).unwrap(),
            serde_json::json!({"kind": "image", "image": "nginx:1.25"})
        );
        assert_eq!(
            serde_json::to_value(VulnLocation::Host).unwrap(),
            serde_json::json!({"kind": "host"})
        );
    }
}
