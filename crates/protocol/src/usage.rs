//! Wire types of what each project uses on a server: what its containers
//! used minute by minute (`UsageReport`) and the disk it takes
//! (`ProjectDiskReport`, every hour), both sent by the server's agent, and
//! the hub's answers to the web, `ServerUsage` and `ProjectUsage`.
//!
//! A container belongs to the project whose folder Compose started it from
//! (`com.docker.compose.project.working_dir`); the built-in hinoko project
//! also owns hinoko's own Compose project. The other containers make one
//! group, and the system another: the server's total minus every container.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

/// Interval between two `UsageReport`s of an agent, in seconds.
pub const USAGE_INTERVAL_SECS: u64 = 60;

/// What the running containers of a server used since the previous report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageReport {
    /// When the containers were measured.
    pub at: Timestamp,
    pub containers: Vec<ContainerUsage>,
}

/// What a running container used since its previous measure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerUsage {
    /// Its name, without Docker's leading slash.
    pub name: String,
    /// The Compose project it belongs to, and the folder Compose ran from.
    pub compose_project: Option<String>,
    pub working_dir: Option<String>,
    /// CPU used, in percent of one core, as `docker stats` counts it.
    pub cpu: f32,
    /// Memory used, in bytes, without the page cache it could give back.
    pub memory: u64,
    /// What it received and sent; none when it has no network of its own.
    /// On the host's network, its traffic counts in the system's. On another
    /// container's, it counts in that container's.
    pub net: Option<Traffic>,
    /// Bytes per second read from and written to block devices.
    pub block_read: u64,
    pub block_write: u64,
}

/// Network traffic, in bytes per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    pub rx: u64,
    pub tx: u64,
}

/// The disk the projects of a server take, as its agent measured it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectDiskReport {
    pub checked_at: Timestamp,
    /// The size of each watched project's folder.
    pub folders: Vec<FolderSize>,
    /// Docker's images and volumes, by the Compose project of the containers
    /// using them; none when Docker could not be reached.
    pub docker: Option<Vec<ComposeDisk>>,
}

/// What a project's folder takes on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSize {
    pub project: Uuid,
    /// None when it could not be read, or took too long to measure.
    pub size: Option<u64>,
}

/// The images and volumes the containers of a Compose project use, stopped
/// ones included; both none for the containers Compose did not start. An
/// image or a volume several of them use is split evenly between them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeDisk {
    pub compose_project: Option<String>,
    pub working_dir: Option<String>,
    pub images: u64,
    pub volumes: u64,
}

/// Answer of `GET /api/servers/{id}/usage`: what each project of the server
/// uses, over the period asked and now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerUsage {
    pub server_id: Uuid,
    /// The server's projects by name, then the other containers, then the system.
    pub groups: Vec<UsageGroup>,
    /// End of the period, on the clock that dates the points: the server's.
    pub until: Timestamp,
    /// The period's averages, oldest first: only the slots with a report.
    pub points: Vec<UsagePoint>,
    /// When the containers were last measured; none when not within the
    /// last few minutes, and then no group has a `current` use.
    pub current_at: Option<Timestamp>,
    /// When the disk use by project was last measured.
    pub disk_checked_at: Option<Timestamp>,
}

/// A group of a server's usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum UsageGroupKind {
    Project {
        id: Uuid,
        name: String,
    },
    /// The containers of no project.
    Other,
    /// The server's total minus every container.
    System,
}

/// What a group uses now, and the disk it takes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct UsageGroup {
    pub group: UsageGroupKind,
    /// Its use at the last report; none without a recent one.
    pub current: Option<GroupUse>,
    /// None before the first disk report.
    pub disk: Option<GroupDisk>,
}

/// What a group used over the last report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct GroupUse {
    /// Share of the server's CPU, in percent.
    pub cpu: f64,
    /// Bytes.
    #[ts(type = "number")]
    pub memory: u64,
    /// Bytes per second received and sent, without its containers that have
    /// no network of their own (`shared_network`).
    #[ts(type = "number")]
    pub net_rx: u64,
    #[ts(type = "number")]
    pub net_tx: u64,
    /// Bytes per second read from and written to disk; none for the system,
    /// which the server's figures leave out.
    #[ts(type = "number | null")]
    pub block_read: Option<u64>,
    #[ts(type = "number | null")]
    pub block_write: Option<u64>,
    /// Its containers without a network of their own, by name: on the
    /// host's network, another container's, or none.
    pub shared_network: Vec<String>,
}

/// The disk a group takes, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct GroupDisk {
    #[ts(type = "number")]
    pub total: u64,
    /// The project's folder; none for the other groups, or when it could not
    /// be measured.
    #[ts(type = "number | null")]
    pub folder: Option<u64>,
    /// Its images and volumes; none for the system.
    #[ts(type = "number | null")]
    pub images: Option<u64>,
    #[ts(type = "number | null")]
    pub volumes: Option<u64>,
}

/// A slot of the period: what each group used on average, in the order of
/// `ServerUsage::groups`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct UsagePoint {
    /// Start of the slot.
    pub ts: Timestamp,
    /// Shares of the server's CPU, in percent.
    pub cpu: Vec<f64>,
    /// Bytes.
    pub memory: Vec<f64>,
}

/// Answer of `GET /api/projects/{id}/usage`: what each container of the
/// project used over the period asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProjectUsage {
    pub project_id: Uuid,
    /// Its containers measured in the period, by name.
    pub containers: Vec<String>,
    /// Those without a network of their own, whose traffic is not counted.
    pub shared_network: Vec<String>,
    /// End of the period, on the clock that dates the points: the server's.
    pub until: Timestamp,
    /// The period's averages, oldest first: only the slots with a report.
    pub points: Vec<ContainerPoint>,
}

/// A slot of the period: what each container used on average, in the order
/// of `ProjectUsage::containers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerPoint {
    /// Start of the slot.
    pub ts: Timestamp,
    /// Shares of the server's CPU, in percent.
    pub cpu: Vec<f64>,
    /// Bytes.
    pub memory: Vec<f64>,
    /// Bytes per second received and sent together.
    pub net: Vec<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentMessage;

    #[test]
    fn reports_travel_tagged() {
        let at = Timestamp::from_unix_seconds(1_765_530_000).unwrap();
        let usage = AgentMessage::Usage(UsageReport {
            at,
            containers: vec![ContainerUsage {
                name: "shop-web-1".into(),
                compose_project: Some("shop".into()),
                working_dir: Some("/srv/shop".into()),
                cpu: 12.5,
                memory: 1_000,
                net: None,
                block_read: 1,
                block_write: 2,
            }],
        });
        let json = serde_json::to_string(&usage).unwrap();
        assert!(json.starts_with(r#"{"type":"usage","at":"#), "{json}");
        assert!(matches!(
            serde_json::from_str(&json).unwrap(),
            AgentMessage::Usage(UsageReport { containers, .. }) if containers[0].net.is_none()
        ));

        let disk = AgentMessage::ProjectDisk(ProjectDiskReport {
            checked_at: at,
            folders: vec![FolderSize {
                project: Uuid::nil(),
                size: None,
            }],
            docker: None,
        });
        let json = serde_json::to_string(&disk).unwrap();
        assert!(json.starts_with(r#"{"type":"project_disk","#), "{json}");
        assert!(matches!(
            serde_json::from_str(&json).unwrap(),
            AgentMessage::ProjectDisk(ProjectDiskReport { docker: None, folders, .. }) if folders.len() == 1
        ));
    }

    #[test]
    fn groups_say_their_kind() {
        let project = UsageGroupKind::Project {
            id: Uuid::nil(),
            name: "shop".into(),
        };
        assert_eq!(
            serde_json::to_string(&project).unwrap(),
            r#"{"kind":"project","id":"00000000-0000-0000-0000-000000000000","name":"shop"}"#
        );
        assert_eq!(
            serde_json::to_string(&UsageGroupKind::System).unwrap(),
            r#"{"kind":"system"}"#
        );
    }
}
