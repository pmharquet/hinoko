//! Wire types of the backups of the projects and of the hub.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

/// Where a backup, or a restore, stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupStatus {
    Running,
    Succeeded,
    Failed,
}

/// Who asked for a backup: someone, or the project's schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupTrigger {
    Manual,
    Scheduled,
}

/// Why a backup holds the project folder only, without Docker volumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum FolderOnly {
    /// Docker cannot be reached on the server.
    NoDocker,
    /// hinoko's own project: its volumes hold the hub's database, which a
    /// restore must not replace under the running hub.
    OwnStack,
    /// Docker Compose could not read the folder's configuration (see `detail`).
    ComposeFailed,
}

/// Why a backup or a restore failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupError {
    /// The server went offline meanwhile.
    ServerOffline,
    TimedOut,
    /// The hub restarted meanwhile.
    Interrupted,
    /// The agent could not do it; `detail` says why.
    AgentFailed,
    /// An earlier deployment, version switch or restore still ran on the
    /// server.
    DeployRunning,
    /// A backup, of another project perhaps, still read what the restore would
    /// replace.
    BackupRunning,
}

/// What a running backup or restore is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupStep {
    /// Archiving, or extracting, the project folder.
    Folder,
    /// Archiving, or extracting, the Docker volumes.
    Volumes,
    /// Stopping the project's containers before replacing its files.
    Stopping,
    /// Putting the extracted files in place.
    Replacing,
    /// Starting the stopped containers again.
    Starting,
}

/// The last restore of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RestoreSummary {
    pub status: BackupStatus,
    /// Who started it; none once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub error: Option<BackupError>,
    /// The agent's message when it failed.
    pub detail: Option<String>,
}

/// An archive of a project's folder, and of its Docker volumes when Docker is
/// there, kept on the project's server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupSummary {
    pub id: Uuid,
    pub project_id: Uuid,
    pub status: BackupStatus,
    pub trigger: BackupTrigger,
    /// Who started it; none when scheduled or once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    /// The `.tar.gz` file on the server, once written.
    pub location: Option<String>,
    /// Its size, in bytes.
    #[ts(type = "number | null")]
    pub size: Option<u64>,
    /// The Docker volumes archived with the folder.
    pub volumes: Vec<String>,
    /// Set when the volumes could not be part of it.
    pub folder_only: Option<FolderOnly>,
    pub error: Option<BackupError>,
    /// The agent's message when it failed, or Compose's with `ComposeFailed`.
    pub detail: Option<String>,
    /// The last time it was restored, if ever.
    pub restore: Option<RestoreSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupFrequency {
    Off,
    Daily,
    Weekly,
}

/// When a project is backed up on its own, and how many of those backups are
/// kept. Times are in UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupSchedule {
    pub project_id: Uuid,
    pub frequency: BackupFrequency,
    /// Minutes after midnight, UTC.
    pub minute: u16,
    /// With `Weekly`: the day, 0 for Monday to 6 for Sunday, UTC.
    pub weekday: u8,
    /// Scheduled backups kept, the newest; older ones are deleted. Backups
    /// started by hand stay until deleted.
    pub keep: u32,
    /// The next run, while on. A run missed while the server was offline
    /// happens once, as soon as it is back.
    pub next_run: Option<Timestamp>,
}

/// Body of `PUT /api/projects/{id}/backup-schedule`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupScheduleUpdate {
    pub frequency: BackupFrequency,
    pub minute: u16,
    pub weekday: u8,
    pub keep: u32,
}

/// Body of `POST /api/backups/{id}/restore`: the project's name, typed again.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RestoreBackup {
    pub confirm: String,
}

/// A dump of the hub's database (`pg_dump`, custom format), written by the
/// hub's own agent on the hub's machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct HubBackupSummary {
    pub id: Uuid,
    pub status: BackupStatus,
    pub trigger: BackupTrigger,
    /// Who started it; none when scheduled or once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    /// The server it is kept on, the hub's own; none once removed from hinoko.
    pub server_id: Option<Uuid>,
    /// The `.dump` file on the server, once written.
    pub location: Option<String>,
    /// Its size, in bytes.
    #[ts(type = "number | null")]
    pub size: Option<u64>,
    pub error: Option<BackupError>,
    /// The agent's message when it failed: what `pg_dump` or Docker said.
    pub detail: Option<String>,
}

/// When the hub's database is backed up on its own, and how many of those
/// backups are kept. Times are in UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct HubBackupSchedule {
    pub frequency: BackupFrequency,
    /// Minutes after midnight, UTC.
    pub minute: u16,
    /// With `Weekly`: the day, 0 for Monday to 6 for Sunday, UTC.
    pub weekday: u8,
    /// Scheduled backups kept, the newest. Backups started by hand stay until
    /// deleted.
    pub keep: u32,
    /// The next run, while on. A run missed while the hub's agent was offline
    /// happens once, as soon as it is back.
    pub next_run: Option<Timestamp>,
}

/// Body of `POST /api/backups/{id}/download` and
/// `POST /api/hub-backups/{id}/download`: the account's password, typed again.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupDownload {
    pub password: String,
}

/// Where the browser downloads a backup from: a path of the hub, for the
/// account that asked, valid once and for a minute.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DownloadLink {
    pub url: String,
}
