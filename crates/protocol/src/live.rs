//! Wire types of `/api/live`, the WebSocket of the web client.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{
    ActivityEntry, Alert, BackupSchedule, BackupStep, BackupSummary, DeploymentSummary,
    DomainSummary, HubBackupSchedule, HubBackupSummary, MetricSample, ProjectSummary,
    ProxyOverview, ServerSecurity, ServerSummary,
};

/// Events the hub pushes to web clients over `/api/live`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
// Events are built, serialized and dropped: their size does not matter.
#[allow(clippy::large_enum_variant)]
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
    ServerRemoved {
        server_id: Uuid,
    },
    /// The server list changed in a way no other event tells: a server
    /// renamed, a pending one added or cancelled, a tunnel up or down. The
    /// list is to be asked again.
    ServersChanged,
    ProjectUpdated {
        project: ProjectSummary,
    },
    ProjectRemoved {
        project_id: Uuid,
    },
    DeploymentUpdated {
        deployment: DeploymentSummary,
    },
    /// More output of a running deployment; `truncated` once it went past
    /// `MAX_DEPLOYMENT_LOG`, after which none comes.
    DeploymentLog {
        deployment_id: Uuid,
        project_id: Uuid,
        text: String,
        truncated: bool,
    },
    /// A project's domain was added, changed or checked.
    DomainUpdated {
        domain: DomainSummary,
    },
    DomainRemoved {
        domain_id: Uuid,
        project_id: Uuid,
    },
    /// A new entry of the activity journal.
    Activity {
        entry: ActivityEntry,
    },
    /// A backup started, ended, or was restored.
    BackupUpdated {
        backup: BackupSummary,
    },
    BackupRemoved {
        backup_id: Uuid,
        project_id: Uuid,
    },
    /// Where a running backup or restore stands: `done` of `total` bytes.
    BackupProgress {
        backup_id: Uuid,
        project_id: Uuid,
        step: BackupStep,
        #[ts(type = "number")]
        done: u64,
        #[ts(type = "number")]
        total: u64,
    },
    BackupScheduleUpdated {
        schedule: BackupSchedule,
    },
    /// A backup of the hub's database started or ended.
    HubBackupUpdated {
        backup: HubBackupSummary,
    },
    HubBackupRemoved {
        backup_id: Uuid,
    },
    HubBackupScheduleUpdated {
        schedule: HubBackupSchedule,
    },
    /// A server's reverse proxy was enabled or disabled, its agent said how it
    /// is, or its routes changed.
    ProxyUpdated {
        proxy: ProxyOverview,
    },
    /// A server's containers changed: its lists, and its projects', are
    /// out of date.
    ContainersChanged {
        server_id: Uuid,
    },
    /// An alert opened, changed or resolved (`resolved_at` set).
    AlertUpdated {
        alert: Alert,
    },
    /// A server's agent reported its security checklist.
    SecurityUpdated {
        security: ServerSecurity,
    },
    /// A server's scanner started, stopped or ended a scan, or the hub
    /// downloaded its feeds again: `GET /api/vulnerabilities` is to be asked
    /// again.
    VulnerabilitiesChanged,
}

/// What a web client asks over `/api/live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LiveCommand {
    /// The servers whose metrics the client shows, replacing the previous
    /// list: `LiveEvent::Metrics` comes only for them. A new connection
    /// watches none. Every other event comes for every server.
    WatchMetrics { server_ids: Vec<Uuid> },
}
