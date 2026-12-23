//! Wire types of a server's Docker containers and their logs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Timestamp;

/// Most container logs followed at once on one server.
pub const MAX_LOG_STREAMS: usize = 16;

/// Most lines of a container's log read back before following it.
pub const MAX_LOG_TAIL: u32 = 5_000;

/// A Docker container of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerInfo {
    pub id: String,
    /// Without Docker's leading slash.
    pub name: String,
    pub image: String,
    pub state: ContainerState,
    /// Its health check's verdict, when it has one.
    pub health: Option<ContainerHealth>,
    /// How its last run ended, once stopped.
    pub exit_code: Option<i32>,
    /// Published and exposed ports, by container port.
    pub ports: Vec<ContainerPort>,
    /// The Compose project and service it belongs to.
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    /// The folder Compose ran from (`com.docker.compose.project.working_dir`),
    /// a path on the server.
    pub working_dir: Option<String>,
    /// Restarts done by its restart policy.
    pub restart_count: u32,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
}

/// A container restarted by its restart policy (Docker's restart count grew).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRestart {
    /// Its name.
    pub container: String,
    pub working_dir: Option<String>,
    #[serde(default)]
    pub compose_project: Option<String>,
    /// Restarts since the previous check.
    pub count: u32,
}

/// Docker's state of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerHealth {
    Starting,
    Healthy,
    Unhealthy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerPort {
    /// The port inside the container.
    pub private: u16,
    /// The server's port it is published on, if any.
    pub public: Option<u16>,
    /// The server address it is published on, e.g. "0.0.0.0".
    pub ip: Option<String>,
    /// "tcp", "udp" or "sctp".
    pub protocol: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
}

/// Whether `name` can designate a container: a Docker name or id, nothing
/// that could be read as another path of Docker's API.
pub fn is_container_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 128
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Answer of `GET /api/servers/{id}/containers` and
/// `GET /api/projects/{id}/containers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerList {
    /// The agent reaches Docker on the server; without it, no containers.
    pub docker: bool,
    /// By name.
    pub containers: Vec<ContainerInfo>,
    /// Every change comes as `LiveEvent::ContainersChanged`: no need to ask
    /// again until then (see `AgentReply::Containers`).
    pub live: bool,
    /// The Compose project of hinoko's own containers on the server, which
    /// hinoko does not delete.
    pub own_compose: Option<String>,
}

/// What a running container uses, as Docker measures it; an item of
/// `GET /api/servers/{id}/container-stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerStats {
    pub id: String,
    pub name: String,
    /// CPU used since the previous measure, in percent of one core (200 is two
    /// cores busy), as `docker stats` counts it; none when Docker gave no
    /// time to compare with.
    pub cpu: Option<f32>,
    /// Memory used, in bytes, without the page cache it could give back (as
    /// `docker stats` counts it).
    #[ts(type = "number")]
    pub memory: u64,
    /// The most memory it may use, in bytes: its limit, else the server's memory.
    #[ts(type = "number")]
    pub memory_limit: u64,
}

/// What pruning a server's unused images freed; the answer of
/// `POST /api/servers/{id}/images/prune`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PrunedImages {
    /// Disk space given back, in bytes. (Docker's list of what it deleted
    /// mixes tags, images and layers: it gives no count of images.)
    #[ts(type = "number")]
    pub space: u64,
}

/// One line of a container's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct LogLine {
    /// When Docker received it.
    pub ts: Option<Timestamp>,
    pub source: LogSource,
    pub text: String,
}

/// The output a log line comes from; containers with a terminal (TTY) only
/// have `stdout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LogSource {
    Stdout,
    Stderr,
}

/// Why a followed container log ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LogsEnd {
    /// The container stopped or was removed: Docker closed its log.
    Stopped,
    /// The server went offline.
    ServerOffline,
    /// No such container.
    NotFound,
    /// The server has no Docker the agent can reach.
    NoDocker,
    /// Too many logs are followed at once on the server.
    Busy,
    /// Reading the log failed.
    Failed,
    /// The follower's session ended (signed out, revoked or expired).
    SignedOut,
}

/// Messages of `GET /api/servers/{id}/containers/{container}/logs`, a
/// WebSocket following a container's log.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerLogEvent {
    /// Docker sends the log: its last lines, then the new ones.
    Started,
    Lines {
        lines: Vec<LogLine>,
        /// Lines left out before these, because the browser fell behind.
        dropped: u32,
    },
    /// No more lines; the socket closes.
    Ended { reason: LogsEnd },
}
