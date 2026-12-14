//! Wire types of what a server's charts don't show: its inodes and Docker's
//! disk use (`DiskReport`, sent by its agent every hour), the processes the
//! kernel killed for lack of memory (`OomKill`), and when its disk is full at
//! the trend of the last days (`DiskForecast`), gathered for the web in
//! `ServerResources`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

/// A server's inodes and Docker's disk use, as its agent last found them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DiskReport {
    pub checked_at: DateTime<Utc>,
    /// Inodes of the server's root file system; none where it has no fixed
    /// number of them (btrfs) or the agent cannot tell.
    #[ts(type = "number | null")]
    pub inodes_used: Option<u64>,
    #[ts(type = "number | null")]
    pub inodes_total: Option<u64>,
    /// What Docker takes (`docker system df`); none when Docker cannot be reached.
    pub docker: Option<DockerDiskUsage>,
}

/// Docker's disk use, by kind of object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DockerDiskUsage {
    pub images: DockerDiskShare,
    /// The containers' writable layers.
    pub containers: DockerDiskShare,
    pub volumes: DockerDiskShare,
    pub build_cache: DockerDiskShare,
}

/// One kind of Docker's objects: how many, their size and what removing the
/// unused ones would free, as `docker system df` counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DockerDiskShare {
    pub count: u32,
    #[ts(type = "number")]
    pub size: u64,
    #[ts(type = "number")]
    pub reclaimable: u64,
}

/// A process the kernel killed for lack of memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OomKill {
    /// When the kernel logged it, or when the agent noticed it when the
    /// kernel's log cannot be read.
    pub at: DateTime<Utc>,
    /// The process, as the kernel names it; none when its log cannot be read.
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// The container it ran in, by name; none outside of a container, or
    /// when the agent cannot tell.
    pub container: Option<String>,
}

/// When a server's disk is full, at the trend of the last 7 days.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DiskForecast {
    /// Less than a day of samples: too early for a trend.
    TooEarly,
    /// The disk is not filling up.
    Steady,
    /// It fills up by `per_day` bytes a day, and is full at `full_at`.
    Filling {
        full_at: DateTime<Utc>,
        #[ts(type = "number")]
        per_day: u64,
    },
}

/// Answer of `GET /api/servers/{id}/resources`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerResources {
    pub server_id: Uuid,
    /// The last report of its agent; none before the first.
    pub disk: Option<DiskReport>,
    pub forecast: DiskForecast,
    /// The out-of-memory kills of the last 7 days, the newest first.
    pub oom_kills: Vec<OomKill>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentMessage;

    #[test]
    fn reports_travel_tagged() {
        let at = DateTime::from_timestamp(1_765_530_000, 0).unwrap();
        let report = AgentMessage::Disk(DiskReport {
            checked_at: at,
            inodes_used: Some(10),
            inodes_total: Some(100),
            docker: Some(DockerDiskUsage::default()),
        });
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.starts_with(r#"{"type":"disk","#), "{json}");
        assert!(matches!(
            serde_json::from_str(&json).unwrap(),
            AgentMessage::Disk(DiskReport {
                inodes_used: Some(10),
                ..
            })
        ));

        let kills = AgentMessage::OomKills {
            kills: vec![OomKill {
                at,
                process: Some("python3".into()),
                pid: Some(4242),
                container: Some("shop-web-1".into()),
            }],
        };
        let json = serde_json::to_string(&kills).unwrap();
        assert!(
            json.starts_with(r#"{"type":"oom_kills","kills":[{"#),
            "{json}"
        );
    }

    #[test]
    fn a_forecast_says_its_kind() {
        let filling = DiskForecast::Filling {
            full_at: DateTime::from_timestamp(0, 0).unwrap(),
            per_day: 1_000,
        };
        assert_eq!(
            serde_json::to_string(&filling).unwrap(),
            r#"{"kind":"filling","full_at":"1970-01-01T00:00:00Z","per_day":1000}"#
        );
        assert_eq!(
            serde_json::to_string(&DiskForecast::TooEarly).unwrap(),
            r#"{"kind":"too_early"}"#
        );
    }
}
