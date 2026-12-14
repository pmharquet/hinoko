//! What the running containers use, measured every `USAGE_INTERVAL_SECS`
//! for the hub's charts by project (`UsageReport`).
//!
//! Docker gives counters (CPU time, bytes received, read…), not rates: the
//! meter keeps each container's last measure and compares the next with it.
//! A container's first measure asks Docker for two measures a second apart,
//! for its CPU; its traffic and disk I/O count from its second. The agent's
//! first pass only takes note of the containers, so its first report comes a
//! minute after it starts.
//!
//! A report costs one list of the running containers and one quick
//! (`one-shot`) stats call per running container.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream};
use hinoko_protocol::{
    AgentError, ContainerUsage, Timestamp, Traffic, USAGE_INTERVAL_SECS, UsageReport,
};

use crate::{
    docker::{CpuStats, Docker, Running, Stats},
    files::Failure,
};

/// Containers measured at once.
const MEASURE_AT_ONCE: usize = 16;
/// A last measure older than this is not compared with: the agent was cut off
/// from Docker or the hub for a while.
const STALE: Duration = Duration::from_secs(3 * USAGE_INTERVAL_SECS);

/// The last measure of each running container, kept across connections.
#[derive(Default)]
pub struct Meter {
    last: HashMap<String, Last>,
    /// The containers were measured once already.
    primed: bool,
}

/// What a container's counters were at its last measure.
struct Last {
    at: Instant,
    cpu: CpuStats,
    net: Option<(u64, u64)>,
    block: (u64, u64),
}

impl Meter {
    /// What the running containers used since the last pass; none on the
    /// agent's first pass, which only takes note of them.
    pub async fn measure(&mut self, docker: &Docker) -> Result<Option<UsageReport>, Failure> {
        let running = docker.running_compose().await?;
        let now = Instant::now();
        let at = Timestamp::now();
        let last = &self.last;
        let measured: Vec<_> = stream::iter(running)
            .map(|container| async move {
                let previous = last
                    .get(&container.id)
                    .filter(|l| now.saturating_duration_since(l.at) < STALE);
                let stats = docker.stats(&container.id, previous.is_some()).await;
                (container, stats)
            })
            .buffer_unordered(MEASURE_AT_ONCE)
            .collect()
            .await;
        let mut kept = HashMap::with_capacity(measured.len());
        let mut containers = Vec::with_capacity(measured.len());
        for (container, stats) in measured {
            match stats {
                Ok(stats) => {
                    let previous = self
                        .last
                        .get(&container.id)
                        .filter(|l| now.saturating_duration_since(l.at) < STALE);
                    let (usage, last) = usage_of(&container, &stats, previous, now);
                    kept.insert(container.id, last);
                    containers.push(usage);
                }
                Err(Failure {
                    code: AgentError::NoDocker,
                    message,
                }) => return Err(Failure::new(AgentError::NoDocker, message)),
                // Stopped or removed since it was listed.
                Err(failure) => {
                    tracing::debug!(id = %container.id, message = %failure.message, "cannot measure a container");
                }
            }
        }
        // Forgets the containers that no longer run.
        self.last = kept;
        let first = !std::mem::replace(&mut self.primed, true);
        containers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok((!first).then_some(UsageReport { at, containers }))
    }
}

/// What a container used since its `previous` measure (none: its first), and
/// what to keep for the next.
fn usage_of(
    container: &Running,
    stats: &Stats,
    previous: Option<&Last>,
    now: Instant,
) -> (ContainerUsage, Last) {
    let cpu = stats
        .cpu_since(&stats.precpu_stats)
        .or_else(|| previous.and_then(|p| stats.cpu_since(&p.cpu)))
        .unwrap_or(0.0);
    // On another container's network, Docker gives that container's
    // counters: they count for it only.
    let net = stats.network_total().filter(|_| container.own_network);
    let block = stats.block_total();
    let secs = previous.map_or(0.0, |p| now.saturating_duration_since(p.at).as_secs_f64());
    let rate = |now: u64, before: Option<u64>| match before {
        Some(before) if secs > 0.0 => per_second(now.saturating_sub(before), secs),
        _ => 0,
    };
    let usage = ContainerUsage {
        name: container.name.clone(),
        compose_project: container.compose_project.clone(),
        working_dir: container.working_dir.clone(),
        cpu,
        memory: stats.memory_used(),
        net: net.map(|(rx, tx)| {
            let before = previous.and_then(|p| p.net);
            Traffic {
                rx: rate(rx, before.map(|b| b.0)),
                tx: rate(tx, before.map(|b| b.1)),
            }
        }),
        block_read: rate(block.0, previous.map(|p| p.block.0)),
        block_write: rate(block.1, previous.map(|p| p.block.1)),
    };
    let last = Last {
        at: now,
        cpu: stats.cpu_stats.clone(),
        net,
        block,
    };
    (usage, last)
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn per_second(bytes: u64, secs: f64) -> u64 {
    (bytes as f64 / secs).round() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker::{BlkioEntry, CpuUsage};

    fn container() -> Running {
        Running {
            id: "abc".into(),
            name: "shop-web-1".into(),
            compose_project: Some("shop".into()),
            working_dir: Some("/srv/shop".into()),
            own_network: true,
        }
    }

    /// Stats as Docker sends them for a container with a network of its own
    /// (`networks`) or not, on 2 CPUs.
    fn stats(cpu: (u64, u64), before: Option<(u64, u64)>, net: Option<(u64, u64)>) -> Stats {
        let json = serde_json::json!({
            "cpu_stats": {"cpu_usage": {"total_usage": cpu.0}, "system_cpu_usage": cpu.1, "online_cpus": 2},
            "precpu_stats": before.map_or_else(
                || serde_json::json!({"cpu_usage": {"total_usage": 0}}),
                |(t, s)| serde_json::json!({"cpu_usage": {"total_usage": t}, "system_cpu_usage": s, "online_cpus": 2}),
            ),
            "memory_stats": {"usage": 3_000, "stats": {"inactive_file": 1_000}},
            "networks": net.map(|(rx, tx)| serde_json::json!({
                "eth0": {"rx_bytes": rx, "tx_bytes": tx},
                "eth1": {"rx_bytes": 1, "tx_bytes": 1},
            })),
            "blkio_stats": {"io_service_bytes_recursive": [
                {"major": 8, "minor": 0, "op": "read", "value": 6_000},
                {"major": 8, "minor": 0, "op": "write", "value": 12_000},
                {"major": 8, "minor": 16, "op": "Read", "value": 6_000},
                {"major": 8, "minor": 16, "op": "Total", "value": 99_999},
            ]},
        });
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn a_first_measure_tells_the_cpu_only() {
        // Docker measured twice: a core out of two.
        let first = stats((2_000, 10_000), Some((1_000, 8_000)), Some((500, 300)));
        let (usage, last) = usage_of(&container(), &first, None, Instant::now());
        assert_eq!(usage.cpu, 100.0);
        assert_eq!(usage.memory, 2_000);
        assert_eq!(usage.net, Some(Traffic { rx: 0, tx: 0 }));
        assert_eq!((usage.block_read, usage.block_write), (0, 0));
        assert_eq!(usage.compose_project.as_deref(), Some("shop"));
        assert_eq!(last.net, Some((501, 301)));
        assert_eq!(last.block, (12_000, 12_000));
    }

    #[test]
    fn the_next_measures_compare_with_the_last() {
        let start = Instant::now();
        let first = stats((2_000, 10_000), Some((1_000, 8_000)), Some((500, 300)));
        let (_, last) = usage_of(&container(), &first, None, start);
        // A minute later, one shot: Docker gives no previous measure.
        let mut next = stats((2_500, 20_000), None, Some((60_500, 6_300)));
        next.blkio_stats.io_service_bytes_recursive = None;
        let (usage, _) = usage_of(
            &container(),
            &next,
            Some(&last),
            start + Duration::from_secs(60),
        );
        // 500 of 10 000 on 2 CPUs.
        assert_eq!(usage.cpu, 10.0);
        assert_eq!(usage.net, Some(Traffic { rx: 1_000, tx: 100 }));
        // Counters gone (or reset by a restart): nothing read.
        assert_eq!((usage.block_read, usage.block_write), (0, 0));
    }

    #[test]
    fn a_container_on_the_hosts_network_has_no_traffic_of_its_own() {
        let start = Instant::now();
        let first = stats((2_000, 10_000), Some((1_000, 8_000)), None);
        let (usage, last) = usage_of(&container(), &first, None, start);
        assert_eq!(usage.net, None);
        let mut next = stats((2_500, 20_000), None, None);
        next.blkio_stats.io_service_bytes_recursive = Some(vec![BlkioEntry {
            op: "read".into(),
            value: 18_000,
        }]);
        let (usage, _) = usage_of(
            &container(),
            &next,
            Some(&last),
            start + Duration::from_secs(60),
        );
        assert_eq!(usage.net, None);
        // 6 000 more bytes read in a minute; the write counter went down.
        assert_eq!((usage.block_read, usage.block_write), (100, 0));
    }

    #[test]
    fn a_container_on_another_containers_network_has_no_traffic_of_its_own() {
        let start = Instant::now();
        let sidecar = Running {
            own_network: false,
            ..container()
        };
        // Docker gives it the counters of the container whose network it uses.
        let first = stats((2_000, 10_000), Some((1_000, 8_000)), Some((500, 300)));
        let (usage, last) = usage_of(&sidecar, &first, None, start);
        assert_eq!(usage.net, None);
        assert_eq!(last.net, None);
        let next = stats((2_500, 20_000), None, Some((60_500, 6_300)));
        let (usage, _) = usage_of(
            &sidecar,
            &next,
            Some(&last),
            start + Duration::from_secs(60),
        );
        assert_eq!(usage.net, None);
        assert_eq!(usage.cpu, 10.0);
    }

    #[test]
    fn without_any_measure_to_compare_the_cpu_is_zero() {
        let one_shot = Stats {
            cpu_stats: CpuStats {
                cpu_usage: CpuUsage {
                    total_usage: 7,
                    percpu_usage: None,
                },
                system_cpu_usage: 9,
                online_cpus: 2,
            },
            ..Stats::default()
        };
        let (usage, _) = usage_of(&container(), &one_shot, None, Instant::now());
        assert_eq!(usage.cpu, 0.0);
        assert_eq!(usage.net, None);
    }
}
