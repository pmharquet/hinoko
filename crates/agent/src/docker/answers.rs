//! The daemon's answers hinoko reads: containers, their stats and settings.

use std::collections::{BTreeSet, HashMap};

use hinoko_protocol::{ContainerHealth, ContainerInfo, ContainerPort, ContainerState, Timestamp};
use serde::Deserialize;

use super::{PROJECT_LABEL, SERVICE_LABEL, WORKING_DIR_LABEL};

/// An item of `GET /containers/json`.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Summary {
    pub(super) id: String,
    /// With Docker's leading slash.
    #[serde(default)]
    names: Vec<String>,
    /// The image, as the container was created with it.
    #[serde(default)]
    pub(super) image: String,
    #[serde(default, rename = "ImageID")]
    pub(super) image_id: String,
    #[serde(default)]
    pub(super) labels: Option<HashMap<String, String>>,
    #[serde(default)]
    host_config: Option<SummaryHostConfig>,
    /// `running`, `exited`…
    #[serde(default)]
    pub(super) state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SummaryHostConfig {
    /// `bridge`, a network's name, `host`, `none` or `container:<id>`, which
    /// Compose's `network_mode: service:<name>` becomes.
    #[serde(default)]
    network_mode: String,
}

impl Summary {
    pub(super) fn name(&self) -> String {
        self.names
            .first()
            .map_or("", |n| n.trim_start_matches('/'))
            .to_owned()
    }

    /// It has a network of its own: not the host's, another container's or
    /// none.
    fn own_network(&self) -> bool {
        let mode = self
            .host_config
            .as_ref()
            .map_or("", |h| h.network_mode.as_str());
        !(mode == "host" || mode == "none" || mode.starts_with("container:"))
    }
}

/// A running container, as `GET /containers/json` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    pub id: String,
    pub name: String,
    pub compose_project: Option<String>,
    pub working_dir: Option<String>,
    /// It has a network of its own. Docker gives a container on another
    /// container's network that container's counters, so they are not its.
    pub own_network: bool,
}

impl From<Summary> for Running {
    fn from(s: Summary) -> Self {
        let label = |key: &str| s.labels.as_ref().and_then(|l| l.get(key)).cloned();
        Running {
            name: s.name(),
            compose_project: label(PROJECT_LABEL),
            working_dir: label(WORKING_DIR_LABEL),
            own_network: s.own_network(),
            id: s.id,
        }
    }
}

/// `GET /containers/{id}/stats` of a Linux container, as far as hinoko reads it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Stats {
    pub cpu_stats: CpuStats,
    /// Docker's measure a second before `cpu_stats`; zero with `one-shot`.
    pub precpu_stats: CpuStats,
    pub memory_stats: MemoryStats,
    /// Its network interfaces' counters, by name; none on the host's network
    /// or none. On another container's network, that container's counters.
    pub networks: Option<HashMap<String, NetworkStats>>,
    pub blkio_stats: BlkioStats,
}

/// The counters of a network interface since the container started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct NetworkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// The bytes read from and written to block devices since the container started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct BlkioStats {
    /// Null on some systems (Docker Desktop, cgroup v2 without io accounting).
    pub io_service_bytes_recursive: Option<Vec<BlkioEntry>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct BlkioEntry {
    /// `read`, `write` (cgroup v2), `Read`, `Write`, `Sync`, `Total`… (v1).
    pub op: String,
    pub value: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CpuStats {
    pub cpu_usage: CpuUsage,
    /// Time every CPU of the server spent, in nanoseconds, since it booted.
    pub system_cpu_usage: u64,
    /// CPUs the container may use; zero from older Docker versions.
    pub online_cpus: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CpuUsage {
    /// CPU time the container used, in nanoseconds.
    pub total_usage: u64,
    /// The same per CPU (cgroup v1 only).
    pub percpu_usage: Option<Vec<u64>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MemoryStats {
    /// Bytes, page cache included.
    pub usage: u64,
    pub limit: u64,
    /// The cgroup's counters (`inactive_file`, `total_inactive_file`…).
    pub stats: HashMap<String, serde_json::Value>,
}

impl Stats {
    /// CPU used between `before` and this measure, in percent of one core,
    /// as `docker stats` counts it; none when they cannot be compared.
    pub fn cpu_since(&self, before: &CpuStats) -> Option<f32> {
        let now = &self.cpu_stats;
        if before.system_cpu_usage == 0 || now.system_cpu_usage <= before.system_cpu_usage {
            return None;
        }
        let cpus = match now.online_cpus {
            0 => now
                .cpu_usage
                .percpu_usage
                .as_ref()
                .map_or(1, Vec::len)
                .max(1),
            n => n as usize,
        };
        let used = now
            .cpu_usage
            .total_usage
            .saturating_sub(before.cpu_usage.total_usage);
        let elapsed = now.system_cpu_usage - before.system_cpu_usage;
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        Some((used as f64 / elapsed as f64 * cpus as f64 * 100.0) as f32)
    }

    /// The bytes received and sent on every interface since the container
    /// started; none on the host's network or none.
    pub fn network_total(&self) -> Option<(u64, u64)> {
        let networks = self.networks.as_ref().filter(|n| !n.is_empty())?;
        Some(networks.values().fold((0, 0), |(rx, tx), n| {
            (rx.saturating_add(n.rx_bytes), tx.saturating_add(n.tx_bytes))
        }))
    }

    /// The bytes read and written on block devices since the container started.
    pub fn block_total(&self) -> (u64, u64) {
        let entries = self.blkio_stats.io_service_bytes_recursive.iter().flatten();
        entries.fold((0, 0), |(read, write), entry| {
            if entry.op.eq_ignore_ascii_case("read") {
                (read.saturating_add(entry.value), write)
            } else if entry.op.eq_ignore_ascii_case("write") {
                (read, write.saturating_add(entry.value))
            } else {
                (read, write)
            }
        })
    }

    /// Memory used, in bytes, without the page cache the container could
    /// give back: what `docker stats` shows.
    pub fn memory_used(&self) -> u64 {
        let memory = &self.memory_stats;
        let counter = |name: &str| memory.stats.get(name).and_then(serde_json::Value::as_u64);
        let below_usage = |name: &str| counter(name).filter(|cache| *cache < memory.usage);
        // cgroup v1 counts `total_inactive_file`, v2 `inactive_file`.
        let cache = below_usage("total_inactive_file")
            .or_else(|| below_usage("inactive_file"))
            .unwrap_or(0);
        memory.usage - cache
    }
}

/// `GET /containers/{id}/json`, as far as hinoko reads it.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Inspect {
    pub(super) id: String,
    /// The id of its image (`sha256:…`).
    #[serde(default)]
    pub(super) image: String,
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    created: String,
    #[serde(default)]
    restart_count: u32,
    #[serde(default)]
    pub(super) state: InspectState,
    #[serde(default)]
    pub(super) config: InspectConfig,
    #[serde(default)]
    pub(super) host_config: HostConfig,
    #[serde(default)]
    network_settings: NetworkSettings,
    #[serde(default)]
    pub(super) mounts: Vec<Mount>,
}

/// A container, as far as running one of hinoko's own needs.
#[derive(Debug, Clone)]
pub struct Details {
    pub id: String,
    pub state: ContainerState,
    /// Its image as it was named to create it.
    pub image: String,
    /// The id of that image: the one it runs, wherever the name points now.
    pub image_id: String,
    pub labels: HashMap<String, String>,
    pub mounts: Vec<Mount>,
    /// How its output is kept.
    pub log: LogConfig,
}

/// A container, as far as reaching the database it runs needs. Its
/// environment holds secrets: never logged.
pub struct Environment {
    pub state: ContainerState,
    /// Its image as it was named to create it.
    pub image: String,
    /// `NAME=value`.
    pub env: Vec<String>,
}

/// How Docker keeps a container's output (`HostConfig.LogConfig`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct LogConfig {
    /// The logging driver: `json-file`, `local`, `none`…
    #[serde(rename = "Type")]
    pub driver: String,
    /// Its options (`max-size`, `max-file`…).
    pub config: Option<HashMap<String, String>>,
}

impl LogConfig {
    /// Docker keeps every line the container wrote, with no limit: the default
    /// `json-file` driver without a `max-size`.
    pub fn is_unbounded(&self) -> bool {
        matches!(self.driver.as_str(), "" | "json-file")
            && !self
                .config
                .as_ref()
                .and_then(|c| c.get("max-size"))
                .is_some_and(|size| !matches!(size.as_str(), "" | "-1"))
    }
}

/// What is mounted into a container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Mount {
    /// `bind`, `volume`, `tmpfs`…
    #[serde(rename = "Type")]
    pub kind: String,
    /// The volume's name, for a volume.
    pub name: Option<String>,
    /// The folder of the server, for a bind mount.
    pub source: String,
    /// Where it is in the container.
    pub destination: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct InspectState {
    pub(super) status: String,
    exit_code: i32,
    started_at: String,
    finished_at: String,
    health: Option<Health>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Health {
    status: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct InspectConfig {
    pub(super) image: String,
    pub(super) tty: bool,
    pub(super) env: Option<Vec<String>>,
    pub(super) labels: Option<HashMap<String, String>>,
    exposed_ports: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct HostConfig {
    port_bindings: Option<HashMap<String, Option<Vec<Binding>>>>,
    pub(super) log_config: LogConfig,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct NetworkSettings {
    ports: Option<HashMap<String, Option<Vec<Binding>>>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Binding {
    #[serde(default)]
    host_ip: String,
    #[serde(default)]
    host_port: String,
}

pub(super) fn container_info(inspect: Inspect) -> ContainerInfo {
    let state = container_state(&inspect.state.status);
    let mut labels = inspect.config.labels.unwrap_or_default();
    let health = inspect.state.health.and_then(|h| match h.status.as_str() {
        "starting" => Some(ContainerHealth::Starting),
        "healthy" => Some(ContainerHealth::Healthy),
        "unhealthy" => Some(ContainerHealth::Unhealthy),
        _ => None,
    });
    let stopped = matches!(state, ContainerState::Exited | ContainerState::Dead);
    let ports = ports(
        inspect.config.exposed_ports.unwrap_or_default().into_keys(),
        // While running, where it is published; otherwise where it would be.
        inspect
            .network_settings
            .ports
            .filter(|p| !p.is_empty())
            .or(inspect.host_config.port_bindings)
            .unwrap_or_default(),
    );
    ContainerInfo {
        name: inspect.name.trim_start_matches('/').to_owned(),
        id: inspect.id,
        image: inspect.config.image,
        state,
        health,
        exit_code: stopped.then_some(inspect.state.exit_code),
        ports,
        compose_project: labels.remove(PROJECT_LABEL),
        compose_service: labels.remove(SERVICE_LABEL),
        working_dir: labels.remove(WORKING_DIR_LABEL),
        restart_count: inspect.restart_count,
        created_at: timestamp(&inspect.created).unwrap_or(Timestamp::UNIX_EPOCH),
        started_at: timestamp(&inspect.state.started_at),
        finished_at: timestamp(&inspect.state.finished_at),
    }
}

pub(super) fn container_state(status: &str) -> ContainerState {
    match status {
        "created" => ContainerState::Created,
        "running" => ContainerState::Running,
        "paused" => ContainerState::Paused,
        "restarting" => ContainerState::Restarting,
        "removing" => ContainerState::Removing,
        "dead" => ContainerState::Dead,
        _ => ContainerState::Exited,
    }
}

/// A time of Docker's; its zero value ("0001-01-01T00:00:00Z") means never.
fn timestamp(value: &str) -> Option<Timestamp> {
    value
        .parse::<Timestamp>()
        .ok()
        .filter(|t| t.unix_seconds() > 0)
}

/// Ports by container port ("8080/tcp"), each with the server ports it is
/// published on, if any. IPv4 and IPv6 bindings of a port count once.
fn ports(
    exposed: impl Iterator<Item = String>,
    bindings: HashMap<String, Option<Vec<Binding>>>,
) -> Vec<ContainerPort> {
    let keys: BTreeSet<String> = exposed.chain(bindings.keys().cloned()).collect();
    let mut ports: Vec<ContainerPort> = Vec::new();
    for key in keys {
        let (port, protocol) = key.split_once('/').unwrap_or((&key, "tcp"));
        let Ok(private) = port.parse() else { continue };
        let published: Vec<_> = bindings
            .get(&key)
            .and_then(Option::as_ref)
            .into_iter()
            .flatten()
            .filter_map(|b| Some((b.host_port.parse::<u16>().ok()?, &b.host_ip)))
            .collect();
        if published.is_empty() {
            ports.push(ContainerPort {
                private,
                public: None,
                ip: None,
                protocol: protocol.to_owned(),
            });
        }
        for (public, ip) in published {
            let known = ports.iter().any(|p| {
                p.private == private && p.public == Some(public) && p.protocol == protocol
            });
            if !known {
                ports.push(ContainerPort {
                    private,
                    public: Some(public),
                    ip: (!ip.is_empty()).then(|| ip.clone()),
                    protocol: protocol.to_owned(),
                });
            }
        }
    }
    ports.sort_by(|a, b| {
        (a.private, &a.protocol, a.public).cmp(&(b.private, &b.protocol, b.public))
    });
    ports
}
