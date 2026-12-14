//! Reads system metrics with `sysinfo`.

use std::{net::UdpSocket, time::Instant};

use chrono::Utc;
use hinoko_protocol::{AgentHello, MetricSample};
use sysinfo::{Disks, Networks, System};

pub struct Collector {
    system: System,
    disks: Disks,
    networks: Networks,
    last_net: Instant,
}

impl Collector {
    pub fn new() -> Result<Self, sysinfo::Error> {
        let mut system = System::new()?;
        system.refresh_cpu_usage();
        system.refresh_memory();
        Ok(Self {
            system,
            disks: Disks::new_with_refreshed_list()?,
            networks: Networks::new_with_refreshed_list()?,
            last_net: Instant::now(),
        })
    }

    pub fn hello(&mut self, name: Option<String>) -> AgentHello {
        let hostname = System::host_name().unwrap_or_else(|_| "unknown".into());
        self.disks.refresh(true);
        AgentHello {
            name: name.unwrap_or_else(|| hostname.clone()),
            hostname,
            os: System::long_os_version().unwrap_or_else(|_| std::env::consts::OS.into()),
            ip: local_ip(),
            cpu_cores: u32::try_from(self.system.cpus().len()).unwrap_or(u32::MAX),
            memory_total: self.system.total_memory(),
            disk_total: self.root_disk().0,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            install_dir: None,
            compose_project: None,
            local_key: None,
            gate: true,
            tunnel: true,
            containers: true,
            folders: true,
            access_log: true,
            headers: true,
            container_tools: true,
            gate_tokens: true,
            limits: true,
            security: true,
            redirects: true,
        }
    }

    pub fn sample(&mut self) -> MetricSample {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.disks.refresh(true);
        self.networks.refresh(true);

        let elapsed = self.last_net.elapsed().as_secs_f64().max(0.001);
        self.last_net = Instant::now();
        let (rx, tx) = self
            .networks
            .iter()
            .filter(|(name, _)| !is_virtual_interface(&name.to_string_lossy()))
            .fold((0u64, 0u64), |(rx, tx), (_, data)| {
                (rx + data.received(), tx + data.transmitted())
            });
        let (disk_total, disk_free) = self.root_disk();

        MetricSample {
            ts: Utc::now(),
            cpu: self.system.global_cpu_usage(),
            mem_used: self.system.used_memory(),
            disk_used: disk_total.saturating_sub(disk_free),
            net_rx: per_second(rx, elapsed),
            net_tx: per_second(tx, elapsed),
            uptime_secs: System::uptime().unwrap_or_default(),
        }
    }

    /// Total and available bytes of the disk holding the system root.
    fn root_disk(&self) -> (u64, u64) {
        let list: &[sysinfo::Disk] = &self.disks;
        let root = list
            .iter()
            .find(|d| d.mount_point() == std::path::Path::new("/"))
            .or_else(|| list.iter().max_by_key(|d| d.total_space()));
        root.map_or((0, 0), |d| (d.total_space(), d.available_space()))
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn per_second(bytes: u64, secs: f64) -> u64 {
    (bytes as f64 / secs).round() as u64
}

fn is_virtual_interface(name: &str) -> bool {
    name == "lo"
        || ["veth", "docker", "br-", "virbr"]
            .iter()
            .any(|p| name.starts_with(p))
}

/// Address of the interface used for outbound traffic (no packet is sent).
fn local_ip() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:80").ok()?;
    Some(socket.local_addr().ok()?.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_rate() {
        assert_eq!(per_second(10_000, 2.0), 5_000);
    }

    #[test]
    fn skips_virtual_interfaces() {
        assert!(is_virtual_interface("lo"));
        assert!(is_virtual_interface("veth12ab"));
        assert!(!is_virtual_interface("eth0"));
    }

    #[test]
    fn samples_this_machine() {
        let mut c = Collector::new().unwrap();
        let hello = c.hello(Some("test".into()));
        assert_eq!(hello.name, "test");
        assert!(hello.cpu_cores > 0);
        let s = c.sample();
        assert!((0.0..=100.0).contains(&s.cpu));
    }
}
