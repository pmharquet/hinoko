//! Reads system metrics with `sysinfo`, and the kernel's figures it does not
//! give from `/proc` (see `procfs`).

use std::{
    net::UdpSocket,
    path::{Path, PathBuf},
    time::Instant,
};

use hinoko_protocol::{AgentHello, MetricSample, Timestamp};
use sysinfo::{Disks, Networks, System};

use crate::{
    host,
    procfs::{self, CpuTimes},
};

pub struct Collector {
    system: System,
    disks: Disks,
    networks: Networks,
    last_net: Instant,
    /// Where the kernel's figures are read.
    proc: PathBuf,
    /// The CPU times at the previous sample.
    cpu_times: Option<CpuTimes>,
}

impl Collector {
    pub fn new() -> Result<Self, sysinfo::Error> {
        let mut system = System::new()?;
        system.refresh_cpu_usage();
        system.refresh_memory();
        let proc = PathBuf::from(procfs::PROC);
        Ok(Self {
            system,
            disks: Disks::new_with_refreshed_list()?,
            networks: Networks::new_with_refreshed_list()?,
            last_net: Instant::now(),
            cpu_times: CpuTimes::read(&proc),
            proc,
        })
    }

    /// What the agent says of the server when it connects. `root` is where the
    /// server's root is mounted: in a container, `sysinfo` only knows the
    /// system of the agent's image.
    pub fn hello(&mut self, name: Option<String>, root: &Path) -> AgentHello {
        let hostname = System::host_name().unwrap_or_else(|_| "unknown".into());
        self.disks.refresh(true);
        AgentHello {
            name: name.unwrap_or_else(|| hostname.clone()),
            hostname,
            os: host::os_name(root)
                .or_else(|| System::long_os_version().ok())
                .unwrap_or_else(|| std::env::consts::OS.into()),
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
            backup_files: true,
            vulnerabilities: true,
            one_off_scans: true,
            traffic: true,
            network_on_demand: true,
            bans: true,
            terminal: true,
            // Told by `main` once it knows.
            workspaces: false,
            databases: Some(true),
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
        let pressure = self.pressure();

        MetricSample {
            ts: Timestamp::now(),
            cpu: self.system.global_cpu_usage(),
            mem_used: self.system.used_memory(),
            disk_used: disk_total.saturating_sub(disk_free),
            net_rx: per_second(rx, elapsed),
            net_tx: per_second(tx, elapsed),
            uptime_secs: System::uptime().unwrap_or_default(),
            ..pressure
        }
    }

    /// The load, the shares of CPU time since the previous sample and the
    /// swap, in a sample whose other fields are left empty.
    fn pressure(&mut self) -> MetricSample {
        let times = CpuTimes::read(&self.proc);
        let shares = times
            .zip(self.cpu_times)
            .and_then(|(now, before)| now.shares_since(&before));
        if times.is_some() {
            self.cpu_times = times;
        }
        pressure(&self.proc, shares)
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

/// The figures of `proc` a sample carries besides `sysinfo`'s, with the
/// shares of CPU time already worked out.
fn pressure(proc: &Path, shares: Option<procfs::Shares>) -> MetricSample {
    let load = procfs::load_average(proc);
    let swap = procfs::swap(proc);
    MetricSample {
        load1: load.map(|l| l[0]),
        load5: load.map(|l| l[1]),
        load15: load.map(|l| l[2]),
        steal: shares.map(|s| s.steal),
        iowait: shares.map(|s| s.iowait),
        swap_used: swap.map(|s| s.0),
        swap_total: swap.map(|s| s.1),
        ..MetricSample::default()
    }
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
        let root = std::env::temp_dir().join(format!("hinoko-hello-{}", std::process::id()));
        let hello = c.hello(Some("test".into()), &root);
        assert_eq!(hello.name, "test");
        assert!(!hello.os.is_empty());
        // The server's system rather than the agent's own.
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(
            root.join("etc/os-release"),
            "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\n",
        )
        .unwrap();
        assert_eq!(c.hello(None, &root).os, "Ubuntu 26.04 LTS");
        std::fs::remove_dir_all(&root).unwrap();
        assert!(hello.cpu_cores > 0);
        let s = c.sample();
        assert!((0.0..=100.0).contains(&s.cpu));
        if cfg!(target_os = "linux") {
            assert!(s.load1.is_some() && s.swap_total.is_some());
        }
    }

    #[test]
    fn samples_carry_the_kernel_figures() {
        let proc = std::env::temp_dir().join(format!("hinoko-collector-{}", std::process::id()));
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::write(proc.join("loadavg"), "1.50 0.75 0.25 1/100 42\n").unwrap();
        std::fs::write(
            proc.join("meminfo"),
            "SwapTotal: 2048 kB\nSwapFree: 1024 kB\n",
        )
        .unwrap();
        let shares = procfs::Shares {
            steal: 12.5,
            iowait: 3.0,
        };
        let s = pressure(&proc, Some(shares));
        assert_eq!(
            (s.load1, s.load5, s.load15),
            (Some(1.5), Some(0.75), Some(0.25))
        );
        assert_eq!((s.steal, s.iowait), (Some(12.5), Some(3.0)));
        assert_eq!(
            (s.swap_used, s.swap_total),
            (Some(1024 * 1024), Some(2048 * 1024))
        );
        let none = pressure(&proc.join("missing"), None);
        assert!(none.load1.is_none() && none.steal.is_none() && none.swap_used.is_none());
    }
}
