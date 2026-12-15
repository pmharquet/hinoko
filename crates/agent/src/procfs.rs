//! The kernel's figures under `/proc` that `sysinfo` does not give: the load
//! average, the CPU time stolen by the hypervisor or spent waiting for the
//! disk, the swap, and how many processes it killed for lack of memory.
//!
//! These files tell about the whole server, whatever the process namespace,
//! so the agent's own `/proc` holds them. Each reader takes the folder, so
//! tests use files of their own, and gives none where a file is missing (not
//! Linux) or reads otherwise.

use std::path::Path;

/// Where the kernel's figures are read.
pub const PROC: &str = "/proc";

fn read(proc: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(proc.join(name)).ok()
}

/// The load average over 1, 5 and 15 minutes (`loadavg`).
pub fn load_average(proc: &Path) -> Option<[f32; 3]> {
    let text = read(proc, "loadavg")?;
    let mut fields = text.split_whitespace().map(str::parse::<f32>);
    Some([
        fields.next()?.ok()?,
        fields.next()?.ok()?,
        fields.next()?.ok()?,
    ])
}

/// The swap in use and its size, in bytes (`meminfo`): 0 and 0 without swap.
pub fn swap(proc: &Path) -> Option<(u64, u64)> {
    let text = read(proc, "meminfo")?;
    let kib = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
            .map(|v| v.saturating_mul(1024))
    };
    let (total, free) = (kib("SwapTotal")?, kib("SwapFree")?);
    Some((total.saturating_sub(free), total))
}

/// How many processes the kernel killed for lack of memory since it started
/// (`vmstat`, Linux 4.13 and later).
pub fn oom_kills(proc: &Path) -> Option<u64> {
    read(proc, "vmstat")?
        .lines()
        .find_map(|l| l.strip_prefix("oom_kill "))?
        .trim()
        .parse()
        .ok()
}

/// The time all CPUs spent in each state since the server started, in ticks
/// (the `cpu` line of `stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    total: u64,
    iowait: u64,
    steal: u64,
}

impl CpuTimes {
    pub fn read(proc: &Path) -> Option<Self> {
        Self::parse(&read(proc, "stat")?)
    }

    fn parse(stat: &str) -> Option<Self> {
        let line = stat.lines().find(|l| l.starts_with("cpu "))?;
        let ticks: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        // user nice system idle iowait irq softirq steal, then guest and
        // guest_nice, which user and nice already count.
        if ticks.len() < 8 {
            return None;
        }
        Some(Self {
            total: ticks[..8].iter().sum(),
            iowait: ticks[4],
            steal: ticks[7],
        })
    }

    /// The shares of the CPU time stolen and spent waiting for the disk since
    /// `before`, 0–100; none when no time passed or the counters went back.
    #[allow(clippy::cast_precision_loss)]
    pub fn shares_since(&self, before: &Self) -> Option<Shares> {
        let total = self.total.checked_sub(before.total).filter(|t| *t > 0)? as f32;
        let share =
            |now: u64, then: u64| Some((now.checked_sub(then)? as f32 * 100.0 / total).min(100.0));
        Some(Shares {
            steal: share(self.steal, before.steal)?,
            iowait: share(self.iowait, before.iowait)?,
        })
    }
}

/// Shares of the CPU time over a period, 0–100.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shares {
    pub steal: f32,
    pub iowait: f32,
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn scratch(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hinoko-proc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, text) in files {
            std::fs::write(dir.join(file), text).unwrap();
        }
        dir
    }

    #[test]
    fn reads_the_load_average() {
        let proc = scratch("load", &[("loadavg", "0.52 1.04 2.50 3/812 120934\n")]);
        assert_eq!(load_average(&proc), Some([0.52, 1.04, 2.5]));
        std::fs::write(proc.join("loadavg"), "garbage\n").unwrap();
        assert_eq!(load_average(&proc), None);
        assert_eq!(load_average(&proc.join("missing")), None);
    }

    #[test]
    fn reads_the_swap() {
        let meminfo = "MemTotal:        4015812 kB\nMemFree:          212300 kB\n\
                       SwapCached:         1024 kB\nSwapTotal:       2097148 kB\n\
                       SwapFree:        1572860 kB\nDirty:               120 kB\n";
        let proc = scratch("swap", &[("meminfo", meminfo)]);
        assert_eq!(swap(&proc), Some((524_288 * 1024, 2_097_148 * 1024)));
        let none = "MemTotal: 1 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n";
        std::fs::write(proc.join("meminfo"), none).unwrap();
        assert_eq!(swap(&proc), Some((0, 0)));
        std::fs::write(proc.join("meminfo"), "MemTotal: 1 kB\n").unwrap();
        assert_eq!(swap(&proc), None);
    }

    #[test]
    fn reads_the_out_of_memory_kills() {
        let vmstat = "nr_free_pages 51234\noom_kill_other 9\noom_kill 3\nnr_zspages 0\n";
        let proc = scratch("vmstat", &[("vmstat", vmstat)]);
        assert_eq!(oom_kills(&proc), Some(3));
        // Before Linux 4.13.
        std::fs::write(proc.join("vmstat"), "nr_free_pages 51234\n").unwrap();
        assert_eq!(oom_kills(&proc), None);
    }

    #[test]
    fn shares_cpu_time_between_two_reads() {
        // user nice system idle iowait irq softirq steal guest guest_nice
        let before =
            "cpu  1000 0 500 8000 200 0 0 300 50 0\ncpu0 500 0 250 4000 100 0 0 150 25 0\n";
        let after = "cpu  1100 0 550 8700 300 0 0 350 60 0\nintr 1 2 3\n";
        let proc = scratch("stat", &[("stat", before)]);
        let first = CpuTimes::read(&proc).unwrap();
        std::fs::write(proc.join("stat"), after).unwrap();
        let second = CpuTimes::read(&proc).unwrap();
        // 1000 ticks passed: 100 waiting for the disk, 50 stolen.
        assert_eq!(
            second.shares_since(&first),
            Some(Shares {
                steal: 5.0,
                iowait: 10.0
            })
        );
        assert_eq!(first.shares_since(&first), None, "no time passed");
        assert_eq!(first.shares_since(&second), None, "counters went back");
    }

    #[test]
    fn needs_the_steal_column() {
        // Linux before 2.6.11 had no steal time.
        assert_eq!(CpuTimes::parse("cpu  1 2 3 4 5 6 7\n"), None);
        assert_eq!(CpuTimes::parse("intr 1 2\n"), None);
    }
}
