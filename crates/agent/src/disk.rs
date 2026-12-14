//! The server's disk beyond its use: the inodes of its root file system and
//! what Docker takes (`DiskReport`), sent on connect and every `REPORT_EVERY`.

use std::{path::Path, time::Duration};

use chrono::Utc;
use hinoko_protocol::DiskReport;

use crate::docker::Docker;

/// Time between two reports.
pub const REPORT_EVERY: Duration = Duration::from_secs(60 * 60);

/// What the disk of the server mounted at `root` holds now.
pub async fn report(root: &Path, docker: &Docker) -> DiskReport {
    let (inodes_used, inodes_total) = inodes(root).unzip();
    let docker = docker
        .disk_usage()
        .await
        .inspect_err(|failure| tracing::debug!(message = %failure.message, "no Docker disk use"))
        .ok();
    DiskReport {
        checked_at: Utc::now(),
        inodes_used,
        inodes_total,
        docker,
    }
}

/// The inodes in use and in all of the file system holding `path`; none
/// when it cannot tell or has no fixed number of them (btrfs says 0).
#[cfg(unix)]
pub fn inodes(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` is plain old data, which zeroes are valid for.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid C string and `stat` a valid place to write to.
    if unsafe { libc::statvfs(path.as_ptr(), &raw mut stat) } != 0 {
        return None;
    }
    // `fsfilcnt_t` is 32 bits wide on some systems.
    #[allow(clippy::useless_conversion)]
    let (total, free) = (u64::from(stat.f_files), u64::from(stat.f_ffree));
    (total > 0).then(|| (total.saturating_sub(free), total))
}

#[cfg(not(unix))]
pub fn inodes(_path: &Path) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_the_inodes_of_a_file_system() {
        // None on a file system without a fixed number of inodes.
        if let Some((used, total)) = inodes(&std::env::temp_dir()) {
            assert!(used <= total);
        }
        assert_eq!(inodes(Path::new("/no/such/folder/here")), None);
    }
}
