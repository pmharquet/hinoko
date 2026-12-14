//! The server's disk beyond its use: the inodes of its root file system and
//! what Docker takes (`DiskReport`), and what each project takes: its folder,
//! its images and volumes (`ProjectDiskReport`). Both are sent on connect and
//! every `REPORT_EVERY`, from one look at Docker's disk use.

use std::{
    collections::HashSet,
    path::Path,
    time::{Duration, Instant},
};

use hinoko_protocol::{DiskReport, FolderSize, ProjectDiskReport, Timestamp, WatchedProject};

use crate::{docker, files::HostFs};

/// Time between two reports.
pub const REPORT_EVERY: Duration = Duration::from_secs(60 * 60);
/// Longest a project's folder is measured for: past it, its size is unknown.
const FOLDER_BUDGET: Duration = Duration::from_secs(30);
/// Longest the projects' report waits for the hub to list them: the hub
/// sends the list on connect.
pub const LIST_WAIT: Duration = Duration::from_secs(60);

/// What the disk of the server mounted at `root` holds now; `df` is Docker's
/// answer to `/system/df`, none when Docker could not be reached.
pub fn report(root: &Path, df: Option<&[u8]>) -> DiskReport {
    let (inodes_used, inodes_total) = inodes(root).unzip();
    let docker = df.and_then(|body| {
        docker::disk_usage(body)
            .inspect_err(
                |failure| tracing::debug!(message = %failure.message, "no Docker disk use"),
            )
            .ok()
    });
    DiskReport {
        checked_at: Timestamp::now(),
        inodes_used,
        inodes_total,
        docker,
    }
}

/// What each of `projects` takes: its folder, measured one at a time, and
/// the images and volumes of its containers in `df` (see `report`).
pub async fn projects(
    fs: &HostFs,
    projects: &[WatchedProject],
    df: Option<&[u8]>,
) -> ProjectDiskReport {
    let mut folders = Vec::with_capacity(projects.len());
    for project in projects {
        let size = match fs.resolve(&project.path) {
            Ok(dir) => tokio::task::spawn_blocking(move || {
                folder_size(&dir, Instant::now() + FOLDER_BUDGET)
            })
            .await
            .ok()
            .flatten(),
            Err(_) => None,
        };
        folders.push(FolderSize {
            project: project.id,
            size,
        });
    }
    let docker = df.and_then(|body| {
        docker::compose_disk(body)
            .inspect_err(|failure| tracing::debug!(message = %failure.message, "no Docker disk use by project"))
            .ok()
    });
    ProjectDiskReport {
        checked_at: Timestamp::now(),
        folders,
        docker,
    }
}

/// What the files under `dir` take on disk, like `du -sx`: on its own file
/// system, links not followed, a file with several hard links counted once.
/// None when it cannot be read, or measuring it goes on past `deadline`;
/// what cannot be read inside is left out.
pub fn folder_size(dir: &Path, deadline: Instant) -> Option<u64> {
    let top = std::fs::symlink_metadata(dir)
        .ok()
        .filter(std::fs::Metadata::is_dir)?;
    let own = device(&top);
    let mut total = on_disk(&top);
    let mut linked = HashSet::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(folder) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            if Instant::now() > deadline {
                return None;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if device(&meta) != own {
                continue;
            }
            if hard_linked(&meta).is_some_and(|file| !linked.insert(file)) {
                continue;
            }
            total = total.saturating_add(on_disk(&meta));
            if meta.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Some(total)
}

/// The file system a file is on; none where it cannot be told.
#[cfg(unix)]
fn device(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn device(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

/// A file with more than one hard link, by its file system and inode: the
/// same for each of its links. None for the others, and where it cannot be
/// told.
#[cfg(unix)]
fn hard_linked(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    (!meta.is_dir() && meta.nlink() > 1).then(|| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn hard_linked(_meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// The bytes a file takes on disk: its blocks, which a sparse file has fewer of.
#[cfg(unix)]
fn on_disk(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn on_disk(meta: &std::fs::Metadata) -> u64 {
    meta.len()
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
    fn measures_a_folder() {
        let dir = std::env::temp_dir().join(format!("hinoko-folder-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("data/deep")).unwrap();
        std::fs::write(dir.join("compose.yaml"), vec![b'a'; 10_000]).unwrap();
        std::fs::write(dir.join("data/deep/db"), vec![b'b'; 50_000]).unwrap();
        let far = Instant::now() + Duration::from_secs(60);
        let size = folder_size(&dir, far).unwrap();
        // Blocks round the files up; folders take some too.
        assert!(size >= 60_000, "{size}");
        assert!(size < 200_000, "{size}");
        // Too long: unknown.
        assert_eq!(
            folder_size(&dir, Instant::now() - Duration::from_secs(1)),
            None
        );
        assert_eq!(folder_size(&dir.join("missing"), far), None);
        assert_eq!(folder_size(&dir.join("compose.yaml"), far), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn counts_a_hard_linked_file_once() {
        let dir = std::env::temp_dir().join(format!("hinoko-links-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(dir.join("store"), vec![b'a'; 50_000]).unwrap();
        let far = Instant::now() + Duration::from_secs(60);
        let once = folder_size(&dir, far).unwrap();
        // Like a pnpm store: the same file, linked in again.
        std::fs::hard_link(dir.join("store"), dir.join("node_modules/copy")).unwrap();
        assert_eq!(folder_size(&dir, far), Some(once));
        // A copy of its own counts.
        std::fs::write(dir.join("other"), vec![b'b'; 50_000]).unwrap();
        assert!(folder_size(&dir, far).unwrap() >= once + 50_000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn reports_each_projects_folder() {
        let root = std::env::temp_dir().join(format!("hinoko-projects-{}", std::process::id()));
        std::fs::create_dir_all(root.join("srv/shop")).unwrap();
        std::fs::write(root.join("srv/shop/compose.yaml"), "services: {}\n").unwrap();
        let watched = |path: &str| WatchedProject {
            id: uuid::Uuid::new_v4(),
            path: path.into(),
            track: hinoko_protocol::ProjectTrack::Branch,
        };
        let projects = [watched("/srv/shop"), watched("/srv/gone")];
        let df = br#"{"Images":[{"Id":"sha256:a","Size":100}],
            "Containers":[{"ImageID":"sha256:a","Labels":{"com.docker.compose.project":"shop",
                "com.docker.compose.project.working_dir":"/srv/shop"},"Mounts":[]}],"Volumes":[]}"#;
        let report = super::projects(&HostFs::new(root.clone()), &projects, Some(df)).await;
        assert!(report.folders[0].size.is_some_and(|s| s > 0));
        assert_eq!(report.folders[1].size, None);
        let docker = report.docker.unwrap();
        assert_eq!(docker.len(), 1);
        assert_eq!(docker[0].images, 100);
        assert_eq!(
            super::projects(&HostFs::new(root.clone()), &[], None)
                .await
                .docker,
            None
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn counts_the_inodes_of_a_file_system() {
        // None on a file system without a fixed number of inodes.
        if let Some((used, total)) = inodes(&std::env::temp_dir()) {
            assert!(used <= total);
        }
        assert_eq!(inodes(Path::new("/no/such/folder/here")), None);
    }
}
