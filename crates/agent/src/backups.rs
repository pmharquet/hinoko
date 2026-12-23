//! Project backups: a `.tar.gz` of the project folder, and of the named Docker
//! volumes of its Compose project, written on the server; and putting them back.
//!
//! An archive holds, in this order:
//! - `hinoko-backup.json`: what it holds (see [`Manifest`]);
//! - `folder/`: the project folder;
//! - `volumes/<name>/`: each volume's data.
//!
//! A restore extracts everything next to what it replaces, then stops the
//! folder's containers, swaps the folders and starts the containers again: they
//! are down for the swap only, and a failed extraction changes nothing.
//!
//! The hub's own agent also dumps the hub's database into `hub/` of the backup
//! folder, and every agent sends a backup's file to the hub in chunks, for a
//! download.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, BackupStep, FolderOnly, Timestamp, paths,
};
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header, HeaderMode};
use time::{format_description::BorrowedFormatItem, macros::format_description};
use tokio::sync::mpsc::UnboundedSender;
use uuid::Uuid;

use crate::{
    compose::{self, Compose, Volume},
    deploy::{Claim, Deployments},
    docker::{Docker, Piped},
    files::{Failure, HostFs},
};

/// Where backups go on the server, unless `HINOKO_BACKUP_DIR` names another folder.
const DEFAULT_DIR: &str = "/var/backups/hinoko";
const MANIFEST: &str = "hinoko-backup.json";
const FOLDER: &str = "folder";
const VOLUMES: &str = "volumes";
/// Version of the archive layout.
const FORMAT: u32 = 1;
/// How often progress is sent to the hub.
const PROGRESS_EVERY: Duration = Duration::from_millis(500);
/// Longest manifest read, in bytes.
const MAX_MANIFEST: u64 = 1024 * 1024;
/// The folder of the hub's database dumps, in the backup folder.
const HUB_FOLDER: &str = "hub";
/// How a project's archive ends, and a dump of the hub's database.
const ARCHIVE_EXTENSION: &str = ".tar.gz";
const DUMP_EXTENSION: &str = ".dump";
/// When an archive or a dump was made, at the start of its name, in UTC.
const FILE_STAMP: &[BorrowedFormatItem<'_>] =
    format_description!("[year][month][day]-[hour][minute][second]");
/// Longest a dump of the hub's database may take, and its check.
const DUMP_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// Largest chunk of a backup's file sent at once, in bytes.
const MAX_CHUNK: u32 = 1 << 20;

/// What an archive holds, its first entry.
#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    /// The project folder, a path on the server.
    path: String,
    created_at: String,
    /// Bytes of file data, for the progress of a restore.
    bytes: u64,
    /// The Compose project the volumes belong to.
    compose_project: Option<String>,
    volumes: Vec<Volume>,
}

/// The folder backups are written to, a path on the server.
pub fn backup_root() -> String {
    std::env::var("HINOKO_BACKUP_DIR")
        .ok()
        .and_then(|dir| paths::normalize(dir.trim()))
        .filter(|dir| dir != "/")
        .unwrap_or_else(|| DEFAULT_DIR.to_owned())
}

/// Archives the folder at `path` (with its stack's volumes when `stack` is
/// set) into `<backup root>/<project>/`. Refused while a restore, which the hub
/// may have lost, replaces the folder, one inside it, one around it or one of
/// the volumes.
pub async fn backup(
    fs: &HostFs,
    deployments: &Deployments,
    id: Uuid,
    project: Uuid,
    path: &str,
    stack: bool,
    out: &UnboundedSender<AgentMessage>,
) -> Result<AgentReply, Failure> {
    let dir = fs.resolve(path)?;
    // First: a restore takes the folder away for a moment.
    let claim = deployments.claim_read(&dir)?;
    if !dir.is_dir() {
        return Err(Failure::new(
            AgentError::NotFound,
            format!("{path} does not exist"),
        ));
    }
    let mut volumes = Vec::new();
    let mut compose_project = None;
    let mut folder_only = None;
    let mut detail = None;
    if !stack {
        folder_only = Some(FolderOnly::OwnStack);
    } else if let Some(docker) = Compose::connect(fs).await {
        match docker.compose_project(path).await {
            Ok(None) => {}
            Ok(Some(compose)) => {
                volumes = docker
                    .volumes(&compose)
                    .await
                    .map_err(|e| failed("cannot list the project's Docker volumes", e))?;
                volumes.retain(|v| compose::is_volume_name(&v.name));
                compose_project = Some(compose.name);
            }
            Err(message) => {
                folder_only = Some(FolderOnly::ComposeFailed);
                detail = Some(message);
            }
        }
    } else {
        folder_only = Some(FolderOnly::NoDocker);
    }

    let root = backup_root();
    let name = format!(
        "{}-{}.tar.gz",
        Timestamp::now().format(FILE_STAMP),
        id.simple()
    );
    let archive = paths::join(&paths::join(&root, &project.to_string()), &name);
    let file = fs.resolve(&archive)?;
    let mut sources = vec![Source {
        name: PathBuf::from(FOLDER),
        dir,
    }];
    claim.add_volumes(volumes.iter().map(|v| v.name.as_str()))?;
    for (name, dir) in volume_folders(fs, &claim, &volumes)? {
        sources.push(Source { name, dir });
    }
    let names = volumes.iter().map(|v| v.name.clone()).collect();
    let mut manifest = Manifest {
        format: FORMAT,
        path: path.to_owned(),
        created_at: Timestamp::now()
            .truncate(time::Duration::SECOND)
            .to_string(),
        bytes: 0,
        compose_project,
        volumes,
    };
    let skip = fs.resolve(&root)?;
    let out = out.clone();
    let size = tokio::task::spawn_blocking(move || {
        // Held as long as the files are read, whether or not anyone waits.
        let _claim = claim;
        manifest.bytes = sources.iter().map(|s| tree_size(&s.dir, &skip)).sum();
        let mut progress = Progress::new(out, id, manifest.bytes);
        write_archive(&file, &manifest, &sources, &skip, &mut progress)
    })
    .await
    .map_err(|e| failed("the backup stopped", e))?
    .map_err(|e| failed(&format!("cannot write {archive}"), e))?;
    Ok(AgentReply::BackedUp {
        archive,
        size,
        volumes: names,
        folder_only,
        detail,
    })
}

/// Puts the folder at `path` back as it is in `archive`; with `stack`, also the
/// volumes, the folder's running containers stopped for the swap. Refused
/// while a deployment, a version switch, a backup or another restore runs in
/// the folder, in one inside it or in one around it, or on one of the volumes.
pub async fn restore(
    fs: &HostFs,
    deployments: &Deployments,
    id: Uuid,
    path: &str,
    archive: &str,
    stack: bool,
    out: &UnboundedSender<AgentMessage>,
) -> Result<AgentReply, Failure> {
    let file = archive_path(fs, archive)?;
    if !file.is_file() {
        return Err(Failure::new(
            AgentError::NotFound,
            format!("{archive} does not exist"),
        ));
    }
    let target = fs.resolve(path)?;
    if fs.resolve(&backup_root())?.starts_with(&target) {
        return Err(Failure::new(
            AgentError::InvalidPath,
            "the backup folder is inside the project folder",
        ));
    }
    // Held until the restore ends, whether or not the hub still waits for it.
    let claim = Arc::new(deployments.claim_whole(&target)?);
    let manifest = {
        let file = file.clone();
        tokio::task::spawn_blocking(move || read_manifest(&file))
            .await
            .map_err(|e| failed("the restore stopped", e))?
            .map_err(|e| failed(&format!("cannot read {archive}"), e))?
    };

    if stack {
        // By name first: a volume that is gone is created below, for a backup
        // of another project to find.
        claim.add_volumes(manifest.volumes.iter().map(|v| v.name.as_str()))?;
    }
    let docker = if stack {
        Compose::connect(fs).await
    } else {
        None
    };
    let mut targets = vec![Target {
        name: PathBuf::from(FOLDER),
        dir: target,
    }];
    if stack && !manifest.volumes.is_empty() {
        let Some(docker) = &docker else {
            return Err(failed(
                "cannot restore the Docker volumes",
                "Docker can't be reached on the server",
            ));
        };
        let mut volumes = Vec::new();
        for volume in &manifest.volumes {
            let found = docker
                .volume_or_create(volume)
                .await
                .map_err(|e| failed(&format!("cannot prepare volume {}", volume.name), e))?;
            volumes.push(found);
        }
        for (name, dir) in volume_folders(fs, &claim, &volumes)? {
            targets.push(Target { name, dir });
        }
    }

    let progress = Progress::new(out.clone(), id, manifest.bytes);
    let held = claim.clone();
    let (staged, mut progress) = tokio::task::spawn_blocking(move || {
        let _held = held;
        let mut progress = progress;
        extract(&file, &targets, &mut progress).map(|staged| (staged, progress))
    })
    .await
    .map_err(|e| failed("the restore stopped", e))?
    .map_err(|e| failed(&format!("cannot extract {archive}"), e))?;

    // Nothing changed so far: the containers stop for the swap only.
    let mut stopped = Vec::new();
    if let Some(docker) = &docker {
        progress.step(BackupStep::Stopping);
        let running = match docker
            .running(path, manifest.compose_project.as_deref())
            .await
        {
            Ok(ids) => ids,
            Err(e) => {
                discard(staged).await;
                return Err(failed("cannot list the project's containers", e));
            }
        };
        if let Err(e) = docker.stop(&running).await {
            // Some may have stopped: start them again.
            let _ = docker.start(&running).await;
            discard(staged).await;
            return Err(failed("cannot stop the project's containers", e));
        }
        stopped = running;
    }
    progress.step(BackupStep::Replacing);
    let held = claim.clone();
    let swapped = tokio::task::spawn_blocking(move || {
        let _held = held;
        swap_all(&staged)
    })
    .await
    .map_err(|e| failed("the restore stopped", e));
    let started = match &docker {
        Some(docker) if !stopped.is_empty() => {
            progress.step(BackupStep::Starting);
            docker.start(&stopped).await
        }
        _ => Ok(()),
    };
    let replaced = swapped?.map_err(|e| failed("cannot put the files in place", e))?;
    // The folders replaced go once the containers run again.
    tokio::task::spawn_blocking(move || {
        for dir in replaced {
            if let Err(err) = fs::remove_dir_all(&dir) {
                tracing::warn!(dir = %dir.display(), %err, "cannot remove the replaced folder");
            }
        }
    });
    started.map_err(|e| {
        failed(
            "the files are back, but the containers did not start again",
            e,
        )
    })?;
    Ok(AgentReply::Restored)
}

/// The name in the archive and the folder of each of `volumes`, taken by
/// `claim`: another project may be the folder, hold it or be inside it.
fn volume_folders(
    fs: &HostFs,
    claim: &Claim,
    volumes: &[Volume],
) -> Result<Vec<(PathBuf, PathBuf)>, Failure> {
    let folders = volumes
        .iter()
        .map(|v| {
            let name = Path::new(VOLUMES).join(&v.name);
            Ok((name, fs.resolve(&v.mountpoint)?))
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    claim.add_folders(folders.iter().map(|(_, dir)| dir.as_path()))?;
    Ok(folders)
}

/// Deletes `archive`, and its project's backup folder once empty.
pub fn delete(fs: &HostFs, archive: &str) -> Result<AgentReply, Failure> {
    let file = archive_path(fs, archive)?;
    match fs::remove_file(&file) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(Failure::io(&err, archive)),
    }
    if let Some(dir) = file.parent() {
        let _ = fs::remove_dir(dir);
    }
    Ok(AgentReply::Deleted)
}

/// Up to `length` bytes of `archive` from `offset`, and its size.
pub async fn read(
    fs: &HostFs,
    archive: &str,
    offset: u64,
    length: u32,
) -> Result<AgentReply, Failure> {
    let file = archive_path(fs, archive)?;
    let archive = archive.to_owned();
    tokio::task::spawn_blocking(move || {
        let failure = |err: io::Error| Failure::io(&err, &archive);
        let mut file = open_no_link(&file).map_err(failure)?;
        let meta = file.metadata().map_err(failure)?;
        if !meta.is_file() {
            return Err(Failure::new(
                AgentError::NotFound,
                format!("{archive} is not a file"),
            ));
        }
        let size = meta.len();
        file.seek(SeekFrom::Start(offset.min(size)))
            .map_err(failure)?;
        let mut data = Vec::new();
        file.take(u64::from(length.min(MAX_CHUNK)))
            .read_to_end(&mut data)
            .map_err(failure)?;
        Ok(AgentReply::BackupChunk { data, size })
    })
    .await
    .map_err(|e| failed("the read stopped", e))?
}

/// Opens a file to read, refusing a link in its place.
fn open_no_link(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Dumps the hub's database into `<backup root>/hub/`: `pg_dump` in the
/// container of Compose service `service` of `own`, the agent's Compose
/// project, then `pg_restore --list` on the dump. A dump that fails or does
/// not read back is deleted: the folder holds complete dumps only.
pub async fn dump_hub(
    fs: &HostFs,
    docker: &Docker,
    own: Option<&str>,
    id: Uuid,
    service: &str,
    user: &str,
    database: &str,
) -> AgentReply {
    dump(fs, docker, own, id, service, user, database)
        .await
        .unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

async fn dump(
    fs: &HostFs,
    docker: &Docker,
    own: Option<&str>,
    id: Uuid,
    service: &str,
    user: &str,
    database: &str,
) -> Result<AgentReply, Failure> {
    let Some(project) = own else {
        return Err(Failure::new(
            AgentError::NotFound,
            "the agent doesn't run in hinoko's Compose project",
        ));
    };
    let container = docker
        .service_container(project, service)
        .await?
        .ok_or_else(|| {
            Failure::new(
                AgentError::NotFound,
                format!("no running container of service {service} in Compose project {project}"),
            )
        })?;
    let name = format!(
        "{}-{}{DUMP_EXTENSION}",
        Timestamp::now().format(FILE_STAMP),
        id.simple()
    );
    let archive = paths::join(&paths::join(&backup_root(), HUB_FOLDER), &name);
    let file = fs.resolve(&archive)?;
    let dir = file
        .parent()
        .ok_or_else(|| failed("cannot write the dump", "no parent folder"))?
        .to_owned();
    let mut part = file.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    let out = {
        let part = part.clone();
        tokio::task::spawn_blocking(move || {
            private_dir(&dir)?;
            remove_leftovers(&dir, ".dump.part");
            private_file(&part)
        })
        .await
        .map_err(|e| failed("the dump stopped", e))?
        .map_err(|e| failed(&format!("cannot write {archive}"), e))?
    };
    let written = write_dump(docker, &container, out, &part, user, database).await;
    let renamed = match written {
        Ok(()) => tokio::fs::rename(&part, &file)
            .await
            .map_err(|e| failed(&format!("cannot write {archive}"), e)),
        Err(failure) => Err(failure),
    };
    if let Err(failure) = renamed {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(failure);
    }
    let size = tokio::fs::metadata(&file)
        .await
        .map_err(|e| Failure::io(&e, &archive))?
        .len();
    Ok(AgentReply::Dumped { archive, size })
}

/// Writes the dump to `part`, then reads it back with `pg_restore --list`.
async fn write_dump(
    docker: &Docker,
    container: &str,
    out: File,
    part: &Path,
    user: &str,
    database: &str,
) -> Result<(), Failure> {
    let mut out = tokio::fs::File::from_std(out);
    let dumped = docker
        .exec_piped(
            container,
            &[
                "pg_dump",
                "--format=custom",
                "--username",
                user,
                "--dbname",
                database,
            ],
            None::<tokio::io::Empty>,
            &mut out,
            DUMP_TIMEOUT,
        )
        .await?;
    out.sync_all()
        .await
        .map_err(|e| failed("cannot write the dump", e))?;
    drop(out);
    ended_well("pg_dump", &dumped)?;
    let input = tokio::fs::File::open(part)
        .await
        .map_err(|e| failed("cannot read the dump back", e))?;
    let checked = docker
        .exec_piped(
            container,
            &["pg_restore", "--list"],
            Some(input),
            &mut tokio::io::sink(),
            DUMP_TIMEOUT,
        )
        .await?;
    ended_well("pg_restore --list", &checked)
}

/// A failure unless the command exited with 0.
fn ended_well(command: &str, piped: &Piped) -> Result<(), Failure> {
    if piped.exit_code == Some(0) {
        return Ok(());
    }
    let status = piped.exit_code.map_or_else(
        || "it was stopped".to_owned(),
        |code| format!("exit code {code}"),
    );
    let said = if piped.stderr.is_empty() {
        status
    } else {
        format!("{status}: {}", piped.stderr)
    };
    Err(failed(&format!("{command} failed"), said))
}

fn failed(context: &str, err: impl std::fmt::Display) -> Failure {
    Failure::new(AgentError::Other, format!("{context}: {err}"))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

/// Where `archive` is, when it is a backup of this agent:
/// `<backup root>/<project>/<name>.tar.gz`, or a dump of the hub's database,
/// `<backup root>/hub/<name>.dump`.
fn archive_path(fs: &HostFs, archive: &str) -> Result<PathBuf, Failure> {
    let refused = || {
        Failure::new(
            AgentError::InvalidPath,
            format!("{archive}: not a backup of this server"),
        )
    };
    let path = paths::normalize(archive).ok_or_else(refused)?;
    let root = backup_root();
    let (folder, name) = path
        .strip_prefix(&root)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(refused)?;
    let plain = |part: &str| !part.is_empty() && !part.starts_with('.') && !part.contains('/');
    let extension = if folder == HUB_FOLDER {
        DUMP_EXTENSION
    } else {
        ARCHIVE_EXTENSION
    };
    if !plain(folder) || !plain(name) || !name.ends_with(extension) {
        return Err(refused());
    }
    fs.resolve(&path)
}

// ---------------------------------------------------------------- progress

/// Tells the hub how a backup or restore goes, twice a second at most. Fails
/// once the connection to the hub is gone, which stops the work: the hub has
/// marked it failed already.
struct Progress {
    out: UnboundedSender<AgentMessage>,
    backup: Uuid,
    step: BackupStep,
    done: u64,
    total: u64,
    sent: Option<Instant>,
}

impl Progress {
    fn new(out: UnboundedSender<AgentMessage>, backup: Uuid, total: u64) -> Self {
        Self {
            out,
            backup,
            step: BackupStep::Folder,
            done: 0,
            total,
            sent: None,
        }
    }

    /// Moves on to `step`, and says so at once.
    fn step(&mut self, step: BackupStep) {
        self.step = step;
        self.send();
    }

    fn add(&mut self, bytes: u64) -> io::Result<()> {
        self.done += bytes;
        if self.out.is_closed() {
            return Err(io::Error::other("the connection to the hub closed"));
        }
        if self.sent.is_none_or(|at| at.elapsed() >= PROGRESS_EVERY) {
            self.send();
        }
        Ok(())
    }

    fn send(&mut self) {
        let _ = self.out.send(AgentMessage::BackupProgress {
            backup: self.backup,
            step: self.step,
            done: self.done,
            total: self.total,
        });
        self.sent = Some(Instant::now());
    }
}

/// Reads exactly `left` bytes, as announced in the entry's header: a file that
/// grew meanwhile is cut, one that shrank is padded with zeros.
struct Exact<'a, R> {
    inner: R,
    left: u64,
    progress: &'a mut Progress,
}

impl<R: Read> Read for Exact<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = match self.inner.read(&mut buf[..max])? {
            0 => {
                buf[..max].fill(0);
                max
            }
            n => n,
        };
        self.left -= n as u64;
        self.progress.add(n as u64)?;
        Ok(n)
    }
}

// ---------------------------------------------------------------- writing

/// A folder archived under `name`.
struct Source {
    name: PathBuf,
    dir: PathBuf,
}

/// Bytes of the regular files under `root`, but `skip`.
fn tree_size(root: &Path, skip: &Path) -> u64 {
    let mut total = 0;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match fs::symlink_metadata(&path) {
                Ok(_) if path == skip => {}
                Ok(meta) if meta.is_dir() => pending.push(path),
                Ok(meta) if meta.is_file() => total += meta.len(),
                _ => {}
            }
        }
    }
    total
}

/// Writes the archive to `<file>.part`, then renames it: a backup is complete
/// or absent. Returns its size.
fn write_archive(
    file: &Path,
    manifest: &Manifest,
    sources: &[Source],
    skip: &Path,
    progress: &mut Progress,
) -> io::Result<u64> {
    let dir = file.parent().ok_or_else(|| invalid("no parent folder"))?;
    private_dir(dir)?;
    remove_leftovers(dir, ".tar.gz.part");
    let mut part = file.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    let written = write_entries(&part, manifest, sources, skip, progress)
        .and_then(|()| fs::rename(&part, file));
    if let Err(err) = written {
        let _ = fs::remove_file(&part);
        return Err(err);
    }
    Ok(fs::metadata(file)?.len())
}

/// Deletes the partial files (ending with `suffix`) an agent stopped
/// mid-backup left behind: one backup runs at a time per project, and one dump
/// of the hub's database, so none of them is still being written.
fn remove_leftovers(dir: &Path, suffix: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(suffix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn write_entries(
    part: &Path,
    manifest: &Manifest,
    sources: &[Source],
    skip: &Path,
    progress: &mut Progress,
) -> io::Result<()> {
    let file = private_file(part)?;
    let mut tar = Builder::new(GzEncoder::new(BufWriter::new(file), Compression::default()));
    let json = serde_json::to_vec_pretty(manifest)?;
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(json.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(u64::try_from(Timestamp::now().unix_seconds()).unwrap_or(0));
    tar.append_data(&mut header, MANIFEST, json.as_slice())?;
    for (index, source) in sources.iter().enumerate() {
        progress.step(if index == 0 {
            BackupStep::Folder
        } else {
            BackupStep::Volumes
        });
        append_tree(&mut tar, &source.name, &source.dir, skip, progress)?;
    }
    // Where it ended, whenever the last report was.
    progress.send();
    let file = tar
        .into_inner()?
        .finish()?
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    file.sync_all()
}

/// Appends `root` as `name`, and everything under it but `skip`. Links are
/// kept as links, never followed; sockets and devices are left out.
fn append_tree<W: Write>(
    tar: &mut Builder<W>,
    name: &Path,
    root: &Path,
    skip: &Path,
    progress: &mut Progress,
) -> io::Result<()> {
    // The folder itself (followed if it is a link): its owner and rights come back too.
    let meta = fs::metadata(root).map_err(|e| at(e, root))?;
    append_entry(tar, name, root, &meta, progress)?;
    let mut pending = vec![(root.to_path_buf(), name.to_path_buf())];
    while let Some((dir, name)) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            // Removed while the backup ran.
            Err(err) if err.kind() == ErrorKind::NotFound && dir != root => continue,
            Err(err) => return Err(at(err, &dir)),
        };
        let mut entries: Vec<_> = entries.collect::<Result<_, _>>().map_err(|e| at(e, &dir))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            if path == skip {
                continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(at(err, &path)),
            };
            let entry_name = name.join(entry.file_name());
            if append_entry(tar, &entry_name, &path, &meta, progress)? && meta.is_dir() {
                pending.push((path, entry_name));
            }
        }
    }
    Ok(())
}

/// Appends one folder, file or link; false when there is nothing to keep.
fn append_entry<W: Write>(
    tar: &mut Builder<W>,
    name: &Path,
    path: &Path,
    meta: &fs::Metadata,
    progress: &mut Progress,
) -> io::Result<bool> {
    let kind = meta.file_type();
    let mut header = Header::new_gnu();
    header.set_metadata_in_mode(meta, HeaderMode::Complete);
    if kind.is_dir() {
        header.set_entry_type(EntryType::Directory);
        header.set_size(0);
        tar.append_data(&mut header, name, io::empty())?;
    } else if kind.is_symlink() {
        let target = match fs::read_link(path) {
            Ok(target) => target,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(at(err, path)),
        };
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        tar.append_link(&mut header, name, target)?;
    } else if kind.is_file() {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(at(err, path)),
        };
        header.set_entry_type(EntryType::Regular);
        header.set_size(meta.len());
        let data = Exact {
            inner: file,
            left: meta.len(),
            progress,
        };
        tar.append_data(&mut header, name, data)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn at(err: io::Error, path: &Path) -> io::Error {
    io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}

/// Creates `dir` and its parents; only root reads it (backups hold secrets).
fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn private_file(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

// ---------------------------------------------------------------- restoring

fn open_archive(file: &Path) -> io::Result<Archive<GzDecoder<BufReader<File>>>> {
    Ok(Archive::new(GzDecoder::new(BufReader::new(File::open(
        file,
    )?))))
}

fn read_manifest(file: &Path) -> io::Result<Manifest> {
    let mut tar = open_archive(file)?;
    let mut entries = tar.entries()?;
    let mut first = entries.next().ok_or_else(|| invalid("empty archive"))??;
    if first.path()?.as_ref() != Path::new(MANIFEST) || first.size() > MAX_MANIFEST {
        return Err(invalid("not a hinoko backup"));
    }
    let mut json = Vec::new();
    first.read_to_end(&mut json)?;
    let manifest: Manifest =
        serde_json::from_slice(&json).map_err(|e| invalid(format!("unreadable manifest: {e}")))?;
    if manifest.format != FORMAT {
        return Err(invalid(format!(
            "made by a newer hinoko (format {})",
            manifest.format
        )));
    }
    if let Some(bad) = manifest
        .volumes
        .iter()
        .find(|v| !compose::is_volume_name(&v.name))
    {
        return Err(invalid(format!("invalid volume name {:?}", bad.name)));
    }
    Ok(manifest)
}

/// A folder put back from the entries under `name`.
struct Target {
    name: PathBuf,
    dir: PathBuf,
}

/// A folder extracted next to the one it replaces.
struct Staged {
    dir: PathBuf,
    staging: PathBuf,
    /// The staging folder is inside `dir`, which is a mount point or a link:
    /// its entries are moved, not the folder itself.
    inside: bool,
}

/// Extracts every target next to its folder.
fn extract(file: &Path, targets: &[Target], progress: &mut Progress) -> io::Result<Vec<Staged>> {
    let mut staged = Vec::with_capacity(targets.len());
    for target in targets {
        match stage(&target.dir) {
            Ok(s) => staged.push(s),
            Err(err) => {
                remove_staging(&staged);
                return Err(at(err, &target.dir));
            }
        }
    }
    match unpack(file, targets, &staged, progress) {
        Ok(()) => Ok(staged),
        Err(err) => {
            remove_staging(&staged);
            Err(err)
        }
    }
}

fn unpack(
    file: &Path,
    targets: &[Target],
    staged: &[Staged],
    progress: &mut Progress,
) -> io::Result<()> {
    let mut tar = open_archive(file)?;
    tar.set_preserve_permissions(true);
    // Owners come back only as root (like tar): anyone else may not give files away.
    tar.set_preserve_ownerships(running_as_root());
    tar.set_preserve_mtime(true);
    tar.set_unpack_xattrs(false);
    tar.set_overwrite(true);
    progress.step(BackupStep::Folder);
    let mut volumes = false;
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let parts = plain_parts(&path)?;
        let Some((index, rel)) = targets.iter().enumerate().find_map(|(i, target)| {
            let prefix: Vec<&OsStr> = target.name.iter().collect();
            parts.strip_prefix(prefix.as_slice()).map(|rel| (i, rel))
        }) else {
            // The manifest, or a volume left as it is.
            continue;
        };
        if index > 0 && !volumes {
            progress.step(BackupStep::Volumes);
            volumes = true;
        }
        let kind = entry.header().entry_type();
        let dir = kind.is_dir();
        if !(dir || kind.is_file() || kind.is_symlink()) {
            return Err(invalid(format!("{}: unsupported entry", path.display())));
        }
        let staging = &staged[index].staging;
        if rel.is_empty() {
            // The folder itself: its owner and rights.
            if !dir {
                return Err(invalid(format!("{}: not a folder", path.display())));
            }
            entry.unpack(staging)?;
            continue;
        }
        let dst = place(staging, rel, dir).map_err(|e| at(e, &path))?;
        let size = entry.size();
        entry.unpack(&dst)?;
        progress.add(size)?;
    }
    progress.send();
    Ok(())
}

/// The plain names `path` is made of: absolute paths and `..` are refused.
fn plain_parts(path: &Path) -> io::Result<Vec<&OsStr>> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::CurDir => {}
            _ => {
                return Err(invalid(format!(
                    "unsafe path in the archive: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(parts)
}

/// Where the entry `rel` goes under `staging`: its parents are real folders
/// (created when missing, never a link followed), and whatever an earlier entry
/// left at its place is removed.
fn place(staging: &Path, rel: &[&OsStr], dir: bool) -> io::Result<PathBuf> {
    let (last, parents) = rel.split_last().ok_or_else(|| invalid("empty path"))?;
    let mut path = staging.to_path_buf();
    for part in parents {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(invalid("a parent is not a folder")),
            Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir(&path)?,
            Err(err) => return Err(err),
        }
    }
    path.push(last);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && !(dir && meta.is_dir())
    {
        remove_any(&path)?;
    }
    Ok(path)
}

/// Prepares an empty folder to extract `dir` into, on the same file system.
fn stage(dir: &Path) -> io::Result<Staged> {
    let inside = is_mount_point(dir)
        || fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_symlink());
    let staging = if inside {
        dir.join(".hinoko-restore")
    } else {
        sibling(dir, "restore")?
    };
    if let Some(parent) = staging.parent() {
        fs::create_dir_all(parent)?;
    }
    // Left by an interrupted restore.
    remove_any(&staging)?;
    fs::create_dir(&staging)?;
    Ok(Staged {
        dir: dir.to_path_buf(),
        staging,
        inside,
    })
}

/// `.<name>.hinoko-<what>` next to `dir`.
fn sibling(dir: &Path, what: &str) -> io::Result<PathBuf> {
    let name = dir
        .file_name()
        .ok_or_else(|| invalid("cannot restore the root folder"))?;
    let mut sibling = OsString::from(".");
    sibling.push(name);
    sibling.push(format!(".hinoko-{what}"));
    Ok(dir.with_file_name(sibling))
}

#[cfg(unix)]
fn is_mount_point(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::symlink_metadata(dir), dir.parent()) {
        (Ok(meta), Some(parent)) => fs::metadata(parent).is_ok_and(|p| p.dev() != meta.dev()),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_mount_point(_dir: &Path) -> bool {
    false
}

/// Puts every staged folder in place; returns the replaced folders, to remove.
fn swap_all(staged: &[Staged]) -> io::Result<Vec<PathBuf>> {
    let mut replaced = Vec::new();
    for (index, s) in staged.iter().enumerate() {
        match swap(s) {
            Ok(old) => replaced.extend(old),
            Err(err) => {
                remove_staging(&staged[index..]);
                return Err(at(err, &s.dir));
            }
        }
    }
    Ok(replaced)
}

fn swap(s: &Staged) -> io::Result<Option<PathBuf>> {
    if s.inside {
        for entry in fs::read_dir(&s.dir)? {
            let path = entry?.path();
            if path != s.staging {
                remove_any(&path)?;
            }
        }
        for entry in fs::read_dir(&s.staging)? {
            let entry = entry?;
            fs::rename(entry.path(), s.dir.join(entry.file_name()))?;
        }
        copy_owner_and_mode(&s.staging, &s.dir)?;
        fs::remove_dir(&s.staging)?;
        return Ok(None);
    }
    let replaced = sibling(&s.dir, "replaced")?;
    remove_any(&replaced)?;
    let existed = fs::symlink_metadata(&s.dir).is_ok();
    if existed {
        fs::rename(&s.dir, &replaced)?;
    }
    if let Err(err) = fs::rename(&s.staging, &s.dir) {
        if existed {
            let _ = fs::rename(&replaced, &s.dir);
        }
        return Err(err);
    }
    Ok(existed.then_some(replaced))
}

#[cfg(unix)]
fn copy_owner_and_mode(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(from)?;
    if running_as_root() {
        std::os::unix::fs::chown(to, Some(meta.uid()), Some(meta.gid()))?;
    }
    fs::set_permissions(to, meta.permissions())
}

#[cfg(not(unix))]
fn copy_owner_and_mode(_from: &Path, _to: &Path) -> io::Result<()> {
    Ok(())
}

/// Whether the agent runs as root (as it does on servers), and so may set owners:
/// `/proc/self` belongs to the process's user.
#[cfg(unix)]
fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

#[cfg(not(unix))]
fn running_as_root() -> bool {
    false
}

fn remove_any(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_staging(staged: &[Staged]) {
    for s in staged {
        if let Err(err) = remove_any(&s.staging) {
            tracing::warn!(dir = %s.staging.display(), %err, "cannot remove a staging folder");
        }
    }
}

async fn discard(staged: Vec<Staged>) {
    let _ = tokio::task::spawn_blocking(move || remove_staging(&staged)).await;
}

#[cfg(test)]
mod tests;
