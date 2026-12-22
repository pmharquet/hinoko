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
    deploy::Deployments,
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
/// set) into `<backup root>/<project>/`.
pub async fn backup(
    fs: &HostFs,
    id: Uuid,
    project: Uuid,
    path: &str,
    stack: bool,
    out: &UnboundedSender<AgentMessage>,
) -> Result<AgentReply, Failure> {
    let dir = fs.resolve(path)?;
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
    for volume in &volumes {
        sources.push(Source {
            name: Path::new(VOLUMES).join(&volume.name),
            dir: fs.resolve(&volume.mountpoint)?,
        });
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
/// while a deployment, a version switch or another restore runs in the folder,
/// in one inside it or in one around it.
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
    let _claim = deployments.claim_whole(&target)?;
    let manifest = {
        let file = file.clone();
        tokio::task::spawn_blocking(move || read_manifest(&file))
            .await
            .map_err(|e| failed("the restore stopped", e))?
            .map_err(|e| failed(&format!("cannot read {archive}"), e))?
    };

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
        for volume in &manifest.volumes {
            let found = docker
                .volume_or_create(volume)
                .await
                .map_err(|e| failed(&format!("cannot prepare volume {}", volume.name), e))?;
            targets.push(Target {
                name: Path::new(VOLUMES).join(&volume.name),
                dir: fs.resolve(&found.mountpoint)?,
            });
        }
    }

    let progress = Progress::new(out.clone(), id, manifest.bytes);
    let (staged, mut progress) = tokio::task::spawn_blocking(move || {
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
    let swapped = tokio::task::spawn_blocking(move || swap_all(&staged))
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
mod tests {
    use super::*;

    /// A server root in a temporary folder.
    struct Server {
        root: PathBuf,
        fs: HostFs,
    }

    impl Server {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("hinoko-backups-{}", Uuid::new_v4()));
            fs::create_dir_all(&root).unwrap();
            Self {
                fs: HostFs::new(root.clone()),
                root,
            }
        }

        fn path(&self, path: &str) -> PathBuf {
            self.root.join(path.trim_start_matches('/'))
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.path(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// Every file under `dir` with its content; links as `-> target`.
    fn contents(dir: &Path) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(current) = pending.pop() {
            for entry in fs::read_dir(&current).unwrap() {
                let path = entry.unwrap().path();
                let rel = path
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&path).unwrap();
                    found.push((rel, format!("-> {}", target.display())));
                } else if meta.is_dir() {
                    found.push((format!("{rel}/"), String::new()));
                    pending.push(path);
                } else {
                    found.push((rel, fs::read_to_string(&path).unwrap()));
                }
            }
        }
        found.sort();
        found
    }

    async fn back_up(server: &Server, path: &str) -> (String, u64, FolderOnly) {
        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        let project = Uuid::new_v4();
        match backup(&server.fs, Uuid::new_v4(), project, path, false, &out)
            .await
            .unwrap()
        {
            AgentReply::BackedUp {
                archive,
                size,
                volumes,
                folder_only: Some(folder_only),
                ..
            } => {
                assert!(volumes.is_empty());
                assert!(archive.starts_with(&format!("{DEFAULT_DIR}/{project}/")));
                (archive, size, folder_only)
            }
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    #[tokio::test]
    async fn restores_the_folder_as_it_was() {
        let server = Server::new();
        server.write("/srv/app/README.md", "hello");
        server.write("/srv/app/src/main.rs", "fn main() {}");
        server.write("/srv/app/.env", "SECRET=1");
        fs::create_dir_all(server.path("/srv/app/empty")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("src/main.rs", server.path("/srv/app/link")).unwrap();
        let before = contents(&server.path("/srv/app"));

        let (archive, size, folder_only) = back_up(&server, "/srv/app").await;
        assert_eq!(folder_only, FolderOnly::OwnStack);
        let file = server.fs.resolve(&archive).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().len(), size);
        assert!(!file.with_extension("gz.part").exists());

        server.write("/srv/app/README.md", "changed");
        server.write("/srv/app/added.txt", "new");
        fs::remove_dir_all(server.path("/srv/app/src")).unwrap();

        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        let reply = restore(
            &server.fs,
            &Deployments::default(),
            Uuid::new_v4(),
            "/srv/app",
            &archive,
            false,
            &out,
        )
        .await
        .unwrap();
        assert!(matches!(reply, AgentReply::Restored));
        assert_eq!(contents(&server.path("/srv/app")), before);
        // Nothing left next to it but the replaced folder, removed in the background.
        let leftovers: Vec<_> = fs::read_dir(server.path("/srv"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "app" && n != ".app.hinoko-replaced")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        assert!(matches!(
            delete(&server.fs, &archive).unwrap(),
            AgentReply::Deleted
        ));
        assert!(!file.exists() && !file.parent().unwrap().exists());
        // Deleting again is fine.
        delete(&server.fs, &archive).unwrap();
    }

    #[tokio::test]
    async fn restores_a_folder_that_was_removed() {
        let server = Server::new();
        server.write("/srv/app/a.txt", "a");
        let (archive, _, _) = back_up(&server, "/srv/app").await;
        fs::remove_dir_all(server.path("/srv/app")).unwrap();
        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        restore(
            &server.fs,
            &Deployments::default(),
            Uuid::new_v4(),
            "/srv/app",
            &archive,
            false,
            &out,
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read_to_string(server.path("/srv/app/a.txt")).unwrap(),
            "a"
        );
    }

    #[tokio::test]
    async fn a_restore_holds_its_folder_until_it_ends() {
        let server = Server::new();
        server.write("/srv/app/a.txt", "before");
        let (archive, _, _) = back_up(&server, "/srv/app").await;
        server.write("/srv/app/a.txt", "after");
        let app = server.fs.resolve("/srv/app").unwrap();
        let deployments = Deployments::default();
        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        let restore = || {
            restore(
                &server.fs,
                &deployments,
                Uuid::nil(),
                "/srv/app",
                &archive,
                false,
                &out,
            )
        };
        let read = || fs::read_to_string(app.join("a.txt")).unwrap();

        // The commands of a deployment the hub lost still run there.
        {
            let _deployment = deployments.claim(&app).unwrap();
            let refused = restore().await.unwrap_err();
            assert_eq!(refused.code, AgentError::DeployRunning);
        }
        assert_eq!(read(), "after");

        // Nothing starts there from its first step to its last.
        let mut running = std::pin::pin!(restore());
        let mut checks = 0;
        let reply = loop {
            tokio::select! {
                biased;
                reply = &mut running => break reply.unwrap(),
                () = tokio::task::yield_now() => {
                    let refused = deployments.claim(&app).err().expect("the folder is held");
                    assert_eq!(refused.code, AgentError::DeployRunning);
                    checks += 1;
                }
            }
        };
        assert!(matches!(reply, AgentReply::Restored) && checks > 0);
        assert_eq!(read(), "before");
        assert!(deployments.claim(&app).is_ok());
    }

    #[tokio::test]
    async fn reports_progress_and_skips_its_own_folder() {
        let server = Server::new();
        // A project holding the backup folder: it is not archived into itself.
        server.write("/var/data.txt", "0123456789");
        server.write("/var/backups/hinoko/old/x.tar.gz", "old backup");
        let (out, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let reply = backup(&server.fs, Uuid::nil(), Uuid::nil(), "/var", false, &out)
            .await
            .unwrap();
        let AgentReply::BackedUp { archive, .. } = reply else {
            panic!("not backed up")
        };
        drop(out);
        let mut last = None;
        while let Some(AgentMessage::BackupProgress { done, total, .. }) = rx.recv().await {
            last = Some((done, total));
        }
        assert_eq!(last, Some((10, 10)));
        let names = archive_names(&server.fs.resolve(&archive).unwrap());
        assert_eq!(names[0], MANIFEST);
        assert!(names.iter().any(|n| n == "folder/data.txt"));
        assert!(!names.iter().any(|n| n.contains("hinoko/")), "{names:?}");

        // The backup folder would go away with the folder: refused.
        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        let deployments = Deployments::default();
        let refused = restore(
            &server.fs,
            &deployments,
            Uuid::nil(),
            "/var",
            &archive,
            false,
            &out,
        )
        .await;
        assert!(matches!(
            refused,
            Err(Failure {
                code: AgentError::InvalidPath,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn stops_when_the_hub_is_gone() {
        let server = Server::new();
        server.write("/srv/app/big.bin", &"x".repeat(200_000));
        let (out, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        let result = backup(
            &server.fs,
            Uuid::nil(),
            Uuid::nil(),
            "/srv/app",
            false,
            &out,
        )
        .await;
        assert!(result.is_err());
        let folder = server.path(&format!("{DEFAULT_DIR}/{}", Uuid::nil()));
        assert_eq!(
            fs::read_dir(&folder).unwrap().count(),
            0,
            "no partial file left"
        );

        // One left by an agent killed mid-backup goes with the next backup.
        let leftover = folder.join("20260101-000000-x.tar.gz.part");
        fs::write(&leftover, "half").unwrap();
        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        backup(
            &server.fs,
            Uuid::new_v4(),
            Uuid::nil(),
            "/srv/app",
            false,
            &out,
        )
        .await
        .unwrap();
        assert!(!leftover.exists());
    }

    fn archive_names(file: &Path) -> Vec<String> {
        let mut tar = open_archive(file).unwrap();
        tar.entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    /// Writes an archive made of `entries` (name, type, data or link target)
    /// where a backup of `/srv/app` would be.
    fn forge(server: &Server, entries: &[(&str, EntryType, &str)]) -> String {
        let archive = format!("{DEFAULT_DIR}/{}/forged.tar.gz", Uuid::nil());
        let file = server.fs.resolve(&archive).unwrap();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let mut tar = Builder::new(GzEncoder::new(
            File::create(&file).unwrap(),
            Compression::fast(),
        ));
        let manifest = serde_json::to_vec(&Manifest {
            format: FORMAT,
            path: "/srv/app".into(),
            created_at: String::new(),
            bytes: 0,
            compose_project: None,
            volumes: Vec::new(),
        })
        .unwrap();
        let mut header = Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o600);
        tar.append_data(&mut header, MANIFEST, manifest.as_slice())
            .unwrap();
        for (name, kind, data) in entries {
            // Raw names, as a forged archive would have them (`set_path` refuses `..`).
            let mut header = Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_mode(if kind.is_dir() { 0o755 } else { 0o644 });
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            let old = header.as_old_mut();
            old.name[..name.len()].copy_from_slice(name.as_bytes());
            let link = kind.is_symlink() || kind.is_hard_link();
            if link {
                old.linkname[..data.len()].copy_from_slice(data.as_bytes());
            }
            let body = if link { "" } else { *data };
            header.set_size(body.len() as u64);
            header.set_cksum();
            tar.append(&header, body.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        archive
    }

    async fn restore_forged(
        server: &Server,
        entries: &[(&str, EntryType, &str)],
    ) -> Result<AgentReply, Failure> {
        let archive = forge(server, entries);
        let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
        let deployments = Deployments::default();
        restore(
            &server.fs,
            &deployments,
            Uuid::nil(),
            "/srv/app",
            &archive,
            false,
            &out,
        )
        .await
    }

    #[tokio::test]
    async fn refuses_paths_out_of_the_folder() {
        let server = Server::new();
        server.write("/srv/app/keep.txt", "kept");
        for name in [
            "folder/../../escaped.txt",
            "/folder/abs.txt",
            "folder/a/../../../x",
        ] {
            let result = restore_forged(
                &server,
                &[
                    ("folder", EntryType::Directory, ""),
                    (name, EntryType::Regular, "evil"),
                ],
            )
            .await;
            assert!(result.is_err(), "{name} accepted");
        }
        // Nothing changed, nothing written outside.
        assert_eq!(
            fs::read_to_string(server.path("/srv/app/keep.txt")).unwrap(),
            "kept"
        );
        assert!(!server.path("/escaped.txt").exists() && !server.path("/srv/escaped.txt").exists());
        assert!(!server.path("/srv/.app.hinoko-restore").exists());
    }

    #[tokio::test]
    async fn refuses_hard_links_and_devices() {
        let server = Server::new();
        server.write("/srv/app/keep.txt", "kept");
        for kind in [EntryType::Link, EntryType::Char, EntryType::Fifo] {
            let result = restore_forged(
                &server,
                &[
                    ("folder", EntryType::Directory, ""),
                    ("folder/x", kind, "/etc/passwd"),
                ],
            )
            .await;
            assert!(result.is_err(), "{kind:?} accepted");
        }
        assert_eq!(
            fs::read_to_string(server.path("/srv/app/keep.txt")).unwrap(),
            "kept"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn never_writes_through_a_link() {
        let server = Server::new();
        server.write("/srv/app/keep.txt", "kept");
        fs::create_dir_all(server.path("/outside")).unwrap();
        let result = restore_forged(
            &server,
            &[
                ("folder", EntryType::Directory, ""),
                (
                    "folder/out",
                    EntryType::Symlink,
                    server.path("/outside").to_str().unwrap(),
                ),
                ("folder/out/pwned.txt", EntryType::Regular, "evil"),
            ],
        )
        .await;
        assert!(result.is_err());
        assert!(!server.path("/outside/pwned.txt").exists());
        assert_eq!(
            fs::read_to_string(server.path("/srv/app/keep.txt")).unwrap(),
            "kept"
        );

        // A link alone, even pointing outside, is kept as a link.
        restore_forged(
            &server,
            &[
                ("folder", EntryType::Directory, ""),
                ("folder/out", EntryType::Symlink, "/etc"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read_link(server.path("/srv/app/out")).unwrap(),
            Path::new("/etc")
        );
    }

    #[test]
    fn accepts_only_its_own_backups() {
        let fs = HostFs::new(PathBuf::from("/host"));
        let id = Uuid::nil();
        assert_eq!(
            archive_path(&fs, &format!("/var/backups/hinoko/{id}/a.tar.gz")).unwrap(),
            PathBuf::from(format!("/host/var/backups/hinoko/{id}/a.tar.gz"))
        );
        for bad in [
            "/etc/passwd",
            "/var/backups/hinoko/a.tar.gz",
            "/var/backups/hinoko/x/../../../etc/shadow.tar.gz",
            "/var/backups/hinoko/x/y/z.tar.gz",
            "/var/backups/hinoko/x/notes.txt",
            "/var/backups/hinoko/x/.tar.gz",
            "/var/backups/hinoko-other/x/a.tar.gz",
            "relative/a.tar.gz",
        ] {
            assert!(archive_path(&fs, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn accepts_the_hub_s_dumps() {
        let fs = HostFs::new(PathBuf::from("/host"));
        assert_eq!(
            archive_path(&fs, "/var/backups/hinoko/hub/20261214-030000-ab.dump").unwrap(),
            PathBuf::from("/host/var/backups/hinoko/hub/20261214-030000-ab.dump")
        );
        for bad in [
            "/var/backups/hinoko/hub/a.tar.gz",
            "/var/backups/hinoko/hub/a.dump.part",
            "/var/backups/hinoko/hub/.dump",
            "/var/backups/hinoko/x/a.dump",
            "/var/backups/hinoko/hub/x/a.dump",
        ] {
            assert!(archive_path(&fs, bad).is_err(), "{bad}");
        }
    }

    async fn chunk(fs: &HostFs, archive: &str, offset: u64, length: u32) -> (Vec<u8>, u64) {
        match read(fs, archive, offset, length).await.unwrap() {
            AgentReply::BackupChunk { data, size } => (data, size),
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    #[tokio::test]
    async fn sends_a_backup_by_chunks() {
        let server = Server::new();
        let archive = format!("/var/backups/hinoko/{}/a.tar.gz", Uuid::new_v4());
        server.write(&archive, "0123456789");
        assert_eq!(
            chunk(&server.fs, &archive, 0, 4).await,
            (b"0123".to_vec(), 10)
        );
        assert_eq!(
            chunk(&server.fs, &archive, 8, 4).await,
            (b"89".to_vec(), 10)
        );
        assert_eq!(chunk(&server.fs, &archive, 20, 4).await, (Vec::new(), 10));
        let missing = format!("/var/backups/hinoko/{}/b.tar.gz", Uuid::new_v4());
        assert!(matches!(
            read(&server.fs, &missing, 0, 4).await,
            Err(Failure {
                code: AgentError::NotFound,
                ..
            })
        ));
        assert!(matches!(
            read(&server.fs, "/etc/passwd", 0, 4).await,
            Err(Failure {
                code: AgentError::InvalidPath,
                ..
            })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sends_no_file_through_a_link() {
        let server = Server::new();
        server.write("/etc/shadow", "root:secret");
        let archive = "/var/backups/hinoko/hub/a.dump";
        fs::create_dir_all(server.path("/var/backups/hinoko/hub")).unwrap();
        std::os::unix::fs::symlink(server.path("/etc/shadow"), server.path(archive)).unwrap();
        assert!(read(&server.fs, archive, 0, 100).await.is_err());
    }

    /// A Docker with one running container, `db1`, of service `db` in
    /// Compose project `hinoko`: its `pg_dump` prints `dump` and exits with
    /// `exit_code`; its `pg_restore --list` reads its input and exits with 0
    /// only when it starts like a dump.
    #[cfg(unix)]
    mod postgres {
        use std::{
            convert::Infallible,
            sync::{Arc, Mutex},
        };

        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::{
            Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
        };
        use hyper_util::rt::TokioIo;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixListener,
        };

        use super::*;

        pub struct Postgres {
            dump: Vec<u8>,
            exit_code: i32,
            /// What `pg_restore` read, once it read it all.
            pub restored: Mutex<Option<Vec<u8>>>,
        }

        pub fn docker(dump: &[u8], exit_code: i32) -> (Docker, Arc<Postgres>) {
            let dir = std::env::temp_dir().join(format!("hinoko-fake-pg-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("docker.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let pg = Arc::new(Postgres {
                dump: dump.to_vec(),
                exit_code,
                restored: Mutex::new(None),
            });
            let kept = pg.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let pg = kept.clone();
                    let service = service_fn(move |request| answer(pg.clone(), request));
                    tokio::spawn(
                        http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades(),
                    );
                }
            });
            (Docker::at(socket), pg)
        }

        /// A frame of Docker's multiplexed output: 1 for stdout, 2 for stderr.
        fn frame(stream: u8, data: &[u8]) -> Vec<u8> {
            let mut frame = vec![stream, 0, 0, 0];
            frame.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(data);
            frame
        }

        fn json(status: u16, body: &str) -> Result<Response<Full<Bytes>>, Infallible> {
            Ok(Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body.to_owned())))
                .unwrap())
        }

        fn upgraded() -> Result<Response<Full<Bytes>>, Infallible> {
            Ok(Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "Upgrade")
                .header("upgrade", "tcp")
                .body(Full::default())
                .unwrap())
        }

        async fn answer(
            pg: Arc<Postgres>,
            mut request: Request<Incoming>,
        ) -> Result<Response<Full<Bytes>>, Infallible> {
            let call = format!("{} {}", request.method(), request.uri().path());
            let query = request.uri().query().unwrap_or_default().to_owned();
            let upgrade = hyper::upgrade::on(&mut request);
            let body = request.into_body().collect().await.unwrap().to_bytes();
            match call.as_str() {
                "GET /containers/json" => {
                    let ours = query.contains("com.docker.compose.project%3Dhinoko%22")
                        && query.contains("com.docker.compose.service%3Ddb%22");
                    json(
                        200,
                        if ours {
                            r#"[{"Id":"db1","Names":["/hinoko-db-1"]}]"#
                        } else {
                            "[]"
                        },
                    )
                }
                "POST /containers/db1/exec" => {
                    let config: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(config["Tty"], false);
                    match config["Cmd"][0].as_str() {
                        Some("pg_dump") => {
                            assert_eq!(
                                config["Cmd"],
                                serde_json::json!([
                                    "pg_dump",
                                    "--format=custom",
                                    "--username",
                                    "hinoko",
                                    "--dbname",
                                    "hinoko"
                                ])
                            );
                            json(201, r#"{"Id":"dump"}"#)
                        }
                        _ => {
                            assert_eq!(config["Cmd"], serde_json::json!(["pg_restore", "--list"]));
                            assert_eq!(config["AttachStdin"], true);
                            json(201, r#"{"Id":"restore"}"#)
                        }
                    }
                }
                "POST /exec/dump/start" => {
                    tokio::spawn(async move {
                        let mut io = TokioIo::new(upgrade.await.unwrap());
                        let (head, tail) = pg.dump.split_at(pg.dump.len() / 2);
                        io.write_all(&frame(1, head)).await.unwrap();
                        io.write_all(&frame(2, b"pg_dump: reading schemas\n"))
                            .await
                            .unwrap();
                        io.write_all(&frame(1, tail)).await.unwrap();
                        if pg.exit_code != 0 {
                            io.write_all(&frame(2, b"pg_dump: error: connection lost"))
                                .await
                                .unwrap();
                        }
                        io.shutdown().await.unwrap();
                    });
                    upgraded()
                }
                "GET /exec/dump/json" => json(
                    200,
                    &format!(r#"{{"Running":false,"ExitCode":{}}}"#, pg.exit_code),
                ),
                "POST /exec/restore/start" => {
                    tokio::spawn(async move {
                        let mut io = TokioIo::new(upgrade.await.unwrap());
                        let mut read = Vec::new();
                        io.read_to_end(&mut read).await.unwrap();
                        let valid = read.starts_with(b"PGDMP");
                        *pg.restored.lock().unwrap() = Some(read);
                        if valid {
                            io.write_all(&frame(1, b";\n; Archive created at 2026-12-14\n"))
                                .await
                                .unwrap();
                        } else {
                            io.write_all(&frame(
                                2,
                                b"pg_restore: error: input file does not appear to be a valid archive",
                            ))
                            .await
                            .unwrap();
                        }
                        io.shutdown().await.unwrap();
                    });
                    upgraded()
                }
                "GET /exec/restore/json" => {
                    let state = match pg.restored.lock().unwrap().as_deref() {
                        None => r#"{"Running":true,"ExitCode":null}"#,
                        Some(read) if read.starts_with(b"PGDMP") => {
                            r#"{"Running":false,"ExitCode":0}"#
                        }
                        Some(_) => r#"{"Running":false,"ExitCode":1}"#,
                    };
                    json(200, state)
                }
                _ => json(404, r#"{"message":"page not found"}"#),
            }
        }
    }

    #[cfg(unix)]
    fn hub_dumps(server: &Server) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(server.path("/var/backups/hinoko/hub"))
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dumps_the_hub_s_database_and_reads_it_back() {
        use std::os::unix::fs::PermissionsExt;

        let server = Server::new();
        let dump = b"PGDMP\x01\x0f\x00 a whole database".repeat(10_000);
        let (docker, pg) = postgres::docker(&dump, 0);
        let id = Uuid::new_v4();
        let reply = dump_hub(
            &server.fs,
            &docker,
            Some("hinoko"),
            id,
            "db",
            "hinoko",
            "hinoko",
        )
        .await;
        let AgentReply::Dumped { archive, size } = reply else {
            panic!("unexpected reply: {reply:?}");
        };
        assert!(archive.starts_with("/var/backups/hinoko/hub/"), "{archive}");
        assert!(
            archive.ends_with(&format!("-{}.dump", id.simple())),
            "{archive}"
        );
        assert_eq!(size, dump.len() as u64);
        assert_eq!(fs::read(server.path(&archive)).unwrap(), dump);
        assert_eq!(
            pg.restored.lock().unwrap().as_deref(),
            Some(&dump[..]),
            "read back whole"
        );
        let mode = |path: &str| {
            fs::metadata(server.path(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(&archive), 0o600);
        assert_eq!(mode("/var/backups/hinoko/hub"), 0o700);
        assert_eq!(hub_dumps(&server).len(), 1, "no partial file left");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_or_unreadable_dump_leaves_no_file() {
        let server = Server::new();
        let (docker, _) = postgres::docker(b"PGDMP good", 0);
        let reply = dump_hub(
            &server.fs,
            &docker,
            Some("hinoko"),
            Uuid::new_v4(),
            "db",
            "hinoko",
            "hinoko",
        )
        .await;
        assert!(matches!(reply, AgentReply::Dumped { .. }), "{reply:?}");
        let good = hub_dumps(&server);

        let (docker, _) = postgres::docker(b"PGDMP cut short", 1);
        let reply = dump_hub(
            &server.fs,
            &docker,
            Some("hinoko"),
            Uuid::new_v4(),
            "db",
            "hinoko",
            "hinoko",
        )
        .await;
        let AgentReply::Error { message, .. } = reply else {
            panic!("unexpected reply: {reply:?}");
        };
        assert!(
            message.starts_with("pg_dump failed: exit code 1"),
            "{message}"
        );
        assert!(message.contains("connection lost"), "{message}");
        assert_eq!(hub_dumps(&server), good);

        let (docker, pg) = postgres::docker(b"not a dump", 0);
        let reply = dump_hub(
            &server.fs,
            &docker,
            Some("hinoko"),
            Uuid::new_v4(),
            "db",
            "hinoko",
            "hinoko",
        )
        .await;
        let AgentReply::Error { message, .. } = reply else {
            panic!("unexpected reply: {reply:?}");
        };
        assert!(
            message.starts_with("pg_restore --list failed: exit code 1"),
            "{message}"
        );
        assert_eq!(
            pg.restored.lock().unwrap().as_deref(),
            Some(&b"not a dump"[..])
        );
        assert_eq!(hub_dumps(&server), good, "the good dump stays, alone");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dumps_only_its_own_compose_project_s_database() {
        let server = Server::new();
        let (docker, _) = postgres::docker(b"PGDMP", 0);
        for own in [None, Some("other")] {
            let reply = dump_hub(
                &server.fs,
                &docker,
                own,
                Uuid::new_v4(),
                "db",
                "hinoko",
                "hinoko",
            )
            .await;
            assert!(
                matches!(
                    reply,
                    AgentReply::Error {
                        code: AgentError::NotFound,
                        ..
                    }
                ),
                "{reply:?}"
            );
        }
        assert!(hub_dumps(&server).is_empty());
    }
}
