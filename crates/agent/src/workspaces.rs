//! AI workspaces: a clone of a project's repository where an AI agent
//! works, in a container of its own, driven from hinoko's terminal.
//!
//! Each workspace has a folder in `HINOKO_WORKSPACE_DIR`
//! (`/var/lib/hinoko/workspaces` by default, a path on the server), named
//! after its id and owned by root, holding `repo`, the clone, and `state/<n>`,
//! the folders of the AI agent's home kept with it (its sign-in, its history).
//! Those belong to the harness's user (uid and gid 60317), which no user of
//! the server has, and are the only folders the container mounts: never the
//! server's root, hinoko's volumes, the Docker socket (unless the hub asks
//! for it, which is root access to the server) nor the agent's settings.
//!
//! The container (`hinoko-workspace-<id>`) runs as that user, without any
//! capability nor a way to gain one, within its CPU, memory and process
//! limits, on a network of its own (`hinoko-workspaces`) with no published
//! port, where containers can't reach each other and the firewall drops what
//! goes to the cloud's metadata addresses (`Firewall::guard_workspaces`). Its
//! image's entrypoint starts tmux: a terminal attaches to its session
//! (`terminal`), which outlives it.
//!
//! The AI agent can write anything in the clone, its `.git` included, so
//! every git command on it runs in the container: the clone, status, diff,
//! commit and push. git on the server never runs in the workspaces' folder,
//! nor a deployment, nor a project's scan ([`refuse_inside`]), so a
//! `core.fsmonitor` or a hook the AI agent writes runs nowhere but in its
//! container.

// Elsewhere than on Unix no workspace is made: most of this module goes unused.
#![cfg_attr(not(unix), allow(dead_code))]

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use futures_util::future::BoxFuture;
use hinoko_protocol::{
    AgentError, AgentReply, AgentRequest, ChangedFile, CommitInfo, ContainerAction, ContainerState,
    FileChange, GitCredential, MAX_COMMIT_MESSAGE, MAX_STATE_DIRS, MAX_WORKSPACE_VARS,
    WORKSPACE_BRANCH_PREFIX, WorkspaceDiff, WorkspaceInfo, WorkspaceSpec, WorkspaceStatus,
    is_branch_name, is_workspace_var,
    paths::{self, is_clone_url, strip_credentials},
    state_dir, workspace_container,
};
use serde_json::{Value, json};
use tokio::io::AsyncWrite;
use uuid::Uuid;

use crate::{
    docker::Docker,
    files::{Failure, HostFs},
    git, install,
    proxy::{self, DataMount},
};

/// Where workspaces go on the server, unless `HINOKO_WORKSPACE_DIR` names
/// another folder.
const DEFAULT_DIR: &str = "/var/lib/hinoko/workspaces";
/// The harness's user, who owns the clones: above the users of a server
/// (`UID_MAX`, 60000) and below systemd's dynamic ones (61184).
pub const UID: u32 = 60317;
pub const GID: u32 = 60317;
/// Labels telling a workspace's container from any other.
/// Left in the folder of a workspace removed with its files kept, so the
/// sweep of unknown folders leaves it for its owner to delete. Starting the
/// workspace again takes it away.
const KEPT_MARK: &str = ".hinoko-removed";

const ROLE_LABEL: &str = "hinoko.role";
const ROLE: &str = "workspace";
const ID_LABEL: &str = "hinoko.workspace";
/// The network of every workspace, and its bridge on the server.
pub const NETWORK: &str = "hinoko-workspaces";
pub const BRIDGE: &str = "hinoko-ws";
/// Where the clone and the home are in the container.
pub const CLONE: &str = "/workspace";
const HOME: &str = "/home/hinoko";
/// Longest pull of an image: the harness's is over a gigabyte.
const PULL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest clone.
const CLONE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest git command on the clone, and longest push.
const GIT_TIMEOUT: Duration = Duration::from_secs(60);
const PUSH_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Most of a patch sent, in JSON, escapes included: the hub reads frames of
/// up to 16 MiB, and a control character takes six bytes there.
const MAX_DIFF: usize = 4 << 20;
/// Most of `git status` read, and most of it sent in JSON; most files listed.
const MAX_STATUS: usize = 4 << 20;
const MAX_FILES: usize = 1_000;
/// What a listed file adds to the JSON besides its paths: keys, quotes and
/// its change.
const FILE_OVERHEAD: usize = 64;
/// What a workspace may ask of the server, at most and at least.
const CPUS: (u32, u32) = (100, 64_000);
const MEMORY_MB: (u32, u32) = (256, 256 << 10);
const PIDS: (u32, u32) = (64, 65_536);
/// What the container's output keeps: tmux prints nothing, git little.
const LOG_MAX_SIZE: &str = "1m";

/// Pins git's output whatever the clone's config says, and keeps it from
/// waiting for a password or a pager.
const GIT_ENV: &[&str] = &["LC_ALL=C", "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat"];

/// The changes since the last commit, untracked files included, without
/// touching the clone's index: a copy of it gets every file.
const DIFF: &str = r#"set -e
index=$(mktemp)
trap 'rm -f "$index"' EXIT
cp "$(git rev-parse --git-path index)" "$index" 2>/dev/null || :
export GIT_INDEX_FILE="$index"
git add --all
if git rev-parse -q --verify HEAD >/dev/null; then base=HEAD; else base=$(git hash-object -t tree /dev/null); fi
git -c color.ui=false diff --cached --no-color --no-ext-diff --no-textconv --find-renames "$base""#;
/// Commits every change, the message on standard input, without hooks.
const COMMIT: &str = r#"set -e
git add --all
git -c core.hooksPath=/dev/null -c user.name=hinoko -c user.email=hinoko@localhost commit --quiet --no-verify --file=-"#;

/// Makes the AI workspaces' network safe before a container joins it: the
/// firewall's guard, unless a test stands in for it.
pub type Guard = Arc<dyn Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync>;

/// The folder workspaces go into, a path on the server.
pub fn root() -> String {
    std::env::var("HINOKO_WORKSPACE_DIR")
        .ok()
        .and_then(|dir| paths::normalize(dir.trim()))
        .filter(|dir| dir != "/")
        .unwrap_or_else(|| DEFAULT_DIR.to_owned())
}

/// Refuses `dir`, a folder seen from the agent, when it is in the
/// workspaces' folder, links followed: an AI agent writes there, and hinoko
/// runs nothing there but in its container.
pub fn refuse_inside(fs: &HostFs, dir: &Path) -> Result<(), Failure> {
    let Ok(base) = fs.resolve(&root()) else {
        return Ok(());
    };
    if is_inside(&real(&base), &real(dir)) {
        return Err(Failure::new(
            AgentError::PermissionDenied,
            format!(
                "{} is in the AI workspaces' folder: hinoko runs nothing there",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Refuses git as `uid` when it is the harness's user, whose files only an
/// AI workspace has. Read from the folder git works in, held open, it catches
/// what [`refuse_inside`] can't: a path swapped for a link into the
/// workspaces' folder after it was read.
pub fn refuse_owner(uid: u32) -> Result<(), Failure> {
    if uid == UID {
        return Err(Failure::new(
            AgentError::PermissionDenied,
            "the folder belongs to AI workspaces' user: hinoko runs nothing there",
        ));
    }
    Ok(())
}

fn is_inside(base: &Path, dir: &Path) -> bool {
    dir.starts_with(base)
}

/// `path` with its links followed, as far as it exists, the rest as is.
fn real(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = path;
    loop {
        if let Ok(found) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(found, |p, name| p.join(name));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                at = parent;
            }
            _ => return path.to_owned(),
        }
    }
}

/// The AI workspaces of this server, across connections.
pub struct Workspaces {
    docker: Docker,
    fs: HostFs,
    guard: Guard,
    /// One change at a time per workspace.
    locks: Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
}

/// How a git command in a workspace's container ended.
struct Ran {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    truncated: bool,
    stderr: String,
}

impl Ran {
    fn ok(&self) -> bool {
        self.exit_code == Some(0)
    }

    /// git's failure, with what it said.
    fn failure(&self) -> Failure {
        let message = git::error_message(&self.stderr);
        Failure::new(
            AgentError::Git,
            if message.is_empty() {
                format!("git exited with {:?}", self.exit_code)
            } else {
                message
            },
        )
    }
}

impl Workspaces {
    pub fn new(docker: Docker, fs: HostFs, guard: Guard) -> Self {
        Self {
            docker,
            fs,
            guard,
            locks: Mutex::default(),
        }
    }

    /// Answers a workspace request.
    pub async fn answer(&self, request: AgentRequest) -> AgentReply {
        let result = match request {
            AgentRequest::CreateWorkspace { workspace, spec } => self
                .create(workspace, &spec)
                .await
                .map(|workspace| AgentReply::Workspace { workspace }),
            AgentRequest::StartWorkspace { workspace, spec } => self
                .start(workspace, &spec)
                .await
                .map(|workspace| AgentReply::Workspace { workspace }),
            AgentRequest::StopWorkspace { workspace } => self
                .stop(workspace)
                .await
                .map(|workspace| AgentReply::Workspace { workspace }),
            AgentRequest::RemoveWorkspace {
                workspace,
                delete_files,
            } => self
                .remove(workspace, delete_files)
                .await
                .map(|()| AgentReply::Deleted),
            AgentRequest::Workspaces { keep } => self
                .list(&keep)
                .await
                .map(|workspaces| AgentReply::Workspaces { workspaces }),
            AgentRequest::WorkspaceStatus { workspace } => self
                .status(workspace)
                .await
                .map(|status| AgentReply::WorkspaceStatus { status }),
            AgentRequest::WorkspaceDiff { workspace } => self
                .diff(workspace)
                .await
                .map(|diff| AgentReply::WorkspaceDiff { diff }),
            AgentRequest::WorkspaceCommit { workspace, message } => self
                .commit(workspace, &message)
                .await
                .map(|status| AgentReply::WorkspaceStatus { status }),
            AgentRequest::WorkspacePush { workspace, branch } => self
                .push(workspace, &branch)
                .await
                .map(|status| AgentReply::WorkspaceStatus { status }),
            _ => Err(Failure::new(AgentError::Other, "not a workspace request")),
        };
        result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
    }

    fn lock(&self, id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .expect("workspaces lock poisoned")
            .entry(id)
            .or_default()
            .clone()
    }

    /// The workspace's folder, seen from the agent.
    fn folder(&self, id: Uuid) -> Result<PathBuf, Failure> {
        Ok(self.fs.resolve(&root())?.join(id.to_string()))
    }

    /// The workspace's container, if there is one: never another of its name.
    async fn container(&self, id: Uuid) -> Result<Option<crate::docker::Details>, Failure> {
        let name = workspace_container(id);
        match self.docker.details(&name).await? {
            Some(container) if is_ours(&container.labels, id) => Ok(Some(container)),
            Some(_) => Err(Failure::new(
                AgentError::AlreadyExists,
                format!("another container is named {name}"),
            )),
            None => Ok(None),
        }
    }

    /// Makes the workspace: its folder, its container and its clone. A
    /// failure leaves none of them.
    async fn create(&self, id: Uuid, spec: &WorkspaceSpec) -> Result<WorkspaceInfo, Failure> {
        validate(spec)?;
        let lock = self.lock(id);
        let _held = lock.lock().await;
        let folder = self.folder(id)?;
        if folder.symlink_metadata().is_ok() {
            return Err(Failure::new(
                AgentError::AlreadyExists,
                format!("workspace {id} already exists"),
            ));
        }
        make_folder(&folder)?;
        let made = async {
            self.run_container(id, spec, &folder).await?;
            self.clone_into(id, spec).await
        }
        .await;
        if let Err(failure) = made {
            tracing::warn!(%id, message = %failure.message, "cannot make the workspace");
            if let Err(err) = self.take_down(id, true).await {
                tracing::warn!(%id, message = %err.message, "cannot clean up the workspace");
            }
            return Err(failure);
        }
        tracing::info!(%id, "workspace made");
        Ok(WorkspaceInfo { id, running: true })
    }

    /// Starts the workspace's container, made again from `spec` when it is
    /// gone.
    async fn start(&self, id: Uuid, spec: &WorkspaceSpec) -> Result<WorkspaceInfo, Failure> {
        validate(spec)?;
        let lock = self.lock(id);
        let _held = lock.lock().await;
        let folder = self.folder(id)?;
        if !folder.join("repo").is_dir() {
            return Err(no_workspace(id));
        }
        let _ = std::fs::remove_file(folder.join(KEPT_MARK));
        match self.container(id).await? {
            Some(container) => {
                (self.guard)()
                    .await
                    .map_err(|message| Failure::new(AgentError::Other, message))?;
                self.docker.start(&container.id).await?;
            }
            None => self.run_container(id, spec, &folder).await?,
        }
        Ok(WorkspaceInfo { id, running: true })
    }

    async fn stop(&self, id: Uuid) -> Result<WorkspaceInfo, Failure> {
        let lock = self.lock(id);
        let _held = lock.lock().await;
        match self.container(id).await? {
            Some(container) => {
                self.docker
                    .act(&container.id, ContainerAction::Stop)
                    .await?;
            }
            None if self.folder(id)?.is_dir() => {}
            None => return Err(no_workspace(id)),
        }
        Ok(WorkspaceInfo { id, running: false })
    }

    async fn remove(&self, id: Uuid, delete_files: bool) -> Result<(), Failure> {
        let lock = self.lock(id);
        let _held = lock.lock().await;
        self.take_down(id, delete_files).await?;
        if !delete_files {
            // A folder the hub no longer lists is deleted by the next sync,
            // unless it is marked as kept on purpose. A container removed
            // for a newer spec is made again, which clears the mark.
            let folder = self.folder(id)?;
            if folder
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_dir())
            {
                let mark = folder.join(KEPT_MARK);
                std::fs::write(&mark, b"")
                    .map_err(|err| Failure::io(&err, &mark.display().to_string()))?;
            }
        }
        Ok(())
    }

    /// Removes the workspace's container, then its folder when `files`.
    async fn take_down(&self, id: Uuid, files: bool) -> Result<(), Failure> {
        if let Some(container) = self.container(id).await? {
            self.docker.remove(&container.id).await?;
        }
        if files {
            let folder = self.folder(id)?;
            // Links inside are removed, never followed.
            match std::fs::remove_dir_all(&folder) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Failure::io(&err, &folder.display().to_string()));
                }
                _ => tracing::info!(%id, "workspace's files deleted"),
            }
        }
        Ok(())
    }

    /// The workspaces in `keep` the server has, after removing the
    /// containers and the folders of every other one.
    async fn list(&self, keep: &[Uuid]) -> Result<Vec<WorkspaceInfo>, Failure> {
        let containers = self
            .docker
            .labelled(&format!("{ROLE_LABEL}={ROLE}"))
            .await?;
        let mut running = HashMap::new();
        // Containers that could not be removed: their folders stay mounted.
        let mut stuck = Vec::new();
        for container in containers {
            let id = container
                .labels
                .get(ID_LABEL)
                .and_then(|id| id.parse::<Uuid>().ok());
            match id {
                Some(id) if keep.contains(&id) => {
                    running.insert(id, container.running);
                }
                _ => {
                    tracing::info!(container = %container.id, "removing the container of an unknown workspace");
                    if let Err(failure) = self.docker.remove(&container.id).await {
                        tracing::warn!(message = %failure.message, "cannot remove a workspace's container");
                        stuck.extend(id);
                    }
                }
            }
        }
        self.sweep(keep, &stuck);
        let mut found = Vec::new();
        for &id in keep {
            match running.get(&id) {
                Some(&running) => found.push(WorkspaceInfo { id, running }),
                None if self.folder(id)?.is_dir() => {
                    found.push(WorkspaceInfo { id, running: false });
                }
                None => {}
            }
        }
        Ok(found)
    }

    /// Deletes the folder of every workspace the hub doesn't know (its
    /// project or server was removed): the clone and the kept folders, with
    /// the sign-ins the AI agent saved there. A folder named after nothing
    /// but an id is the only one touched, and never through a link. One being
    /// made or removed holds its lock and is left alone.
    fn sweep(&self, keep: &[Uuid], stuck: &[Uuid]) {
        let Ok(base) = self.fs.resolve(&root()) else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(&base) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.parse::<Uuid>().ok())
                .filter(|id| id.to_string() == name.to_string_lossy())
            else {
                continue;
            };
            if keep.contains(&id) || stuck.contains(&id) {
                continue;
            }
            let folder = base.join(&name);
            // A folder kept on purpose is left for its owner to delete.
            if folder.join(KEPT_MARK).symlink_metadata().is_ok() {
                continue;
            }
            // A link, or anything but a folder, is not a workspace's.
            if !folder
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_dir())
            {
                continue;
            }
            let lock = self.lock(id);
            let Ok(_held) = lock.try_lock() else {
                continue;
            };
            // Links inside are removed, never followed.
            match std::fs::remove_dir_all(&folder) {
                Ok(()) => tracing::info!(%id, "deleted the files of an unknown workspace"),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    tracing::warn!(%id, %err, "cannot delete the files of an unknown workspace");
                }
            }
        }
    }

    /// Creates and starts the workspace's container from `spec`, its image
    /// pulled when missing, its network made safe first.
    async fn run_container(
        &self,
        id: Uuid,
        spec: &WorkspaceSpec,
        folder: &Path,
    ) -> Result<(), Failure> {
        if !self.docker.has_image(&spec.image).await? {
            tracing::info!(image = %spec.image, "pulling a workspace's image");
            self.docker.pull(&spec.image, PULL_TIMEOUT).await?;
        }
        make_state_folders(folder, spec.state_dirs.len())?;
        self.docker.ensure_network(NETWORK, network_spec()).await?;
        (self.guard)()
            .await
            .map_err(|message| Failure::new(AgentError::Other, message))?;
        let mut mounts = Mounts {
            repo: self.host_mount(&folder.join("repo")).await?,
            state: Vec::new(),
            socket: None,
        };
        for (n, dir) in spec.state_dirs.iter().enumerate() {
            let dir = state_dir(dir).unwrap_or_default();
            let source = self
                .host_mount(&folder.join("state").join(n.to_string()))
                .await?;
            mounts.state.push((source, format!("{HOME}/{dir}")));
        }
        if spec.docker_socket {
            mounts.socket = Some(self.socket_mount().await?);
        }
        let config = container_spec(id, spec, &mounts);
        let created = self
            .docker
            .create(&workspace_container(id), &config)
            .await?;
        self.docker.start(&created).await
    }

    /// How `local`, a folder seen from the agent, is mounted from the Docker
    /// host, through the agent's own mounts.
    async fn host_mount(&self, local: &Path) -> Result<DataMount, Failure> {
        let own = match install::own_id() {
            Some(id) => self.docker.details(&id).await.ok().flatten(),
            None => None,
        };
        let no_root = || {
            Failure::new(
                AgentError::Other,
                "the server's root is not mounted into the agent's container",
            )
        };
        match own {
            Some(container) => proxy::mount_for(local, &container.mounts).ok_or_else(no_root),
            None if self.fs.root() == Path::new("/") && Path::new("/.dockerenv").exists() => {
                Err(no_root())
            }
            None => Ok(DataMount::Bind(local.display().to_string())),
        }
    }

    /// The Docker socket, and the group that may use it.
    async fn socket_mount(&self) -> Result<(DataMount, u32), Failure> {
        let socket = self.docker.socket();
        let gid = socket_group(&socket)?;
        Ok((self.host_mount(&socket).await?, gid))
    }

    /// Clones the repository into the container's empty clone folder, then
    /// makes the workspace's branch.
    async fn clone_into(&self, id: Uuid, spec: &WorkspaceSpec) -> Result<(), Failure> {
        let mut clone = vec!["git", "clone", "--quiet"];
        if let Some(base) = &spec.base {
            clone.extend(["--branch", base]);
        }
        clone.extend(["--", &spec.url, "."]);
        let ran = self.git(id, &clone, None, 0, CLONE_TIMEOUT).await?;
        if !ran.ok() {
            return Err(ran.failure());
        }
        let branch = ["git", "checkout", "--quiet", "-b", &spec.branch];
        let ran = self.git(id, &branch, None, 0, GIT_TIMEOUT).await?;
        if !ran.ok() {
            return Err(ran.failure());
        }
        Ok(())
    }

    /// Runs `cmd` in the workspace's running container, in the clone, as its
    /// user: `stdin` its input, at most `max` bytes of its output kept.
    async fn git(
        &self,
        id: Uuid,
        cmd: &[&str],
        stdin: Option<&[u8]>,
        max: usize,
        timeout: Duration,
    ) -> Result<Ran, Failure> {
        match self.container(id).await? {
            Some(container) if container.state == ContainerState::Running => {}
            Some(_) => return Err(stopped(id)),
            None if self.folder(id)?.join("repo").is_dir() => return Err(stopped(id)),
            None => return Err(no_workspace(id)),
        }
        let config = json!({ "Cmd": cmd, "WorkingDir": CLONE, "Env": GIT_ENV });
        let mut out = Capped::new(max);
        let piped = self
            .docker
            .exec_piped_with(&workspace_container(id), config, stdin, &mut out, timeout)
            .await?;
        Ok(Ran {
            exit_code: piped.exit_code,
            stdout: out.buf,
            truncated: out.truncated,
            stderr: piped.stderr,
        })
    }

    async fn status(&self, id: Uuid) -> Result<WorkspaceStatus, Failure> {
        let cmd = [
            "git",
            "-c",
            "color.ui=false",
            "status",
            "--porcelain=v2",
            "--branch",
            "--untracked-files=all",
            "-z",
        ];
        let ran = self.git(id, &cmd, None, MAX_STATUS, GIT_TIMEOUT).await?;
        if !ran.ok() {
            return Err(ran.failure());
        }
        let mut status = parse_status(&ran.stdout);
        status.truncated |= ran.truncated;
        let log = ["git", "log", "-1", "--no-color", git::LOG_FORMAT];
        let ran = self.git(id, &log, None, 64 << 10, GIT_TIMEOUT).await?;
        // Before the first commit, git log fails: no head.
        if ran.ok() {
            status.head = parse_head(&ran.stdout);
        }
        Ok(status)
    }

    async fn diff(&self, id: Uuid) -> Result<WorkspaceDiff, Failure> {
        let cmd = ["sh", "-c", DIFF];
        let ran = self.git(id, &cmd, None, MAX_DIFF, GIT_TIMEOUT).await?;
        if !ran.ok() && !ran.truncated {
            return Err(ran.failure());
        }
        let mut patch = String::from_utf8_lossy(&ran.stdout).into_owned();
        let cut = cut_for_json(&mut patch, MAX_DIFF);
        Ok(WorkspaceDiff {
            patch,
            truncated: ran.truncated || cut,
        })
    }

    async fn commit(&self, id: Uuid, message: &str) -> Result<WorkspaceStatus, Failure> {
        let message = message.trim();
        if message.is_empty() || message.len() > MAX_COMMIT_MESSAGE {
            return Err(Failure::new(
                AgentError::Other,
                "a commit message is 1 to 10,000 bytes",
            ));
        }
        let lock = self.lock(id);
        let _held = lock.lock().await;
        if self.status(id).await?.files.is_empty() {
            return Err(Failure::new(
                AgentError::NothingToCommit,
                "nothing to commit",
            ));
        }
        let cmd = ["sh", "-c", COMMIT];
        let ran = self
            .git(id, &cmd, Some(message.as_bytes()), 0, GIT_TIMEOUT)
            .await?;
        if !ran.ok() {
            return Err(ran.failure());
        }
        self.status(id).await
    }

    async fn push(&self, id: Uuid, branch: &str) -> Result<WorkspaceStatus, Failure> {
        if !is_branch_name(branch) {
            return Err(Failure::new(
                AgentError::UnknownRef,
                format!("{branch}: not a branch name"),
            ));
        }
        let lock = self.lock(id);
        let _held = lock.lock().await;
        let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
        let cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "push",
            "--porcelain",
            "--no-verify",
            "--set-upstream",
            "origin",
            &refspec,
        ];
        let ran = self.git(id, &cmd, None, 64 << 10, PUSH_TIMEOUT).await?;
        if !ran.ok() {
            let said = String::from_utf8_lossy(&ran.stdout);
            if push_rejected(&said) {
                return Err(Failure::new(
                    AgentError::PushRejected,
                    format!(
                        "origin has commits {branch} lacks: {}",
                        git::error_message(&said)
                    ),
                ));
            }
            return Err(ran.failure());
        }
        tracing::info!(%id, %branch, "workspace pushed");
        self.status(id).await
    }
}

fn no_workspace(id: Uuid) -> Failure {
    Failure::new(AgentError::NoWorkspace, format!("no workspace {id}"))
}

fn stopped(id: Uuid) -> Failure {
    Failure::new(
        AgentError::WorkspaceStopped,
        format!("workspace {id} is stopped"),
    )
}

fn is_ours(labels: &HashMap<String, String>, id: Uuid) -> bool {
    labels.get(ROLE_LABEL).map(String::as_str) == Some(ROLE)
        && labels.get(ID_LABEL).map(String::as_str) == Some(id.to_string().as_str())
}

/// Refuses a spec the agent would not run as it is.
fn validate(spec: &WorkspaceSpec) -> Result<(), Failure> {
    let invalid = |message: String| Err(Failure::new(AgentError::Other, message));
    if spec.image.is_empty()
        || spec.image.len() > 512
        || spec.image.starts_with('-')
        || spec.image.chars().any(char::is_whitespace)
    {
        return invalid(format!("{}: not an image", spec.image));
    }
    if !is_clone_url(&spec.url) || strip_credentials(&spec.url) != spec.url {
        return Err(Failure::new(
            AgentError::InvalidUrl,
            "the repository's address is not one to clone, or holds a password",
        ));
    }
    if !spec.branch.starts_with(WORKSPACE_BRANCH_PREFIX) || !is_branch_name(&spec.branch) {
        return invalid(format!("{}: not a workspace branch", spec.branch));
    }
    if spec
        .base
        .as_deref()
        .is_some_and(|base| !is_branch_name(base))
    {
        return Err(Failure::new(AgentError::UnknownRef, "not a branch name"));
    }
    if spec.command.trim().is_empty() || spec.command.contains('\0') {
        return invalid("no command to run".into());
    }
    if spec.env.len() > MAX_WORKSPACE_VARS {
        return invalid(format!("more than {MAX_WORKSPACE_VARS} variables"));
    }
    if let Some(var) = spec
        .env
        .iter()
        .find(|var| !is_workspace_var(&var.name) || var.value.contains('\0'))
    {
        return invalid(format!("{}: not a variable to set", var.name));
    }
    if spec.state_dirs.len() > MAX_STATE_DIRS
        || spec.state_dirs.iter().any(|dir| state_dir(dir).is_none())
    {
        return invalid("a kept folder leaves the home".into());
    }
    let limits = spec.limits;
    let within = |value: u32, (min, max): (u32, u32)| (min..=max).contains(&value);
    if !within(limits.millicpus, CPUS)
        || !within(limits.memory_mb, MEMORY_MB)
        || !within(limits.pids, PIDS)
    {
        return invalid("limits out of range".into());
    }
    Ok(())
}

/// Makes the workspace's folder, root's, with `state` and the clone's
/// folder, the harness user's alone. Leaves nothing when it fails, unless the
/// folder was already there.
#[cfg(unix)]
fn make_folder(folder: &Path) -> Result<(), Failure> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let failed = |err: std::io::Error, path: &Path| Failure::io(&err, &path.display().to_string());
    let base = folder.parent().expect("a workspace's folder has a parent");
    std::fs::create_dir_all(base).map_err(|err| failed(err, base))?;
    // Others may go through, not list the workspaces.
    std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o711))
        .map_err(|err| failed(err, base))?;
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o711);
    // Fails when it is there: nothing else made it.
    builder.create(folder).map_err(|err| failed(err, folder))?;
    let inside = builder
        .create(folder.join("state"))
        .map_err(|err| failed(err, folder))
        .and_then(|()| make_theirs(&folder.join("repo")));
    if inside.is_err() {
        let _ = std::fs::remove_dir_all(folder);
    }
    inside
}

/// Makes the folders of `state` the container mounts for `count` kept
/// folders of the home, those missing: a workspace made again with a preset
/// that keeps more folders gets them.
#[cfg(unix)]
fn make_state_folders(folder: &Path, count: usize) -> Result<(), Failure> {
    for n in 0..count {
        let dir = folder.join("state").join(n.to_string());
        // Only root writes in `state`: what is there is ours.
        if std::fs::symlink_metadata(&dir).is_err() {
            make_theirs(&dir)?;
        }
    }
    Ok(())
}

/// Makes the folder `dir`, the harness user's alone, in a folder of root's.
#[cfg(unix)]
fn make_theirs(dir: &Path) -> Result<(), Failure> {
    use std::os::unix::fs::DirBuilderExt;

    let failed = |err: std::io::Error| Failure::io(&err, &dir.display().to_string());
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(failed)?;
    // Just made in a folder of root's: nobody swapped it meanwhile.
    if git::is_root() {
        std::os::unix::fs::lchown(dir, Some(UID), Some(GID)).map_err(failed)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_folder(_folder: &Path) -> Result<(), Failure> {
    Err(Failure::new(
        AgentError::Other,
        "AI workspaces need a Linux server",
    ))
}

#[cfg(not(unix))]
fn make_state_folders(folder: &Path, _count: usize) -> Result<(), Failure> {
    make_folder(folder)
}

#[cfg(unix)]
fn socket_group(socket: &Path) -> Result<u32, Failure> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(socket)
        .map(|meta| meta.gid())
        .map_err(|err| Failure::io(&err, &socket.display().to_string()))
}

#[cfg(not(unix))]
fn socket_group(_socket: &Path) -> Result<u32, Failure> {
    Err(Failure::new(AgentError::NoDocker, "no Docker socket"))
}

/// What a workspace's container mounts: the clone, the kept folders of the
/// home, and the Docker socket with its group when asked for.
struct Mounts {
    repo: DataMount,
    state: Vec<(DataMount, String)>,
    socket: Option<(DataMount, u32)>,
}

/// The workspaces' network: a bridge of its own, with a fixed name for the
/// firewall's rules, whose containers can't reach each other.
fn network_spec() -> Value {
    json!({
        "Driver": "bridge",
        "Labels": { ROLE_LABEL: ROLE },
        "Options": {
            "com.docker.network.bridge.name": BRIDGE,
            "com.docker.network.bridge.enable_icc": "false",
        },
    })
}

/// What `docker create` gets for a workspace: see the module's comment.
fn container_spec(id: Uuid, spec: &WorkspaceSpec, mounts: &Mounts) -> Value {
    let mut binds = vec![mounts.repo.spec(CLONE)];
    binds.extend(
        mounts
            .state
            .iter()
            .map(|(source, target)| source.spec(target)),
    );
    let mut groups = Vec::new();
    if let Some((socket, gid)) = &mounts.socket {
        binds.push(socket.spec("/var/run/docker.sock"));
        groups.push(gid.to_string());
    }
    let memory = i64::from(spec.limits.memory_mb) << 20;
    json!({
        "Image": spec.image,
        "User": format!("{UID}:{GID}"),
        "Env": env(spec),
        "WorkingDir": CLONE,
        "Labels": { ROLE_LABEL: ROLE, ID_LABEL: id.to_string() },
        "HostConfig": {
            "Init": true,
            "NanoCpus": i64::from(spec.limits.millicpus) * 1_000_000,
            "Memory": memory,
            "MemorySwap": memory,
            "PidsLimit": spec.limits.pids,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "NetworkMode": NETWORK,
            "RestartPolicy": { "Name": "no" },
            "LogConfig": { "Type": "json-file", "Config": { "max-size": LOG_MAX_SIZE, "max-file": "1" } },
            "Mounts": binds,
            "GroupAdd": groups,
        },
    })
}

/// The container's variables: the home, the AI agent's command, the git
/// credential (see the harness's git helpers), the commits' author, then the
/// hub's.
fn env(spec: &WorkspaceSpec) -> Vec<String> {
    let mut env = vec![
        format!("HOME={HOME}"),
        format!("HINOKO_AGENT_COMMAND={}", spec.command),
    ];
    if let Some(host) = https_host(&spec.url) {
        env.push(format!("HINOKO_GIT_HOST={host}"));
    }
    match &spec.git {
        Some(GitCredential::Token { username, token }) => {
            env.push(format!("HINOKO_GIT_TOKEN={token}"));
            if let Some(username) = username {
                env.push(format!("HINOKO_GIT_USERNAME={username}"));
            }
        }
        Some(GitCredential::SshKey { key }) => env.push(format!("HINOKO_GIT_SSH_KEY={key}")),
        None => {}
    }
    if let Some(author) = &spec.author {
        for who in ["AUTHOR", "COMMITTER"] {
            env.push(format!("GIT_{who}_NAME={}", author.name));
            env.push(format!("GIT_{who}_EMAIL={}", author.email));
        }
    }
    env.extend(
        spec.env
            .iter()
            .map(|var| format!("{}={}", var.name, var.value)),
    );
    env
}

/// The host (and port) of an `https://` address, as git's credential helpers
/// get it.
fn https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split('/').next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Whether `git push --porcelain` says the remote refused a ref for lack of
/// commits it has (`!` lines, `[rejected]`).
fn push_rejected(porcelain: &str) -> bool {
    porcelain
        .lines()
        .any(|line| line.starts_with('!') && line.contains("[rejected]"))
}

/// The last commit from `git log -1` with `git::LOG_FORMAT`.
fn parse_head(out: &[u8]) -> Option<CommitInfo> {
    git::parse_commit(String::from_utf8_lossy(out).trim())
}

/// `git status --porcelain=v2 --branch -z`, the files cut at `MAX_FILES`,
/// and everything at `MAX_STATUS` bytes of JSON: the AI agent names the
/// files, control characters included.
fn parse_status(out: &[u8]) -> WorkspaceStatus {
    let mut status = WorkspaceStatus::default();
    let mut room = MAX_STATUS;
    let text = String::from_utf8_lossy(out);
    let mut entries = text.split('\0');
    while let Some(entry) = entries.next() {
        if let Some(header) = entry.strip_prefix("# ") {
            if let Some(head) = header.strip_prefix("branch.head ") {
                status.branch =
                    (head != "(detached)" && take(&mut room, head)).then(|| head.to_owned());
            } else if let Some(upstream) = header.strip_prefix("branch.upstream ") {
                status.upstream = take(&mut room, upstream).then(|| upstream.to_owned());
            } else if let Some(ab) = header.strip_prefix("branch.ab ") {
                let count = |sign: char| {
                    ab.split_whitespace()
                        .find_map(|n| n.strip_prefix(sign))
                        .and_then(|n| n.parse().ok())
                };
                status.ahead = count('+');
                status.behind = count('-');
            }
            continue;
        }
        let file = match entry.as_bytes().first() {
            Some(b'1') => entry.splitn(9, ' ').nth(8).map(|path| ChangedFile {
                path: path.to_owned(),
                from: None,
                change: change(entry.get(2..4).unwrap_or("")),
            }),
            Some(b'2') => {
                let from = entries.next().map(str::to_owned);
                entry.splitn(10, ' ').nth(9).map(|path| ChangedFile {
                    path: path.to_owned(),
                    from,
                    change: FileChange::Renamed,
                })
            }
            Some(b'u') => entry.splitn(11, ' ').nth(10).map(|path| ChangedFile {
                path: path.to_owned(),
                from: None,
                change: FileChange::Conflicted,
            }),
            Some(b'?') => entry.get(2..).map(|path| ChangedFile {
                path: path.to_owned(),
                from: None,
                change: FileChange::Untracked,
            }),
            _ => None,
        };
        if let Some(file) = file {
            let size =
                json_size(&file.path) + file.from.as_deref().map_or(0, json_size) + FILE_OVERHEAD;
            if status.files.len() == MAX_FILES || size > room {
                status.truncated = true;
                break;
            }
            room -= size;
            status.files.push(file);
        }
    }
    status
}

/// Whether `text` fits in the `room` left in JSON, which it then takes.
fn take(room: &mut usize, text: &str) -> bool {
    let size = json_size(text);
    let fits = size <= *room;
    if fits {
        *room -= size;
    }
    fits
}

/// The bytes `c` takes in JSON, as serde_json writes it: two for `"`, `\`
/// and the control characters with a short escape, six for the others.
fn json_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if c < ' ' => 6,
        c => c.len_utf8(),
    }
}

/// The bytes `text` takes in JSON, quotes aside.
fn json_size(text: &str) -> usize {
    text.chars().map(json_len).sum()
}

/// Cuts `text` to what takes at most `max` bytes in JSON; whether it cut.
fn cut_for_json(text: &mut String, max: usize) -> bool {
    let mut size = 0;
    let end = text.char_indices().find_map(|(at, c)| {
        size += json_len(c);
        (size > max).then_some(at)
    });
    if let Some(end) = end {
        text.truncate(end);
    }
    end.is_some()
}

/// The change of an ordinary entry from its `XY` (index, then work tree).
fn change(xy: &str) -> FileChange {
    if xy.contains('D') {
        FileChange::Deleted
    } else if xy.contains('A') {
        FileChange::Added
    } else {
        FileChange::Modified
    }
}

/// Keeps the first `max` bytes written to it, and drops the rest without
/// failing, so the command runs to its end.
struct Capped {
    buf: Vec<u8>,
    max: usize,
    truncated: bool,
}

impl Capped {
    fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
            truncated: false,
        }
    }
}

impl AsyncWrite for Capped {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let room = self.max.saturating_sub(self.buf.len());
        let kept = data.len().min(room);
        self.buf.extend_from_slice(&data[..kept]);
        if kept < data.len() {
            self.truncated = true;
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::{GitAuthor, WorkspaceLimits, WorkspaceVar};

    use super::*;

    fn spec() -> WorkspaceSpec {
        WorkspaceSpec {
            image: "ghcr.io/pmharquet/hinoko-harness:v0.5.0".into(),
            command: "claude".into(),
            url: "https://git.example.com/team/app.git".into(),
            base: Some("main".into()),
            branch: "ai/fix-login".into(),
            env: vec![WorkspaceVar {
                name: "ANTHROPIC_API_KEY".into(),
                value: "sk-secret".into(),
            }],
            git: Some(GitCredential::Token {
                username: None,
                token: "ghp_secret".into(),
            }),
            author: Some(GitAuthor {
                name: "Ada".into(),
                email: "ada@example.com".into(),
            }),
            state_dirs: vec![".claude".into(), ".config/opencode".into()],
            limits: WorkspaceLimits {
                millicpus: 2000,
                memory_mb: 4096,
                pids: 1024,
            },
            docker_socket: false,
        }
    }

    fn mounts(socket: bool) -> Mounts {
        Mounts {
            repo: DataMount::Bind("/var/lib/hinoko/workspaces/1/repo".into()),
            state: vec![(
                DataMount::Bind("/var/lib/hinoko/workspaces/1/state/0".into()),
                format!("{HOME}/.claude"),
            )],
            socket: socket.then(|| (DataMount::Bind("/var/run/docker.sock".into()), 988)),
        }
    }

    #[test]
    fn runs_the_container_unprivileged_within_its_limits() {
        let id = Uuid::nil();
        let spec = spec();
        let config = container_spec(id, &spec, &mounts(false));
        assert_eq!(config["User"], "60317:60317");
        assert_eq!(config["Labels"][ROLE_LABEL], "workspace");
        assert_eq!(config["Labels"][ID_LABEL], id.to_string());
        let host = &config["HostConfig"];
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert!(host.get("CapAdd").is_none());
        assert!(host.get("Privileged").is_none());
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges:true"]));
        assert_eq!(host["NanoCpus"], 2_000_000_000_i64);
        assert_eq!(host["Memory"], 4_294_967_296_i64);
        assert_eq!(host["MemorySwap"], host["Memory"]);
        assert_eq!(host["PidsLimit"], 1024);
        assert_eq!(host["NetworkMode"], NETWORK);
        assert_eq!(host["RestartPolicy"]["Name"], "no");
        assert!(host.get("PortBindings").is_none());
        assert!(host.get("Binds").is_none());
        assert_eq!(host["GroupAdd"], json!([]));
        // The clone and the kept folders alone: no socket, no server root,
        // no volume of hinoko's.
        assert_eq!(
            host["Mounts"],
            json!([
                {"Type": "bind", "Source": "/var/lib/hinoko/workspaces/1/repo", "Target": "/workspace"},
                {"Type": "bind", "Source": "/var/lib/hinoko/workspaces/1/state/0", "Target": "/home/hinoko/.claude"},
            ])
        );
        let text = config.to_string();
        for absent in ["docker.sock", "/host", "HINOKO_AGENT_TOKEN", "hinoko_"] {
            assert!(!text.contains(absent), "{absent} in {text}");
        }
        let env: Vec<&str> = config["Env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            env,
            [
                "HOME=/home/hinoko",
                "HINOKO_AGENT_COMMAND=claude",
                "HINOKO_GIT_HOST=git.example.com",
                "HINOKO_GIT_TOKEN=ghp_secret",
                "GIT_AUTHOR_NAME=Ada",
                "GIT_AUTHOR_EMAIL=ada@example.com",
                "GIT_COMMITTER_NAME=Ada",
                "GIT_COMMITTER_EMAIL=ada@example.com",
                "ANTHROPIC_API_KEY=sk-secret",
            ]
        );
    }

    #[test]
    fn mounts_the_docker_socket_only_when_asked() {
        let mut spec = spec();
        spec.docker_socket = true;
        let config = container_spec(Uuid::nil(), &spec, &mounts(true));
        let host = &config["HostConfig"];
        assert_eq!(host["GroupAdd"], json!(["988"]));
        assert_eq!(
            host["Mounts"][2],
            json!({"Type": "bind", "Source": "/var/run/docker.sock", "Target": "/var/run/docker.sock"})
        );
        assert_eq!(config["User"], "60317:60317");
    }

    #[test]
    fn hands_an_ssh_key_or_a_token_to_the_harness() {
        let mut spec = spec();
        spec.url = "git@git.example.com:team/app.git".into();
        spec.git = Some(GitCredential::SshKey {
            key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
        });
        let env = env(&spec);
        assert!(env.contains(&"HINOKO_GIT_SSH_KEY=-----BEGIN OPENSSH PRIVATE KEY-----".into()));
        assert!(!env.iter().any(|v| v.starts_with("HINOKO_GIT_HOST=")));
        assert_eq!(
            https_host("https://x@Git.Example.com:8443/a.git").as_deref(),
            Some("git.example.com:8443")
        );
        assert_eq!(https_host("http://git.example.com/a.git"), None);
    }

    #[test]
    fn refuses_a_spec_it_would_not_run() {
        assert!(validate(&spec()).is_ok());
        let refused = |change: fn(&mut WorkspaceSpec)| {
            let mut spec = spec();
            change(&mut spec);
            validate(&spec).is_err()
        };
        assert!(refused(|s| s.image = "--privileged".into()));
        assert!(refused(|s| s.url = "/srv/app".into()));
        assert!(refused(
            |s| s.url = "https://me:pass@git.example.com/a.git".into()
        ));
        assert!(refused(|s| s.branch = "main".into()));
        assert!(refused(|s| s.branch = "ai/../x".into()));
        assert!(refused(|s| s.base = Some("-x".into())));
        assert!(refused(|s| s.command = " ".into()));
        assert!(refused(|s| s.env[0].name = "HINOKO_AGENT_TOKEN".into()));
        assert!(refused(|s| s.env[0].name = "HOME".into()));
        assert!(refused(|s| s.state_dirs = vec!["../.ssh".into()]));
        assert!(refused(|s| s.limits.memory_mb = 1));
        assert!(refused(|s| s.limits.pids = 0));
        assert!(refused(|s| s.limits.millicpus = u32::MAX));
    }

    #[test]
    fn reads_git_status() {
        let out = b"# branch.oid 1111\0# branch.head ai/fix\0# branch.upstream origin/ai/fix\0# branch.ab +2 -1\0\
1 .M N... 100644 100644 100644 aaa aaa src/main.rs\0\
1 A. N... 000000 100644 100644 000 bbb new file.rs\0\
1 D. N... 100644 000000 000000 ccc 000 gone.rs\0\
2 R. N... 100644 100644 100644 ddd ddd R100 to.rs\0from.rs\0\
u UU N... 100644 100644 100644 100644 e f g both.rs\0\
? notes.txt\0";
        let status = parse_status(out);
        assert_eq!(status.branch.as_deref(), Some("ai/fix"));
        assert_eq!(status.upstream.as_deref(), Some("origin/ai/fix"));
        assert_eq!((status.ahead, status.behind), (Some(2), Some(1)));
        let files: Vec<(&str, Option<&str>, FileChange)> = status
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.from.as_deref(), f.change))
            .collect();
        assert_eq!(
            files,
            [
                ("src/main.rs", None, FileChange::Modified),
                ("new file.rs", None, FileChange::Added),
                ("gone.rs", None, FileChange::Deleted),
                ("to.rs", Some("from.rs"), FileChange::Renamed),
                ("both.rs", None, FileChange::Conflicted),
                ("notes.txt", None, FileChange::Untracked),
            ]
        );
        assert!(!status.truncated);
        let detached = parse_status(b"# branch.oid 1111\0# branch.head (detached)\0");
        assert_eq!(detached.branch, None);
        let many: Vec<u8> = (0..=MAX_FILES)
            .flat_map(|n| format!("? f{n}\0").into_bytes())
            .collect();
        let cut = parse_status(&many);
        assert_eq!(cut.files.len(), MAX_FILES);
        assert!(cut.truncated);
    }

    /// The AI agent names the files and writes them: control characters
    /// take six bytes each in JSON, and the reply must stay well under the
    /// hub's 16 MiB frame.
    #[test]
    fn keeps_replies_within_the_hub_s_frame() {
        let name = "\u{1}".repeat(4000);
        let mut out = format!("# branch.head ai/{}\0", "\"".repeat(1000)).into_bytes();
        while out.len() < MAX_STATUS {
            out.extend_from_slice(format!("? {name}\0").as_bytes());
        }
        out.truncate(MAX_STATUS);
        let status = parse_status(&out);
        assert!(status.truncated);
        assert!(status.branch.is_some());
        let sent = serde_json::to_string(&status).unwrap();
        assert!(sent.len() <= MAX_STATUS + 1024, "{}", sent.len());

        let mut patch = "\u{1b}[31mred\n".repeat(MAX_DIFF / 4);
        assert!(cut_for_json(&mut patch, MAX_DIFF));
        let sent = serde_json::to_string(&WorkspaceDiff {
            patch,
            truncated: true,
        })
        .unwrap();
        assert!(sent.len() <= MAX_DIFF + 64, "{}", sent.len());
        let mut plain = "é\"\\\n\u{7f}".to_owned();
        assert!(!cut_for_json(&mut plain, 64));
        assert_eq!(
            json_size(&plain) + 2,
            serde_json::to_string(&plain).unwrap().len()
        );
        assert_eq!(
            json_size("\u{1}\u{8}"),
            serde_json::to_string("\u{1}\u{8}").unwrap().len() - 2
        );
    }

    #[test]
    fn tells_a_rejected_push() {
        assert!(push_rejected(
            "To https://git.example.com/a.git\n!\trefs/heads/ai/x:refs/heads/ai/x\t[rejected] (fetch first)\nDone\n"
        ));
        assert!(!push_rejected(
            "To https://git.example.com/a.git\n*\trefs/heads/ai/x:refs/heads/ai/x\t[new branch]\nDone\n"
        ));
    }

    #[test]
    fn keeps_what_fits() {
        use tokio::io::AsyncWriteExt;
        let mut capped = Capped::new(4);
        futures_util::FutureExt::now_or_never(async {
            capped.write_all(b"abcdef").await.unwrap();
        })
        .unwrap();
        assert_eq!(capped.buf, b"abcd");
        assert!(capped.truncated);
    }

    #[cfg(unix)]
    #[test]
    fn tells_a_folder_in_the_workspaces() {
        let root = std::env::temp_dir().join(format!("hinoko-ws-in-{}", Uuid::new_v4()));
        let base = root.join("workspaces");
        std::fs::create_dir_all(base.join("1/repo")).unwrap();
        std::os::unix::fs::symlink(base.join("1/repo"), root.join("link")).unwrap();
        let base = real(&base);
        assert!(is_inside(
            &base,
            &real(&root.join("workspaces/1/repo/sub/new"))
        ));
        assert!(is_inside(&base, &real(&root.join("link"))));
        assert!(is_inside(
            &base,
            &real(&root.join("workspaces/1/../1/repo"))
        ));
        assert!(!is_inside(&base, &real(&root.join("workspaces-old"))));
        assert!(!is_inside(&base, &real(&root)));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A Docker that records its calls and plays a workspace's container.
    #[cfg(unix)]
    mod fake {
        use std::{
            convert::Infallible,
            sync::{Arc, Mutex},
        };

        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use tokio::net::UnixListener;

        use super::*;

        #[derive(Default)]
        pub struct Fake {
            /// `METHOD /path?query`, in order.
            pub calls: Mutex<Vec<String>>,
            /// What `docker create` got, while the container is there.
            pub created: Mutex<Option<Value>>,
            /// The commands run in it.
            pub execs: Mutex<Vec<Value>>,
        }

        pub fn docker(fake: Fake) -> (Docker, Arc<Fake>) {
            let dir = std::env::temp_dir().join(format!("hinoko-fake-ws-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("docker.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let fake = Arc::new(fake);
            let kept = fake.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let fake = kept.clone();
                    let service = service_fn(move |request| answer(fake.clone(), request));
                    tokio::spawn(
                        http1::Builder::new().serve_connection(TokioIo::new(stream), service),
                    );
                }
            });
            (Docker::at(socket), fake)
        }

        fn json(status: u16, body: &str) -> Result<Response<Full<Bytes>>, Infallible> {
            Ok(Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body.to_owned())))
                .unwrap())
        }

        async fn answer(
            fake: Arc<Fake>,
            request: Request<Incoming>,
        ) -> Result<Response<Full<Bytes>>, Infallible> {
            let path = request.uri().path().to_owned();
            let call = match request.uri().query() {
                Some(query) => format!("{} {path}?{query}", request.method()),
                None => format!("{} {path}", request.method()),
            };
            fake.calls.lock().unwrap().push(call.clone());
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let created = fake.created.lock().unwrap().clone();
            let name = format!("/containers/{}", workspace_container(Uuid::nil()));
            match call.as_str() {
                c if c == format!("GET {name}/json") => match created {
                    Some(spec) => json(
                        200,
                        &json!({
                            "Id": "ws1",
                            "State": {"Status": "running"},
                            "Config": {"Labels": spec["Labels"]},
                        })
                        .to_string(),
                    ),
                    None => json(404, r#"{"message":"no such container"}"#),
                },
                c if c.starts_with("POST /containers/create?name=") => {
                    *fake.created.lock().unwrap() = Some(serde_json::from_slice(&body).unwrap());
                    json(201, r#"{"Id":"ws1"}"#)
                }
                c if c == format!("POST {name}/exec") => {
                    fake.execs
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                    json(201, r#"{"Id":"exec1"}"#)
                }
                "POST /containers/ws1/start" => json(204, ""),
                "DELETE /containers/ws1?force=1" => {
                    *fake.created.lock().unwrap() = None;
                    json(204, "")
                }
                c if c.starts_with("GET /containers/json?all=1&filters=") => json(
                    200,
                    &json!([{
                        "Id": "old1",
                        "Names": ["/hinoko-workspace-gone"],
                        "State": "exited",
                        "Labels": {"hinoko.role": "workspace", "hinoko.workspace": Uuid::max().to_string()},
                    }])
                    .to_string(),
                ),
                "DELETE /containers/old1?force=1" => json(204, ""),
                "GET /networks/hinoko-workspaces" => json(404, r#"{"message":"no network"}"#),
                "POST /networks/create" => json(201, r#"{"Id":"net1"}"#),
                _ if call.starts_with("GET /images/") => json(200, "{}"),
                // git cannot run: the exec fails to start.
                _ => json(500, r#"{"message":"cannot start"}"#),
            }
        }
    }

    /// A workspace whose clone fails leaves nothing; its git ran in its
    /// container alone, never on the server.
    #[cfg(unix)]
    #[tokio::test]
    async fn clones_in_the_container_and_cleans_up_a_failure() {
        let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let (docker, fake) = fake::docker(fake::Fake::default());
        let guarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guard: Guard = {
            let guarded = guarded.clone();
            Arc::new(move || {
                guarded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            })
        };
        let workspaces = Workspaces::new(docker, HostFs::new(root.clone()), guard);
        let id = Uuid::nil();
        let reply = workspaces
            .answer(AgentRequest::CreateWorkspace {
                workspace: id,
                spec: Box::new(spec()),
            })
            .await;
        assert!(
            matches!(
                reply,
                AgentReply::Error {
                    code: AgentError::Docker,
                    ..
                }
            ),
            "{reply:?}"
        );
        assert_eq!(guarded.load(std::sync::atomic::Ordering::SeqCst), 1);
        let calls = fake.calls.lock().unwrap().clone();
        let at = |call: &str| calls.iter().position(|c| c == call).unwrap();
        assert!(at("POST /networks/create") < at("POST /containers/ws1/start"));
        assert!(at("POST /containers/ws1/start") < at("DELETE /containers/ws1?force=1"));
        let execs = fake.execs.lock().unwrap().clone();
        assert_eq!(
            execs[0]["Cmd"],
            json!([
                "git",
                "clone",
                "--quiet",
                "--branch",
                "main",
                "--",
                "https://git.example.com/team/app.git",
                "."
            ])
        );
        assert_eq!(execs[0]["WorkingDir"], CLONE);
        assert!(execs[0].get("User").is_none(), "the container's own user");
        // Nothing left: no container, no folder.
        assert!(fake.created.lock().unwrap().is_none());
        assert!(
            !root
                .join("var/lib/hinoko/workspaces")
                .join(id.to_string())
                .exists()
        );
        // Unknown now.
        let reply = workspaces
            .answer(AgentRequest::WorkspaceStatus { workspace: id })
            .await;
        assert!(
            matches!(
                reply,
                AgentReply::Error {
                    code: AgentError::NoWorkspace,
                    ..
                }
            ),
            "{reply:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The containers of workspaces the hub no longer knows go, and their
    /// folders with them, unless one is being made; links are never followed.
    #[cfg(unix)]
    #[tokio::test]
    async fn deletes_the_folders_of_unknown_workspaces() {
        let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
        let base = root.join("var/lib/hinoko/workspaces");
        let (kept, gone, making, linked) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        for id in [kept, gone, making] {
            std::fs::create_dir_all(base.join(id.to_string()).join("state/0")).unwrap();
            std::fs::write(base.join(id.to_string()).join("state/0/auth.json"), "{}").unwrap();
        }
        // Outside the workspaces, reachable through a link in a folder and
        // through a folder's own name.
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("precious"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, base.join(gone.to_string()).join("link")).unwrap();
        std::os::unix::fs::symlink(&outside, base.join(linked.to_string())).unwrap();
        std::fs::create_dir_all(base.join("not-an-id")).unwrap();
        let (docker, _fake) = fake::docker(fake::Fake::default());
        let workspaces = Workspaces::new(
            docker,
            HostFs::new(root.clone()),
            Arc::new(|| Box::pin(async { Ok(()) })),
        );
        // `making` is being created: its lock is held.
        let lock = workspaces.lock(making);
        let held = lock.lock().await;
        let found = workspaces.list(&[kept]).await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(base.join(kept.to_string()).is_dir());
        assert!(!base.join(gone.to_string()).exists(), "deleted");
        assert!(base.join(making.to_string()).is_dir(), "being made");
        assert!(base.join("not-an-id").is_dir(), "not a workspace's");
        assert!(base.join(linked.to_string()).symlink_metadata().is_ok());
        assert!(outside.join("precious").is_file(), "a link was followed");
        // Done making, and unknown: gone.
        drop(held);
        workspaces.list(&[kept]).await.unwrap();
        assert!(!base.join(making.to_string()).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A workspace removed with its files kept keeps them past a sweep.
    #[cfg(unix)]
    #[tokio::test]
    async fn keeps_the_folder_of_a_workspace_removed_on_purpose() {
        let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
        let base = root.join("var/lib/hinoko/workspaces");
        // The fake docker knows the container of this id only.
        let id = Uuid::nil();
        std::fs::create_dir_all(base.join(id.to_string()).join("repo")).unwrap();
        let (docker, _fake) = fake::docker(fake::Fake::default());
        let workspaces = Workspaces::new(
            docker,
            HostFs::new(root.clone()),
            Arc::new(|| Box::pin(async { Ok(()) })),
        );
        let reply = workspaces
            .answer(AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files: false,
            })
            .await;
        assert!(matches!(reply, AgentReply::Deleted), "{reply:?}");
        workspaces.list(&[]).await.unwrap();
        assert!(base.join(id.to_string()).join("repo").is_dir(), "kept");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The containers of workspaces the hub no longer knows go.
    #[cfg(unix)]
    #[tokio::test]
    async fn removes_the_containers_of_unknown_workspaces() {
        let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
        let kept = Uuid::new_v4();
        std::fs::create_dir_all(
            root.join("var/lib/hinoko/workspaces")
                .join(kept.to_string())
                .join("repo"),
        )
        .unwrap();
        let (docker, fake) = fake::docker(fake::Fake::default());
        let workspaces = Workspaces::new(
            docker,
            HostFs::new(root.clone()),
            Arc::new(|| Box::pin(async { Ok(()) })),
        );
        let reply = workspaces.list(&[kept]).await;
        // The fake lists nothing: the kept one is stopped, its folder there.
        assert_eq!(
            reply.unwrap(),
            [WorkspaceInfo {
                id: kept,
                running: false
            }]
        );
        let calls = fake.calls.lock().unwrap().clone();
        assert!(
            calls[0].starts_with("GET /containers/json?all=1&filters="),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"DELETE /containers/old1?force=1".to_owned()),
            "{calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("DELETE /containers/ws1"))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The whole life of a workspace on a real Docker, with the harness's
    /// image: `HINOKO_TEST_WORKSPACE_IMAGE` names it, and the test runs as
    /// root in a container with Docker's socket, `/data` a volume.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs Docker, the harness image and HINOKO_TEST_WORKSPACE_IMAGE"]
    async fn runs_a_workspace_on_a_real_docker() {
        let info = |reply: AgentReply| match reply {
            AgentReply::Workspace { workspace } => workspace,
            other => panic!("{other:?}"),
        };
        let Ok(image) = std::env::var("HINOKO_TEST_WORKSPACE_IMAGE") else {
            eprintln!("HINOKO_TEST_WORKSPACE_IMAGE is not set: skipped");
            return;
        };
        let fs = HostFs::new(PathBuf::from("/data"));
        let docker = Docker::at(PathBuf::from("/var/run/docker.sock"));
        let workspaces =
            Workspaces::new(docker.clone(), fs, Arc::new(|| Box::pin(async { Ok(()) })));
        let id = Uuid::new_v4();
        let mut spec = spec();
        spec.image = image;
        spec.url = "https://github.com/octocat/Hello-World.git".into();
        spec.base = Some("master".into());
        spec.git = None;
        let reply = workspaces
            .answer(AgentRequest::CreateWorkspace {
                workspace: id,
                spec: Box::new(spec.clone()),
            })
            .await;
        assert_eq!(info(reply), WorkspaceInfo { id, running: true });
        let run = |cmd: &'static str| {
            let docker = docker.clone();
            async move {
                let mut out = Capped::new(1 << 20);
                let config = json!({ "Cmd": ["sh", "-c", cmd], "WorkingDir": CLONE });
                let piped = docker
                    .exec_piped_with(
                        &workspace_container(id),
                        config,
                        None::<&[u8]>,
                        &mut out,
                        GIT_TIMEOUT,
                    )
                    .await
                    .unwrap();
                (piped.exit_code, String::from_utf8(out.buf).unwrap())
            }
        };
        // Its user, its limits, and nothing of the server's.
        assert_eq!(run("id -u; id -g").await.1, "60317\n60317\n");
        assert_eq!(
            run("cat /proc/self/status | grep -c '^CapEff:\t0000000000000000$'")
                .await
                .1,
            "1\n"
        );
        assert_eq!(run("test -e /var/run/docker.sock || test -e /host || test -n \"$HINOKO_AGENT_TOKEN\"; echo $?").await.1, "1\n");
        assert_eq!(run("git branch --show-current").await.1, "ai/fix-login\n");
        // A core.fsmonitor of the clone runs in the container, as its user.
        run("git config core.fsmonitor 'id -u > /tmp/who; false'; echo new > new.txt; echo changed >> README").await;
        let AgentReply::WorkspaceStatus { status } = workspaces
            .answer(AgentRequest::WorkspaceStatus { workspace: id })
            .await
        else {
            panic!("no status");
        };
        assert_eq!(run("cat /tmp/who").await.1, "60317\n");
        assert_eq!(status.branch.as_deref(), Some("ai/fix-login"));
        assert!(status.head.is_some());
        let changes: Vec<(&str, FileChange)> = status
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.change))
            .collect();
        assert_eq!(
            changes,
            [
                ("README", FileChange::Modified),
                ("new.txt", FileChange::Untracked)
            ]
        );
        let AgentReply::WorkspaceDiff { diff } = workspaces
            .answer(AgentRequest::WorkspaceDiff { workspace: id })
            .await
        else {
            panic!("no diff");
        };
        assert!(
            diff.patch.contains("+changed") && diff.patch.contains("+++ b/new.txt"),
            "{}",
            diff.patch
        );
        // The diff left the index alone.
        assert_eq!(run("git diff --cached --name-only").await.1, "");
        let reply = workspaces
            .answer(AgentRequest::WorkspaceCommit {
                workspace: id,
                message: "Fix the login\n".into(),
            })
            .await;
        let AgentReply::WorkspaceStatus { status } = reply else {
            panic!("{reply:?}");
        };
        assert!(status.files.is_empty());
        assert_eq!(status.head.unwrap().summary, "Fix the login");
        assert_eq!(
            run("git log -1 --format=%an%n%ae%n%cn").await.1,
            "Ada\nada@example.com\nAda\n"
        );
        let reply = workspaces
            .answer(AgentRequest::WorkspaceCommit {
                workspace: id,
                message: "Again".into(),
            })
            .await;
        assert!(
            matches!(
                reply,
                AgentReply::Error {
                    code: AgentError::NothingToCommit,
                    ..
                }
            ),
            "{reply:?}"
        );
        // Stopped, then started again: the clone stays.
        let reply = workspaces
            .answer(AgentRequest::StopWorkspace { workspace: id })
            .await;
        assert_eq!(info(reply), WorkspaceInfo { id, running: false });
        let reply = workspaces
            .answer(AgentRequest::WorkspaceDiff { workspace: id })
            .await;
        assert!(
            matches!(
                reply,
                AgentReply::Error {
                    code: AgentError::WorkspaceStopped,
                    ..
                }
            ),
            "{reply:?}"
        );
        assert_eq!(
            workspaces.list(&[id]).await.unwrap(),
            [WorkspaceInfo { id, running: false }]
        );
        let reply = workspaces
            .answer(AgentRequest::StartWorkspace {
                workspace: id,
                spec: Box::new(spec.clone()),
            })
            .await;
        assert_eq!(info(reply), WorkspaceInfo { id, running: true });
        assert_eq!(run("cat new.txt").await.1, "new\n");
        // Its container removed alone, then made again from the spec.
        let reply = workspaces
            .answer(AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files: false,
            })
            .await;
        assert!(matches!(reply, AgentReply::Deleted), "{reply:?}");
        let folder = PathBuf::from("/data/var/lib/hinoko/workspaces").join(id.to_string());
        assert!(folder.join("repo/new.txt").exists());
        let reply = workspaces
            .answer(AgentRequest::StartWorkspace {
                workspace: id,
                spec: Box::new(spec),
            })
            .await;
        assert_eq!(info(reply), WorkspaceInfo { id, running: true });
        // Unknown to the hub: its container and its folder go.
        assert_eq!(workspaces.list(&[]).await.unwrap(), []);
        assert!(
            docker
                .details(&workspace_container(id))
                .await
                .unwrap()
                .is_none()
        );
        assert!(!folder.exists());
        let reply = workspaces
            .answer(AgentRequest::RemoveWorkspace {
                workspace: id,
                delete_files: true,
            })
            .await;
        assert!(matches!(reply, AgentReply::Deleted), "{reply:?}");
    }
}
