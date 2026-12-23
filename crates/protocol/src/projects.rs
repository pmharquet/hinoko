//! Wire types of the projects, their repositories and their deployments.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;
#[cfg(doc)]
use crate::refs;

/// Longest output of a deployment kept, in bytes: the hub stores none past
/// it, and an agent stops sending it once past it.
pub const MAX_DEPLOYMENT_LOG: usize = 512 * 1024;

/// A project the agent keeps an eye on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedProject {
    pub id: Uuid,
    /// Absolute path on the server.
    pub path: String,
    #[serde(default)]
    pub track: ProjectTrack,
}

/// How a project follows its repository's remote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProjectTrack {
    /// The checked-out branch, compared with its counterpart on `origin`.
    #[default]
    Branch,
    /// Releases: the newest tag matching `pattern` (`*` and `?` wildcards),
    /// in version order (see [`refs`]).
    Release {
        pattern: String,
        /// Skip pre-releases (`v2.0.0-rc.1`).
        stable_only: bool,
    },
}

/// What to check out in a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum CheckoutTarget {
    /// A branch of `origin` (created locally if needed).
    Branch { name: String },
    /// A tag, as a detached HEAD.
    Tag { name: String },
}

/// The branches and tags of a project's `origin` remote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RemoteRefs {
    /// Alphabetical.
    pub branches: Vec<String>,
    /// Newest version first.
    pub tags: Vec<String>,
    /// Why the remote could not be read: the branches and tags are then the
    /// ones the repository knows (its local and remote-tracking branches).
    #[serde(default)]
    pub remote_error: Option<FetchError>,
}

/// What an agent found at a project's path during its last scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectReport {
    pub id: Uuid,
    /// `None` when there is no git repository at the path anymore.
    pub repo: Option<RepoInfo>,
    /// The folder at the path when it holds no git repository; `None` with
    /// `repo` when nothing is there. Agents without `AgentHello::folders`
    /// never send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderInfo>,
}

/// A project folder without git.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct FolderInfo {
    /// Main framework or language, guessed from the files, as in a repository.
    pub stack: Option<String>,
}

/// The state of a git repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RepoInfo {
    /// Checked-out branch; `None` on a detached HEAD.
    pub branch: Option<String>,
    /// Last commit; `None` in a repository without commits.
    pub head: Option<CommitInfo>,
    /// URL of the `origin` remote, without credentials.
    pub remote_url: Option<String>,
    /// The working tree has uncommitted changes.
    pub dirty: bool,
    /// Main framework or language, guessed from the files, e.g. "Next.js".
    pub stack: Option<String>,
    /// Commits the branch is behind its remote counterpart, as of the last fetch.
    #[serde(default)]
    pub behind: Option<u32>,
    /// The release checked out: the newest tag on the current commit.
    #[serde(default)]
    pub tag: Option<String>,
    /// When following releases: the newest tag matching the pattern, when it is
    /// newer than `tag` (none when up to date).
    #[serde(default)]
    pub latest: Option<String>,
    /// Last successful fetch from `origin`.
    #[serde(default)]
    pub fetched_at: Option<Timestamp>,
    /// Why the last fetch failed; cleared by the next success.
    #[serde(default)]
    pub fetch_error: Option<FetchError>,
}

/// A failed fetch: what went wrong, and git's own words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct FetchError {
    pub reason: FetchFailure,
    /// git's last lines of error output.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum FetchFailure {
    /// The repository is on a read-only file system.
    ReadOnly,
    /// The remote refused the server's credentials (SSH key, token).
    Auth,
    /// The remote could not be reached (DNS, network, refused connection).
    Unreachable,
    /// The remote did not answer in time.
    Timeout,
    /// Anything else, such as a file of the repository that belongs to
    /// another user: `detail` names it.
    Other,
}

/// One commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CommitInfo {
    pub sha: String,
    /// First line of the message.
    pub summary: String,
    pub author: String,
    /// Commit date.
    pub at: Timestamp,
}

/// The folders inside a folder of a server, for the file browser.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DirListing {
    /// Absolute, normalized path of the folder.
    pub path: String,
    /// `None` at the root.
    pub parent: Option<String>,
    /// The folder is a git repository.
    pub repo: bool,
    /// Sub-folders, sorted by name.
    pub entries: Vec<DirEntry>,
    /// More folders exist than the agent listed.
    pub truncated: bool,
    /// Another user can change the folder or one above it, so the agent
    /// clones nothing into it. Older agents never say so.
    #[serde(default)]
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DirEntry {
    pub name: String,
    /// The folder is a git repository.
    pub repo: bool,
}

/// Where a project stands in hinoko, apart from its repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProjectState {
    /// The agent is cloning the repository.
    Cloning,
    /// The clone failed; `ProjectSummary::error` says why.
    Failed,
    Ready,
}

impl ProjectState {
    /// The value stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloning => "cloning",
            Self::Failed => "failed",
            Self::Ready => "ready",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Cloning, Self::Failed, Self::Ready]
            .into_iter()
            .find(|s| s.as_str() == value)
    }
}

/// What a project's folder is, as last reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProjectKind {
    /// A git repository: it has versions, commits and a remote.
    Git,
    /// A plain folder, without git: no version tracking.
    Folder,
}

/// A project: a folder on one of the servers, usually a git repository.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProjectSummary {
    pub id: Uuid,
    pub server_id: Uuid,
    pub name: String,
    /// Absolute path of the project folder on the server.
    pub path: String,
    pub state: ProjectState,
    /// Why the clone failed, as git put it.
    pub error: Option<String>,
    /// The repository, or the plain folder, was at its path at the last check.
    pub found: bool,
    /// The repository as last reported; kept while the server is offline.
    pub repo: Option<RepoInfo>,
    /// `Folder` once the agent reported a folder without git; follows each report.
    pub kind: ProjectKind,
    /// The plain folder as last reported, with `ProjectKind::Folder`.
    pub folder: Option<FolderInfo>,
    /// When the agent last reported on the project.
    pub checked_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub track: ProjectTrack,
    /// hinoko's own checkout, added by hinoko: it cannot be removed.
    pub builtin: bool,
    /// What deploying runs, in order, in the project folder on the server.
    pub commands: Vec<String>,
}

/// Body of `PATCH /api/projects/{id}`: a new display name. The folder on the
/// server keeps its name.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RenameProject {
    pub name: String,
}

/// Body of `PUT /api/projects/{id}/commands`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DeployCommands {
    pub commands: Vec<String>,
}

/// Body of `POST /api/projects/{id}/deploy`: switch first to `target`, if
/// given, then run the project's commands.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct StartDeployment {
    #[serde(default)]
    #[ts(optional)]
    pub target: Option<CheckoutTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DeploymentStatus {
    Running,
    Succeeded,
    Failed,
}

/// Why a deployment failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DeploymentError {
    /// Switching to the target failed (local changes, unknown ref, git).
    CheckoutFailed,
    /// A command exited with an error or was stopped.
    CommandFailed,
    /// The server went offline meanwhile.
    ServerOffline,
    /// The commands ran longer than allowed.
    TimedOut,
    /// The hub restarted meanwhile.
    Interrupted,
    /// The agent could not run the commands (folder missing…).
    AgentFailed,
    /// An earlier deployment, version switch or restore still ran on the
    /// server.
    DeployRunning,
}

/// One run of a project's deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DeploymentSummary {
    pub id: Uuid,
    pub project_id: Uuid,
    pub status: DeploymentStatus,
    /// The branch or tag switched to first, if any.
    pub target: Option<String>,
    /// Who started it; none once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub error: Option<DeploymentError>,
    /// With `CommandFailed`: which command (from 0) and its exit code.
    pub failed_command: Option<u32>,
    pub exit_code: Option<i32>,
}

/// The output of a deployment: git's then each command's, each command
/// introduced by a `$ command` line.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DeploymentLog {
    pub log: String,
    /// The output went past `MAX_DEPLOYMENT_LOG`: the rest was not kept.
    pub truncated: bool,
}

/// Body of `POST /api/projects`: a folder already on the server, a git
/// repository or not.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewProject {
    pub server_id: Uuid,
    pub path: String,
    pub name: String,
}

/// Body of `POST /api/projects/clone`: clones `url` into `parent/name`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CloneProject {
    pub server_id: Uuid,
    pub url: String,
    /// Existing folder the repository is cloned into.
    pub parent: String,
    /// Name of the project and of the folder created for it.
    pub name: String,
}
