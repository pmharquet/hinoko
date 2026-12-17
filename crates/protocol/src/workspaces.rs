//! AI workspaces: a clone of a project's repository, in a container of its
//! own, where an AI agent works. The agent creates the clone and the
//! container, runs every git command on the clone inside the container, and
//! attaches terminals to the container's tmux sessions.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{CommitInfo, Timestamp};

/// The branches an AI workspace works on start with it: `ai/<name>`.
pub const WORKSPACE_BRANCH_PREFIX: &str = "ai/";
/// Most variables a workspace's container gets from the hub.
pub const MAX_WORKSPACE_VARS: usize = 32;
/// Most folders of a workspace's home kept with it.
pub const MAX_STATE_DIRS: usize = 16;
/// Longest commit message, in bytes.
pub const MAX_COMMIT_MESSAGE: usize = 10_000;

/// How the agent makes a workspace's container, and its clone at creation.
/// The same each time the container is made again: on start, when it was
/// removed. Its `Debug` leaves the values of secrets out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSpec {
    /// The container's image: the harness, or one built from it.
    pub image: String,
    /// The AI agent's interactive command, run in the tmux session `agent`
    /// when a terminal first opens it.
    pub command: String,
    /// The repository cloned, without credentials.
    pub url: String,
    /// The branch the clone starts from; the remote's default when none.
    #[serde(default)]
    pub base: Option<String>,
    /// The branch the work goes on, created from `base`:
    /// [`WORKSPACE_BRANCH_PREFIX`] and a name.
    pub branch: String,
    /// Variables of the container: API keys and tokens of the AI agent.
    #[serde(default)]
    pub env: Vec<WorkspaceVar>,
    /// What git pushes (and clones) with.
    #[serde(default)]
    pub git: Option<GitCredential>,
    /// Who the commits are by, the AI agent's included.
    #[serde(default)]
    pub author: Option<GitAuthor>,
    /// Folders of the home kept with the workspace, relative to it
    /// (`.claude`): the AI agent's sign-in and history.
    #[serde(default)]
    pub state_dirs: Vec<String>,
    pub limits: WorkspaceLimits,
    /// Mounts the server's Docker socket: root access to the server.
    #[serde(default)]
    pub docker_socket: bool,
}

impl std::fmt::Debug for WorkspaceSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceSpec")
            .field("image", &self.image)
            .field("url", &self.url)
            .field("base", &self.base)
            .field("branch", &self.branch)
            .field("env", &self.env)
            .field("git", &self.git)
            .field("state_dirs", &self.state_dirs)
            .field("limits", &self.limits)
            .field("docker_socket", &self.docker_socket)
            .finish_non_exhaustive()
    }
}

/// A variable of a workspace's container. Its `Debug` shows the name alone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceVar {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for WorkspaceVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}=…", self.name)
    }
}

/// What a workspace's git pushes with: a deploy key, or a token that reaches
/// one repository. Never the server owner's keys. Its `Debug` hides it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitCredential {
    /// For an HTTPS remote, sent to the remote's host only.
    Token {
        /// `x-access-token` when none, which GitHub, GitLab and Gitea take.
        #[serde(default)]
        username: Option<String>,
        token: String,
    },
    /// A private SSH key, for an SSH remote.
    SshKey { key: String },
}

impl std::fmt::Debug for GitCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Token { .. } => "Token(…)",
            Self::SshKey { .. } => "SshKey(…)",
        })
    }
}

/// The name and email of git commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitAuthor {
    pub name: String,
    pub email: String,
}

/// What a workspace's container may use of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct WorkspaceLimits {
    /// Thousandths of a CPU: 2000 for two.
    pub millicpus: u32,
    /// Memory, in MiB.
    pub memory_mb: u32,
    /// Processes and threads at once.
    pub pids: u32,
}

/// The tmux session of a workspace a terminal attaches to, started when
/// missing. Its processes outlive the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum WorkspaceSession {
    /// The AI agent's command (`WorkspaceSpec::command`).
    Agent,
    /// A shell in the clone.
    Shell,
}

/// A workspace the agent found on its server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInfo {
    pub id: Uuid,
    /// Its container runs.
    pub running: bool,
}

/// The state of a workspace's clone, as `git status` reads it in its
/// container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct WorkspaceStatus {
    /// The branch checked out; none on a detached HEAD.
    pub branch: Option<String>,
    /// The last commit; none before the first.
    pub head: Option<CommitInfo>,
    /// The remote branch it follows, once pushed (`origin/ai/fix`).
    pub upstream: Option<String>,
    /// Commits not pushed to `upstream`, and commits of `upstream` the
    /// branch lacks; none without an upstream.
    pub ahead: Option<u32>,
    pub behind: Option<u32>,
    /// Files that differ from the last commit, untracked ones included.
    pub files: Vec<ChangedFile>,
    /// More files differ than `files` lists.
    pub truncated: bool,
}

/// A file of a workspace that differs from its last commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ChangedFile {
    pub path: String,
    /// Where it was renamed from.
    pub from: Option<String>,
    pub change: FileChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum FileChange {
    Added,
    Modified,
    Deleted,
    Renamed,
    /// Not known to git yet.
    Untracked,
    /// Left with conflicts by a merge or a rebase.
    Conflicted,
}

/// The changes of a workspace since its last commit, as a patch, untracked
/// files included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct WorkspaceDiff {
    pub patch: String,
    /// The patch was cut at the agent's limit.
    pub truncated: bool,
}

// ---------------------------------------------------------------- hub API

/// An AI agent a workspace runs: its image, its interactive command, the
/// variables of its credentials and the folders of the home it keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiPreset {
    pub id: Uuid,
    /// The key of a built-in preset (`claude_code`, `codex`, `opencode`,
    /// `aider`, `goose`), which can't be changed; none for a custom one.
    pub builtin: Option<String>,
    pub name: String,
    /// None: the harness image of the hub's version.
    pub image: Option<String>,
    pub command: String,
    /// Variables of the API keys the AI agent reads, set per workspace.
    pub key_vars: Vec<String>,
    /// Variables of subscription tokens, set per account.
    pub token_vars: Vec<String>,
    /// Folders of the home kept with each workspace (`.claude`).
    pub state_dirs: Vec<String>,
}

/// Body of `POST /api/ai/presets` and `PUT /api/ai/presets/{id}`: a custom
/// preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiPresetInput {
    pub name: String,
    #[serde(default)]
    #[ts(optional)]
    pub image: Option<String>,
    pub command: String,
    #[serde(default)]
    pub key_vars: Vec<String>,
    #[serde(default)]
    pub token_vars: Vec<String>,
    #[serde(default)]
    pub state_dirs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AiWorkspaceState {
    /// Its clone and container are being made.
    Creating,
    Running,
    Stopped,
    /// Its creation failed (`AiWorkspace::error`): it can only be removed.
    Failed,
}

impl AiWorkspaceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Creating, Self::Running, Self::Stopped, Self::Failed]
            .into_iter()
            .find(|state| state.as_str() == value)
    }
}

/// An AI workspace of a project, in `GET /api/projects/{id}/workspaces`.
/// Its keys are named, never shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiWorkspace {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    /// `ai/<name>`, where the work goes.
    pub branch: String,
    /// The branch it started from; the remote's default when none.
    pub base: Option<String>,
    /// None once the preset is deleted: the workspace keeps what it had.
    pub preset_id: Option<Uuid>,
    pub preset_name: String,
    /// The account that created it, whose subscription tokens it uses.
    pub owner_id: Option<Uuid>,
    pub owner: Option<String>,
    /// It gets its owner's subscription tokens, and only its owner starts
    /// it and opens its terminals.
    pub use_tokens: bool,
    pub state: AiWorkspaceState,
    /// Why its creation failed.
    pub error: Option<String>,
    /// The variables of its API keys.
    pub keys: Vec<String>,
    pub limits: WorkspaceLimits,
    /// Its container has the server's Docker socket: root access.
    pub docker_socket: bool,
    pub author_name: String,
    pub author_email: String,
    pub created_at: Timestamp,
    /// Its last start, or the last terminal opened or closed on it.
    pub used_at: Timestamp,
}

/// A variable and its secret value, sent by the browser and never back.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiKeyInput {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for AiKeyInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}=…", self.name)
    }
}

/// Body of `POST /api/projects/{id}/workspaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewAiWorkspace {
    /// The branch is `ai/<name>`.
    pub name: String,
    pub preset_id: Uuid,
    #[serde(default)]
    #[ts(optional)]
    pub base: Option<String>,
    /// API keys, sealed with the workspace.
    #[serde(default)]
    pub keys: Vec<AiKeyInput>,
    /// Gives the workspace the creator's subscription tokens.
    #[serde(default)]
    pub use_tokens: bool,
    #[serde(default)]
    #[ts(optional)]
    pub limits: Option<WorkspaceLimits>,
    #[serde(default)]
    pub docker_socket: bool,
    /// The commits' author; the account's name and email when none.
    #[serde(default)]
    #[ts(optional)]
    pub author_name: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub author_email: Option<String>,
}

/// Body of the routes that set a secret: an API key, a subscription token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SecretInput {
    pub value: String,
}

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretInput(…)")
    }
}

/// A subscription token of the signed-in account, in `GET /api/ai/tokens`:
/// its variable, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiToken {
    pub name: String,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum PushCredentialKind {
    /// A token that reaches the project's repository alone, for HTTPS.
    Token,
    /// A deploy key, for SSH.
    SshKey,
}

/// What a project's workspaces push with, in
/// `GET /api/projects/{id}/push-credential`: never the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PushCredential {
    pub kind: PushCredentialKind,
    pub username: Option<String>,
    pub updated_at: Timestamp,
}

/// Body of `PUT /api/projects/{id}/push-credential`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum PushCredentialInput {
    Token {
        #[serde(default)]
        #[ts(optional)]
        username: Option<String>,
        token: String,
    },
    /// A private key, OpenSSH or PEM.
    SshKey { key: String },
}

impl std::fmt::Debug for PushCredentialInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Token { .. } => "Token(…)",
            Self::SshKey { .. } => "SshKey(…)",
        })
    }
}

/// Body of `POST /api/workspaces/{id}/commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct WorkspaceCommitInput {
    pub message: String,
}

/// A workspace's container from its id: `hinoko-workspace-<id>`.
pub fn workspace_container(id: Uuid) -> String {
    format!("hinoko-workspace-{id}")
}

/// Whether `name` is a branch or a base hinoko passes to git as is: letters,
/// digits and `._/-`, without `..`, `//`, a leading `-` or `.`, nor a final
/// `/`, `.` or `.lock`.
pub fn is_branch_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && !name.starts_with(['-', '.', '/'])
        && !name.ends_with(['/', '.'])
        && !name.ends_with(".lock")
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("/.")
}

/// Whether `name` is a variable the hub may give a workspace's container:
/// a shell name, not one of hinoko's (`HINOKO_*`) nor one the agent sets.
pub fn is_workspace_var(name: &str) -> bool {
    const SET_BY_AGENT: &[&str] = &[
        "HOME",
        "PATH",
        "TERM",
        "USER",
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
    ];
    let mut bytes = name.bytes();
    name.len() <= 128
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.starts_with("HINOKO_")
        && !SET_BY_AGENT.contains(&name)
}

/// The folder of the home `dir` names, kept with a workspace, normalized
/// (`.config/goose`); none when it leaves the home or names it whole.
pub fn state_dir(dir: &str) -> Option<String> {
    let dir = dir.trim().strip_prefix("~/").unwrap_or(dir.trim());
    if dir.starts_with('/') || dir.len() > 200 {
        return None;
    }
    let parts: Vec<&str> = dir
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let valid = !parts.is_empty()
        && parts.iter().all(|part| {
            *part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        });
    valid.then(|| parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_names_are_plain() {
        for good in ["ai/fix-login", "main", "release/1.2", "v2.0_rc"] {
            assert!(is_branch_name(good), "{good}");
        }
        for bad in [
            "", "-x", ".x", "/x", "x/", "x.", "a..b", "a//b", "a/.b", "x.lock", "a b", "a~1", "a^",
            "a:b", "a\\b", "a@{1}",
        ] {
            assert!(!is_branch_name(bad), "{bad}");
        }
    }

    #[test]
    fn workspace_vars_leave_hinoko_s_alone() {
        for good in ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "_x", "a1"] {
            assert!(is_workspace_var(good), "{good}");
        }
        for bad in [
            "",
            "1A",
            "A-B",
            "A B",
            "HINOKO_AGENT_TOKEN",
            "HINOKO_GIT_TOKEN",
            "HOME",
            "PATH",
            "GIT_AUTHOR_EMAIL",
        ] {
            assert!(!is_workspace_var(bad), "{bad}");
        }
    }

    #[test]
    fn state_dirs_stay_in_the_home() {
        assert_eq!(state_dir(".claude").as_deref(), Some(".claude"));
        assert_eq!(
            state_dir("~/.config/goose/").as_deref(),
            Some(".config/goose")
        );
        assert_eq!(state_dir("./.codex").as_deref(), Some(".codex"));
        for bad in ["", "~/", "/etc", "../x", ".config/../../x", "a b", "~/.."] {
            assert_eq!(state_dir(bad), None, "{bad}");
        }
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let spec = WorkspaceSpec {
            image: "img".into(),
            command: "claude".into(),
            url: "https://example.com/r.git".into(),
            base: None,
            branch: "ai/x".into(),
            env: vec![WorkspaceVar {
                name: "ANTHROPIC_API_KEY".into(),
                value: "sk-secret".into(),
            }],
            git: Some(GitCredential::Token {
                username: None,
                token: "ghp-secret".into(),
            }),
            author: None,
            state_dirs: Vec::new(),
            limits: WorkspaceLimits {
                millicpus: 1000,
                memory_mb: 1024,
                pids: 256,
            },
            docker_socket: false,
        };
        let shown = format!("{spec:?}");
        assert!(shown.contains("ANTHROPIC_API_KEY"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }
}
