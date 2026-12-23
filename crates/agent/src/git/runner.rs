//! How git runs: which one, in which system and as whom, and what came out
//! of it.

use std::{
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use hinoko_protocol::AgentError;
use tokio::process::Command;

use super::{
    COMMAND_TIMEOUT, SSH_COMMAND,
    owner::{Hold, Pinned, is_root, read_passwd},
};
use crate::{
    deploy,
    files::{Failure, HostFs},
};

/// How git runs for one repository: in which system, and as whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Runner {
    /// The server's root, seen from the agent, to `chroot` into: git and the
    /// paths are then the server's own. None: the agent's git, on its paths.
    pub(super) chroot: Option<PathBuf>,
    /// The user git runs as; none to run it as the agent itself, which then
    /// is not root.
    pub(super) user: Option<User>,
    /// The repository's folder, held open since its owner was read: git
    /// starts in it rather than in whatever has its path by then. Commands
    /// that need the work tree go back to it by its path, which only the
    /// user git runs as and root can change, see [`Pinned::folders_are`].
    pub(super) pinned: Option<Pinned>,
}

/// A user of the system git runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct User {
    pub(super) uid: u32,
    pub(super) gid: u32,
    /// Name and home folder, when that system's `/etc/passwd` lists the user.
    pub(super) name: Option<String>,
    pub(super) home: Option<String>,
}

impl Runner {
    /// git as the owner of `folder`, which a clone goes into, working in that
    /// very folder on Linux: it is held open before its owner is read. Fails
    /// when the agent runs as root and has no owner to run git as: the folder
    /// can't be read (`NotFound`), or another user can change it
    /// (`PermissionDenied`), see [`Hold::clone_user`].
    pub(super) fn new(fs: &HostFs, folder: &Path) -> Result<Self, Failure> {
        crate::workspaces::refuse_inside(fs, folder)?;
        let server = server_git(fs);
        let system = server.unwrap_or(Path::new("/"));
        let hold = Pinned::open(folder, system);
        let root = is_root();
        let owner = match hold.clone_user(folder, system, fs.root()) {
            Ok(owner) => Some(owner),
            Err(refused) if root => return Err(refused),
            // Not root: git runs as the agent, whoever owns the folder.
            Err(_) => None,
        };
        if let Some((uid, _)) = owner {
            crate::workspaces::refuse_owner(uid)?;
        }
        let mut git = Self::plan(root, server, owner, read_passwd).ok_or_else(|| {
            Failure::new(AgentError::NotFound, "the parent folder does not exist")
        })?;
        if let Hold::Held(pinned) = hold {
            git.pinned = Some(pinned);
        }
        Ok(git)
    }

    /// git as the owner of the repository at `dir`, working in that very
    /// folder on Linux: it is held open before its `.git`'s owner is read.
    /// Fails when the agent runs as root and has no owner to run git as, see
    /// [`Hold::git_user`].
    pub(super) fn in_repo(fs: &HostFs, dir: &Path) -> Result<Self, Failure> {
        crate::workspaces::refuse_inside(fs, dir)?;
        let server = server_git(fs);
        let system = server.unwrap_or(Path::new("/"));
        let hold = Pinned::open(dir, system);
        let root = is_root();
        let user = match hold.git_user(dir, system, fs.root()) {
            Ok(user) => Some(user),
            Err(refused) if root => return Err(refused),
            // Not root: git runs as the agent, whoever owns the repository.
            Err(_) => None,
        };
        if let Some((uid, _)) = user {
            crate::workspaces::refuse_owner(uid)?;
        }
        // Never fails: as root the owner is known by now, and as another
        // user git runs as the agent.
        let mut git = Self::plan(root, server, user, read_passwd)
            .ok_or_else(|| Failure::new(AgentError::NotARepository, "no owner to run git as"))?;
        if let Hold::Held(pinned) = hold {
            git.pinned = Some(pinned);
        }
        Ok(git)
    }

    /// How git runs, from what the agent found: whether it runs as root, the
    /// server's root when the server has git, the owner's uid and gid, and
    /// how to read the `/etc/passwd` of a system's root. None when the agent
    /// runs as root and the owner is unknown: git would run as root, on a
    /// folder another user may have swapped in.
    pub(super) fn plan(
        is_root: bool,
        server: Option<&Path>,
        owner: Option<(u32, u32)>,
        passwd: impl FnOnce(&Path) -> String,
    ) -> Option<Self> {
        // Not root: the agent cannot run git as anyone but itself.
        if !is_root {
            return Some(Self {
                chroot: None,
                user: None,
                pinned: None,
            });
        }
        let (uid, gid) = owner?;
        let chroot = server.map(Path::to_owned);
        // The users of the system git runs in.
        let passwd = passwd(chroot.as_deref().unwrap_or(Path::new("/")));
        let entry = passwd_entry(&passwd, uid);
        let user = User {
            uid,
            gid,
            name: entry.map(|(name, _)| name.to_owned()),
            home: entry.map(|(_, home)| home.to_owned()),
        };
        Some(Self {
            chroot,
            user: Some(user),
            pinned: None,
        })
    }

    /// Whether git runs as root.
    pub(super) fn as_root(&self) -> bool {
        self.user.as_ref().is_some_and(|user| user.uid == 0)
    }

    /// A `git` command in `dir` (seen from the agent) that never prompts.
    /// Run as another user than root, it works on repositories owned by
    /// someone else; as root, git refuses them.
    pub(super) fn command(&self, dir: Option<&Path>) -> Command {
        let mut cmd = if let Some(root) = &self.chroot {
            let mut cmd = Command::new("chroot");
            if let Some(user) = &self.user {
                cmd.arg(format!("--userspec={}:{}", user.uid, user.gid));
            }
            cmd.arg(root).arg("git");
            cmd.env_clear()
                .env("PATH", deploy::PATH)
                .env("HOME", "/root");
            cmd
        } else {
            let mut cmd = Command::new("git");
            for (name, _) in std::env::vars_os() {
                if deploy::is_secret(&name.to_string_lossy()) {
                    cmd.env_remove(name);
                }
            }
            #[cfg(unix)]
            if let Some(user) = &self.user {
                cmd.uid(user.uid).gid(user.gid);
            }
            cmd
        };
        if let Some(dir) = dir {
            self.work_in(&mut cmd, dir);
        }
        if let Some(user) = &self.user {
            // A user without a home still gets one, never the agent's.
            cmd.env("HOME", user.home.as_deref().unwrap_or("/"));
            if let Some(name) = &user.name {
                cmd.env("USER", name).env("LOGNAME", name);
            }
        }
        if self.as_root() {
            // git's own check: as root, it reads no repository of another
            // user. An empty `safe.directory`, read from git 2.38 on, drops
            // the folders root's git config trusts (`*` would turn the check
            // off), and `SUDO_UID` would make that user's count as root's.
            cmd.args(["-c", "safe.directory="]).env_remove("SUDO_UID");
        } else {
            cmd.args(["-c", "safe.directory=*"]);
        }
        // No hook runs: a fetch, a switch or a merge would run those of
        // `.git/hooks`, or of the folder `core.hooksPath` names, as the user
        // git runs as, and the checks above don't cover them. `/dev/null`
        // holds no file, and no user can add one there.
        cmd.args(["-c", "core.hooksPath=/dev/null"]);
        cmd.arg("--no-optional-locks")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        cmd
    }

    /// A `git` command in `dir` that reaches the remote: over ssh, with
    /// `ssh`, as given by [`Runner::ssh`].
    pub(super) fn remote(&self, dir: Option<&Path>, ssh: Option<&str>) -> Command {
        let mut cmd = self.command(dir);
        if let Some(ssh) = ssh {
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        cmd
    }

    /// The ssh command for git to reach the remote of `dir` (none: a clone):
    /// [`SSH_COMMAND`], unless the owner set their own in the repository or
    /// their git config (`core.sshCommand`, a deploy key for instance), which
    /// then applies as is.
    pub(super) async fn ssh(&self, dir: Option<&Path>) -> Option<&'static str> {
        let mut config = self.command(dir);
        config.args(["config", "--get", "core.sshCommand"]);
        match run(config, COMMAND_TIMEOUT).await {
            Ok(own) if !own.is_empty() => None,
            _ => Some(SSH_COMMAND),
        }
    }

    /// `path` (seen from the agent) as git sees it: in the chroot, the
    /// server's own path.
    pub(super) fn path(&self, path: &Path) -> PathBuf {
        let Some(rest) = self
            .chroot
            .as_deref()
            .and_then(|root| path.strip_prefix(root).ok())
        else {
            return path.to_owned();
        };
        let mut server = String::new();
        for part in rest.components() {
            server.push('/');
            server.push_str(&part.as_os_str().to_string_lossy());
        }
        PathBuf::from(if server.is_empty() {
            "/".into()
        } else {
            server
        })
    }

    /// Has `cmd` work in `dir`: in the folder held open when it is that one,
    /// otherwise at its path.
    fn work_in(&self, cmd: &mut Command, dir: &Path) {
        match self.pinned.as_ref().filter(|pinned| pinned.path() == dir) {
            Some(pinned) => pinned.pass(cmd),
            None => {
                cmd.arg("-C").arg(self.path(dir));
            }
        }
    }
}

/// The server's root, seen from the agent, when git runs there: in a chroot,
/// with the server's own git.
/// A git older than [`MIN_GIT`] is not used: the agent's own git runs instead.
fn server_git(fs: &HostFs) -> Option<&Path> {
    let root = fs.root();
    (deploy::use_chroot(root) && has_git(root) && recent_git(root)).then_some(root)
}

/// The oldest server git hinoko runs: 2.15 added `--no-optional-locks`, which
/// every command passes, and older git rejects it before running anything.
pub(super) const MIN_GIT: (u32, u32) = (2, 15);

/// Whether the git of the server at `root` is new enough, see [`MIN_GIT`].
/// Its version is read once per root, in the chroot; a git whose version
/// cannot be read is kept, as before. Logs once when the git is too old.
fn recent_git(root: &Path) -> bool {
    static CACHE: std::sync::Mutex<Vec<(PathBuf, bool)>> = std::sync::Mutex::new(Vec::new());
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, recent)) = cache.iter().find(|(known, _)| known == root) {
        return *recent;
    }
    let version = probe_git_version(root);
    let recent = version_is_recent(version);
    if let Some((major, minor)) = version.filter(|_| !recent) {
        tracing::warn!(
            "the server's git is {major}.{minor}, older than {}.{}: using the agent's own git \
             until the agent restarts, so the owner's SSH keys do not apply",
            MIN_GIT.0,
            MIN_GIT.1
        );
    }
    cache.push((root.to_owned(), recent));
    recent
}

/// How long `git version` may take before its version counts as unknown.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether a server git of this version (`None` when unknown, which keeps the
/// server's git) is new enough, see [`MIN_GIT`].
pub(super) fn version_is_recent(version: Option<(u32, u32)>) -> bool {
    version.is_none_or(|version| version >= MIN_GIT)
}

/// The version of the git of the server at `root`, read in the chroot. `None`
/// when it fails or takes longer than [`PROBE_TIMEOUT`] (the probe is killed).
fn probe_git_version(root: &Path) -> Option<(u32, u32)> {
    let mut child = std::process::Command::new("chroot")
        .arg(root)
        .args(["git", "version"])
        .env_clear()
        .env("PATH", deploy::PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut output = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take()?, &mut output).ok()?;
    status.success().then(|| parse_git_version(&output))?
}

/// The major and minor version in the output of `git version`
/// (`git version 2.34.1`, `git version 2.39.3 (Apple Git-146)`).
pub(super) fn parse_git_version(output: &str) -> Option<(u32, u32)> {
    let mut numbers = output
        .trim()
        .strip_prefix("git version ")?
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()?
        .split('.');
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

/// Whether the server whose root is at `root` has git, in the `PATH` its
/// commands run with.
pub(super) fn has_git(root: &Path) -> bool {
    deploy::PATH.split(':').any(|dir| {
        // A link may point outside the agent's view of the server: it counts.
        root.join(dir.trim_start_matches('/'))
            .join("git")
            .symlink_metadata()
            .is_ok()
    })
}

/// The name and home folder of `uid` in the text of a `passwd` file.
pub(super) fn passwd_entry(passwd: &str, uid: u32) -> Option<(&str, &str)> {
    passwd
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.len() >= 7 && fields[2].parse() == Ok(uid))
        .map(|fields| (fields[0], fields[5].trim()))
        .filter(|(_, home)| home.starts_with('/'))
}

/// Runs `cmd` and returns its trimmed stdout, or git's error message.
pub(super) async fn run(cmd: Command, timeout: Duration) -> Result<String, Failure> {
    checked(output(cmd, timeout).await?)
}

#[cfg(test)]
thread_local! {
    /// git processes started on this thread, for tests to count them.
    pub static RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Runs `cmd`, failing only when it cannot run or takes too long.
pub(super) async fn output(mut cmd: Command, timeout: Duration) -> Result<Output, Failure> {
    #[cfg(test)]
    RUNS.with(|runs| runs.set(runs.get() + 1));
    tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| Failure::new(AgentError::Git, "git took too long"))?
        .map_err(|e| Failure::new(AgentError::Other, format!("cannot run git: {e}")))
}

/// The trimmed stdout of a finished git command, or git's error message.
pub(super) fn checked(output: Output) -> Result<String, Failure> {
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
    }
    Err(Failure::new(
        AgentError::Git,
        error_message(&String::from_utf8_lossy(&output.stderr)),
    ))
}

/// git's error message: the last lines of `stderr`, which carry the reason
/// ("fatal: …"). The advice git adds when it cannot read a remote is left out,
/// as it would push out the reason ssh gave ("Permission denied (publickey)").
pub(crate) fn error_message(stderr: &str) -> String {
    const ADVICE: [&str; 2] = [
        "Please make sure you have the correct access rights",
        "and the repository exists.",
    ];
    let message: Vec<&str> = stderr
        .lines()
        .filter(|l| !l.trim().is_empty() && !ADVICE.contains(&l.trim()))
        .collect();
    let start = message.len().saturating_sub(3);
    message[start..].join("\n")
}
