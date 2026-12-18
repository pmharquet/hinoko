//! Reads and clones git repositories with the `git` command.
//!
//! git runs as the owner of the repository (for a clone, of the folder it goes
//! into), with that user's home: their SSH keys, config and known hosts apply,
//! and every file git writes stays theirs. With the server's root mounted
//! (`HINOKO_HOST_ROOT`) and git installed on the server, it runs there, in a
//! `chroot` like deployment commands, where the server's users are known;
//! otherwise it is the agent's own git, switched to that user. An agent that
//! does not run as root runs git as itself.
//!
//! An agent that runs as root never runs git as a user on a repository another
//! user can change, and runs no git when it cannot read who can. The
//! repository's folder, every folder above it, its `.git` and the `config`
//! and `config.worktree` in it must belong to that user or root, and no other
//! user may write them: a group writes them only when no other user belongs
//! to it, never for root.
//! Otherwise another user could swap in their own repository or config, and
//! git would run their commands as the owner. A `.git` link or file counts by
//! the git folder it leads to, and a git folder's `commondir` by the one it
//! names, followed one folder at a time without links. A clone goes only into
//! a folder that the same holds for, and that no other user may write in, even
//! with the sticky bit. It runs git as root only on Linux, in the folder held
//! open. Holding the folder open alone doesn't keep git in it: `git status`,
//! `switch` or `checkout` go back into the work tree and its `.git` by their
//! paths. git run as root also keeps its own ownership check, whatever root's
//! git config says, which refuses a repository, or a folder around it, that
//! belongs to another user. git runs no hook, wherever the repository's
//! config looks for them, since nothing checks who can change them.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::{Duration, SystemTime},
};

use hinoko_protocol::{
    AgentError, CheckoutTarget, CommitInfo, FetchError, FetchFailure, ProjectTrack, RemoteRefs,
    RepoInfo, Timestamp,
    paths::{is_clone_url, strip_credentials},
    refs,
};
use tokio::process::Command;

use crate::{
    deploy,
    files::{Failure, HostFs, is_repo},
};

/// Longest a clone may take.
const CLONE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest any other git command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest a fetch or a remote listing may take.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(60);
/// How git reaches an ssh remote, unless the owner set their own command: it
/// never prompts, accepts the key of a host it has not met yet, and gives up
/// soon on a host that does not answer, so the Version panel falls back on the
/// local branches without waiting for [`NETWORK_TIMEOUT`].
const SSH_COMMAND: &str =
    "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10";
/// git's exit code when it does not know an option.
const USAGE_ERROR: i32 = 129;
/// Field separator in `git log` output.
const SEP: char = '\u{1f}';
pub(crate) const LOG_FORMAT: &str = "--format=%H%x1f%s%x1f%an%x1f%cI";
/// [`LOG_FORMAT`], then the commit's refs (`tag: v1.0, tag: v1.0-rc.1`).
const LOG_DECORATED: &str = "--format=%H%x1f%s%x1f%an%x1f%cI%x1f%D";

/// How git runs for one repository: in which system, and as whom.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Runner {
    /// The server's root, seen from the agent, to `chroot` into: git and the
    /// paths are then the server's own. None: the agent's git, on its paths.
    chroot: Option<PathBuf>,
    /// The user git runs as; none to run it as the agent itself, which then
    /// is not root.
    user: Option<User>,
    /// The repository's folder, held open since its owner was read: git
    /// starts in it rather than in whatever has its path by then. Commands
    /// that need the work tree go back to it by its path, which only the
    /// user git runs as and root can change, see [`Pinned::folders_are`].
    pinned: Option<Pinned>,
}

/// A folder held open, for git to work in through `/proc/self/fd`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct Pinned {
    /// The folder's path, seen from the agent, when it was opened.
    path: PathBuf,
    fd: std::sync::Arc<std::os::fd::OwnedFd>,
}

/// Only Linux has `/proc/self/fd`: git works on a folder's path.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pinned {}

/// A user of the system git runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct User {
    uid: u32,
    gid: u32,
    /// Name and home folder, when that system's `/etc/passwd` lists the user.
    name: Option<String>,
    home: Option<String>,
}

impl Runner {
    /// git as the owner of `folder`, which a clone goes into, working in that
    /// very folder on Linux: it is held open before its owner is read. Fails
    /// when the agent runs as root and has no owner to run git as: the folder
    /// can't be read (`NotFound`), or another user can change it
    /// (`PermissionDenied`), see [`Hold::clone_user`].
    fn new(fs: &HostFs, folder: &Path) -> Result<Self, Failure> {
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
    fn in_repo(fs: &HostFs, dir: &Path) -> Result<Self, Failure> {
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
    fn plan(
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
    fn as_root(&self) -> bool {
        self.user.as_ref().is_some_and(|user| user.uid == 0)
    }

    /// A `git` command in `dir` (seen from the agent) that never prompts.
    /// Run as another user than root, it works on repositories owned by
    /// someone else; as root, git refuses them.
    fn command(&self, dir: Option<&Path>) -> Command {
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
    fn remote(&self, dir: Option<&Path>, ssh: Option<&str>) -> Command {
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
    async fn ssh(&self, dir: Option<&Path>) -> Option<&'static str> {
        let mut config = self.command(dir);
        config.args(["config", "--get", "core.sshCommand"]);
        match run(config, COMMAND_TIMEOUT).await {
            Ok(own) if !own.is_empty() => None,
            _ => Some(SSH_COMMAND),
        }
    }

    /// `path` (seen from the agent) as git sees it: in the chroot, the
    /// server's own path.
    fn path(&self, path: &Path) -> PathBuf {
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
const MIN_GIT: (u32, u32) = (2, 15);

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
fn version_is_recent(version: Option<(u32, u32)>) -> bool {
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
fn parse_git_version(output: &str) -> Option<(u32, u32)> {
    let mut numbers = output
        .trim()
        .strip_prefix("git version ")?
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()?
        .split('.');
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

/// The `/etc/passwd` of the system whose root is at `system`.
fn read_passwd(system: &Path) -> String {
    std::fs::read_to_string(system.join("etc/passwd")).unwrap_or_default()
}

/// The `/etc/group` of the system whose root is at `system`.
fn read_group(system: &Path) -> String {
    std::fs::read_to_string(system.join("etc/group")).unwrap_or_default()
}

/// A repository's folder, as [`Pinned::open`] finds it. Only Linux holds
/// one open.
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Hold {
    /// Held open: who can change the repository is read from it, and git
    /// starts in it.
    Held(Pinned),
    /// Not Linux, or the system git runs in has no `/proc` to reach a held
    /// folder through: the repository is read at its path, where git works.
    /// Nothing tells that only root can change that path, so git doesn't run
    /// as root there.
    Path,
    /// It could have been held, but could not be opened: gone, or swapped
    /// for something else at that moment. Its owners are unknown.
    Failed,
}

impl Hold {
    /// The user and group git runs as in the repository at `dir`, in the
    /// system whose root is at `system`, see [`git_user`]. The users and
    /// groups that own the server's files are those of the system whose root
    /// is at `accounts`, read only for a folder or file its group can write.
    /// Fails with `NotFound` when the folder can't be opened, with
    /// `NotARepository` when it has no `.git` to read, and with
    /// `UnsafeRepository` when another user can change the repository.
    fn git_user(&self, dir: &Path, system: &Path, accounts: &Path) -> Result<(u32, u32), Failure> {
        let own_group = own_group(accounts);
        let no_git = || Failure::new(AgentError::NotARepository, "no .git to read");
        let refused = |message| Failure::new(AgentError::UnsafeRepository, message);
        let changeable = "another user can change the repository, or a folder above it";
        match self {
            Self::Held(pinned) => git_user(
                Some(pinned.git_stat().ok_or_else(no_git)?),
                || pinned.config_stat(),
                |kind, theirs| pinned.leads_to_theirs(kind, system, theirs),
                |theirs| pinned.folders_are(system, theirs),
                own_group,
            )
            .ok_or_else(|| refused(changeable)),
            Self::Path => {
                let git = dir.join(".git");
                let stat = stat_at(&git).ok_or_else(no_git)?;
                if stat.uid == 0 {
                    return Err(refused(
                        "the repository's folder can't be held open, so git doesn't run as root there",
                    ));
                }
                git_user(
                    Some(stat),
                    || config_at(&git, "config"),
                    // Nothing held to follow a link, a `gitdir:` or a
                    // `commondir` from: no git. git reads the
                    // `config.worktree` too, with `extensions.worktreeConfig`.
                    |kind, theirs| {
                        kind == FOLDER
                            && no_commondir(&git)
                            && config_at(&git, "config.worktree").is_some_and(|config| {
                                config.is_none_or(|config| theirs(config, false))
                            })
                    },
                    |theirs| folders_at(dir, system, theirs),
                    own_group,
                )
                .ok_or_else(|| refused(changeable))
            }
            Self::Failed => Err(Failure::new(
                AgentError::NotFound,
                "the repository's folder can't be opened",
            )),
        }
    }

    /// The user and group git clones into the folder at `dir` as: its owner,
    /// when no other user can change the folder or one above it, see
    /// [`only_theirs`] and [`Hold::git_user`]. Another user who could would
    /// rename the clone while git writes it, and git would go on as the
    /// owner, root included, in whatever has its path by then. Unlike a
    /// repository's folder, this one may not let others write in it, even
    /// with the sticky bit: they could make the clone's folder before git
    /// does, and git would clone into theirs. Fails with `NotFound` when the
    /// folder can't be read, and with `PermissionDenied` when another user
    /// can change it. Never root at its path, see [`Hold::Path`].
    fn clone_user(
        &self,
        dir: &Path,
        system: &Path,
        accounts: &Path,
    ) -> Result<(u32, u32), Failure> {
        let folder = match self {
            Self::Held(pinned) => pinned.stat(),
            Self::Path => stat_at(dir),
            Self::Failed => None,
        }
        .ok_or_else(|| Failure::new(AgentError::NotFound, "the parent folder does not exist"))?;
        let uid = folder.uid;
        if uid == 0 && matches!(self, Self::Path) {
            return Err(Failure::new(
                AgentError::Other,
                "the folder the clone goes into can't be held open, so git doesn't run as root there",
            ));
        }
        let own_group = own_group(accounts);
        let theirs =
            |stat: Stat| only_theirs(stat, uid, true, |gid| uid != 0 && own_group(gid, uid));
        let unshared = Stat {
            mode: folder.mode & !STICKY,
            ..folder
        };
        let alone = theirs(unshared)
            && match self {
                Self::Held(pinned) => pinned.folders_are(system, &theirs),
                _ => folders_at(dir, system, &theirs),
            };
        if !alone {
            return Err(Failure::new(
                AgentError::PermissionDenied,
                "another user can change the folder the clone goes into, or one above it",
            ));
        }
        Ok((uid, folder.gid))
    }
}

/// Whether no user but `uid` and root belongs to the group `gid`, see
/// [`only_member`], in the system whose root is at `accounts`. Its `passwd`
/// and `group` are read once, for the first folder or file its group can
/// write.
fn own_group(accounts: &Path) -> impl Fn(u32, u32) -> bool + '_ {
    let files = std::cell::OnceCell::new();
    move |gid, uid| {
        let (passwd, group) = files.get_or_init(|| (read_passwd(accounts), read_group(accounts)));
        only_member(passwd, group, gid, uid)
    }
}

/// The user and group git runs as in a repository whose `.git` is `git`: its
/// owner, when no other user can change the repository, see [`only_theirs`].
/// That covers the `.git`, the `config` in it when it is a folder, and the
/// repository's folder and every folder above it, which `folders` walks with
/// the check it gets. A `.git` link or file leads to the git folder git
/// reads, and the `commondir` file of any git folder to another one:
/// `elsewhere` gets the `.git`'s type and checks those folders and the way
/// there with `theirs(stat, folder)`. Another user who could change one of
/// them could put their own repository or config there, and git would run
/// their commands (`core.fsmonitor`) as the owner, root included, whatever
/// its version or config. None too when one of them can't be read.
/// `own_group(gid, uid)` tells whether no user but `uid` and root belongs to
/// a group; it never counts for root.
fn git_user(
    git: Option<Stat>,
    config: impl FnOnce() -> Option<Option<Stat>>,
    elsewhere: impl FnOnce(u32, &dyn Fn(Stat, bool) -> bool) -> bool,
    folders: impl FnOnce(&dyn Fn(Stat) -> bool) -> bool,
    own_group: impl Fn(u32, u32) -> bool,
) -> Option<(u32, u32)> {
    let git = git?;
    let uid = git.uid;
    let theirs = |stat: Stat, folder: bool| {
        only_theirs(stat, uid, folder, |gid| uid != 0 && own_group(gid, uid))
    };
    let config_is_theirs =
        || config().is_some_and(|config| config.is_none_or(|config| theirs(config, false)));
    let kind = git.mode & KIND;
    (theirs(git, false)
        && folders(&|folder| theirs(folder, true))
        && (kind != FOLDER || config_is_theirs())
        && elsewhere(kind, &theirs))
    .then_some((git.uid, git.gid))
}

/// The type bits of a file's mode, and their value for a folder, a regular
/// file and a symbolic link.
const KIND: u32 = 0o170_000;
const FOLDER: u32 = 0o040_000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FILE: u32 = 0o100_000;
const LINK: u32 = 0o120_000;
/// The sticky bit of a folder's mode: in it, only a file's owner and the
/// folder's can rename or remove the file.
const STICKY: u32 = 0o1000;

/// Who owns a file, and its mode with its type, as `lstat` reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    uid: u32,
    gid: u32,
    mode: u32,
}

/// Whether no user but `uid` and root can change a file with this owner and
/// mode, or, for a `folder`, rename or remove what `uid` and root own in it.
/// It must be theirs, and neither its group nor others may write it. A
/// folder that others write in passes with the sticky bit, like `/tmp`: they
/// can't rename what they don't own there. Its group may write it when
/// `own_group` says no other user belongs to it, like a user's own group.
/// Only a symbolic link's owner counts: a link is replaced, never changed,
/// and only through the folder it is in. A `folder` must be one: a link
/// there would lead to a folder nothing checked.
fn only_theirs(stat: Stat, uid: u32, folder: bool, own_group: impl FnOnce(u32) -> bool) -> bool {
    const GROUP_WRITES: u32 = 0o020;
    const OTHERS_WRITE: u32 = 0o002;
    let kind = stat.mode & KIND;
    if (stat.uid != 0 && stat.uid != uid) || (folder && kind != FOLDER) {
        return false;
    }
    if kind == LINK || (folder && stat.mode & STICKY != 0) {
        return true;
    }
    stat.mode & OTHERS_WRITE == 0 && (stat.mode & GROUP_WRITES == 0 || own_group(stat.gid))
}

/// Whether no user but `uid` and root belongs to the group `gid`, as a
/// system's `passwd` and `group` files tell: the group is listed, every
/// member it names is one of them, and it is no other user's primary group.
/// Members that only NSS adds (LDAP, SSSD), such as a user whose primary
/// group it is, are not seen: a group these files list counts as theirs
/// alone even then.
fn only_member(passwd: &str, group: &str, gid: u32, uid: u32) -> bool {
    let users: Vec<(&str, u32, u32)> = passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                return None;
            }
            Some((fields[0], fields[2].parse().ok()?, fields[3].parse().ok()?))
        })
        .collect();
    let ours = |user: u32| user == uid || user == 0;
    let mut listed = false;
    for fields in group
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
    {
        if fields.len() < 4 || fields[2].parse() != Ok(gid) {
            continue;
        }
        listed = true;
        let members = fields[3]
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty());
        for member in members {
            let user = users.iter().find(|(name, _, _)| *name == member);
            if !user.is_some_and(|&(_, id, _)| ours(id)) {
                return false;
            }
        }
    }
    listed
        && users
            .iter()
            .all(|&(_, id, primary)| primary != gid || ours(id))
}

/// The config file `name` (`config` or `config.worktree`) in the `.git`
/// folder at `git`, read at its path: none when there is none, None when it
/// can't be read or is a link.
fn config_at(git: &Path, name: &str) -> Option<Option<Stat>> {
    let config = git.join(name);
    match std::fs::symlink_metadata(&config) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(None),
        // git follows a link: nothing held to follow it from, as for a
        // `.git` link.
        Ok(meta) if meta.file_type().is_symlink() => None,
        _ => stat_at(&config).map(Some),
    }
}

/// Whether the `.git` folder at `git` has no `commondir`, read at its path.
/// git would follow one to another git folder and read its config.
fn no_commondir(git: &Path) -> bool {
    std::fs::symlink_metadata(git.join("commondir"))
        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
}

/// Whether `theirs` holds for the folder at `dir` and every folder above it
/// up to `system`, read at their paths. A link among them fails it, so a
/// project whose path goes through one, such as `/srv` linked to `/data/srv`,
/// runs no git here, where `Pinned::folders_are` follows the real parents.
fn folders_at(dir: &Path, system: &Path, theirs: &dyn Fn(Stat) -> bool) -> bool {
    if !dir.starts_with(system) {
        return false;
    }
    for folder in dir.ancestors() {
        if !stat_at(folder).is_some_and(theirs) {
            return false;
        }
        if folder == system {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
impl Pinned {
    /// The folder at `dir`, held open. Its path only when the system git
    /// runs in, whose root is at `system`, has no `/proc` to reach it
    /// through: a folder that cannot be opened otherwise is never read at
    /// its path, where another may be by then.
    fn open(dir: &Path, system: &Path) -> Hold {
        use std::os::unix::fs::OpenOptionsExt;
        if !system.join("proc/self/fd").is_dir() {
            return Hold::Path;
        }
        // `O_PATH`: held, not read, so no permission on the folder is needed.
        let folder = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(dir);
        match folder {
            Ok(folder) => Hold::Held(Self {
                path: dir.to_owned(),
                fd: std::sync::Arc::new(folder.into()),
            }),
            Err(_) => Hold::Failed,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// The folder itself, as held.
    fn stat(&self) -> Option<Stat> {
        use std::os::fd::AsRawFd;
        fstat(self.fd.as_raw_fd()).map(|stat| Stat::of(&stat))
    }

    /// Whether the folder, and every folder above it up to the root of
    /// `system`, pass `theirs`, see [`only_theirs`]: then no other user can
    /// rename the folder or swap its `.git`. Read up from the folder held
    /// open, never at a path. git needs it: `git status`, `switch` or
    /// `checkout` go back into the folder and its `.git` by their paths.
    fn folders_are(&self, system: &Path, theirs: &dyn Fn(Stat) -> bool) -> bool {
        use std::os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::fs::MetadataExt,
        };
        /// More folders than any path holds.
        const DEEPEST: usize = 4096;
        let id = |stat: &libc::stat| (stat.st_dev, stat.st_ino);
        let top = std::fs::metadata(system)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        let mut above: Option<OwnedFd> = None;
        let Some(mut folder) = fstat(self.fd.as_raw_fd()) else {
            return false;
        };
        for _ in 0..DEEPEST {
            if !theirs(Stat::of(&folder)) {
                return false;
            }
            if top == Some(id(&folder)) {
                return true;
            }
            let fd = above.as_ref().unwrap_or(&*self.fd).as_raw_fd();
            // SAFETY: the name is a C string, and the folder an open
            // descriptor.
            let parent = unsafe {
                libc::openat(
                    fd,
                    c"..".as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if parent < 0 {
                return false;
            }
            // SAFETY: `openat` just opened it, and nothing else owns it.
            let parent = unsafe { OwnedFd::from_raw_fd(parent) };
            let Some(up) = fstat(parent.as_raw_fd()) else {
                return false;
            };
            // `/` is its own parent: the agent's root, `system` not met.
            if id(&up) == id(&folder) {
                return true;
            }
            folder = up;
            above = Some(parent);
        }
        false
    }

    /// The folder's `.git`, a symbolic link's own like [`stat_at`].
    fn git_stat(&self) -> Option<Stat> {
        use std::os::fd::AsRawFd;
        stat_in(self.fd.as_raw_fd(), c".git").ok()
    }

    /// The `config` in the folder's `.git` folder: none when there is none.
    /// None when it can't be read, or `.git` is no folder by then.
    fn config_stat(&self) -> Option<Option<Stat>> {
        use std::os::fd::AsRawFd;
        let git = open_folder_in(self.fd.as_raw_fd(), c".git")?;
        match stat_in(git.as_raw_fd(), c"config") {
            Ok(stat) => Some(Some(stat)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(None),
            Err(_) => None,
        }
    }

    /// Whether the git folder the folder's `.git` leads to passes `theirs`,
    /// with the `config` and `config.worktree` in it, and so does the one its
    /// `commondir` file names, as for a linked worktree. A link to either
    /// counts by the file it points to, see [`config_in`]. The `.git` of this
    /// `kind` is that folder ([`FOLDER`]), a link to it ([`LINK`]), or a file
    /// that names it ([`FILE`], `gitdir: <path>`, for a worktree, a submodule
    /// or a `--separate-git-dir` clone). git follows it, and a `commondir` in
    /// any git folder, and reads that folder by its path: another user who
    /// could change it, or rename a folder on the way, could put their own
    /// config there. Followed from the folder held open, see [`reach`], with
    /// absolute paths from the root of `system`, where git runs.
    fn leads_to_theirs(
        &self,
        kind: u32,
        system: &Path,
        theirs: &dyn Fn(Stat, bool) -> bool,
    ) -> bool {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        let held = self.fd.as_raw_fd();
        let named = match kind {
            FOLDER => None,
            LINK => read_link_in(held, c".git"),
            FILE => read_in(held, c".git")
                .ok()
                .and_then(|(_, text)| text.strip_prefix(b"gitdir: ").map(<[u8]>::to_vec)),
            _ => return false,
        };
        if kind != FOLDER && named.is_none() {
            return false;
        }
        let top = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(system);
        let Ok(top) = top.map(std::os::fd::OwnedFd::from) else {
            return false;
        };
        // git reads `config.worktree` after `config` with
        // `extensions.worktreeConfig`, in the git folder of a linked worktree
        // as in the main one's.
        let config_is_theirs = |git: &std::os::fd::OwnedFd| {
            config_in(&top, git, c"config", theirs)
                && config_in(&top, git, c"config.worktree", theirs)
        };
        let git = match named {
            Some(named) => reach(&top, &self.fd, &named, theirs),
            // The `.git` folder itself: its config files may be links too.
            None => open_folder_in(held, c".git"),
        }
        .filter(config_is_theirs);
        let Some(git) = git else {
            return false;
        };
        match read_in(git.as_raw_fd(), c"commondir") {
            Ok((stat, common)) => {
                theirs(stat, false)
                    && reach(&top, &git, &common, theirs)
                        .is_some_and(|common| config_is_theirs(&common))
            }
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        }
    }

    /// Has `cmd` work in the folder: git gets it open, and goes into it with
    /// `-C /proc/self/fd/<fd>`.
    fn pass(&self, cmd: &mut Command) {
        use std::os::fd::AsRawFd;
        let fd = std::sync::Arc::clone(&self.fd);
        cmd.arg("-C")
            .arg(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        // SAFETY: between fork and exec, the closure only calls `fcntl`,
        // which is async-signal-safe. It holds the folder, open until the
        // command is dropped.
        unsafe {
            cmd.pre_exec(move || {
                // Opened close-on-exec: only the git started here gets it.
                if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for Pinned {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && std::sync::Arc::ptr_eq(&self.fd, &other.fd)
    }
}

#[cfg(target_os = "linux")]
impl Eq for Pinned {}

/// What `fstat` says of the open file `fd`.
#[cfg(target_os = "linux")]
fn fstat(fd: std::os::fd::RawFd) -> Option<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fstat` writes no more than a `stat` into the buffer.
    let done = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
    // SAFETY: `fstat` succeeded, so it filled `stat`.
    (done == 0).then(|| unsafe { stat.assume_init() })
}

/// What `fstatat` says of `name` in the open folder `fd`: a symbolic link's
/// own.
#[cfg(target_os = "linux")]
fn stat_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<Stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the name is a C string, the folder an open descriptor, and
    // `fstatat` writes no more than a `stat` into the buffer.
    let done = unsafe {
        libc::fstatat(
            fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if done != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded, so it filled `stat`.
    Ok(Stat::of(&unsafe { stat.assume_init() }))
}

/// The folder at `named`, a path in a `.git` link or file or a `commondir`
/// file, held open: relative to the folder `base`, or absolute from `top`,
/// the root of the system git runs in. None unless `theirs(stat, folder)`
/// holds for every folder met on the way, `base` or `top` included, as
/// folders, and for the folder reached as a file others may not add to.
/// Each name is opened in the folder before it, without following a link: a
/// link on the way fails it, as its target was never checked. `..` goes to
/// the real parent, as it does for git, and stays at `top`.
#[cfg(target_os = "linux")]
fn reach(
    top: &std::os::fd::OwnedFd,
    base: &std::os::fd::OwnedFd,
    named: &[u8],
    theirs: &dyn Fn(Stat, bool) -> bool,
) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if named.is_empty() {
        return None;
    }
    let id = |stat: &libc::stat| (stat.st_dev, stat.st_ino);
    let top_id = fstat(top.as_raw_fd()).map(|stat| id(&stat))?;
    let start = if named.starts_with(b"/") { top } else { base };
    let mut here = start.try_clone().ok()?;
    let mut stat = fstat(here.as_raw_fd())?;
    if !theirs(Stat::of(&stat), true) {
        return None;
    }
    for name in named
        .split(|&byte| byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
    {
        let (name, flags) = if name == b".." {
            if id(&stat) == top_id {
                continue;
            }
            (c"..".to_owned(), libc::O_DIRECTORY)
        } else {
            (std::ffi::CString::new(name).ok()?, libc::O_NOFOLLOW)
        };
        // SAFETY: the name is a C string, and the folder an open descriptor.
        let next = unsafe {
            libc::openat(
                here.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | flags,
            )
        };
        if next < 0 {
            return None;
        }
        // SAFETY: `openat` just opened it, and nothing else owns it.
        here = unsafe { OwnedFd::from_raw_fd(next) };
        stat = fstat(here.as_raw_fd())?;
        // A folder, never a link: `O_NOFOLLOW` opened the link itself.
        if !theirs(Stat::of(&stat), true) {
            return None;
        }
    }
    // The git folder: no one else may add their files to it, sticky or not.
    theirs(Stat::of(&stat), false).then_some(here)
}

/// Whether the config file `name` (`config` or `config.worktree`) in the git
/// folder `git`, held open, passes `theirs`, or there is none. git opens it
/// by its path and follows a symbolic link, whoever owns the link: a link
/// counts by the regular file it points to, whose folder is reached like a
/// git folder, see [`reach`], from `git` or from `top`. A link there fails
/// it, as its target was never checked.
#[cfg(target_os = "linux")]
fn config_in(
    top: &std::os::fd::OwnedFd,
    git: &std::os::fd::OwnedFd,
    name: &std::ffi::CStr,
    theirs: &dyn Fn(Stat, bool) -> bool,
) -> bool {
    use std::os::fd::AsRawFd;
    let config = match stat_in(git.as_raw_fd(), name) {
        Ok(config) => config,
        Err(err) => return err.kind() == std::io::ErrorKind::NotFound,
    };
    if !theirs(config, false) {
        return false;
    }
    if config.mode & KIND != LINK {
        return true;
    }
    let Some(target) = read_link_in(git.as_raw_fd(), name) else {
        return false;
    };
    let (folder, name) = match target.iter().rposition(|&byte| byte == b'/') {
        Some(at) => target.split_at(at + 1),
        None => (&b"."[..], &target[..]),
    };
    let Ok(name) = std::ffi::CString::new(name) else {
        return false;
    };
    reach(top, git, folder, theirs).is_some_and(|folder| {
        stat_in(folder.as_raw_fd(), &name)
            .is_ok_and(|file| file.mode & KIND == FILE && theirs(file, false))
    })
}

/// The text of the small regular file `name` in the open folder `fd`,
/// without its line end, and who owns it. Never follows a link, nor waits on
/// a pipe or a device put in its place, see [`read_pointer`].
#[cfg(target_os = "linux")]
fn read_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<(Stat, Vec<u8>)> {
    use std::{
        io::{Error, ErrorKind, Read},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    let refused = || Error::new(ErrorKind::InvalidData, "not a small regular file");
    // SAFETY: the name is a C string, and the folder an open descriptor.
    let file = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `openat` just opened it, and nothing else owns it.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(file) });
    let stat = fstat(file.as_raw_fd()).ok_or_else(refused)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(refused());
    }
    let mut text = Vec::new();
    file.take(MAX_POINTER + 1).read_to_end(&mut text)?;
    if text.len() as u64 > MAX_POINTER {
        return Err(refused());
    }
    while text.last().is_some_and(|&end| end == b'\n' || end == b'\r') {
        text.pop();
    }
    Ok((Stat::of(&stat), text))
}

/// The folder `name` in the open folder `fd`, held open: none when it is no
/// folder, a link to one included.
#[cfg(target_os = "linux")]
fn open_folder_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: the name is a C string, and the folder an open descriptor.
    let folder = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    // SAFETY: `openat` just opened it, and nothing else owns it.
    (folder >= 0).then(|| unsafe { OwnedFd::from_raw_fd(folder) })
}

/// Where the symbolic link `name` in the open folder `fd` points: none when
/// it is no link, or longer than [`MAX_POINTER`].
#[cfg(target_os = "linux")]
fn read_link_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> Option<Vec<u8>> {
    let mut target = vec![0_u8; MAX_POINTER as usize + 1];
    // SAFETY: the name is a C string, the folder an open descriptor, and
    // `readlinkat` writes no more than the buffer's length into it.
    let len =
        unsafe { libc::readlinkat(fd, name.as_ptr(), target.as_mut_ptr().cast(), target.len()) };
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_POINTER as usize)?;
    target.truncate(len);
    Some(target)
}

#[cfg(target_os = "linux")]
impl Stat {
    fn of(stat: &libc::stat) -> Self {
        Self {
            uid: stat.st_uid,
            gid: stat.st_gid,
            mode: stat.st_mode,
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Pinned {
    fn open(_dir: &Path, _system: &Path) -> Hold {
        Hold::Path
    }

    fn path(&self) -> &Path {
        match *self {}
    }

    fn stat(&self) -> Option<Stat> {
        match *self {}
    }

    fn folders_are(&self, _system: &Path, _theirs: &dyn Fn(Stat) -> bool) -> bool {
        match *self {}
    }

    fn git_stat(&self) -> Option<Stat> {
        match *self {}
    }

    fn config_stat(&self) -> Option<Option<Stat>> {
        match *self {}
    }

    fn leads_to_theirs(
        &self,
        _kind: u32,
        _system: &Path,
        _theirs: &dyn Fn(Stat, bool) -> bool,
    ) -> bool {
        match *self {}
    }

    fn pass(&self, _cmd: &mut Command) {
        match *self {}
    }
}

/// Whether the agent runs as root, and so can run git as another user.
#[cfg(unix)]
pub(crate) fn is_root() -> bool {
    // SAFETY: `geteuid` only reads the process's credentials, and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub(crate) fn is_root() -> bool {
    false
}

/// The user and group owning `path`. A symbolic link counts as its own
/// owner's, never its target's: a `.git` that links to a folder of root's,
/// such as `/tmp`, still gets git as whoever made the link.
#[cfg(all(test, unix))]
fn owner(path: &Path) -> Option<(u32, u32)> {
    stat_at(path).map(|stat| (stat.uid, stat.gid))
}

/// What `lstat` says of `path`: a symbolic link's own.
#[cfg(unix)]
fn stat_at(path: &Path) -> Option<Stat> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some(Stat {
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode(),
    })
}

#[cfg(not(unix))]
fn stat_at(_path: &Path) -> Option<Stat> {
    None
}

/// Whether the server whose root is at `root` has git, in the `PATH` its
/// commands run with.
fn has_git(root: &Path) -> bool {
    deploy::PATH.split(':').any(|dir| {
        // A link may point outside the agent's view of the server: it counts.
        root.join(dir.trim_start_matches('/'))
            .join("git")
            .symlink_metadata()
            .is_ok()
    })
}

/// The name and home folder of `uid` in the text of a `passwd` file.
fn passwd_entry(passwd: &str, uid: u32) -> Option<(&str, &str)> {
    passwd
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.len() >= 7 && fields[2].parse() == Ok(uid))
        .map(|fields| (fields[0], fields[5].trim()))
        .filter(|(_, home)| home.starts_with('/'))
}

/// Runs `cmd` and returns its trimmed stdout, or git's error message.
async fn run(cmd: Command, timeout: Duration) -> Result<String, Failure> {
    checked(output(cmd, timeout).await?)
}

#[cfg(test)]
thread_local! {
    /// git processes started on this thread, for tests to count them.
    pub static RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Runs `cmd`, failing only when it cannot run or takes too long.
async fn output(mut cmd: Command, timeout: Duration) -> Result<Output, Failure> {
    #[cfg(test)]
    RUNS.with(|runs| runs.set(runs.get() + 1));
    tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| Failure::new(AgentError::Git, "git took too long"))?
        .map_err(|e| Failure::new(AgentError::Other, format!("cannot run git: {e}")))
}

/// The trimmed stdout of a finished git command, or git's error message.
fn checked(output: Output) -> Result<String, Failure> {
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

/// The repository at `dir`, or `None` when there is none. What it says about
/// the remote (commits behind, latest release) is as of the last fetch.
pub async fn inspect(fs: &HostFs, dir: &Path, track: &ProjectTrack) -> Option<RepoInfo> {
    let repo = Repo::open(fs, dir)?;
    let status = repo.status().await?;
    let (refs, remote_url) = tokio::join!(repo.refs(&status, track), repo.remote_url());
    Some(repo_info(&status, &refs, remote_url, dir))
}

/// A repository as git reads it: from `git status`, the refs and the remote's
/// address. With its stack, a [`RepoInfo`].
pub fn repo_info(
    status: &Status,
    refs: &HeadRefs,
    remote_url: Option<String>,
    dir: &Path,
) -> RepoInfo {
    RepoInfo {
        branch: status.branch.clone(),
        head: refs.head.clone(),
        remote_url,
        dirty: status.dirty,
        stack: crate::stack::detect(dir),
        behind: status.behind.or(refs.behind),
        tag: refs.tag.clone(),
        latest: refs.latest.clone(),
        fetched_at: None,
        fetch_error: None,
    }
}

/// What `git status --porcelain=v2 --branch` says about a repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// The commit checked out; none before the first commit.
    pub oid: Option<String>,
    /// The branch checked out; none on a detached HEAD.
    pub branch: Option<String>,
    /// Commits the branch is behind its upstream; none without an upstream,
    /// or when the upstream is gone.
    pub behind: Option<u32>,
    /// Files differ from the commit checked out, untracked files included.
    pub dirty: bool,
}

impl Status {
    fn parse(out: &str) -> Self {
        let mut status = Self::default();
        for line in out.lines() {
            let Some(header) = line.strip_prefix("# ") else {
                status.dirty |= !line.trim().is_empty();
                continue;
            };
            if let Some(oid) = header.strip_prefix("branch.oid ") {
                status.oid = (oid != "(initial)").then(|| oid.to_owned());
            } else if let Some(head) = header.strip_prefix("branch.head ") {
                status.branch = (head != "(detached)").then(|| head.to_owned());
            } else if let Some(ab) = header.strip_prefix("branch.ab ") {
                // `+<ahead> -<behind>`, or `+? -?` when git did not count.
                status.behind = ab
                    .split_whitespace()
                    .find_map(|n| n.strip_prefix('-'))
                    .and_then(|n| n.parse().ok());
            }
        }
        status
    }
}

/// What the refs say about the commit checked out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadRefs {
    /// The commit checked out; none before the first commit.
    pub head: Option<CommitInfo>,
    /// The newest tag on it: the release checked out.
    pub tag: Option<String>,
    /// When following releases: the newest one, when newer than `tag`.
    pub latest: Option<String>,
    /// For a branch without an upstream: commits it is behind `origin/<branch>`.
    pub behind: Option<u32>,
}

/// A repository, and how git runs in it.
pub struct Repo<'a> {
    git: Runner,
    dir: &'a Path,
}

impl<'a> Repo<'a> {
    /// The repository at `dir`; none when there is none, or when the agent
    /// runs as root and cannot read who owns it, or another user can change
    /// it.
    pub fn open(fs: &HostFs, dir: &'a Path) -> Option<Self> {
        if !is_repo(dir) {
            return None;
        }
        Some(Self {
            git: Runner::in_repo(fs, dir).ok()?,
            dir,
        })
    }

    /// Why the agent runs no git in the repository at `dir`, when it
    /// refuses to, such as another user who can change it: what
    /// [`Repo::open`] leaves out.
    pub fn refusal(fs: &HostFs, dir: &Path) -> Option<Failure> {
        Runner::in_repo(fs, dir).err()
    }

    /// The branch, its upstream and the state of the working tree, in one
    /// `git status`. None when git cannot read the repository (corrupt,
    /// permissions): it then counts as missing.
    pub async fn status(&self) -> Option<Status> {
        let mut cmd = self.git.command(Some(self.dir));
        cmd.args([
            "status",
            "--porcelain=v2",
            "--branch",
            "--untracked-files=normal",
        ]);
        run(cmd, COMMAND_TIMEOUT)
            .await
            .ok()
            .map(|out| Status::parse(&out))
    }

    /// The commit checked out and its tags, in one `git log`, with every tag
    /// for a project following releases. A branch without an upstream
    /// counts the commits of `origin/<branch>` it lacks with one more process.
    pub async fn refs(&self, status: &Status, track: &ProjectTrack) -> HeadRefs {
        let release = match track {
            ProjectTrack::Branch => None,
            ProjectTrack::Release {
                pattern,
                stable_only,
            } => Some((pattern.as_str(), *stable_only)),
        };
        // Before the first commit, nothing to log; tags may still be there.
        let mut refs = HeadRefs::default();
        let mut tags = Vec::new();
        if let Some(oid) = &status.oid {
            if let Some(out) = self.decorated_log(release.is_some()).await {
                for (commit, names) in out.lines().filter_map(parse_decorated) {
                    if commit.sha == *oid {
                        refs.tag = names
                            .iter()
                            .copied()
                            .max_by(|a, b| refs::compare_versions(a, b))
                            .map(str::to_owned);
                        refs.head = Some(commit);
                    }
                    tags.extend(names.into_iter().map(str::to_owned));
                }
            }
        } else if release.is_some() {
            let mut cmd = self.git.command(Some(self.dir));
            cmd.args(["tag", "--list"]);
            if let Ok(out) = run(cmd, COMMAND_TIMEOUT).await {
                tags.extend(out.lines().map(str::to_owned));
            }
        }
        if let Some((pattern, stable_only)) = release {
            refs.latest = refs::latest(tags.iter().map(String::as_str), pattern, stable_only)
                .map(str::to_owned)
                // Only an update: never an older release than the one checked out.
                .filter(|latest| {
                    refs.tag.as_deref().is_none_or(|current| {
                        refs::compare_versions(latest, current) == std::cmp::Ordering::Greater
                    })
                });
        }
        if let (Some(branch), Some(_), None) = (&status.branch, &status.oid, status.behind) {
            let mut cmd = self.git.command(Some(self.dir));
            cmd.args([
                "rev-list",
                "--count",
                &format!("HEAD..refs/remotes/origin/{branch}"),
                "--",
            ]);
            refs.behind = run(cmd, COMMAND_TIMEOUT)
                .await
                .ok()
                .and_then(|out| out.parse().ok());
        }
        refs
    }

    /// The commit checked out and the tags on it, in [`LOG_DECORATED`]; with
    /// `all_tags`, one more line for each other commit a tag points at.
    async fn decorated_log(&self, all_tags: bool) -> Option<String> {
        let done = output(self.log(all_tags, true), COMMAND_TIMEOUT)
            .await
            .ok()?;
        if lacks_decorate_refs(&done.stderr) {
            // git 2.15: every ref decorates the commits, and only tags are kept.
            return run(self.log(all_tags, false), COMMAND_TIMEOUT).await.ok();
        }
        checked(done).ok()
    }

    /// The `git log` of [`Repo::decorated_log`]. With `only_tags`, tags alone
    /// decorate the commits, even those `log.excludeDecoration` leaves out.
    /// It needs git 2.16 or later.
    fn log(&self, all_tags: bool, only_tags: bool) -> Command {
        let mut cmd = self.git.command(Some(self.dir));
        // `--decorate=short`: `v1.0` rather than `refs/tags/v1.0`, even
        // with `log.decorate = full` in the repository or the owner's config.
        cmd.args([
            "log",
            "--no-walk=unsorted",
            "--no-color",
            "--decorate=short",
        ]);
        if only_tags {
            cmd.arg("--decorate-refs=refs/tags");
        }
        cmd.args([LOG_DECORATED, "HEAD"]);
        if all_tags {
            cmd.arg("--tags");
        }
        cmd.arg("--");
        cmd
    }

    /// The address of `origin`, without credentials.
    pub async fn remote_url(&self) -> Option<String> {
        let mut cmd = self.git.command(Some(self.dir));
        cmd.args(["config", "--get", "remote.origin.url"]);
        run(cmd, COMMAND_TIMEOUT)
            .await
            .ok()
            .filter(|r| !r.is_empty())
            .map(|r| strip_credentials(&r))
    }
}

/// When the files holding a repository's state last changed: as long as they
/// stay the same, so does what git says about its refs and config. Files
/// edited in the working tree leave them as they are.
///
/// Each group is none once [`Marks::settled`] finds it changed too recently
/// to tell a later change apart: it then differs from any later read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marks {
    /// `HEAD` and the index: the commit checked out, the staged changes.
    head: Option<[Stamp; 2]>,
    /// Every folder of `refs/`, `packed-refs` and `reftable/`: git renames a
    /// ref into its folder, or rewrites the file listing them.
    refs: Option<Vec<Stamp>>,
    /// `config`, which holds the remote's address and the upstreams.
    config: Option<Stamp>,
}

/// When a file last changed, and its length; none when it is missing.
type Stamp = Option<(SystemTime, u64)>;

/// Most folders of `refs/` looked at, against a repository that would hold
/// a huge tree of them: past it, git runs on every scan.
const MAX_REF_FOLDERS: usize = 10_000;

/// How long a file's time may stay the same across two changes: some file
/// systems keep it to the second, or coarser.
const RACY: Duration = Duration::from_secs(2);

impl Marks {
    /// Nothing changed since `self`, an earlier read, to `now`.
    pub fn same(&self, now: &Self) -> bool {
        self.head.is_some() && self.head == now.head && self.same_refs(now) && self.same_config(now)
    }

    /// The refs did not change since `self`, an earlier read, to `now`.
    pub fn same_refs(&self, now: &Self) -> bool {
        self.refs.is_some() && self.refs == now.refs
    }

    /// The config did not change since `self`, an earlier read, to `now`.
    pub fn same_config(&self, now: &Self) -> bool {
        self.config.is_some() && self.config == now.config
    }

    /// These marks, read at `now`, as a later read may trust them. A file
    /// changed less than [`RACY`] before may change again without its time
    /// moving, as git's own index knows: its group counts as changed at the
    /// next read.
    pub fn settled(mut self, now: SystemTime) -> Self {
        let racy = |stamps: &[Stamp]| {
            stamps
                .iter()
                .flatten()
                .any(|(at, _)| !now.duration_since(*at).is_ok_and(|age| age >= RACY))
        };
        if self.head.as_ref().is_some_and(|head| racy(head)) {
            self.head = None;
        }
        if self.refs.as_deref().is_some_and(racy) {
            self.refs = None;
        }
        if self.config.as_ref().is_some_and(|config| racy(&[*config])) {
            self.config = None;
        }
        self
    }

    /// The marks of the repository at `dir`, on the server `fs` sees. None
    /// when its state cannot be found, see [`StateDirs::find`].
    pub fn read(fs: &HostFs, dir: &Path) -> Option<Self> {
        let state = StateDirs::find(fs, dir)?;
        let mut refs = Vec::new();
        ref_stamps(&state.common, &mut refs)?;
        // A linked worktree keeps its own refs (`HEAD` too with reftable).
        if state.git != state.common {
            ref_stamps(&state.git, &mut refs)?;
        }
        Some(Self {
            head: Some([
                stamp(&state.git.join("HEAD")),
                stamp(&state.git.join("index")),
            ]),
            refs: Some(refs),
            config: Some(stamp(&state.common.join("config"))),
        })
    }
}

/// Adds to `refs` the stamps of the refs kept in the git folder `git`. None
/// past [`MAX_REF_FOLDERS`].
fn ref_stamps(git: &Path, refs: &mut Vec<Stamp>) -> Option<()> {
    refs.push(stamp(&git.join("packed-refs")));
    refs.push(stamp(&git.join("reftable")));
    // Links are not followed: a ref is never one.
    let mut folders = vec![git.join("refs")];
    while let Some(folder) = folders.pop() {
        refs.push(stamp(&folder));
        if refs.len() > MAX_REF_FOLDERS {
            return None;
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        // In a set order, as `read_dir` has none.
        let mut inside: Vec<PathBuf> = entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
            .map(|entry| entry.path())
            .collect();
        inside.sort();
        folders.extend(inside);
    }
    Some(())
}

fn stamp(path: &Path) -> Stamp {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// The folders holding a repository's state, seen from the agent: `HEAD` and
/// the index in `git`, the refs and the config in `common`. Both are its
/// `.git`, but for a linked worktree.
#[derive(Debug, PartialEq, Eq)]
struct StateDirs {
    git: PathBuf,
    common: PathBuf,
}

/// Longest `.git` or `commondir` file read, as git's own limit.
const MAX_POINTER: u64 = 4 * 4096;

impl StateDirs {
    /// Where the repository at `dir` keeps its state: its `.git` folder, or
    /// the folder its `.git` file names (`gitdir: <path>`, for a linked
    /// worktree, a submodule or a `--separate-git-dir` clone), with the one
    /// its `commondir` file names. None when a file cannot be read, or names
    /// no folder inside the server's root once links are followed.
    fn find(fs: &HostFs, dir: &Path) -> Option<Self> {
        let dot_git = dir.join(".git");
        let meta = std::fs::metadata(&dot_git).ok()?;
        if meta.is_dir() {
            return Some(Self {
                git: dot_git.clone(),
                common: dot_git,
            });
        }
        let root = std::fs::canonicalize(fs.root()).ok()?;
        let named = read_pointer(&dot_git).ok()?;
        let git = state_dir(fs, &root, dir, named.strip_prefix("gitdir: ")?)?;
        let common = match read_pointer(&git.join("commondir")) {
            Ok(named) => state_dir(fs, &root, &git, &named)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => git.clone(),
            Err(_) => return None,
        };
        Some(Self { git, common })
    }
}

/// The folder `named` in a file of `base`: relative to `base`, or absolute
/// on the server. None unless it is a folder inside `root`, the server's
/// root, once every link is followed.
fn state_dir(fs: &HostFs, root: &Path, base: &Path, named: &str) -> Option<PathBuf> {
    let path = match named.strip_prefix('/') {
        Some(on_server) => fs.root().join(on_server),
        None => base.join(named),
    };
    let real = std::fs::canonicalize(path).ok()?;
    (real.starts_with(root) && real.is_dir()).then_some(real)
}

/// The text of a small regular file, without its line end. Never waits on a
/// pipe or a device put in its place.
fn read_pointer(path: &Path) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind, Read};

    let refused = || Error::new(ErrorKind::InvalidData, "not a small regular file");
    if !std::fs::metadata(path)?.is_file() {
        return Err(refused());
    }
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut open, libc::O_NONBLOCK);
    let file = open.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(refused());
    }
    let mut text = String::new();
    file.take(MAX_POINTER + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_POINTER {
        return Err(refused());
    }
    Ok(text.trim_end_matches(['\n', '\r']).to_owned())
}

/// Updates the remote branches and tags from `origin`.
pub async fn fetch(fs: &HostFs, dir: &Path) -> Result<(), Failure> {
    require_repo(dir)?;
    fetch_as(&Runner::in_repo(fs, dir)?, dir).await
}

/// Fetches `origin` with `git`, the runner of the repository at `dir`.
async fn fetch_as(git: &Runner, dir: &Path) -> Result<(), Failure> {
    let ssh = git.ssh(Some(dir)).await;
    let fetch = |keep_fetch_head: bool| {
        let mut cmd = git.remote(Some(dir), ssh);
        cmd.args(["fetch", "--quiet", "--prune", "--tags"]);
        // The owner's `FETCH_HEAD` is left alone: a failing fetch would empty it.
        if keep_fetch_head {
            cmd.arg("--no-write-fetch-head");
        }
        cmd.arg("origin");
        cmd
    };
    let mut done = output(fetch(true), NETWORK_TIMEOUT).await?;
    // A usage error: git before 2.29, which always writes `FETCH_HEAD`.
    if done.status.code() == Some(USAGE_ERROR) {
        done = output(fetch(false), NETWORK_TIMEOUT).await?;
    }
    checked(done).map(drop)
}

/// What a failed fetch means, from git's message. A file git cannot write
/// ("Permission denied") is not a read-only folder: it belongs to another user,
/// such as root after a `sudo git pull`, and git's message names it.
pub fn fetch_error(failure: &Failure) -> FetchError {
    let message = failure.message.as_str();
    let has = |needles: &[&str]| needles.iter().any(|n| message.contains(n));
    let reason = if has(&["Read-only file system"]) {
        FetchFailure::ReadOnly
    } else if has(&[
        "Authentication failed",
        "could not read Username",
        "could not read Password",
        "Permission denied (publickey",
        "Host key verification failed",
        "terminal prompts disabled",
        "not found",
        "403",
    ]) {
        FetchFailure::Auth
    } else if has(&["took too long", "timed out"]) {
        FetchFailure::Timeout
    } else if has(&[
        "Could not resolve host",
        "Connection refused",
        "Network is unreachable",
        "No route to host",
        "unable to access",
        "Could not read from remote repository",
    ]) {
        FetchFailure::Unreachable
    } else {
        FetchFailure::Other
    };
    FetchError {
        reason,
        detail: message.to_owned(),
    }
}

/// The branches and tags of `origin`, read from the remote itself. When it
/// cannot be read, those the repository knows, with the remote's error.
pub async fn remote_refs(fs: &HostFs, dir: &Path) -> Result<RemoteRefs, Failure> {
    require_repo(dir)?;
    let git = Runner::in_repo(fs, dir)?;
    let mut cmd = git.remote(Some(dir), git.ssh(Some(dir)).await);
    cmd.args(["ls-remote", "--heads", "--tags", "--refs", "origin"]);
    let failure = match run(cmd, NETWORK_TIMEOUT).await {
        Ok(out) => {
            return Ok(collect_refs(
                out.lines()
                    .filter_map(|l| l.split_once('\t').map(|(_, name)| name)),
            ));
        }
        Err(failure) => failure,
    };
    let mut local = git.command(Some(dir));
    local.args([
        "for-each-ref",
        "--format=%(refname)",
        "refs/heads/",
        "refs/remotes/origin/",
        "refs/tags/",
    ]);
    // A repository git cannot read either: the remote's error tells more.
    let Ok(out) = run(local, COMMAND_TIMEOUT).await else {
        return Err(failure);
    };
    Ok(RemoteRefs {
        remote_error: Some(fetch_error(&failure)),
        ..collect_refs(out.lines())
    })
}

/// The branches and tags among full ref names: the remote's own
/// (`refs/heads/`), or the repository's local and remote-tracking branches.
fn collect_refs<'a>(names: impl Iterator<Item = &'a str>) -> RemoteRefs {
    let mut branches = BTreeSet::new();
    let mut tags = Vec::new();
    for name in names.map(str::trim) {
        if let Some(branch) = name
            .strip_prefix("refs/heads/")
            .or_else(|| name.strip_prefix("refs/remotes/origin/"))
        {
            // `origin/HEAD` points at the remote's default branch.
            if branch != "HEAD" {
                branches.insert(branch.to_owned());
            }
        } else if let Some(tag) = name.strip_prefix("refs/tags/") {
            tags.push(tag.to_owned());
        }
    }
    tags.sort_by(|a, b| refs::compare_versions(b, a));
    RemoteRefs {
        branches: branches.into_iter().collect(),
        tags,
        remote_error: None,
    }
}

/// Switches to a branch of `origin` or to a tag, after fetching it. Refused
/// when the working tree has changes, so nothing local is ever lost.
pub async fn checkout(fs: &HostFs, dir: &Path, target: &CheckoutTarget) -> Result<(), Failure> {
    require_repo(dir)?;
    let git = Runner::in_repo(fs, dir)?;
    let mut status = git.command(Some(dir));
    status.args(["status", "--porcelain", "--untracked-files=no"]);
    if !run(status, COMMAND_TIMEOUT).await?.is_empty() {
        return Err(Failure::new(
            AgentError::Dirty,
            "the working tree has uncommitted changes",
        ));
    }
    let name = match target {
        CheckoutTarget::Branch { name } | CheckoutTarget::Tag { name } => name,
    };
    // A ref name never starts with `-`: nothing here can pass for an option.
    if name.is_empty() || name.starts_with('-') || name.contains("..") {
        return Err(Failure::new(AgentError::UnknownRef, "invalid ref name"));
    }
    fetch_as(&git, dir).await?;
    let mut cmd = git.command(Some(dir));
    match target {
        CheckoutTarget::Branch { name } => {
            let remote = format!("refs/remotes/origin/{name}");
            if !ref_exists(&git, dir, &remote).await
                && !ref_exists(&git, dir, &format!("refs/heads/{name}")).await
            {
                return Err(Failure::new(
                    AgentError::UnknownRef,
                    format!("no branch {name}"),
                ));
            }
            // Creates the local branch from `origin` when missing, then moves
            // it forward if it is only behind.
            cmd.args(["switch", "--quiet", name]);
            run(cmd, COMMAND_TIMEOUT).await?;
            if ref_exists(&git, dir, &remote).await {
                let mut forward = git.command(Some(dir));
                forward.args(["merge", "--ff-only", "--quiet", &remote]);
                run(forward, COMMAND_TIMEOUT).await?;
            }
        }
        CheckoutTarget::Tag { name } => {
            let tag = format!("refs/tags/{name}");
            if !ref_exists(&git, dir, &tag).await {
                return Err(Failure::new(
                    AgentError::UnknownRef,
                    format!("no tag {name}"),
                ));
            }
            cmd.args([
                "-c",
                "advice.detachedHead=false",
                "checkout",
                "--quiet",
                "--detach",
                &tag,
            ]);
            run(cmd, COMMAND_TIMEOUT).await?;
        }
    }
    Ok(())
}

async fn ref_exists(git: &Runner, dir: &Path, name: &str) -> bool {
    let mut cmd = git.command(Some(dir));
    cmd.args(["rev-parse", "--verify", "--quiet", name]);
    run(cmd, COMMAND_TIMEOUT).await.is_ok()
}

fn require_repo(dir: &Path) -> Result<(), Failure> {
    if is_repo(dir) {
        Ok(())
    } else {
        Err(Failure::new(
            AgentError::NotARepository,
            "not a git repository",
        ))
    }
}

/// The last `limit` commits of the repository at `dir`.
pub async fn log(fs: &HostFs, dir: &Path, limit: u32) -> Result<Vec<CommitInfo>, Failure> {
    require_repo(dir)?;
    let mut cmd = Runner::in_repo(fs, dir)?.command(Some(dir));
    cmd.args(["log", &format!("-{}", limit.clamp(1, 200)), LOG_FORMAT]);
    match run(cmd, COMMAND_TIMEOUT).await {
        Ok(out) => Ok(out.lines().filter_map(parse_commit).collect()),
        // A repository without commits yet.
        Err(failure) if failure.message.contains("does not have any commits") => Ok(Vec::new()),
        Err(failure) => Err(failure),
    }
}

/// Whether another user can change the folder at `dir`, or one above it, so
/// that [`clone`] refuses to clone into it. Only an agent that runs as root
/// refuses.
pub fn shared(fs: &HostFs, dir: &Path) -> bool {
    Runner::new(fs, dir).is_err_and(|failure| failure.code == AgentError::PermissionDenied)
}

/// Clones `url` into `target`, which must not exist; its parent must. The
/// clone belongs to the parent's owner. git starts in the parent held open,
/// and only when no other user can change it, see [`Runner::new`].
pub async fn clone(fs: &HostFs, url: &str, target: &Path) -> Result<RepoInfo, Failure> {
    if !is_clone_url(url) {
        return Err(Failure::new(
            AgentError::InvalidUrl,
            format!("{url}: not a repository URL"),
        ));
    }
    if target.exists() {
        return Err(Failure::new(
            AgentError::AlreadyExists,
            "the folder already exists",
        ));
    }
    let missing = || Failure::new(AgentError::NotFound, "the parent folder does not exist");
    let parent = target.parent().filter(|p| p.is_dir()).ok_or_else(missing)?;
    let name = target.file_name().ok_or_else(missing)?;
    let git = Runner::new(fs, parent)?;
    // In the parent held open: the clone's path goes through no folder that
    // another user could rename meanwhile.
    let mut cmd = git.remote(Some(parent), git.ssh(None).await);
    cmd.args(["clone", "--quiet", "--"]).arg(url).arg(name);
    run(cmd, CLONE_TIMEOUT).await?;
    inspect(fs, target, &ProjectTrack::Branch)
        .await
        .ok_or_else(|| {
            Failure::new(
                AgentError::Other,
                "the clone finished but no repository is there",
            )
        })
}

/// Whether `git log` failed for want of `--decorate-refs`, from its stderr:
/// git 2.15 does not know it ("unrecognized argument: --decorate-refs=…").
fn lacks_decorate_refs(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr).contains("unrecognized argument: --decorate-refs")
}

/// A line of [`LOG_DECORATED`]: the commit, and the tags pointing at it.
fn parse_decorated(line: &str) -> Option<(CommitInfo, Vec<&str>)> {
    let (commit, refs) = line.rsplit_once(SEP)?;
    let tags = refs
        .split(", ")
        .filter_map(|name| name.trim().strip_prefix("tag: "))
        .collect();
    Some((parse_commit(commit)?, tags))
}

pub(crate) fn parse_commit(line: &str) -> Option<CommitInfo> {
    let mut fields = line.trim().splitn(4, SEP);
    let sha = fields.next()?.to_owned();
    let summary = fields.next()?.to_owned();
    let author = fields.next()?.to_owned();
    let at = fields.next()?.parse::<Timestamp>().ok()?;
    Some(CommitInfo {
        sha,
        summary,
        author,
        at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs git in `dir` for a test, with a fixed identity.
    fn sh(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            status.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    #[tokio::test]
    async fn follows_branches_and_releases() {
        let root = std::env::temp_dir().join(format!("hinoko-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (origin, work) = (root.join("origin"), root.join("work"));
        let fs = HostFs::new("/".into());
        std::fs::create_dir_all(&origin).unwrap();
        sh(&origin, &["init", "--quiet"]);
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "one"],
        );
        sh(&origin, &["tag", "v0.9.0"]);
        sh(&origin, &["branch", "dev"]);
        sh(
            &root,
            &[
                "clone",
                "--quiet",
                origin.to_str().unwrap(),
                work.to_str().unwrap(),
            ],
        );

        // New commits and releases upstream: behind once fetched.
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "two"],
        );
        sh(&origin, &["tag", "v0.10.0"]);
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "three"],
        );
        sh(&origin, &["tag", "v0.11.0-rc.1"]);
        let release = ProjectTrack::Release {
            pattern: "v*".into(),
            stable_only: true,
        };
        // The owner's `FETCH_HEAD` stays as it was.
        let fetch_head = work.join(".git").join("FETCH_HEAD");
        std::fs::write(&fetch_head, "kept\n").unwrap();
        fetch(&fs, &work).await.unwrap();
        assert_eq!(std::fs::read_to_string(&fetch_head).unwrap(), "kept\n");
        RUNS.with(|runs| runs.set(0));
        let repo = inspect(&fs, &work, &release).await.unwrap();
        // `status`, `log` with every tag, and the remote's address.
        assert_eq!(RUNS.with(std::cell::Cell::get), 3);
        assert_eq!(repo.branch.as_deref(), Some("main"));
        assert_eq!(repo.behind, Some(2));
        assert_eq!(repo.latest.as_deref(), Some("v0.10.0"));

        let refs = remote_refs(&fs, &work).await.unwrap();
        assert_eq!(refs.branches, ["dev", "main"]);
        assert_eq!(refs.tags, ["v0.11.0-rc.1", "v0.10.0", "v0.9.0"]);
        assert_eq!(refs.remote_error, None);

        // A release, then back to a branch, moved forward to its remote.
        checkout(
            &fs,
            &work,
            &CheckoutTarget::Tag {
                name: "v0.10.0".into(),
            },
        )
        .await
        .unwrap();
        let repo = inspect(&fs, &work, &release).await.unwrap();
        assert_eq!((repo.branch, repo.tag.as_deref()), (None, Some("v0.10.0")));
        assert_eq!(repo.latest, None, "already on the latest release");
        let older = ProjectTrack::Release {
            pattern: "v0.9.*".into(),
            stable_only: true,
        };
        let repo = inspect(&fs, &work, &older).await.unwrap();
        assert_eq!(repo.latest, None, "never an older release");
        checkout(
            &fs,
            &work,
            &CheckoutTarget::Branch {
                name: "main".into(),
            },
        )
        .await
        .unwrap();
        let repo = inspect(&fs, &work, &ProjectTrack::Branch).await.unwrap();
        assert_eq!(
            (repo.branch.as_deref(), repo.behind),
            (Some("main"), Some(0))
        );
        checkout(&fs, &work, &CheckoutTarget::Branch { name: "dev".into() })
            .await
            .unwrap();

        // Never over local changes, never an unknown ref.
        let unknown = checkout(&fs, &work, &CheckoutTarget::Tag { name: "v9".into() }).await;
        assert_eq!(unknown.unwrap_err().code, AgentError::UnknownRef);
        std::fs::write(work.join("tracked"), "x").unwrap();
        sh(&work, &["add", "tracked"]);
        let dirty = checkout(
            &fs,
            &work,
            &CheckoutTarget::Branch {
                name: "main".into(),
            },
        )
        .await;
        assert_eq!(dirty.unwrap_err().code, AgentError::Dirty);

        // A remote that cannot be read: what the repository knows, with why.
        sh(&work, &["branch", "local-only"]);
        let gone = root.join("gone");
        sh(
            &work,
            &["remote", "set-url", "origin", gone.to_str().unwrap()],
        );
        let refs = remote_refs(&fs, &work).await.unwrap();
        assert_eq!(refs.branches, ["dev", "local-only", "main"]);
        assert_eq!(refs.tags, ["v0.11.0-rc.1", "v0.10.0", "v0.9.0"]);
        assert!(refs.remote_error.is_some());
        assert!(fetch(&fs, &work).await.is_err());
        assert_eq!(std::fs::read_to_string(&fetch_head).unwrap(), "kept\n");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn reads_tags_whatever_the_owner_s_log_config() {
        let work = std::env::temp_dir().join(format!("hinoko-tags-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&work).unwrap();
        let fs = HostFs::new("/".into());
        sh(&work, &["init", "--quiet"]);
        sh(&work, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
        sh(&work, &["tag", "v1.0.0"]);
        sh(&work, &["commit", "--quiet", "--allow-empty", "-m", "two"]);
        sh(&work, &["tag", "v1.1.0"]);
        sh(&work, &["branch", "other"]);
        sh(&work, &["checkout", "--quiet", "--detach", "v1.0.0"]);
        // Full ref names in the decorations, as with this line in the
        // repository's or the owner's git config.
        sh(&work, &["config", "log.decorate", "full"]);
        let release = ProjectTrack::Release {
            pattern: "v*".into(),
            stable_only: true,
        };
        let read = |work: PathBuf| {
            let (fs, release) = (fs.clone(), release.clone());
            async move { inspect(&fs, &work, &release).await.unwrap() }
        };
        let repo = read(work.clone()).await;
        assert_eq!(repo.tag.as_deref(), Some("v1.0.0"));
        assert_eq!(repo.latest.as_deref(), Some("v1.1.0"));

        // git 2.15 has no `--decorate-refs`: branches decorate the commits
        // too, and the same tags come out.
        let tags = |only_tags: bool| {
            let repo = Repo::open(&fs, &work).unwrap();
            async move {
                let out = run(repo.log(true, only_tags), COMMAND_TIMEOUT)
                    .await
                    .unwrap();
                let mut tags: Vec<(String, Vec<String>)> = out
                    .lines()
                    .filter_map(parse_decorated)
                    .map(|(commit, names)| {
                        (commit.sha, names.into_iter().map(str::to_owned).collect())
                    })
                    .collect();
                tags.sort();
                tags
            }
        };
        let (only, all) = (tags(true).await, tags(false).await);
        assert_eq!(only, all);
        assert_eq!(only.len(), 2, "{only:?}");
        // What git says when it does not know an option of `log`.
        let mut old = Repo::open(&fs, &work).unwrap().git.command(Some(&work));
        old.args(["log", "--decorate-refs-of-a-later-git"]);
        let done = output(old, COMMAND_TIMEOUT).await.unwrap();
        assert!(lacks_decorate_refs(&done.stderr));
        assert!(lacks_decorate_refs(
            b"fatal: unrecognized argument: --decorate-refs=refs/tags\n"
        ));
        assert!(!lacks_decorate_refs(b"fatal: bad object HEAD\n"));

        // Tags left out of `git log` by the owner still count.
        sh(&work, &["config", "log.excludeDecoration", "refs/tags/"]);
        let repo = read(work.clone()).await;
        assert_eq!(repo.tag.as_deref(), Some("v1.0.0"));

        let _ = std::fs::remove_dir_all(&work);
    }

    #[tokio::test]
    async fn runs_no_hook_of_the_repository() {
        let root = std::env::temp_dir().join(format!("hinoko-hooks-{}", uuid::Uuid::new_v4()));
        let (origin, work) = (root.join("origin"), root.join("work"));
        let (ran, shared) = (root.join("ran"), root.join("shared-hooks"));
        let fs = HostFs::new("/".into());
        std::fs::create_dir_all(&origin).unwrap();
        sh(&origin, &["init", "--quiet"]);
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "one"],
        );
        sh(&origin, &["tag", "v1.0.0"]);
        sh(
            &root,
            &[
                "clone",
                "--quiet",
                origin.to_str().unwrap(),
                work.to_str().unwrap(),
            ],
        );
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "two"],
        );
        sh(&origin, &["tag", "v1.1.0"]);
        // Hooks that a fetch, a switch or a merge would run, in `.git/hooks`
        // and in a folder the repository's config names.
        let marker = ran.to_string_lossy().replace('\\', "/");
        let hook = format!("#!/bin/sh\necho \"$0\" >> '{marker}'\n");
        for folder in [work.join(".git").join("hooks"), shared.clone()] {
            std::fs::create_dir_all(&folder).unwrap();
            for name in [
                "reference-transaction",
                "post-checkout",
                "post-merge",
                "pre-auto-gc",
            ] {
                let path = folder.join(name);
                std::fs::write(&path, &hook).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                        .unwrap();
                }
            }
        }
        // git run by hand runs them, the agent's does not.
        let runs_hooks = |work: &Path| {
            sh(work, &["checkout", "--quiet", "--detach", "v1.0.0"]);
            assert!(ran.exists(), "the hooks are live");
            std::fs::remove_file(&ran).unwrap();
        };
        runs_hooks(&work);
        fetch(&fs, &work).await.unwrap();
        let tag = CheckoutTarget::Tag {
            name: "v1.1.0".into(),
        };
        checkout(&fs, &work, &tag).await.unwrap();
        assert!(!ran.exists(), "ran {:?}", std::fs::read_to_string(&ran));

        sh(
            &work,
            &["config", "core.hooksPath", &shared.to_string_lossy()],
        );
        runs_hooks(&work);
        // A switch, then a merge that moves `main` forward.
        let main = CheckoutTarget::Branch {
            name: "main".into(),
        };
        checkout(&fs, &work, &main).await.unwrap();
        assert!(!ran.exists(), "ran {:?}", std::fs::read_to_string(&ran));
        let repo = inspect(&fs, &work, &ProjectTrack::Branch).await.unwrap();
        assert_eq!(
            (repo.branch.as_deref(), repo.behind),
            (Some("main"), Some(0))
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tells_why_a_fetch_failed() {
        let reason = |m: &str| fetch_error(&Failure::new(AgentError::Git, m)).reason;
        assert_eq!(
            reason("error: cannot open '.git/FETCH_HEAD': Read-only file system"),
            FetchFailure::ReadOnly
        );
        // A file that belongs to another user, such as root after an agent
        // of 0.3.0 or older fetched: git's message names it.
        assert_eq!(
            reason("error: cannot open '.git/FETCH_HEAD': Permission denied"),
            FetchFailure::Other
        );
        assert_eq!(
            reason(
                "error: cannot update the ref 'refs/remotes/origin/main': unable to append to \
                 '.git/logs/refs/remotes/origin/main': Permission denied"
            ),
            FetchFailure::Other
        );
        assert_eq!(
            reason(
                "git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository."
            ),
            FetchFailure::Auth
        );
        assert_eq!(
            reason(
                "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
            ),
            FetchFailure::Auth
        );
        assert_eq!(
            reason(
                "fatal: unable to access 'https://x.example/': Could not resolve host: x.example"
            ),
            FetchFailure::Unreachable
        );
        assert_eq!(reason("git took too long"), FetchFailure::Timeout);
        assert_eq!(reason("fatal: something else"), FetchFailure::Other);
    }

    #[test]
    fn keeps_the_reason_ssh_gave() {
        // What git prints when GitHub refuses the SSH key.
        let refused = "git@github.com: Permission denied (publickey).\n\
                       fatal: Could not read from remote repository.\n\
                       \n\
                       Please make sure you have the correct access rights\n\
                       and the repository exists.\n";
        let message = error_message(refused);
        assert_eq!(
            message,
            "git@github.com: Permission denied (publickey).\n\
             fatal: Could not read from remote repository."
        );
        let failure = Failure::new(AgentError::Git, message);
        assert_eq!(fetch_error(&failure).reason, FetchFailure::Auth);

        let noisy = "warning: one\nwarning: two\nerror: three\nfatal: four\n";
        assert_eq!(
            error_message(noisy),
            "warning: two\nerror: three\nfatal: four"
        );
    }

    #[test]
    fn collects_branches_and_tags() {
        let names = [
            "refs/heads/main",
            "refs/tags/v0.9.0",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
            "refs/remotes/origin/dev",
            "refs/remotes/upstream/other",
            "refs/tags/v0.10.0",
        ];
        let refs = collect_refs(names.into_iter());
        assert_eq!(refs.branches, ["dev", "main"]);
        assert_eq!(refs.tags, ["v0.10.0", "v0.9.0"]);
        assert_eq!(refs.remote_error, None);
    }

    fn ubuntu() -> User {
        User {
            uid: 1000,
            gid: 1001,
            name: Some("ubuntu".into()),
            home: Some("/home/ubuntu".into()),
        }
    }

    fn args(cmd: &Command) -> Vec<String> {
        cmd.as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn env<'a>(cmd: &'a Command, name: &str) -> Option<&'a str> {
        cmd.as_std()
            .get_envs()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v?.to_str())
    }

    #[test]
    fn runs_git_on_the_server_as_the_owner() {
        let git = Runner {
            chroot: Some("/host".into()),
            user: Some(ubuntu()),
            pinned: None,
        };
        let cmd = git.command(Some(&Path::new("/host").join("srv").join("app")));
        assert_eq!(cmd.as_std().get_program(), "chroot");
        assert_eq!(
            args(&cmd)[..5],
            ["--userspec=1000:1001", "/host", "git", "-C", "/srv/app"]
        );
        assert_eq!(env(&cmd, "HOME"), Some("/home/ubuntu"));
        assert_eq!(env(&cmd, "USER"), Some("ubuntu"));
        assert_eq!(env(&cmd, "PATH"), Some(deploy::PATH));
        assert_eq!(git.path(Path::new("/host")), PathBuf::from("/"));

        // Without the server's git: the agent's own, on its own paths.
        let git = Runner {
            chroot: None,
            user: Some(User {
                name: None,
                home: None,
                ..ubuntu()
            }),
            pinned: None,
        };
        let cmd = git.command(Some(Path::new("/host/srv/app")));
        assert_eq!(cmd.as_std().get_program(), "git");
        assert_eq!(args(&cmd)[..2], ["-C", "/host/srv/app"]);
        assert_eq!(env(&cmd, "HOME"), Some("/"), "never the agent's home");
        assert_eq!(env(&cmd, "USER"), None);
    }

    #[test]
    fn keeps_git_s_ownership_check_as_root() {
        let safe = |git: &Runner, value: &str| {
            args(&git.command(Some(Path::new("/srv/app"))))
                .windows(2)
                .any(|pair| pair == ["-c", value])
        };
        let safe_anywhere = |git: &Runner| safe(git, "safe.directory=*");
        // As another user: repositories of someone else's are read too.
        let user = Runner {
            chroot: None,
            user: Some(ubuntu()),
            pinned: None,
        };
        assert!(safe_anywhere(&user));
        let agent = Runner {
            chroot: None,
            user: None,
            pinned: None,
        };
        assert!(safe_anywhere(&agent), "an agent that is not root");

        // As root: git refuses a repository, or a folder around it, of
        // another user's, should one take the place of root's.
        let root = User {
            uid: 0,
            gid: 0,
            name: Some("root".into()),
            home: Some("/root".into()),
        };
        let in_chroot = Runner {
            chroot: Some("/host".into()),
            user: Some(root.clone()),
            pinned: None,
        };
        assert!(!safe_anywhere(&in_chroot));
        // Nor do the folders root's own git config trusts, `*` among them.
        assert!(safe(&in_chroot, "safe.directory="));
        let git = Runner {
            chroot: None,
            user: Some(root),
            pinned: None,
        };
        assert!(!safe_anywhere(&git));
        assert!(safe(&git, "safe.directory="));
        assert!(!safe(&user, "safe.directory="));
        // As anyone, no hook runs.
        for runner in [&user, &agent, &in_chroot, &git] {
            assert!(safe(runner, "core.hooksPath=/dev/null"));
        }
        // Nor does a sudo user's count as root's.
        let cmd = git.command(Some(Path::new("/srv/app")));
        assert!(
            cmd.as_std()
                .get_envs()
                .any(|(name, value)| name == "SUDO_UID" && value.is_none())
        );
    }

    /// Whether the agent runs no git in `dir` because another user can
    /// change the repository.
    #[cfg(target_os = "linux")]
    fn refuses_git(fs: &HostFs, dir: &Path) -> bool {
        Runner::in_repo(fs, dir).is_err_and(|failure| failure.code == AgentError::UnsafeRepository)
    }

    /// A file of `uid`'s, with this mode and type.
    fn stat(uid: u32, gid: u32, mode: u32) -> Stat {
        Stat { uid, gid, mode }
    }

    #[test]
    fn runs_git_only_as_an_owner_no_one_else_can_swap() {
        let never = |_: u32| -> bool { unreachable!("no group to look up") };
        let root_only = |stat: Stat| only_theirs(stat, 0, true, never);
        // A folder only root can rename root's entries in.
        assert!(root_only(stat(0, 0, 0o40755)));
        assert!(root_only(stat(0, 0, 0o40700)));
        // Others write in it, but the sticky bit keeps root's entries: `/tmp`.
        assert!(root_only(stat(0, 0, 0o41777)));
        assert!(root_only(stat(0, 0, 0o43775)));
        // Another user's folder, or one its group or others can write in.
        assert!(!root_only(stat(1000, 0, 0o40755)));
        assert!(!root_only(stat(1000, 0, 0o41777)));
        let no_group = |_: u32| false;
        assert!(!only_theirs(stat(0, 0, 0o40775), 0, true, no_group));
        assert!(!only_theirs(stat(0, 0, 0o42775), 0, true, no_group));
        assert!(!root_only(stat(0, 0, 0o40757)));
        assert!(!root_only(stat(0, 0, 0o40777)));
        // A link where a folder should be leads to one nothing checked.
        assert!(!root_only(stat(0, 0, 0o120777)));

        // Another user's: theirs or root's, and no one else writes it.
        let ubuntu = |stat: Stat, folder: bool, own: bool| {
            only_theirs(stat, 1000, folder, |gid| {
                assert_eq!(gid, 1000);
                own
            })
        };
        assert!(ubuntu(stat(1000, 1000, 0o40755), true, false));
        assert!(ubuntu(stat(0, 0, 0o40755), true, false));
        assert!(
            !ubuntu(stat(1001, 1000, 0o40755), true, true),
            "another user's"
        );
        // A group they alone belong to, such as their own group: theirs.
        assert!(ubuntu(stat(1000, 1000, 0o42775), true, true));
        assert!(ubuntu(stat(1000, 1000, 0o100664), false, true));
        assert!(!ubuntu(stat(1000, 1000, 0o42775), true, false));
        assert!(!ubuntu(stat(1000, 1000, 0o100664), false, false));
        assert!(!ubuntu(stat(1000, 1000, 0o100646), false, true));
        // The sticky bit counts for a folder git works in, never for the
        // `.git`: others could add their own files there.
        assert!(ubuntu(stat(1000, 1000, 0o41777), true, false));
        assert!(!ubuntu(stat(1000, 1000, 0o41777), false, false));
        // A link is only its owner's.
        assert!(ubuntu(stat(1000, 1000, 0o120777), false, false));
        assert!(!ubuntu(stat(1001, 1001, 0o120777), false, false));

        // The `.git`'s owner, when no one else can change the repository.
        let git = stat(1000, 1000, 0o40755);
        let config = stat(1000, 1000, 0o100644);
        let folders = |ok: bool| move |theirs: &dyn Fn(Stat) -> bool| ok && theirs(git);
        let not_own = |_: u32, _: u32| false;
        // A `.git` folder with no `commondir` leads nowhere else.
        let nowhere = |kind: u32, _: &dyn Fn(Stat, bool) -> bool| -> bool {
            assert_eq!(kind, FOLDER);
            true
        };
        assert_eq!(
            git_user(
                Some(git),
                || Some(Some(config)),
                nowhere,
                folders(true),
                not_own
            ),
            Some((1000, 1000))
        );
        assert_eq!(
            git_user(Some(git), || Some(None), nowhere, folders(true), not_own),
            Some((1000, 1000)),
            "no config"
        );
        // Not when another user could change the folders, the `.git` or
        // its config, nor when one of them can't be read.
        assert_eq!(
            git_user(
                Some(git),
                || Some(Some(config)),
                nowhere,
                folders(false),
                not_own
            ),
            None
        );
        let shared = stat(1000, 1000, 0o42775);
        let group = |own: bool| move |gid: u32, uid: u32| (gid, uid) == (1000, 1000) && own;
        assert_eq!(
            git_user(
                Some(shared),
                || Some(None),
                nowhere,
                folders(true),
                group(false)
            ),
            None
        );
        assert_eq!(
            git_user(
                Some(shared),
                || Some(None),
                nowhere,
                folders(true),
                group(true)
            ),
            Some((1000, 1000))
        );
        let writable = stat(1000, 1000, 0o100666);
        assert_eq!(
            git_user(
                Some(git),
                || Some(Some(writable)),
                nowhere,
                folders(true),
                not_own
            ),
            None
        );
        assert_eq!(
            git_user(Some(git), || None, nowhere, folders(true), not_own),
            None
        );
        assert_eq!(
            git_user(None, || Some(None), nowhere, folders(true), not_own),
            None
        );
        // Nor when its `commondir` leads to a git folder that fails.
        assert_eq!(
            git_user(
                Some(git),
                || Some(Some(config)),
                |_, _| false,
                folders(true),
                not_own
            ),
            None
        );
        // A `.git` file or link has no config of its own to read: the git
        // folder it leads to decides, with the same check.
        let unread = || -> Option<Option<Stat>> { unreachable!("no config in a link") };
        let leads = |ok: bool, to: Stat, expected: u32| {
            move |kind: u32, theirs: &dyn Fn(Stat, bool) -> bool| {
                assert_eq!(kind, expected);
                ok && theirs(to, false)
            }
        };
        for kind in [LINK, FILE] {
            let pointer = stat(1000, 1000, kind | 0o644);
            let user =
                |elsewhere| git_user(Some(pointer), unread, elsewhere, folders(true), not_own);
            assert_eq!(user(leads(true, git, kind)), Some((1000, 1000)));
            assert_eq!(
                user(leads(true, stat(0, 0, 0o40755), kind)),
                Some((1000, 1000))
            );
            assert_eq!(user(leads(false, git, kind)), None);
            assert_eq!(user(leads(true, stat(1001, 1001, 0o40755), kind)), None);
            assert_eq!(user(leads(true, stat(1000, 1000, 0o41777), kind)), None);
        }
        // Root's group never counts as root's own.
        let root_git = stat(0, 0, 0o40775);
        let unasked = |_: u32, _: u32| -> bool { unreachable!("never for root") };
        assert_eq!(
            git_user(
                Some(root_git),
                || Some(None),
                nowhere,
                folders(true),
                unasked
            ),
            None
        );

        // A folder that could have been held but couldn't be opened is never
        // read at its path, where another may be by then: as root, no git.
        let dir = std::env::temp_dir().join(format!("hinoko-hold-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let system = Path::new("/");
        let code = |user: Result<(u32, u32), Failure>| user.map_err(|failure| failure.code);
        assert_eq!(
            code(Hold::Failed.git_user(&dir, system, system)),
            Err(AgentError::NotFound)
        );
        let never = |_: &Path| -> String { unreachable!("no user to look up") };
        assert_eq!(
            Runner::plan(
                true,
                None,
                Hold::Failed.git_user(&dir, system, system).ok(),
                never
            ),
            None
        );
        // Without a folder held open, it is read at its path, and git never
        // runs as root: nothing tells who can rename the folders above.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for folder in [&dir, &dir.join(".git")] {
                std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let git_owner = owner(&dir.join(".git")).unwrap();
            assert_eq!(
                code(Hold::Path.git_user(&dir, system, system)),
                if git_owner.0 == 0 {
                    Err(AgentError::UnsafeRepository)
                } else {
                    Ok(git_owner)
                }
            );
            // Nor where a `commondir` leads, with nothing held to follow it.
            std::fs::write(dir.join(".git/commondir"), "../../other/.git\n").unwrap();
            assert_eq!(
                code(Hold::Path.git_user(&dir, system, system)),
                Err(AgentError::UnsafeRepository)
            );
            // A folder without `.git` is no repository.
            assert_eq!(
                code(Hold::Path.git_user(&dir.join(".git"), system, system)),
                Err(AgentError::NotARepository)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tells_who_belongs_to_a_group() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                      ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n\
                      dev:x:1001:1001::/home/dev:/bin/bash\n\
                      deploy:x:1002:1003::/home/deploy:/bin/bash\n";
        let group = "root:x:0:\n\
                     sudo:x:27:ubuntu,root\n\
                     www-data:x:33:dev\n\
                     ubuntu:x:1000:\n\
                     dev:x:1001:\n\
                     team:x:1003:dev\n\
                     ghosts:x:1004:ghost\n";
        let only = |gid, uid| only_member(passwd, group, gid, uid);
        // A user's own group, and one that lists them and root alone.
        assert!(only(1000, 1000));
        assert!(only(27, 1000));
        // Another user's primary group, or one that lists another user.
        assert!(!only(1000, 1001));
        assert!(!only(33, 1001), "www-data's own");
        assert!(!only(1003, 1001), "deploy's primary group");
        assert!(!only(1003, 1002), "lists dev");
        // A member or group the system doesn't list.
        assert!(!only(1004, 1001));
        assert!(!only(4242, 4242));
    }

    /// The folder is held open when the system has a `/proc`, read at its
    /// path when it has none, and unknown when it can't be opened.
    #[cfg(target_os = "linux")]
    #[test]
    fn holds_the_repository_s_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("hinoko-open-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let system = Path::new("/");
        let Hold::Held(pinned) = Pinned::open(&dir, system) else {
            panic!("the folder is held open");
        };
        assert_eq!(pinned.git_stat(), stat_at(&dir.join(".git")));
        // A folder of the test's user: only root may rename it when that
        // user is root (`/tmp` is sticky).
        let root_only = |stat: Stat| only_theirs(stat, 0, true, |_| false);
        assert_eq!(pinned.folders_are(system, &root_only), is_root());
        // The config in the `.git`, once there is one.
        assert_eq!(pinned.config_stat(), Some(None));
        std::fs::write(dir.join(".git/config"), "").unwrap();
        let config = pinned.config_stat().flatten();
        assert_eq!(config, stat_at(&dir.join(".git/config")));
        assert!(config.is_some());
        // At its path, a `config` link is never followed.
        std::fs::rename(dir.join(".git/config"), dir.join(".git/config.orig")).unwrap();
        std::os::unix::fs::symlink("config.orig", dir.join(".git/config")).unwrap();
        assert_eq!(config_at(&dir.join(".git"), "config"), None);
        std::os::unix::fs::symlink("config.orig", dir.join(".git/config.worktree")).unwrap();
        assert_eq!(config_at(&dir.join(".git"), "config.worktree"), None);
        assert!(matches!(
            Pinned::open(&dir.join("gone"), system),
            Hold::Failed
        ));
        // A system without `/proc`: git works on the path.
        assert!(matches!(Pinned::open(&dir, &dir), Hold::Path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plans_how_git_runs() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n";
        let host = Path::new("/host");
        let never = |_: &Path| -> String { unreachable!("no user to look up") };

        // Not root: git runs as the agent, whoever owns the repository.
        let as_agent = Runner {
            chroot: None,
            user: None,
            pinned: None,
        };
        let git = Runner::plan(false, Some(host), Some((1000, 1001)), never);
        assert_eq!(git.as_ref(), Some(&as_agent));
        let git = Runner::plan(false, Some(host), None, never);
        assert_eq!(git.as_ref(), Some(&as_agent), "whatever its owner");

        // Root, the server has git: in the chroot, a user of the server.
        let git = Runner::plan(true, Some(host), Some((1000, 1001)), |system| {
            assert_eq!(system, host, "the server's users");
            passwd.to_owned()
        });
        assert_eq!(
            git,
            Some(Runner {
                chroot: Some(host.to_owned()),
                user: Some(ubuntu()),
                pinned: None,
            })
        );

        // Root, no git on the server: the agent's own git, its own users.
        let git = Runner::plan(true, None, Some((1000, 1001)), |system| {
            assert_eq!(system, Path::new("/"), "the agent's users");
            String::new()
        });
        assert_eq!(
            git,
            Some(Runner {
                chroot: None,
                user: Some(User {
                    name: None,
                    home: None,
                    ..ubuntu()
                }),
                pinned: None,
            })
        );

        // Root, and a repository of root's: git runs as root.
        let git = Runner::plan(true, Some(host), Some((0, 0)), |_| passwd.to_owned()).unwrap();
        assert!(git.as_root());

        // Root, and an owner that cannot be read: no git at all, rather
        // than as root on a folder another user may have put there.
        assert_eq!(Runner::plan(true, Some(host), None, never), None);
        assert_eq!(Runner::plan(true, None, None, never), None);
    }

    /// An AI agent writes anything in its workspace's clone, a
    /// `core.fsmonitor` included: no git runs there on the server, nor a
    /// clone into it, its path through a link included.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runs_no_git_in_an_ai_workspace() {
        let root = std::env::temp_dir().join(format!("hinoko-git-ws-{}", uuid::Uuid::new_v4()));
        let fs = HostFs::new(root.clone());
        let clone = root.join("var/lib/hinoko/workspaces/0b7c/repo");
        repo_with_origin(&clone, "https://example.com/app.git");
        sh(
            &clone,
            &["commit", "--quiet", "--allow-empty", "-m", "first"],
        );
        let witness = root.join("ran");
        let command = format!("touch {}; false", witness.display());
        sh(&clone, &["config", "core.fsmonitor", &command]);
        let linked = root.join("srv-app");
        std::os::unix::fs::symlink(&clone, &linked).unwrap();

        for dir in [&clone, &linked] {
            assert!(Repo::open(&fs, dir).is_none());
            assert!(inspect(&fs, dir, &ProjectTrack::Branch).await.is_none());
            let refused = Repo::refusal(&fs, dir).unwrap();
            assert_eq!(refused.code, AgentError::PermissionDenied);
        }
        let refused = super::clone(&fs, "https://example.com/app.git", &clone.join("sub"))
            .await
            .unwrap_err();
        assert_eq!(refused.code, AgentError::PermissionDenied);
        assert!(!witness.exists(), "git ran the clone's core.fsmonitor");
        // Next to it, git runs.
        let beside = root.join("srv/app");
        repo_with_origin(&beside, "https://example.com/app.git");
        assert!(Repo::refusal(&fs, &beside).is_none_or(|f| !f.message.contains("AI workspaces")));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A clone of AI workspaces' user reached by a path outside their folder,
    /// as one swapped for a link after `refuse_inside` read it: the owner of
    /// the folder held open refuses it all the same. Root only, like
    /// `runs_git_as_root_only_on_root_s_repositories`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runs_no_git_as_ai_workspaces_user() {
        if !is_root() {
            return;
        }
        let root = std::env::temp_dir().join(format!("hinoko-git-wsu-{}", uuid::Uuid::new_v4()));
        let fs = HostFs::new("/".into());
        let clone = root.join("elsewhere");
        repo_with_origin(&clone, "https://example.com/app.git");
        let witness = clone.join("ran");
        let command = format!("touch {}; false", witness.display());
        sh(&clone, &["config", "core.fsmonitor", &command]);
        let uid = crate::workspaces::UID.to_string();
        let walk = std::process::Command::new("chown")
            .args(["-R", &format!("{uid}:{uid}")])
            .arg(&clone)
            .status()
            .unwrap();
        assert!(walk.success());
        std::fs::set_permissions(
            &root,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
        )
        .unwrap();

        let refused = Repo::refusal(&fs, &clone).unwrap();
        assert_eq!(refused.code, AgentError::PermissionDenied, "{refused:?}");
        assert!(inspect(&fs, &clone, &ProjectTrack::Branch).await.is_none());
        let refused = super::clone(&fs, "https://example.com/app.git", &clone.join("sub"))
            .await
            .unwrap_err();
        assert_eq!(refused.code, AgentError::PermissionDenied, "{refused:?}");
        assert!(!witness.exists(), "git ran the clone's core.fsmonitor");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A repository at `dir` whose `origin` is `url`, that only its owner
    /// can write, whatever the umask.
    #[cfg(target_os = "linux")]
    fn repo_with_origin(dir: &Path, url: &str) {
        std::fs::create_dir_all(dir).unwrap();
        sh(dir, &["init", "--quiet"]);
        sh(dir, &["remote", "add", "origin", url]);
        let locked = std::process::Command::new("chmod")
            .args(["-R", "go-w"])
            .arg(dir)
            .status()
            .unwrap();
        assert!(locked.success());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn works_in_the_folder_whose_owner_it_read() {
        let root = std::env::temp_dir().join(format!("hinoko-pin-{}", uuid::Uuid::new_v4()));
        let (app, moved, other) = (root.join("app"), root.join("app.real"), root.join("other"));
        repo_with_origin(&app, "https://example.com/app.git");
        repo_with_origin(&other, "https://example.com/other.git");
        // Each on its own branch, to tell which one `git status` read.
        sh(&app, &["symbolic-ref", "HEAD", "refs/heads/app"]);
        sh(&other, &["symbolic-ref", "HEAD", "refs/heads/other"]);
        let branch = |status: Option<Status>| status.and_then(|status| status.branch);
        let fs = HostFs::new("/".into());
        let repo = Repo::open(&fs, &app).unwrap();
        // SAFETY: `geteuid` only reads the process's credentials.
        let me = unsafe { libc::geteuid() };
        let pinned = repo.git.pinned.as_ref().expect("the folder is held open");
        assert_eq!(pinned.git_stat().map(|git| git.uid), Some(me));
        let cmd = repo.git.command(Some(&app));
        assert!(args(&cmd).iter().any(|a| a.starts_with("/proc/self/fd/")));

        // Another repository takes the folder's path once its owner was
        // read: git still reads the one it was meant for. `git status` goes
        // back to the work tree by its path, the folder's new one here: as
        // root, that path must be one only root can change.
        std::fs::rename(&app, &moved).unwrap();
        std::fs::rename(&other, &app).unwrap();
        assert_eq!(
            repo.remote_url().await.as_deref(),
            Some("https://example.com/app.git")
        );
        assert_eq!(branch(repo.status().await).as_deref(), Some("app"));
        // Once read again, the path is the other repository.
        let swapped = Repo::open(&fs, &app).unwrap();
        assert_eq!(
            swapped.remote_url().await.as_deref(),
            Some("https://example.com/other.git")
        );
        assert_eq!(branch(swapped.status().await).as_deref(), Some("other"));

        // A folder that went away: as root, no git runs at all.
        let gone = root.join("gone");
        assert_eq!(
            Runner::in_repo(&fs, &gone)
                .err()
                .map(|failure| failure.code),
            is_root().then_some(AgentError::NotFound)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// As root: git runs as root only on a repository whose `.git` and
    /// folder root owns, in folders only root can rename. As another user
    /// it checks nothing: CI runs it again as root, through `sudo`, and so
    /// does the agent's dev container.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runs_git_as_root_only_on_root_s_repositories() {
        use std::os::unix::fs::{PermissionsExt, chown, lchown};
        if !is_root() {
            return;
        }
        let root = std::env::temp_dir().join(format!("hinoko-root-{}", uuid::Uuid::new_v4()));
        let fs = HostFs::new("/".into());
        let user = |dir: &Path| Runner::in_repo(&fs, dir).unwrap().user.map(|user| user.uid);
        // Whatever the umask: only root writes in the folders it makes.
        let mode = |dir: &Path, mode: u32| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };

        // Root's repository: git runs as root, and reads it.
        let ours = root.join("ours");
        repo_with_origin(&ours, "https://example.com/ours.git");
        mode(&root, 0o755);
        mode(&ours, 0o755);
        assert_eq!(user(&ours), Some(0));
        let repo = Repo::open(&fs, &ours).unwrap();
        assert!(repo.status().await.is_some());
        // Not once another user can write its `.git` or config: they could
        // put their own commands there, such as `core.fsmonitor`.
        let (git, config) = (ours.join(".git"), ours.join(".git/config"));
        mode(&git, 0o2775);
        assert!(refuses_git(&fs, &ours), "the group writes `.git`");
        mode(&git, 0o1777);
        assert!(refuses_git(&fs, &ours), "sticky or not");
        mode(&git, 0o755);
        mode(&config, 0o664);
        assert!(refuses_git(&fs, &ours), "the group writes it");
        mode(&config, 0o646);
        assert!(refuses_git(&fs, &ours), "others write it");
        mode(&config, 0o644);
        chown(&config, Some(4242), Some(4242)).unwrap();
        assert!(refuses_git(&fs, &ours), "another user's config");
        chown(&config, Some(0), Some(0)).unwrap();
        assert_eq!(user(&ours), Some(0));

        // Another user's: git runs as them.
        let theirs = root.join("theirs");
        repo_with_origin(&theirs, "https://example.com/theirs.git");
        let walk = std::process::Command::new("chown")
            .args(["-R", "4242:4242"])
            .arg(&theirs)
            .status()
            .unwrap();
        assert!(walk.success());
        assert_eq!(user(&theirs), Some(4242));
        let repo = Repo::open(&fs, &theirs).unwrap();
        assert!(repo.status().await.is_some(), "read as its owner");

        // A `.git` of root's in another user's folder: they could swap the
        // `.git`, so no git runs there.
        let mixed = root.join("mixed");
        repo_with_origin(&mixed, "https://example.com/mixed.git");
        chown(&mixed, Some(4242), Some(4242)).unwrap();
        assert!(refuses_git(&fs, &mixed));
        assert!(Repo::open(&fs, &mixed).is_none());
        // Should git run as root there anyway, its own check refuses the
        // repository, even when root's git config trusts every folder.
        let as_root = Runner {
            chroot: None,
            user: Some(User {
                uid: 0,
                gid: 0,
                name: Some("root".into()),
                home: Some("/root".into()),
            }),
            pinned: None,
        };
        let trusting = root.join("trusting.gitconfig");
        std::fs::write(&trusting, "[safe]\n\tdirectory = *\n").unwrap();
        let mut trusted = std::process::Command::new("git");
        trusted
            .env("GIT_CONFIG_GLOBAL", &trusting)
            .arg("-C")
            .arg(&mixed)
            .args(["rev-parse", "--git-dir"]);
        assert!(
            trusted.output().unwrap().status.success(),
            "the config trusts it"
        );
        for repo in [&mixed, &theirs] {
            let mut cmd = as_root.command(Some(repo));
            cmd.env("GIT_CONFIG_GLOBAL", &trusting)
                .args(["rev-parse", "--git-dir"]);
            assert!(run(cmd, COMMAND_TIMEOUT).await.is_err(), "git's own check");
        }

        // Root's repository, swapped for another user's before git starts,
        // without the folder held open: git refuses it too.
        let swapped = root.join("swapped");
        repo_with_origin(&swapped, "https://example.com/swapped.git");
        mode(&swapped, 0o755);
        let mut repo = Repo::open(&fs, &swapped).unwrap();
        assert_eq!(repo.git.user.as_ref().map(|user| user.uid), Some(0));
        repo.git.pinned = None;
        std::fs::rename(&swapped, root.join("swapped.real")).unwrap();
        std::fs::rename(&theirs, &swapped).unwrap();
        assert!(repo.remote_url().await.is_none());
        // A `.git` that links to root's: its link's owner, never root.
        let linked = root.join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        mode(&linked, 0o755);
        std::os::unix::fs::symlink(ours.join(".git"), linked.join(".git")).unwrap();
        lchown(linked.join(".git"), Some(4242), Some(4242)).unwrap();
        assert_eq!(user(&linked), Some(4242));

        // Root's repository and folder in another user's folder, such as a
        // clone of root's in their home: they can rename the folder, and
        // `git status` would go back to whatever has its path. No git runs.
        let home = root.join("home");
        let cloned = home.join("app");
        repo_with_origin(&cloned, "https://example.com/home.git");
        mode(&cloned, 0o755);
        // The same repository, seen from a chroot at `home/server`.
        let server = home.join("server");
        let inside = server.join("app");
        repo_with_origin(&inside, "https://example.com/server.git");
        mode(&server, 0o755);
        mode(&inside, 0o755);
        chown(&home, Some(4242), Some(4242)).unwrap();
        assert!(refuses_git(&fs, &cloned));
        assert!(Repo::open(&fs, &cloned).is_none());
        assert!(refuses_git(&fs, &inside));
        // Folders above the system's root don't count: git can't see them.
        let Hold::Held(pinned) = Pinned::open(&inside, Path::new("/")) else {
            panic!("the folder is held open");
        };
        let root_only = |stat: Stat| only_theirs(stat, 0, true, |_| false);
        assert!(pinned.folders_are(&server, &root_only));
        assert!(!pinned.folders_are(Path::new("/"), &root_only));
        // Nor in a folder of root's that its group can write in, such as
        // `/var/www/app` owned by `root:www-data` with mode 2775.
        let shared = root.join("shared");
        let app = shared.join("app");
        repo_with_origin(&app, "https://example.com/shared.git");
        mode(&app, 0o2775);
        chown(&app, Some(0), Some(33)).unwrap();
        assert!(refuses_git(&fs, &app));
        mode(&app, 0o755);
        mode(&shared, 0o775);
        assert!(refuses_git(&fs, &app));
        // A sticky one, like `/tmp`, keeps others from renaming root's.
        mode(&shared, 0o1777);
        assert_eq!(user(&app), Some(0));
        // The repository's folder counts too: others could rename its `.git`.
        mode(&app, 0o757);
        assert!(refuses_git(&fs, &app));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// As root: a `.git` link or file counts by the git folder it leads to,
    /// with every folder on the way there, and any git folder's `commondir`
    /// too.
    /// CI runs it as root, like [`runs_git_as_root_only_on_root_s_repositories`].
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn follows_a_git_link_or_file_only_where_no_other_can_change_it() {
        use std::os::unix::fs::{PermissionsExt, chown, lchown, symlink};
        if !is_root() {
            return;
        }
        let root = std::env::temp_dir().join(format!("hinoko-gitdir-{}", uuid::Uuid::new_v4()));
        let fs = HostFs::new("/".into());
        let user = |dir: &Path| {
            Runner::in_repo(&fs, dir)
                .ok()
                .and_then(|git| git.user)
                .map(|user| user.uid)
        };
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // A project folder of root's, that only root writes in.
        let project = |name: &str| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            mode(&dir, 0o755);
            dir
        };
        let gitdir = |dir: &Path, named: &str| {
            std::fs::write(dir.join(".git"), format!("gitdir: {named}\n")).unwrap();
        };
        let lock = |path: &Path| {
            let locked = std::process::Command::new("chmod")
                .args(["-R", "go-w"])
                .arg(path)
                .status()
                .unwrap();
            assert!(locked.success());
        };

        // Root's repository.
        let ours = root.join("ours");
        repo_with_origin(&ours, "https://example.com/ours.git");
        sh(
            &ours,
            &["commit", "--quiet", "--allow-empty", "-m", "first"],
        );
        mode(&root, 0o755);
        mode(&ours, 0o755);
        // Another user's, in their home, with a command git would run.
        let home = root.join("home");
        let evil = home.join("evil");
        repo_with_origin(&evil, "https://example.com/evil.git");
        let witness = root.join("who");
        let command = format!("id -u > {}; false", witness.display());
        sh(&evil, &["config", "core.fsmonitor", &command]);
        let walk = std::process::Command::new("chown")
            .args(["-R", "4242:4242"])
            .arg(&home)
            .status()
            .unwrap();
        assert!(walk.success());

        // A `.git` link of root's to another user's repository: git would
        // run their `core.fsmonitor` as root. No git runs.
        let app = project("app");
        symlink(evil.join(".git"), app.join(".git")).unwrap();
        assert_eq!(user(&app), None);
        assert!(Repo::open(&fs, &app).is_none());
        // Its own owner's link to their own repository: git runs as them.
        let mine = project("mine");
        symlink(evil.join(".git"), mine.join(".git")).unwrap();
        lchown(mine.join(".git"), Some(4242), Some(4242)).unwrap();
        assert_eq!(user(&mine), Some(4242));

        // A link of root's to root's repository: git follows it, as root.
        let linked = project("linked");
        symlink(ours.join(".git"), linked.join(".git")).unwrap();
        assert_eq!(user(&linked), Some(0));
        let repo = Repo::open(&fs, &linked).unwrap();
        assert_eq!(
            repo.remote_url().await.as_deref(),
            Some("https://example.com/ours.git")
        );
        assert!(repo.status().await.is_some());
        let relative = project("relative");
        symlink("../ours/.git", relative.join(".git")).unwrap();
        assert_eq!(user(&relative), Some(0));
        // Not through a link on the way: its target was never checked.
        symlink(&root, root.join("via")).unwrap();
        let through = project("through");
        symlink(root.join("via/ours/.git"), through.join(".git")).unwrap();
        assert_eq!(user(&through), None);
        // Nor to root's repository in a folder another user can rename,
        // such as a clone of root's in their home: they could swap in their
        // own repository at its path.
        let cloned = home.join("cloned");
        repo_with_origin(&cloned, "https://example.com/cloned.git");
        let into_home = project("into-home");
        symlink(cloned.join(".git"), into_home.join(".git")).unwrap();
        assert_eq!(user(&into_home), None);
        // Nor to a git folder another user can write in.
        let open = root.join("open");
        repo_with_origin(&open, "https://example.com/open.git");
        mode(&open, 0o755);
        mode(&open.join(".git"), 0o1777);
        let to_open = project("to-open");
        symlink(open.join(".git"), to_open.join(".git")).unwrap();
        assert_eq!(user(&to_open), None, "sticky or not");
        mode(&open.join(".git"), 0o755);
        assert_eq!(user(&to_open), Some(0));
        chown(open.join(".git/config"), Some(4242), Some(4242)).unwrap();
        assert_eq!(user(&to_open), None, "another user's config");

        // A `.git` file naming another user's repository, absolute or not.
        let named = project("named");
        gitdir(&named, &evil.join(".git").display().to_string());
        assert_eq!(user(&named), None);
        gitdir(&named, "../home/evil/.git");
        assert_eq!(user(&named), None);
        // Root's: git reads it, as root.
        gitdir(&named, &ours.join(".git").display().to_string());
        assert_eq!(user(&named), Some(0));
        gitdir(&named, "../ours/.git");
        assert_eq!(user(&named), Some(0));
        let repo = Repo::open(&fs, &named).unwrap();
        assert!(repo.status().await.is_some());
        // The file belongs to the folder's owner, or root: another user's
        // runs git as them, and one others can write runs none.
        gitdir(&named, "../home/evil/.git");
        lchown(named.join(".git"), Some(4242), Some(4242)).unwrap();
        assert_eq!(user(&named), Some(4242));
        lchown(named.join(".git"), Some(0), Some(0)).unwrap();
        gitdir(&named, "../ours/.git");
        mode(&named.join(".git"), 0o646);
        assert_eq!(user(&named), None);
        mode(&named.join(".git"), 0o644);
        gitdir(&named, "../through/../via/ours/.git");
        assert_eq!(user(&named), None, "a link on the way");

        // A linked worktree of root's repository: its git folder, and the
        // one its `commondir` names.
        let tree = root.join("tree");
        sh(
            &ours,
            &["worktree", "add", "--quiet", tree.to_str().unwrap()],
        );
        lock(&tree);
        lock(&ours.join(".git"));
        assert_eq!(user(&tree), Some(0));
        let repo = Repo::open(&fs, &tree).unwrap();
        let status = repo.status().await.expect("git reads the worktree");
        assert_eq!(status.branch.as_deref(), Some("tree"));
        let common = ours.join(".git/worktrees/tree/commondir");
        mode(&common, 0o646);
        assert_eq!(user(&tree), None, "others write `commondir`");
        mode(&common, 0o644);
        // A `commondir` naming another user's repository.
        std::fs::write(&common, format!("{}\n", evil.join(".git").display())).unwrap();
        assert_eq!(user(&tree), None);

        // A `.git` folder of root's whose `commondir` names another user's
        // repository: git reads that one's config too, worktree or not.
        let plain = root.join("plain");
        repo_with_origin(&plain, "https://example.com/plain.git");
        mode(&plain, 0o755);
        lock(&plain.join(".git"));
        assert_eq!(user(&plain), Some(0));
        let common = plain.join(".git/commondir");
        std::fs::write(&common, "../../home/evil/.git\n").unwrap();
        assert_eq!(user(&plain), None);
        assert!(Repo::open(&fs, &plain).is_none());
        // Naming root's own repository, it counts like a worktree's.
        std::fs::write(&common, format!("{}\n", ours.join(".git").display())).unwrap();
        assert_eq!(user(&plain), Some(0));
        mode(&common, 0o646);
        assert_eq!(user(&plain), None, "others write `commondir`");

        // A `config` link of root's: git follows it, so it counts by the
        // file it points to, with every folder on the way there.
        let configured = root.join("configured");
        repo_with_origin(&configured, "https://example.com/configured.git");
        mode(&configured, 0o755);
        let config = configured.join(".git/config");
        let kept = configured.join(".git/config.orig");
        std::fs::rename(&config, &kept).unwrap();
        symlink("config.orig", &config).unwrap();
        assert_eq!(user(&configured), Some(0));
        let repo = Repo::open(&fs, &configured).unwrap();
        assert_eq!(
            repo.remote_url().await.as_deref(),
            Some("https://example.com/configured.git")
        );
        let relink = |target: &Path| {
            std::fs::remove_file(&config).unwrap();
            symlink(target, &config).unwrap();
        };
        // To another user's file: git would run their `core.fsmonitor` as
        // root. No git runs.
        relink(&evil.join(".git/config"));
        assert_eq!(user(&configured), None);
        assert!(Repo::open(&fs, &configured).is_none());
        // Nor to root's file in a folder another user can change.
        let copy = home.join("config");
        std::fs::copy(&kept, &copy).unwrap();
        relink(&copy);
        assert_eq!(user(&configured), None, "in another user's folder");
        // Nor through a link on the way, or to another link.
        relink(&root.join("via/configured/.git/config.orig"));
        assert_eq!(user(&configured), None, "a link on the way");
        let chained = configured.join(".git/config.link");
        symlink(&copy, &chained).unwrap();
        relink(&chained);
        assert_eq!(user(&configured), None, "a link to a link");
        relink(&kept);
        assert_eq!(user(&configured), Some(0));
        mode(&kept, 0o646);
        assert_eq!(user(&configured), None, "others write the file");
        mode(&kept, 0o644);
        // The git folder a `.git` link leads to counts the same way.
        let to_configured = project("to-configured");
        symlink(configured.join(".git"), to_configured.join(".git")).unwrap();
        assert_eq!(user(&to_configured), Some(0));
        relink(&evil.join(".git/config"));
        assert_eq!(user(&to_configured), None);

        // A `config.worktree` of root's: git reads it after `config` with
        // `extensions.worktreeConfig`, so it counts the same way.
        let split = root.join("split");
        repo_with_origin(&split, "https://example.com/split.git");
        sh(
            &split,
            &["commit", "--quiet", "--allow-empty", "-m", "first"],
        );
        sh(&split, &["config", "extensions.worktreeConfig", "true"]);
        sh(
            &split,
            &["config", "--worktree", "remote.origin.pushurl", "x"],
        );
        mode(&split, 0o755);
        lock(&split.join(".git"));
        let worktree_config = split.join(".git/config.worktree");
        assert!(worktree_config.is_file());
        assert_eq!(user(&split), Some(0));
        assert!(Repo::open(&fs, &split).unwrap().status().await.is_some());
        // Another user's file: no git runs.
        chown(&worktree_config, Some(4242), Some(4242)).unwrap();
        assert_eq!(user(&split), None, "another user's `config.worktree`");
        chown(&worktree_config, Some(0), Some(0)).unwrap();
        mode(&worktree_config, 0o646);
        assert_eq!(user(&split), None, "others write `config.worktree`");
        mode(&worktree_config, 0o644);
        // A link of root's to another user's file, as in #272: git would
        // run their `core.fsmonitor` as root.
        let kept = split.join(".git/config.worktree.orig");
        std::fs::rename(&worktree_config, &kept).unwrap();
        symlink(evil.join(".git/config"), &worktree_config).unwrap();
        assert_eq!(user(&split), None);
        assert!(Repo::open(&fs, &split).is_none());
        // A link to root's own file counts by that file.
        std::fs::remove_file(&worktree_config).unwrap();
        symlink("config.worktree.orig", &worktree_config).unwrap();
        assert_eq!(user(&split), Some(0));
        // A linked worktree's own `config.worktree`, in its git folder.
        let branch = root.join("branch");
        sh(
            &split,
            &["worktree", "add", "--quiet", branch.to_str().unwrap()],
        );
        lock(&branch);
        lock(&split.join(".git"));
        assert_eq!(user(&branch), Some(0));
        // Recent gits copy the main one's when they add the worktree.
        let own = split.join(".git/worktrees/branch/config.worktree");
        let _ = std::fs::remove_file(&own);
        symlink(evil.join(".git/config"), &own).unwrap();
        assert_eq!(user(&branch), None, "the worktree's `config.worktree`");
        assert!(Repo::open(&fs, &branch).is_none());
        assert!(!witness.exists(), "their command never ran");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// As root: git runs as a repository's owner only when no other user
    /// but root can change the repository. CI runs it as root, like
    /// [`runs_git_as_root_only_on_root_s_repositories`].
    #[cfg(target_os = "linux")]
    #[test]
    fn runs_git_as_a_user_only_where_no_other_can_change_it() {
        use std::os::unix::fs::{PermissionsExt, chown};
        if !is_root() {
            return;
        }
        let root = std::env::temp_dir().join(format!("hinoko-user-{}", uuid::Uuid::new_v4()));
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let own = |path: &Path, uid: u32, gid: u32| chown(path, Some(uid), Some(gid)).unwrap();
        let give = |path: &Path, owner: &str| {
            let walk = std::process::Command::new("chown")
                .args(["-R", owner])
                .arg(path)
                .status()
                .unwrap();
            assert!(walk.success());
        };
        // The server's users: b and a, each alone in their own group, both
        // in `team`.
        let accounts = root.join("accounts");
        std::fs::create_dir_all(accounts.join("etc")).unwrap();
        std::fs::write(
            accounts.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\n\
             b:x:4242:4242::/home/b:/bin/sh\n\
             a:x:4243:4243::/home/a:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(
            accounts.join("etc/group"),
            "root:x:0:\nb:x:4242:\na:x:4243:\nteam:x:4244:a,b\n",
        )
        .unwrap();
        let system = Path::new("/");
        let user = |dir: &Path| {
            let hold = Pinned::open(dir, system);
            assert!(matches!(hold, Hold::Held(_)));
            let held = hold
                .git_user(dir, system, &accounts)
                .ok()
                .map(|(uid, _)| uid);
            // Read at its path, it comes out the same.
            let at_path = Hold::Path.git_user(dir, system, &accounts).ok();
            assert_eq!(at_path.map(|(uid, _)| uid), held, "at its path");
            held
        };
        mode(&root, 0o755);

        // b's repository in a folder of root's: git runs as b.
        let app = root.join("app");
        repo_with_origin(&app, "https://example.com/app.git");
        give(&app, "4242:4242");
        assert_eq!(user(&app), Some(4242));
        let (git, config) = (app.join(".git"), app.join(".git/config"));
        // b's own group may write it: no one else is in it.
        for path in [&app, &git] {
            mode(path, 0o2775);
        }
        mode(&config, 0o664);
        assert_eq!(user(&app), Some(4242));
        // A group with other users: a could change the repository and run
        // commands as b. No git runs.
        own(&config, 4242, 4244);
        assert_eq!(user(&app), None, "team writes the config");
        own(&config, 4242, 4242);
        own(&git, 4242, 4244);
        assert_eq!(user(&app), None, "team writes `.git`");
        own(&git, 4242, 4242);
        own(&app, 4242, 4244);
        assert_eq!(user(&app), None, "team writes the folder");
        // A sticky folder keeps others from renaming b's `.git`.
        mode(&app, 0o1777);
        assert_eq!(user(&app), Some(4242));
        mode(&app, 0o755);
        // Others write the `.git` or its config.
        mode(&git, 0o757);
        assert_eq!(user(&app), None);
        mode(&git, 0o755);
        mode(&config, 0o646);
        assert_eq!(user(&app), None);
        mode(&config, 0o644);
        assert_eq!(user(&app), Some(4242));
        // Its `config.worktree` counts like its `config`.
        let worktree_config = git.join("config.worktree");
        std::fs::write(&worktree_config, "").unwrap();
        own(&worktree_config, 4242, 4242);
        assert_eq!(user(&app), Some(4242));
        own(&worktree_config, 4243, 4243);
        assert_eq!(user(&app), None, "a's `config.worktree`");
        own(&worktree_config, 4242, 4242);
        mode(&worktree_config, 0o646);
        assert_eq!(user(&app), None, "others write `config.worktree`");
        std::fs::remove_file(&worktree_config).unwrap();
        assert_eq!(user(&app), Some(4242));

        // b's `.git` in a folder of a's: a could swap the `.git`, and git
        // would run their commands as b.
        let mixed = root.join("mixed");
        repo_with_origin(&mixed, "https://example.com/mixed.git");
        give(&mixed, "4242:4242");
        own(&mixed, 4243, 4243);
        assert_eq!(user(&mixed), None);
        let fs = HostFs::new("/".into());
        assert!(refuses_git(&fs, &mixed));
        // Or in a folder of a's further up: a could rename the whole folder.
        let above = root.join("a");
        let nested = above.join("app");
        repo_with_origin(&nested, "https://example.com/nested.git");
        give(&nested, "4242:4242");
        mode(&above, 0o755);
        own(&above, 4243, 4243);
        assert_eq!(user(&nested), None);
        own(&above, 4242, 4242);
        assert_eq!(user(&nested), Some(4242), "b's own");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// git clones into the parent folder it held open, wherever that folder
    /// is by then, not into whatever took its path.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn clones_into_the_parent_held_open() {
        let root = std::env::temp_dir().join(format!("hinoko-into-{}", uuid::Uuid::new_v4()));
        let (origin, parent, moved) =
            (root.join("origin"), root.join("srv"), root.join("srv.real"));
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::create_dir_all(&parent).unwrap();
        sh(&origin, &["init", "--quiet"]);
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "one"],
        );
        let fs = HostFs::new("/".into());
        // A parent of the test's own user, which only it writes: as root,
        // git runs as root there.
        let locked = std::process::Command::new("chmod")
            .args(["go-w"])
            .arg(&parent)
            .status()
            .unwrap();
        assert!(locked.success());
        let git = Runner::new(&fs, &parent).unwrap();
        let pinned = git.pinned.as_ref().expect("the parent is held open");
        assert_eq!(pinned.path(), parent);
        assert!(!shared(&fs, &parent));

        // Another folder takes the parent's path once it was checked.
        std::fs::rename(&parent, &moved).unwrap();
        std::fs::create_dir_all(&parent).unwrap();
        let mut cmd = git.remote(Some(&parent), None);
        assert!(args(&cmd).iter().any(|a| a.starts_with("/proc/self/fd/")));
        cmd.args(["clone", "--quiet", "--"]).arg(&origin).arg("app");
        run(cmd, COMMAND_TIMEOUT).await.unwrap();
        assert!(moved.join("app/.git").is_dir(), "in the folder held open");
        assert!(!parent.join("app").exists());

        // A target the agent can't reach is refused before git runs.
        RUNS.with(|runs| runs.set(0));
        let url = "https://example.invalid/app.git";
        let gone = clone(&fs, url, &root.join("gone/app")).await.unwrap_err();
        assert_eq!(gone.code, AgentError::NotFound);
        let taken = clone(&fs, url, &moved.join("app")).await.unwrap_err();
        assert_eq!(taken.code, AgentError::AlreadyExists);
        assert_eq!(RUNS.with(std::cell::Cell::get), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// As root: git clones only into a folder no other user can change, nor
    /// one above it, and as root only into root's. CI runs it as root, like
    /// [`runs_git_as_root_only_on_root_s_repositories`].
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn clones_only_where_no_other_user_can_change_the_folder() {
        use std::os::unix::fs::{PermissionsExt, chown};
        if !is_root() {
            return;
        }
        let root = std::env::temp_dir().join(format!("hinoko-clone-{}", uuid::Uuid::new_v4()));
        let fs = HostFs::new("/".into());
        let folder = |path: &Path, mode: u32, owner: (u32, u32)| {
            std::fs::create_dir_all(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            chown(path, Some(owner.0), Some(owner.1)).unwrap();
            path.to_owned()
        };
        let user = |dir: &Path| Runner::new(&fs, dir).map(|git| git.user.map(|user| user.uid));
        let refused = |dir: &Path| user(dir).map_err(|failure| failure.code);
        folder(&root, 0o755, (0, 0));

        // A folder of root's that only root can change, like `/srv` or
        // `/opt`: git clones as root, in that folder held open.
        let srv = folder(&root.join("srv"), 0o755, (0, 0));
        assert_eq!(user(&srv).unwrap(), Some(0));
        assert!(Runner::new(&fs, &srv).unwrap().pinned.is_some());
        assert!(!shared(&fs, &srv));

        // `/srv/shared`, root's with a group that writes in it: its members
        // could rename the clone while root's git writes it.
        let shared_folder = folder(&root.join("shared"), 0o2775, (0, 4244));
        assert_eq!(refused(&shared_folder), Err(AgentError::PermissionDenied));
        assert!(shared(&fs, &shared_folder));
        // Nor in a folder below it: they could rename that one.
        let below = folder(&shared_folder.join("apps"), 0o755, (0, 0));
        assert_eq!(refused(&below), Err(AgentError::PermissionDenied));
        // Nor where everyone writes, sticky or not: someone could make the
        // clone's folder before git does.
        let tmp = folder(&root.join("tmp"), 0o1777, (0, 0));
        assert_eq!(refused(&tmp), Err(AgentError::PermissionDenied));
        // Below a sticky folder, root's own is fine: no one else renames it.
        let kept = folder(&tmp.join("kept"), 0o755, (0, 0));
        assert_eq!(user(&kept).unwrap(), Some(0));
        // No git ran, and nothing was cloned.
        RUNS.with(|runs| runs.set(0));
        let url = "https://example.invalid/app.git";
        for dir in [&shared_folder, &below, &tmp] {
            let failure = clone(&fs, url, &dir.join("app")).await.unwrap_err();
            assert_eq!(failure.code, AgentError::PermissionDenied);
            assert!(!dir.join("app").exists());
        }
        assert_eq!(RUNS.with(std::cell::Cell::get), 0);

        // Another user's folder: git clones as them, unless another user
        // owns a folder above it.
        let home = folder(&root.join("home"), 0o755, (4242, 4242));
        assert_eq!(user(&home).unwrap(), Some(4242));
        let theirs = folder(&root.join("a/app"), 0o755, (4242, 4242));
        folder(&root.join("a"), 0o755, (4243, 4243));
        assert_eq!(refused(&theirs), Err(AgentError::PermissionDenied));

        // A group of b's alone may write b's folder, never root's.
        let accounts = root.join("accounts");
        std::fs::create_dir_all(accounts.join("etc")).unwrap();
        std::fs::write(
            accounts.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nb:x:4242:4242::/home/b:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(accounts.join("etc/group"), "root:x:0:\nb:x:4242:\n").unwrap();
        let system = Path::new("/");
        let owner = |dir: &Path| {
            let held = Pinned::open(dir, system).clone_user(dir, system, &accounts);
            held.map(|(uid, _)| uid).map_err(|failure| failure.code)
        };
        let own = folder(&root.join("b"), 0o2775, (4242, 4242));
        assert_eq!(owner(&own), Ok(4242));
        let roots = folder(&root.join("r"), 0o2775, (0, 4242));
        assert_eq!(owner(&roots), Err(AgentError::PermissionDenied));
        // Root's folder read at its path: git never runs as root there.
        let at_path = Hold::Path.clone_user(&srv, system, &accounts);
        assert_eq!(
            at_path.map_err(|failure| failure.code),
            Err(AgentError::Other)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn uses_the_owner_s_ssh_command() {
        let repo = std::env::temp_dir().join(format!("hinoko-ssh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&repo).unwrap();
        sh(&repo, &["init", "--quiet"]);
        let git = Runner {
            chroot: None,
            user: None,
            pinned: None,
        };
        // A core.sshCommand in this machine's own git config, such as the
        // one pointing Git for Windows at OpenSSH, counts like the owner's.
        let machine = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["config", "--get", "core.sshCommand"])
            .output()
            .expect("git runs");
        let default = machine
            .stdout
            .trim_ascii()
            .is_empty()
            .then_some(SSH_COMMAND);
        assert_eq!(git.ssh(Some(&repo)).await, default);
        let cmd = git.remote(Some(&repo), Some(SSH_COMMAND));
        assert_eq!(env(&cmd, "GIT_SSH_COMMAND"), Some(SSH_COMMAND));

        // A deploy key of this repository: git applies it, not hinoko's.
        sh(
            &repo,
            &["config", "core.sshCommand", "ssh -i ~/.ssh/deploy_app"],
        );
        assert_eq!(git.ssh(Some(&repo)).await, None);
        let cmd = git.remote(Some(&repo), None);
        assert_eq!(env(&cmd, "GIT_SSH_COMMAND"), None);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn finds_users_and_the_server_s_git() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      # comment\n\
                      ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n\
                      odd:x:1001:1001::relative:/bin/sh\n";
        assert_eq!(passwd_entry(passwd, 0), Some(("root", "/root")));
        assert_eq!(passwd_entry(passwd, 1000), Some(("ubuntu", "/home/ubuntu")));
        assert_eq!(passwd_entry(passwd, 1001), None);
        assert_eq!(passwd_entry(passwd, 1002), None);

        let root = std::env::temp_dir().join(format!("hinoko-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        assert!(!has_git(&root));
        std::fs::write(root.join("usr/bin/git"), "").unwrap();
        assert!(has_git(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reads_the_git_version() {
        assert_eq!(parse_git_version("git version 2.34.1\n"), Some((2, 34)));
        assert_eq!(parse_git_version("git version 1.8.3.1"), Some((1, 8)));
        assert_eq!(
            parse_git_version("git version 2.39.3 (Apple Git-146)"),
            Some((2, 39))
        );
        assert_eq!(parse_git_version("git version 2.15.0"), Some(MIN_GIT));
        assert_eq!(parse_git_version("not git"), None);
        assert_eq!(parse_git_version(""), None);
    }

    #[test]
    fn keeps_a_git_of_2_15_or_newer_or_unknown() {
        assert!(!version_is_recent(Some((2, 14))));
        assert!(!version_is_recent(Some((1, 8))));
        assert!(version_is_recent(Some((2, 15))));
        assert!(version_is_recent(Some((3, 0))));
        assert!(version_is_recent(None));
    }

    #[cfg(unix)]
    #[test]
    fn tells_who_owns_a_file() {
        let file = std::env::temp_dir().join(format!("hinoko-owner-{}", uuid::Uuid::new_v4()));
        std::fs::write(&file, "").unwrap();
        // SAFETY: `geteuid` only reads the process's credentials.
        let me = unsafe { libc::geteuid() };
        assert_eq!(owner(&file).map(|(uid, _)| uid), Some(me));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(owner(&file), None);

        // A `.git` linking to root's `/`: the link's owner, not root.
        let repo = std::env::temp_dir().join(format!("hinoko-link-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&repo).unwrap();
        std::os::unix::fs::symlink("/", repo.join(".git")).unwrap();
        assert_eq!(owner(&repo.join(".git")).map(|(uid, _)| uid), Some(me));
        std::fs::remove_dir_all(&repo).unwrap();
    }

    #[test]
    fn parses_git_status() {
        let clean = "# branch.oid 1234abcd\n# branch.head main\n\
                     # branch.upstream origin/main\n# branch.ab +2 -3";
        assert_eq!(
            Status::parse(clean),
            Status {
                oid: Some("1234abcd".into()),
                branch: Some("main".into()),
                behind: Some(3),
                dirty: false,
            }
        );
        // Detached, with an untracked file.
        let detached = "# branch.oid 1234abcd\n# branch.head (detached)\n? notes.txt";
        let status = Status::parse(detached);
        assert_eq!(
            (status.branch, status.behind, status.dirty),
            (None, None, true)
        );
        // Before the first commit, with a staged file; an upstream not counted.
        let initial = "# branch.oid (initial)\n# branch.head main\n# branch.ab +? -?\n\
                       1 A. N... 000000 100644 100644 0000 1111 app.txt";
        let status = Status::parse(initial);
        assert_eq!(
            (status.oid, status.behind, status.dirty),
            (None, None, true)
        );
    }

    #[test]
    fn parses_decorated_log_lines() {
        let line = format!(
            "abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00Z{SEP}tag: v1.0, tag: v1.0-rc.1"
        );
        let (commit, tags) = parse_decorated(&line).unwrap();
        assert_eq!(
            (commit.sha.as_str(), tags),
            ("abc", vec!["v1.0", "v1.0-rc.1"])
        );
        let bare = format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00Z{SEP}");
        assert_eq!(parse_decorated(&bare).unwrap().1, Vec::<&str>::new());
        assert!(parse_decorated("gpg: Signature made").is_none());
    }

    /// Sets the time of `path` and of everything inside it to `at`.
    fn age_files(path: &Path, at: SystemTime) {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                age_files(&entry.unwrap().path(), at);
            }
        }
        let mut open = std::fs::OpenOptions::new();
        open.write(true);
        // Windows opens a folder only to back it up.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut open, 0x0200_0000);
        // Unix opens a folder only to read it.
        #[cfg(unix)]
        open.write(false).read(true);
        open.open(path).unwrap().set_modified(at).unwrap();
    }

    #[test]
    fn marks_what_git_writes() {
        let repo = std::env::temp_dir().join(format!("hinoko-marks-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&repo).unwrap();
        let fs = HostFs::new(repo.clone());
        let read = || Marks::read(&fs, &repo);
        assert_eq!(read(), None, "no .git");
        // A `.git` file naming a folder that is not there.
        std::fs::write(repo.join(".git"), "gitdir: /srv/app/.git/worktrees/x\n").unwrap();
        assert_eq!(read(), None);
        std::fs::remove_file(repo.join(".git")).unwrap();
        sh(&repo, &["init", "--quiet"]);
        // A kernel may stamp files with a coarse clock, so a commit right
        // after `init` could leave every time as it was: age them first.
        let aged = SystemTime::now() - Duration::from_secs(3600);
        age_files(&repo.join(".git"), aged);
        let later = SystemTime::now() + Duration::from_secs(60);
        let marks = read().unwrap().settled(later);
        assert!(marks.same(&read().unwrap()), "the same until git writes");
        sh(&repo, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
        let committed = read().unwrap();
        assert!(!marks.same(&committed));
        assert!(!marks.same_refs(&committed));
        assert!(marks.same_config(&committed));

        // Read as soon as git wrote, the refs and `HEAD` may change again
        // without their times moving: they count as changed next time.
        let written = std::fs::metadata(repo.join(".git").join("config"))
            .unwrap()
            .modified()
            .unwrap();
        let racy = read().unwrap().settled(written + RACY / 2);
        assert_eq!(
            (racy.head, racy.refs, racy.config),
            (None, None, None),
            "everything was written within `RACY`"
        );
        let racy = read().unwrap();
        let settled = racy.clone().settled(later);
        assert!(settled.same(&racy));
        assert!(!racy.clone().settled(written).same(&racy));
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn follows_a_git_file_inside_the_server_s_root() {
        let base = std::env::temp_dir().join(format!("hinoko-gitfile-{}", uuid::Uuid::new_v4()));
        // The server's root is `srv`; `outside` is past it.
        let (srv, outside) = (base.join("srv"), base.join("outside"));
        let (main, app) = (srv.join("main"), srv.join("app"));
        std::fs::create_dir_all(&main).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        sh(&outside, &["init", "--quiet"]);
        sh(&main, &["init", "--quiet"]);
        sh(&main, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
        let app_path = app.to_str().unwrap();
        sh(
            &main,
            &["worktree", "add", "--quiet", "-b", "app", app_path],
        );
        let fs = HostFs::new(srv.clone());
        let real = |path: &Path| std::fs::canonicalize(path).unwrap();
        let (git, common) = (
            real(&main.join(".git/worktrees/app")),
            real(&main.join(".git")),
        );
        let point = |named: &str| std::fs::write(app.join(".git"), named).unwrap();
        let find = || StateDirs::find(&fs, &app);
        let worktree = || {
            Some(StateDirs {
                git: git.clone(),
                common: common.clone(),
            })
        };

        // A linked worktree: absolute on the server, so under the root the
        // agent sees it in, or relative to the project's folder.
        point("gitdir: /main/.git/worktrees/app\n");
        assert_eq!(find(), worktree());
        point("gitdir: ../main/.git/worktrees/app\r\n");
        assert_eq!(find(), worktree());
        assert!(Marks::read(&fs, &app).is_some());
        // A submodule or a `--separate-git-dir` clone: a whole git folder.
        point("gitdir: ../main/.git");
        let whole = Some(StateDirs {
            git: common.clone(),
            common: common.clone(),
        });
        assert_eq!(find(), whole);

        // Nothing past the root, through `..`, absolute or not.
        point("gitdir: ../../outside/.git");
        assert_eq!(find(), None);
        point("gitdir: /../outside/.git");
        assert_eq!(find(), None);
        // Nor through the worktree's `commondir`.
        let commondir = git.join("commondir");
        std::fs::write(&commondir, "../../../../../outside/.git\n").unwrap();
        point("gitdir: /main/.git/worktrees/app");
        assert_eq!(find(), None);
        // An unreadable `commondir`, a folder missing, a file not naming one.
        std::fs::remove_file(&commondir).unwrap();
        std::fs::create_dir(&commondir).unwrap();
        assert_eq!(find(), None);
        std::fs::remove_dir(&commondir).unwrap();
        std::fs::write(&commondir, "../..\n").unwrap();
        assert_eq!(find(), worktree());
        point("gitdir: /main/.git/worktrees/gone");
        assert_eq!(find(), None);
        point("/main/.git");
        assert_eq!(find(), None);
        point(&format!(
            "gitdir: /main/.git{}",
            "\n".repeat(MAX_POINTER as usize)
        ));
        assert_eq!(find(), None, "too long");

        #[cfg(unix)]
        {
            // Nor through a link to an absolute path, which is the agent's.
            std::os::unix::fs::symlink(&outside, srv.join("link")).unwrap();
            point("gitdir: /link/.git");
            assert_eq!(find(), None);
            // A pipe in place of `.git` is not waited on.
            std::fs::remove_file(app.join(".git")).unwrap();
            let fifo = std::process::Command::new("mkfifo")
                .arg(app.join(".git"))
                .status()
                .unwrap();
            assert!(fifo.success());
            assert_eq!(find(), None);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_log_lines() {
        let line = format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00+01:00");
        let commit = parse_commit(&line).unwrap();
        assert_eq!(commit.summary, "feat: x");
        assert_eq!(commit.at.to_string(), "2026-12-01T09:00:00Z");
        assert!(parse_commit("garbage").is_none());
        // A commit date past year 9999 in UTC, as `git log` writes it in the
        // commit's own offset: the line is skipped, the scan goes on.
        let line = format!("abc{SEP}feat: x{SEP}Ada{SEP}9999-12-31T23:10:00-01:00");
        assert!(parse_commit(&line).is_none());
    }
}
