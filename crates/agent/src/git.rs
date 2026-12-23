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

use std::{collections::BTreeSet, path::Path, time::Duration};
#[cfg(test)]
use std::{path::PathBuf, time::SystemTime};

use hinoko_protocol::{
    AgentError, CheckoutTarget, CommitInfo, FetchError, FetchFailure, ProjectTrack, RemoteRefs,
    RepoInfo, Timestamp, paths::is_clone_url, refs,
};
#[cfg(test)]
use tokio::process::Command;

mod owner;
mod runner;
mod state;

#[cfg(test)]
use crate::deploy;
use crate::files::{Failure, HostFs, is_repo};

#[cfg(unix)]
pub(crate) use owner::is_root;
#[cfg(all(test, unix))]
use owner::owner;
#[cfg(test)]
use owner::{FILE, FOLDER, Hold, LINK, Stat, git_user, only_member, only_theirs};
#[cfg(all(test, target_os = "linux"))]
use owner::{Pinned, config_at, stat_at};
#[cfg(test)]
pub use runner::RUNS;
pub(crate) use runner::error_message;
#[cfg(test)]
use runner::{MIN_GIT, User, has_git, parse_git_version, passwd_entry, version_is_recent};
use runner::{Runner, checked, output, run};
pub use state::{HeadRefs, Marks, Repo, Status};
#[cfg(test)]
use state::{RACY, StateDirs};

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
/// Longest `.git` or `commondir` file read, as git's own limit.
const MAX_POINTER: u64 = 4 * 4096;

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
mod tests;
