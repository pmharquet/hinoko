//! Reads and clones git repositories with the `git` command.

use std::{path::Path, process::Stdio, time::Duration};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentError, CheckoutTarget, CommitInfo, FetchError, FetchFailure, ProjectTrack, RemoteRefs,
    RepoInfo, paths::is_clone_url, refs,
};
use tokio::process::Command;

use crate::files::{Failure, is_repo};

/// Longest a clone may take.
const CLONE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest any other git command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest a fetch or a remote listing may take.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(60);
/// Field separator in `git log` output.
const SEP: char = '\u{1f}';
const LOG_FORMAT: &str = "--format=%H%x1f%s%x1f%an%x1f%cI";

/// A `git` command that never prompts and works on repositories owned by
/// another user (the files belong to the server's users, not to the agent).
fn git(dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = dir {
        cmd.arg("-C").arg(dir);
    }
    cmd.args(["-c", "safe.directory=*", "--no-optional-locks"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env(
            "GIT_SSH_COMMAND",
            "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
        )
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    cmd
}

/// Runs `cmd` and returns its trimmed stdout, or git's error message.
async fn run(mut cmd: Command, timeout: Duration) -> Result<String, Failure> {
    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| Failure::new(AgentError::Git, "git took too long"))?
        .map_err(|e| Failure::new(AgentError::Other, format!("cannot run git: {e}")))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The last lines carry the reason ("fatal: …").
    let message: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = message.len().saturating_sub(3);
    Err(Failure::new(AgentError::Git, message[start..].join("\n")))
}

/// The repository at `dir`, or `None` when there is none. What it says about
/// the remote (commits behind, latest release) is as of the last fetch.
pub async fn inspect(dir: &Path, track: &ProjectTrack) -> Option<RepoInfo> {
    if !is_repo(dir) {
        return None;
    }
    let mut status = git(Some(dir));
    status.args(["status", "--porcelain", "--untracked-files=normal"]);
    // A repository git cannot read (corrupt, permissions) counts as missing.
    let status = run(status, COMMAND_TIMEOUT).await.ok()?;

    let mut branch = git(Some(dir));
    branch.args(["symbolic-ref", "--quiet", "--short", "HEAD"]);
    let mut remote = git(Some(dir));
    remote.args(["config", "--get", "remote.origin.url"]);
    let mut head = git(Some(dir));
    head.args(["log", "-1", LOG_FORMAT]);
    let mut at_head = git(Some(dir));
    at_head.args(["tag", "--points-at", "HEAD"]);
    let (branch, remote, head, at_head) = tokio::join!(
        run(branch, COMMAND_TIMEOUT),
        run(remote, COMMAND_TIMEOUT),
        run(head, COMMAND_TIMEOUT),
        run(at_head, COMMAND_TIMEOUT),
    );
    let branch = branch.ok().filter(|b| !b.is_empty());
    let tag = at_head.ok().and_then(|out| {
        out.lines()
            .max_by(|a, b| refs::compare_versions(a, b))
            .map(str::to_owned)
    });
    let behind = match &branch {
        Some(branch) => behind(dir, branch).await,
        None => None,
    };
    let latest = match track {
        ProjectTrack::Branch => None,
        ProjectTrack::Release {
            pattern,
            stable_only,
        } => {
            let mut tags = git(Some(dir));
            tags.args(["tag", "--list"]);
            run(tags, COMMAND_TIMEOUT)
                .await
                .ok()
                .and_then(|out| refs::latest(out.lines(), pattern, *stable_only).map(str::to_owned))
                // Only an update: never an older release than the one checked out.
                .filter(|latest| {
                    tag.as_deref().is_none_or(|current| {
                        refs::compare_versions(latest, current) == std::cmp::Ordering::Greater
                    })
                })
        }
    };

    Some(RepoInfo {
        branch,
        head: head.ok().and_then(|out| parse_commit(&out)),
        remote_url: remote
            .ok()
            .filter(|r| !r.is_empty())
            .map(|r| strip_credentials(&r)),
        dirty: !status.is_empty(),
        stack: crate::stack::detect(dir),
        behind,
        tag,
        latest,
        fetched_at: None,
        fetch_error: None,
    })
}

/// Commits `branch` is behind its upstream (or `origin/<branch>`), as of the last fetch.
async fn behind(dir: &Path, branch: &str) -> Option<u32> {
    for upstream in [
        "@{upstream}".to_owned(),
        format!("refs/remotes/origin/{branch}"),
    ] {
        let mut cmd = git(Some(dir));
        cmd.args(["rev-list", "--count", &format!("HEAD..{upstream}"), "--"]);
        if let Ok(out) = run(cmd, COMMAND_TIMEOUT).await {
            return out.parse().ok();
        }
    }
    None
}

/// Updates the remote branches and tags from `origin`.
pub async fn fetch(dir: &Path) -> Result<(), Failure> {
    require_repo(dir)?;
    let mut cmd = git(Some(dir));
    cmd.args(["fetch", "--quiet", "--prune", "--tags", "origin"]);
    run(cmd, NETWORK_TIMEOUT).await.map(drop)
}

/// What a failed fetch means, from git's message.
pub fn fetch_error(failure: &Failure) -> FetchError {
    let message = failure.message.as_str();
    let has = |needles: &[&str]| needles.iter().any(|n| message.contains(n));
    let reason = if has(&["Read-only file system"])
        || (message.contains("Permission denied") && message.contains(".git/"))
    {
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

/// The branches and tags of `origin`, read from the remote itself.
pub async fn remote_refs(dir: &Path) -> Result<RemoteRefs, Failure> {
    require_repo(dir)?;
    let mut cmd = git(Some(dir));
    cmd.args(["ls-remote", "--heads", "--tags", "--refs", "origin"]);
    Ok(parse_remote_refs(&run(cmd, NETWORK_TIMEOUT).await?))
}

fn parse_remote_refs(out: &str) -> RemoteRefs {
    let mut found = RemoteRefs::default();
    for line in out.lines() {
        let Some((_, name)) = line.split_once('\t') else {
            continue;
        };
        if let Some(branch) = name.strip_prefix("refs/heads/") {
            found.branches.push(branch.to_owned());
        } else if let Some(tag) = name.strip_prefix("refs/tags/") {
            found.tags.push(tag.to_owned());
        }
    }
    found.branches.sort();
    found.tags.sort_by(|a, b| refs::compare_versions(b, a));
    found
}

/// Switches to a branch of `origin` or to a tag, after fetching it. Refused
/// when the working tree has changes, so nothing local is ever lost.
pub async fn checkout(dir: &Path, target: &CheckoutTarget) -> Result<(), Failure> {
    require_repo(dir)?;
    let mut status = git(Some(dir));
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
    fetch(dir).await?;
    let mut cmd = git(Some(dir));
    match target {
        CheckoutTarget::Branch { name } => {
            let remote = format!("refs/remotes/origin/{name}");
            if !ref_exists(dir, &remote).await
                && !ref_exists(dir, &format!("refs/heads/{name}")).await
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
            if ref_exists(dir, &remote).await {
                let mut forward = git(Some(dir));
                forward.args(["merge", "--ff-only", "--quiet", &remote]);
                run(forward, COMMAND_TIMEOUT).await?;
            }
        }
        CheckoutTarget::Tag { name } => {
            let tag = format!("refs/tags/{name}");
            if !ref_exists(dir, &tag).await {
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

async fn ref_exists(dir: &Path, name: &str) -> bool {
    let mut cmd = git(Some(dir));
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
pub async fn log(dir: &Path, limit: u32) -> Result<Vec<CommitInfo>, Failure> {
    require_repo(dir)?;
    let mut cmd = git(Some(dir));
    cmd.args(["log", &format!("-{}", limit.clamp(1, 200)), LOG_FORMAT]);
    match run(cmd, COMMAND_TIMEOUT).await {
        Ok(out) => Ok(out.lines().filter_map(parse_commit).collect()),
        // A repository without commits yet.
        Err(failure) if failure.message.contains("does not have any commits") => Ok(Vec::new()),
        Err(failure) => Err(failure),
    }
}

/// Clones `url` into `target`, which must not exist; its parent must.
pub async fn clone(url: &str, target: &Path) -> Result<RepoInfo, Failure> {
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
    match target.parent().map(Path::is_dir) {
        Some(true) => {}
        _ => {
            return Err(Failure::new(
                AgentError::NotFound,
                "the parent folder does not exist",
            ));
        }
    }
    let mut cmd = git(None);
    cmd.args(["clone", "--quiet", "--"]).arg(url).arg(target);
    run(cmd, CLONE_TIMEOUT).await?;
    inspect(target, &ProjectTrack::Branch).await.ok_or_else(|| {
        Failure::new(
            AgentError::Other,
            "the clone finished but no repository is there",
        )
    })
}

/// `https://user:token@host/repo` → `https://host/repo`, so no secret leaves the server.
fn strip_credentials(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    match authority.rsplit_once('@') {
        // Keep a plain SSH user (`ssh://git@host`): it is not a secret.
        Some((user, host)) if scheme.starts_with("http") || user.contains(':') => {
            format!("{scheme}://{host}{path}")
        }
        _ => url.to_owned(),
    }
}

fn parse_commit(line: &str) -> Option<CommitInfo> {
    let mut fields = line.trim().splitn(4, SEP);
    let sha = fields.next()?.to_owned();
    let summary = fields.next()?.to_owned();
    let author = fields.next()?.to_owned();
    let at = DateTime::parse_from_rfc3339(fields.next()?)
        .ok()?
        .with_timezone(&Utc);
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

    #[test]
    fn strips_credentials() {
        assert_eq!(
            strip_credentials("https://user:secret@github.com/a/b.git"),
            "https://github.com/a/b.git"
        );
        assert_eq!(
            strip_credentials("https://token@github.com/a/b"),
            "https://github.com/a/b"
        );
        assert_eq!(
            strip_credentials("ssh://git@host/a.git"),
            "ssh://git@host/a.git"
        );
        assert_eq!(
            strip_credentials("git@github.com:a/b.git"),
            "git@github.com:a/b.git"
        );
        assert_eq!(
            strip_credentials("https://github.com/a"),
            "https://github.com/a"
        );
    }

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
        fetch(&work).await.unwrap();
        let repo = inspect(&work, &release).await.unwrap();
        assert_eq!(repo.branch.as_deref(), Some("main"));
        assert_eq!(repo.behind, Some(2));
        assert_eq!(repo.latest.as_deref(), Some("v0.10.0"));

        let refs = remote_refs(&work).await.unwrap();
        assert_eq!(refs.branches, ["dev", "main"]);
        assert_eq!(refs.tags, ["v0.11.0-rc.1", "v0.10.0", "v0.9.0"]);

        // A release, then back to a branch, moved forward to its remote.
        checkout(
            &work,
            &CheckoutTarget::Tag {
                name: "v0.10.0".into(),
            },
        )
        .await
        .unwrap();
        let repo = inspect(&work, &release).await.unwrap();
        assert_eq!((repo.branch, repo.tag.as_deref()), (None, Some("v0.10.0")));
        assert_eq!(repo.latest, None, "already on the latest release");
        let older = ProjectTrack::Release {
            pattern: "v0.9.*".into(),
            stable_only: true,
        };
        let repo = inspect(&work, &older).await.unwrap();
        assert_eq!(repo.latest, None, "never an older release");
        checkout(
            &work,
            &CheckoutTarget::Branch {
                name: "main".into(),
            },
        )
        .await
        .unwrap();
        let repo = inspect(&work, &ProjectTrack::Branch).await.unwrap();
        assert_eq!(
            (repo.branch.as_deref(), repo.behind),
            (Some("main"), Some(0))
        );
        checkout(&work, &CheckoutTarget::Branch { name: "dev".into() })
            .await
            .unwrap();

        // Never over local changes, never an unknown ref.
        let unknown = checkout(&work, &CheckoutTarget::Tag { name: "v9".into() }).await;
        assert_eq!(unknown.unwrap_err().code, AgentError::UnknownRef);
        std::fs::write(work.join("tracked"), "x").unwrap();
        sh(&work, &["add", "tracked"]);
        let dirty = checkout(
            &work,
            &CheckoutTarget::Branch {
                name: "main".into(),
            },
        )
        .await;
        assert_eq!(dirty.unwrap_err().code, AgentError::Dirty);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tells_why_a_fetch_failed() {
        let reason = |m: &str| fetch_error(&Failure::new(AgentError::Git, m)).reason;
        assert_eq!(
            reason("error: cannot open '.git/FETCH_HEAD': Read-only file system"),
            FetchFailure::ReadOnly
        );
        assert_eq!(
            reason("error: cannot open '.git/FETCH_HEAD': Permission denied"),
            FetchFailure::ReadOnly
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
    fn parses_remote_refs() {
        let out =
            "a\trefs/heads/main\nb\trefs/tags/v0.9.0\nc\trefs/heads/dev\nd\trefs/tags/v0.10.0\n";
        let refs = parse_remote_refs(out);
        assert_eq!(refs.branches, ["dev", "main"]);
        assert_eq!(refs.tags, ["v0.10.0", "v0.9.0"]);
    }

    #[test]
    fn parses_log_lines() {
        let line = format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00+01:00");
        let commit = parse_commit(&line).unwrap();
        assert_eq!(commit.summary, "feat: x");
        assert_eq!(commit.at.to_rfc3339(), "2026-12-01T09:00:00+00:00");
        assert!(parse_commit("garbage").is_none());
    }
}
