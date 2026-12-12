//! Reads and clones git repositories with the `git` command.

use std::{path::Path, process::Stdio, time::Duration};

use chrono::{DateTime, Utc};
use hinoko_protocol::{AgentError, CommitInfo, RepoInfo, paths::is_clone_url};
use tokio::process::Command;

use crate::files::{Failure, is_repo};

/// Longest a clone may take.
const CLONE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest any other git command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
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

/// The repository at `dir`, or `None` when there is none.
pub async fn inspect(dir: &Path) -> Option<RepoInfo> {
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
    let (branch, remote, head) = tokio::join!(
        run(branch, COMMAND_TIMEOUT),
        run(remote, COMMAND_TIMEOUT),
        run(head, COMMAND_TIMEOUT),
    );

    Some(RepoInfo {
        branch: branch.ok().filter(|b| !b.is_empty()),
        head: head.ok().and_then(|out| parse_commit(&out)),
        remote_url: remote
            .ok()
            .filter(|r| !r.is_empty())
            .map(|r| strip_credentials(&r)),
        dirty: !status.is_empty(),
        stack: crate::stack::detect(dir),
    })
}

/// The last `limit` commits of the repository at `dir`.
pub async fn log(dir: &Path, limit: u32) -> Result<Vec<CommitInfo>, Failure> {
    if !is_repo(dir) {
        return Err(Failure::new(
            AgentError::NotARepository,
            "not a git repository",
        ));
    }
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
    inspect(target).await.ok_or_else(|| {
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

    #[test]
    fn parses_log_lines() {
        let line = format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00+01:00");
        let commit = parse_commit(&line).unwrap();
        assert_eq!(commit.summary, "feat: x");
        assert_eq!(commit.at.to_rfc3339(), "2026-12-01T09:00:00+00:00");
        assert!(parse_commit("garbage").is_none());
    }
}
