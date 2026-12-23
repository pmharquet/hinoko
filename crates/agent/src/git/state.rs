//! What git and its files say of a repository: its status, its refs, and
//! when they last changed.

use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use hinoko_protocol::{CommitInfo, ProjectTrack, paths::strip_credentials, refs};
use tokio::process::Command;

use super::{
    COMMAND_TIMEOUT, LOG_DECORATED, MAX_POINTER, lacks_decorate_refs, parse_decorated,
    runner::{Runner, checked, output, run},
};
use crate::files::{Failure, HostFs, is_repo};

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
    pub(super) fn parse(out: &str) -> Self {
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
    pub(super) git: Runner,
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
    pub(super) fn log(&self, all_tags: bool, only_tags: bool) -> Command {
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
    pub(super) head: Option<[Stamp; 2]>,
    /// Every folder of `refs/`, `packed-refs` and `reftable/`: git renames a
    /// ref into its folder, or rewrites the file listing them.
    pub(super) refs: Option<Vec<Stamp>>,
    /// `config`, which holds the remote's address and the upstreams.
    pub(super) config: Option<Stamp>,
}

/// When a file last changed, and its length; none when it is missing.
type Stamp = Option<(SystemTime, u64)>;

/// Most folders of `refs/` looked at, against a repository that would hold
/// a huge tree of them: past it, git runs on every scan.
const MAX_REF_FOLDERS: usize = 10_000;

/// How long a file's time may stay the same across two changes: some file
/// systems keep it to the second, or coarser.
pub(super) const RACY: Duration = Duration::from_secs(2);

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
pub(super) struct StateDirs {
    pub(super) git: PathBuf,
    pub(super) common: PathBuf,
}

impl StateDirs {
    /// Where the repository at `dir` keeps its state: its `.git` folder, or
    /// the folder its `.git` file names (`gitdir: <path>`, for a linked
    /// worktree, a submodule or a `--separate-git-dir` clone), with the one
    /// its `commondir` file names. None when a file cannot be read, or names
    /// no folder inside the server's root once links are followed.
    pub(super) fn find(fs: &HostFs, dir: &Path) -> Option<Self> {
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
pub(super) fn read_pointer(path: &Path) -> std::io::Result<String> {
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
