//! Answers the hub's requests and reports on the watched projects.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as SyncMutex},
    time::{Duration, Instant, SystemTime},
};

use futures_util::future::BoxFuture;
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, AgentRequest, FetchError, FetchFailure, FolderInfo,
    ProjectReport, ProjectTrack, RepoInfo, Timestamp, WatchedProject,
};
use tokio::{
    sync::{Mutex, Notify, mpsc},
    task::{self, JoinSet},
};
use uuid::Uuid;

use crate::{
    backups,
    deploy::Deployments,
    files::{Failure, HostFs, is_repo},
    git, stack,
};

/// Interval between two scans of the watched projects.
const SCAN_EVERY: Duration = Duration::from_secs(15);
/// Longest a repository goes without `git status` while its `.git` stays the
/// same: files edited in the working tree leave no trace there.
const RECHECK_EVERY: Duration = Duration::from_secs(5 * 60);
/// Interval between two reports to the hub of the projects checked unchanged,
/// so it can date the last look (`checked_at`).
const CHECKED_EVERY: Duration = Duration::from_secs(60);
/// Interval between two rounds of every report, changed or not, read without
/// git: a report the hub failed to store does not stay lost.
const RESEND_EVERY: Duration = Duration::from_secs(5 * 60);
/// Interval between two fetches of a project from its remote.
const FETCH_EVERY: Duration = Duration::from_secs(10 * 60);
/// Longest interval between two fetches, reached by doubling `FETCH_EVERY`
/// each time in a row the remote refuses access.
const MAX_FETCH_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// Most periodic fetches running at once; the others wait for a later scan.
const FETCHES_AT_ONCE: usize = 4;

pub async fn answer(
    fs: &HostFs,
    watchlist: &Watchlist,
    deployments: &Deployments,
    out: &mpsc::UnboundedSender<AgentMessage>,
    request: AgentRequest,
) -> AgentReply {
    let result = match request {
        AgentRequest::ListDir { path } => fs.list_dir(&path).map(|mut listing| {
            // The hub refuses a clone into it before the project exists.
            listing.shared = fs
                .resolve(&listing.path)
                .is_ok_and(|dir| git::shared(fs, &dir));
            AgentReply::Dir { listing }
        }),
        AgentRequest::InspectRepo { path } => match fs.resolve(&path) {
            Ok(dir) => Ok(AgentReply::Repo {
                repo: git::inspect(fs, &dir, &ProjectTrack::Branch).await,
            }),
            Err(failure) => Err(failure),
        },
        AgentRequest::InspectFolder { path } => match fs.resolve(&path) {
            Ok(dir) => inspect_folder(fs, &dir, &path).await,
            Err(failure) => Err(failure),
        },
        AgentRequest::Clone { url, path } => match fs.resolve(&path) {
            Ok(dir) => git::clone(fs, &url, &dir)
                .await
                .map(|repo| AgentReply::Repo { repo: Some(repo) }),
            Err(failure) => Err(failure),
        },
        AgentRequest::Log { path, limit } => match fs.resolve(&path) {
            Ok(dir) => git::log(fs, &dir, limit)
                .await
                .map(|commits| AgentReply::Log { commits }),
            Err(failure) => Err(failure),
        },
        AgentRequest::Refs { path } => match fs.resolve(&path) {
            Ok(dir) => git::remote_refs(fs, &dir)
                .await
                .map(|refs| AgentReply::Refs { refs }),
            Err(failure) => Err(failure),
        },
        AgentRequest::Fetch {
            path,
            project,
            track,
        } => match fs.resolve(&path) {
            Ok(dir) => {
                // A failed fetch is told like a periodic one: in the repository.
                let result = git::fetch(fs, &dir).await;
                watchlist.fetched(project, result.as_ref().err());
                Ok(AgentReply::Repo {
                    repo: watchlist.inspect(fs, project, &dir, &track).await,
                })
            }
            Err(failure) => Err(failure),
        },
        AgentRequest::Backup {
            backup,
            project,
            path,
            stack,
        } => backups::backup(fs, deployments, backup, project, &path, stack, out).await,
        AgentRequest::Restore {
            backup,
            path,
            archive,
            stack,
        } => backups::restore(fs, deployments, backup, &path, &archive, stack, out).await,
        AgentRequest::DeleteBackup { archive } => backups::delete(fs, &archive),
        AgentRequest::ReadBackup {
            archive,
            offset,
            length,
        } => backups::read(fs, &archive, offset, length).await,
        AgentRequest::Checkout {
            path,
            project,
            target,
            track,
        } => match fs
            .resolve(&path)
            // Held until the reply: the files would change under the commands
            // of a deployment, or under another switch.
            .and_then(|dir| Ok((deployments.claim(&dir)?, dir)))
        {
            Ok((_claim, dir)) => match git::checkout(fs, &dir, &target).await {
                Ok(()) => {
                    // The checkout fetched first.
                    watchlist.fetched(project, None);
                    Ok(AgentReply::Repo {
                        repo: watchlist.inspect(fs, project, &dir, &track).await,
                    })
                }
                Err(failure) => Err(failure),
            },
            Err(failure) => Err(failure),
        },
        // Answered by `containers`, `deploy`, `proxy`, `firewall`, `security`,
        // `backups`, `vulns` and `databases`.
        AgentRequest::Containers
        | AgentRequest::Container { .. }
        | AgentRequest::ContainerStats
        | AgentRequest::RemoveContainer { .. }
        | AgentRequest::PruneImages
        | AgentRequest::FollowLogs { .. }
        | AgentRequest::Deploy { .. }
        | AgentRequest::Proxy { .. }
        | AgentRequest::Bans { .. }
        | AgentRequest::DumpHub { .. }
        | AgentRequest::ScanVulnerabilities { .. }
        | AgentRequest::ProxyTop { .. }
        | AgentRequest::CreateWorkspace { .. }
        | AgentRequest::StartWorkspace { .. }
        | AgentRequest::StopWorkspace { .. }
        | AgentRequest::RemoveWorkspace { .. }
        | AgentRequest::Workspaces { .. }
        | AgentRequest::WorkspaceStatus { .. }
        | AgentRequest::WorkspaceDiff { .. }
        | AgentRequest::WorkspaceCommit { .. }
        | AgentRequest::WorkspacePush { .. }
        | AgentRequest::Databases { .. }
        | AgentRequest::Database { .. }
        | AgentRequest::Security => Err(Failure::new(
            hinoko_protocol::AgentError::Other,
            "not a project request",
        )),
    };
    result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

/// The repository at `dir` (`path` on the server), or else the plain folder.
async fn inspect_folder(fs: &HostFs, dir: &Path, path: &str) -> Result<AgentReply, Failure> {
    // Neither a project nor its stack: an AI agent writes there.
    crate::workspaces::refuse_inside(fs, dir)?;
    let meta = std::fs::metadata(dir).map_err(|e| Failure::io(&e, path))?;
    if !meta.is_dir() {
        return Err(Failure::new(
            AgentError::NotADirectory,
            format!("{path}: not a folder"),
        ));
    }
    if is_repo(dir) {
        // A repository git cannot read is not taken for a plain folder. Tell
        // why the agent runs no git there, when it refuses to.
        let repo = match git::inspect(fs, dir, &ProjectTrack::Branch).await {
            Some(repo) => repo,
            None => {
                return Err(git::Repo::refusal(fs, dir).unwrap_or_else(|| {
                    Failure::new(AgentError::Git, "git cannot read this repository")
                }));
            }
        };
        return Ok(AgentReply::Folder {
            repo: Some(repo),
            folder: None,
        });
    }
    Ok(AgentReply::Folder {
        repo: None,
        folder: plain_folder(dir),
    })
}

/// The folder at `dir` when it is there and holds no git repository.
fn plain_folder(dir: &Path) -> Option<FolderInfo> {
    (dir.is_dir() && !is_repo(dir)).then(|| FolderInfo {
        stack: stack::detect(dir),
    })
}

/// The outcome of a project's last fetch.
#[derive(Default)]
struct FetchState {
    /// Last attempt, successful or not: the next one waits `fetch_every`.
    tried: Option<Instant>,
    at: Option<Timestamp>,
    error: Option<FetchError>,
    /// The last attempts in a row the remote refused access.
    refused: u32,
}

/// The wait before the next periodic fetch: longer each time in a row the
/// remote refuses access, as trying again changes nothing until someone fixes
/// the credentials.
fn fetch_every(refused: u32) -> Duration {
    FETCH_EVERY
        .saturating_mul(2u32.saturating_pow(refused))
        .min(MAX_FETCH_EVERY)
}

/// Fetches the repository at a path from its remote: `git::fetch`, unless a
/// test stands in for it.
type Fetch = Arc<dyn Fn(HostFs, PathBuf) -> BoxFuture<'static, Result<(), Failure>> + Send + Sync>;

/// A repository as the last scan read it with git.
#[derive(Clone)]
struct Scanned {
    /// Its `.git` before git ran, without what changed just before (see
    /// [`git::Marks::settled`]); none when it cannot be read, and then git
    /// runs on every scan.
    marks: Option<git::Marks>,
    /// When `git status` ran.
    at: Instant,
    /// Read again whatever its marks say: it was fetched, or checked out.
    stale: bool,
    status: git::Status,
    refs: git::HeadRefs,
    remote_url: Option<String>,
}

/// What the scans of one connection to the hub know: what git said about
/// each repository, and the reports the hub has.
#[derive(Default)]
struct Scans {
    repos: HashMap<Uuid, Scanned>,
    sent: HashMap<Uuid, ProjectReport>,
    /// When every report was last sent, changed or not.
    sent_all: Option<Instant>,
    /// When the projects checked unchanged were last told to the hub.
    told_checked: Option<Instant>,
}

/// The projects the hub asked to watch, and a signal to scan them right away.
pub struct Watchlist {
    projects: Mutex<Vec<WatchedProject>>,
    changed: Notify,
    fetches: SyncMutex<HashMap<Uuid, FetchState>>,
    /// Projects fetched or checked out since the last scan: read again with
    /// git, and reported again.
    touched: SyncMutex<HashSet<Uuid>>,
    fetch: Fetch,
    /// The hub sent the list.
    listed: tokio::sync::watch::Sender<bool>,
}

impl Default for Watchlist {
    fn default() -> Self {
        Self::with_fetch(Arc::new(|fs, dir| {
            Box::pin(async move { git::fetch(&fs, &dir).await })
        }))
    }
}

impl Watchlist {
    fn with_fetch(fetch: Fetch) -> Self {
        Self {
            projects: Mutex::default(),
            changed: Notify::new(),
            fetches: SyncMutex::default(),
            touched: SyncMutex::default(),
            fetch,
            listed: tokio::sync::watch::Sender::new(false),
        }
    }

    /// Records the outcome of a fetch of `project`.
    fn fetched(&self, project: Uuid, error: Option<&Failure>) {
        let mut fetches = self.fetches.lock().expect("fetches lock poisoned");
        let state = fetches.entry(project).or_default();
        state.tried = Some(Instant::now());
        match error {
            None => {
                state.at = Some(Timestamp::now());
                state.error = None;
                state.refused = 0;
            }
            Some(failure) => {
                let error = git::fetch_error(failure);
                state.refused = if error.reason == FetchFailure::Auth {
                    state.refused.saturating_add(1)
                } else {
                    0
                };
                state.error = Some(error);
            }
        }
        // Only a fetch changes the remote branches: the next scan reads them.
        self.touched
            .lock()
            .expect("touched lock poisoned")
            .insert(project);
    }

    /// Whether the periodic fetch of `project` is due. Asked by someone, a
    /// fetch runs at once instead.
    fn fetch_due(&self, project: Uuid) -> bool {
        self.fetch_due_at(project, Instant::now())
    }

    fn fetch_due_at(&self, project: Uuid, now: Instant) -> bool {
        let fetches = self.fetches.lock().expect("fetches lock poisoned");
        fetches.get(&project).is_none_or(|state| {
            state.tried.is_none_or(|tried| {
                now.saturating_duration_since(tried) >= fetch_every(state.refused)
            })
        })
    }

    /// `repo` with what the last fetch of `project` said.
    fn with_fetch_state(&self, project: Uuid, mut repo: RepoInfo) -> RepoInfo {
        let fetches = self.fetches.lock().expect("fetches lock poisoned");
        if let Some(state) = fetches.get(&project) {
            repo.fetched_at = state.at;
            repo.fetch_error.clone_from(&state.error);
        }
        repo
    }

    /// The repository, with what the last fetch said.
    async fn inspect(
        &self,
        fs: &HostFs,
        project: Uuid,
        dir: &Path,
        track: &ProjectTrack,
    ) -> Option<RepoInfo> {
        let repo = git::inspect(fs, dir, track).await?;
        Some(self.with_fetch_state(project, repo))
    }

    pub async fn replace(&self, projects: Vec<WatchedProject>) {
        *self.projects.lock().await = projects;
        self.changed.notify_one();
        self.listed.send_replace(true);
    }

    /// The watched projects, once the hub sent them; none if it has not
    /// within `wait`.
    pub async fn listed(&self, wait: Duration) -> Option<Vec<WatchedProject>> {
        let mut listed = self.listed.subscribe();
        // The sender lives as long as `self`: only the wait can end it. Its
        // answer, which holds the value's lock, goes before the next await.
        let in_time = tokio::time::timeout(wait, listed.wait_for(|listed| *listed))
            .await
            .is_ok();
        if !in_time {
            return None;
        }
        Some(self.projects.lock().await.clone())
    }

    /// Scans the watched projects every `SCAN_EVERY`, as soon as the list
    /// changes, and after each periodic fetch, which runs on its own. Hands
    /// `send` the reports that changed since they were last sent (all of
    /// them after the list changes, and every `RESEND_EVERY`), and every
    /// `CHECKED_EVERY` the projects checked unchanged.
    pub async fn run(&self, fs: &HostFs, send: impl Fn(Vec<ProjectReport>, Vec<Uuid>)) {
        let mut scans = Scans::default();
        let mut fetches: JoinSet<Result<(), Failure>> = JoinSet::new();
        let mut fetching: HashMap<task::Id, Uuid> = HashMap::new();
        loop {
            tokio::select! {
                () = tokio::time::sleep(SCAN_EVERY) => {}
                // A new list, maybe with new tracks: everything is read and sent again.
                () = self.changed.notified() => scans = Scans::default(),
                Some(done) = fetches.join_next_with_id() => {
                    match done {
                        Ok((task, result)) => {
                            if let Some(project) = fetching.remove(&task) {
                                self.fetched(project, result.as_ref().err());
                            }
                        }
                        // Cut short: tried again when due.
                        Err(err) => {
                            fetching.remove(&err.id());
                        }
                    }
                }
            }
            let projects = self.projects.lock().await.clone();
            if projects.is_empty() {
                continue;
            }
            for project in &projects {
                if fetching.len() >= FETCHES_AT_ONCE {
                    break;
                }
                if fetching.values().any(|id| *id == project.id) || !self.fetch_due(project.id) {
                    continue;
                }
                // A plain folder, or a missing one, is never fetched.
                let Ok(dir) = fs.resolve(&project.path) else {
                    continue;
                };
                if !is_repo(&dir) {
                    continue;
                }
                let fetch = (self.fetch)(fs.clone(), dir);
                fetching.insert(fetches.spawn(fetch).id(), project.id);
            }
            let (changed, checked) = self
                .scan(fs, &projects, &mut scans, Instant::now(), SystemTime::now())
                .await;
            if !changed.is_empty() || !checked.is_empty() {
                send(changed, checked);
            }
        }
    }

    /// One scan of `projects`, at `now` and on the system's clock at `wall`:
    /// the reports that changed since they were last sent, or every one each
    /// `RESEND_EVERY`, and when due, the projects checked unchanged.
    async fn scan(
        &self,
        fs: &HostFs,
        projects: &[WatchedProject],
        scans: &mut Scans,
        now: Instant,
        wall: SystemTime,
    ) -> (Vec<ProjectReport>, Vec<Uuid>) {
        let touched = std::mem::take(&mut *self.touched.lock().expect("touched lock poisoned"));
        for project in touched {
            if let Some(scanned) = scans.repos.get_mut(&project) {
                scanned.stale = true;
            }
            scans.sent.remove(&project);
        }
        let watched: HashSet<Uuid> = projects.iter().map(|p| p.id).collect();
        scans.repos.retain(|id, _| watched.contains(id));
        scans.sent.retain(|id, _| watched.contains(id));
        if scans
            .sent_all
            .is_none_or(|at| now.saturating_duration_since(at) >= RESEND_EVERY)
        {
            scans.sent.clear();
            scans.sent_all = Some(now);
        }

        let mut changed = Vec::new();
        let mut checked = Vec::new();
        for project in projects {
            let report = self.report(fs, project, &mut scans.repos, now, wall).await;
            if scans.sent.get(&project.id) == Some(&report) {
                checked.push(project.id);
            } else {
                scans.sent.insert(project.id, report.clone());
                changed.push(report);
            }
        }
        let tell = scans
            .told_checked
            .is_none_or(|at| now.saturating_duration_since(at) >= CHECKED_EVERY);
        if tell {
            scans.told_checked = Some(now);
        } else {
            checked.clear();
        }
        (changed, checked)
    }

    /// What is at the project's path now: its repository, or else the plain
    /// folder; neither when nothing is there. git runs only when the
    /// repository changed since `repos` last read it.
    async fn report(
        &self,
        fs: &HostFs,
        project: &WatchedProject,
        repos: &mut HashMap<Uuid, Scanned>,
        now: Instant,
        wall: SystemTime,
    ) -> ProjectReport {
        let mut report = ProjectReport {
            id: project.id,
            repo: None,
            folder: None,
        };
        let last = repos.remove(&project.id);
        let Ok(dir) = fs.resolve(&project.path) else {
            return report;
        };
        if !is_repo(&dir) {
            report.folder = plain_folder(&dir);
            return report;
        }
        let Some(scanned) = read_repo(fs, &dir, &project.track, last, now, wall).await else {
            return report;
        };
        let repo = git::repo_info(
            &scanned.status,
            &scanned.refs,
            scanned.remote_url.clone(),
            &dir,
        );
        report.repo = Some(self.with_fetch_state(project.id, repo));
        repos.insert(project.id, scanned);
        report
    }
}

/// The repository at `dir`, as git reads it now; `last` when its `.git`
/// stayed the same since. git runs only for what may have changed: `git
/// status`, then the refs when the commit, the branch or the refs changed,
/// and the remote's address when the config did. What changed just before
/// `wall`, the system's time, is read again at the next scan. None when git
/// cannot read the repository.
async fn read_repo(
    fs: &HostFs,
    dir: &Path,
    track: &ProjectTrack,
    last: Option<Scanned>,
    now: Instant,
    wall: SystemTime,
) -> Option<Scanned> {
    // Read before git runs: a change made meanwhile shows at the next scan.
    let marks = git::Marks::read(fs, dir);
    let fresh = |last: &Scanned| {
        !last.stale
            && last
                .marks
                .as_ref()
                .zip(marks.as_ref())
                .is_some_and(|(was, is)| was.same(is))
            && now.saturating_duration_since(last.at) < RECHECK_EVERY
    };
    if last.as_ref().is_some_and(fresh) {
        return last;
    }
    // What the marks say stayed the same; without them, nothing did.
    let (same_refs, same_config) = match (&last, &marks) {
        (
            Some(Scanned {
                marks: Some(was),
                stale,
                ..
            }),
            Some(is),
        ) => (!stale && was.same_refs(is), was.same_config(is)),
        _ => (false, false),
    };
    let repo = git::Repo::open(fs, dir)?;
    let status = repo.status().await?;
    let refs = match &last {
        // Same refs, same commit and branch, still with or without an upstream.
        Some(last)
            if same_refs
                && last.status.oid == status.oid
                && last.status.branch == status.branch
                && last.status.behind.is_some() == status.behind.is_some() =>
        {
            last.refs.clone()
        }
        _ => repo.refs(&status, track).await,
    };
    let remote_url = match last {
        Some(last) if same_config => last.remote_url,
        _ => repo.remote_url().await,
    };
    Some(Scanned {
        marks: marks.map(|marks| marks.settled(wall)),
        at: now,
        stale: false,
        status,
        refs,
        remote_url,
    })
}

#[cfg(test)]
mod tests;
