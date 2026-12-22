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
        } => backups::backup(fs, backup, project, &path, stack, out).await,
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
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hinoko_protocol::CheckoutTarget;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::deploy;

    fn git_init(dir: &Path) {
        sh(dir, &["init", "--quiet"]);
    }

    /// Runs git in `dir` for a test, with a fixed identity.
    fn sh(dir: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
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
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A fresh folder for a test.
    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("hinoko-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// A fetch that never reaches a remote: it waits for `gate` to let it
    /// through, as long as a slow remote would.
    fn held_fetch(gate: &Arc<Semaphore>) -> Fetch {
        counted_fetch(gate, &Arc::default())
    }

    /// [`held_fetch`], counting in `started` the fetches started.
    fn counted_fetch(gate: &Arc<Semaphore>, started: &Arc<AtomicUsize>) -> Fetch {
        let (gate, started) = (gate.clone(), started.clone());
        Arc::new(move |_, _| {
            started.fetch_add(1, Ordering::SeqCst);
            let gate = gate.clone();
            Box::pin(async move {
                gate.acquire().await.expect("gate open").forget();
                Ok(())
            })
        })
    }

    /// `watchlist` scanning `projects` on its own, as for a connected hub,
    /// and the reports it sends.
    async fn watch(
        watchlist: &Arc<Watchlist>,
        fs: &HostFs,
        projects: &[WatchedProject],
    ) -> (
        task::JoinHandle<()>,
        mpsc::UnboundedReceiver<Vec<ProjectReport>>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let scanner = {
            let (watchlist, fs) = (watchlist.clone(), fs.clone());
            tokio::spawn(async move {
                watchlist
                    .run(&fs, |changed, _| {
                        let _ = tx.send(changed);
                    })
                    .await;
            })
        };
        watchlist.replace(projects.to_vec()).await;
        (scanner, rx)
    }

    /// Git repositories at `/srv/<name>` under `root`, watched as projects.
    fn repos(root: &Path, names: &[&str]) -> Vec<WatchedProject> {
        names
            .iter()
            .map(|name| {
                let dir = root.join("srv").join(name);
                std::fs::create_dir_all(&dir).unwrap();
                git_init(&dir);
                WatchedProject {
                    id: Uuid::new_v4(),
                    path: format!("/srv/{name}"),
                    track: ProjectTrack::Branch,
                }
            })
            .collect()
    }

    /// The report of a lone scan, without what earlier scans read.
    async fn scan_once(
        watchlist: &Watchlist,
        fs: &HostFs,
        project: &WatchedProject,
    ) -> ProjectReport {
        let mut repos = HashMap::new();
        watchlist
            .report(fs, project, &mut repos, Instant::now(), SystemTime::now())
            .await
    }

    #[tokio::test]
    async fn reports_plain_folders_and_their_switch_to_git() {
        let root = std::env::temp_dir().join(format!("hinoko-folders-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let site: PathBuf = root.join("srv").join("site");
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(site.join("compose.yaml"), "services: {}\n").unwrap();
        let fs = HostFs::new(root.clone());
        let watchlist = Watchlist::default();
        let project = WatchedProject {
            id: Uuid::new_v4(),
            path: "/srv/site".into(),
            track: ProjectTrack::Branch,
        };
        let docker = Some(FolderInfo {
            stack: Some("Docker".into()),
        });

        let report = scan_once(&watchlist, &fs, &project).await;
        assert_eq!((report.repo, &report.folder), (None, &docker));
        let reply = inspect_folder(&fs, &site, "/srv/site").await.unwrap();
        assert!(
            matches!(&reply, AgentReply::Folder { repo: None, folder } if *folder == docker),
            "{reply:?}"
        );

        // It gains `.git`: a repository from the next scan on.
        git_init(&site);
        let report = scan_once(&watchlist, &fs, &project).await;
        assert_eq!(report.folder, None);
        assert_eq!(report.repo.unwrap().stack.as_deref(), Some("Docker"));
        let reply = inspect_folder(&fs, &site, "/srv/site").await.unwrap();
        assert!(
            matches!(
                reply,
                AgentReply::Folder {
                    repo: Some(_),
                    folder: None
                }
            ),
            "{reply:?}"
        );

        // It loses it: a plain folder again; then gone.
        std::fs::remove_dir_all(site.join(".git")).unwrap();
        let report = scan_once(&watchlist, &fs, &project).await;
        assert_eq!((report.repo, report.folder), (None, docker));
        std::fs::remove_dir_all(&site).unwrap();
        let report = scan_once(&watchlist, &fs, &project).await;
        assert_eq!((report.repo, report.folder), (None, None));
        let missing = inspect_folder(&fs, &site, "/srv/site").await.unwrap_err();
        assert_eq!(missing.code, AgentError::NotFound);

        let _ = std::fs::remove_dir_all(&root);
    }

    /// As root: adding root's repository in another user's folder, such as
    /// a clone of root's in their home, says that user can change it. As
    /// another user it checks nothing: CI runs it again as root.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn says_when_another_user_can_change_a_repository() {
        use std::os::unix::fs::{PermissionsExt, chown};
        if !git::is_root() {
            return;
        }
        let root = temp_root("unsafe");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let home = root.join("home");
        let app = home.join("app");
        std::fs::create_dir_all(&app).unwrap();
        // Whatever the umask: only root writes in the folders it makes.
        for dir in [&home, &app] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        git_init(&app);
        let fs = HostFs::new("/".into());
        let path = app.to_str().unwrap();
        let reply = inspect_folder(&fs, &app, path).await.unwrap();
        assert!(
            matches!(reply, AgentReply::Folder { repo: Some(_), .. }),
            "{reply:?}"
        );

        chown(&home, Some(4242), Some(4242)).unwrap();
        let refused = inspect_folder(&fs, &app, path).await.unwrap_err();
        assert_eq!(refused.code, AgentError::UnsafeRepository);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn waits_longer_while_the_remote_refuses_access() {
        assert_eq!(fetch_every(0), FETCH_EVERY);
        assert_eq!(fetch_every(1), FETCH_EVERY * 2);
        assert_eq!(fetch_every(3), FETCH_EVERY * 8);
        assert_eq!(fetch_every(6), MAX_FETCH_EVERY);
        assert_eq!(fetch_every(u32::MAX), MAX_FETCH_EVERY);

        let watchlist = Watchlist::default();
        let project = Uuid::new_v4();
        // Whether the fetch is due `minutes` after the last attempt.
        let due_after = |minutes: u64| {
            let tried = watchlist.fetches.lock().unwrap()[&project].tried.unwrap();
            watchlist.fetch_due_at(project, tried + Duration::from_secs(minutes * 60))
        };
        let refused = Failure::new(
            AgentError::Git,
            "git@github.com: Permission denied (publickey).",
        );
        assert!(watchlist.fetch_due(project), "never fetched");
        watchlist.fetched(project, Some(&refused));
        assert!(!watchlist.fetch_due(project));
        assert!(!due_after(15), "refused once: 20 minutes");
        assert!(due_after(20));
        watchlist.fetched(project, Some(&refused));
        assert!(!due_after(30), "refused twice: 40 minutes");
        assert!(due_after(40));

        // Any other outcome: every 10 minutes again.
        let unreachable = Failure::new(AgentError::Git, "Could not resolve host: x.example");
        watchlist.fetched(project, Some(&unreachable));
        assert!(due_after(10));
        watchlist.fetched(project, Some(&refused));
        watchlist.fetched(project, None);
        assert!(due_after(10));
    }

    #[tokio::test(start_paused = true)]
    async fn waits_a_while_for_the_hub_to_list_the_projects() {
        let watchlist = Arc::new(Watchlist::default());
        // Never listed (the hub could not read them): none after the wait.
        assert_eq!(watchlist.listed(Duration::from_secs(60)).await, None);

        let project = WatchedProject {
            id: Uuid::new_v4(),
            path: "/srv/shop".into(),
            track: ProjectTrack::Branch,
        };
        let waiting = {
            let watchlist = watchlist.clone();
            tokio::spawn(async move { watchlist.listed(Duration::from_secs(60)).await })
        };
        tokio::time::sleep(Duration::from_secs(5)).await;
        watchlist.replace(vec![project.clone()]).await;
        assert_eq!(waiting.await.unwrap(), Some(vec![project]));
        // Listed, even empty: no wait.
        watchlist.replace(Vec::new()).await;
        assert_eq!(watchlist.listed(Duration::ZERO).await, Some(Vec::new()));
    }

    /// git processes started on this thread since the last call.
    fn runs() -> usize {
        git::RUNS.with(|runs| runs.replace(0))
    }

    /// The scan of `projects` at `at`, on the agent's clock and the system's:
    /// the reports sent, the projects told checked, and the git processes it
    /// ran.
    async fn scan_at(
        watchlist: &Watchlist,
        fs: &HostFs,
        projects: &[WatchedProject],
        scans: &mut Scans,
        (now, wall): (Instant, SystemTime),
    ) -> (Vec<ProjectReport>, Vec<Uuid>, usize) {
        runs();
        let (changed, checked) = watchlist.scan(fs, projects, scans, now, wall).await;
        (changed, checked, runs())
    }

    /// The time `secs` seconds into a test, on both clocks. The system's
    /// runs a minute ahead: git's files are past `RACY` at every scan.
    fn test_clock() -> impl Fn(u64) -> (Instant, SystemTime) {
        let (start, wall) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));
        move |secs| {
            let elapsed = Duration::from_secs(secs);
            (start + elapsed, wall + elapsed)
        }
    }

    #[tokio::test]
    async fn runs_git_only_for_what_changed() {
        let root = temp_root("scans");
        let (origin, work) = (root.join("origin"), root.join("srv").join("app"));
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::create_dir_all(root.join("srv")).unwrap();
        sh(&origin, &["init", "--quiet"]);
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "one"],
        );
        let (origin_url, work_path) = (origin.to_str().unwrap(), work.to_str().unwrap());
        sh(&root, &["clone", "--quiet", origin_url, work_path]);
        std::fs::write(work.join("app.txt"), "one\n").unwrap();
        sh(&work, &["add", "app.txt"]);
        sh(&work, &["commit", "--quiet", "-m", "two"]);

        let fs = HostFs::new(root.clone());
        let watchlist = Watchlist::with_fetch(held_fetch(&Arc::new(Semaphore::new(0))));
        let project = WatchedProject {
            id: Uuid::new_v4(),
            path: "/srv/app".into(),
            track: ProjectTrack::Branch,
        };
        let projects = [project.clone()];
        let mut scans = Scans::default();
        let at = test_clock();
        let repo = |changed: Vec<ProjectReport>| {
            assert_eq!(changed.len(), 1, "{changed:?}");
            changed[0].repo.clone().expect("a repository")
        };

        // First scan: `status`, `log` and the remote's address.
        let (changed, checked, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(0)).await;
        assert_eq!((ran, checked.len()), (3, 0));
        let first = repo(changed);
        assert_eq!(first.branch.as_deref(), Some("main"));
        assert_eq!(first.head.as_ref().unwrap().summary, "two");
        assert_eq!((first.behind, first.dirty), (Some(0), false));
        assert!(first.remote_url.is_some());

        // Nothing changed: no git, nothing sent.
        let (changed, checked, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(15)).await;
        assert_eq!((changed.len(), checked.len(), ran), (0, 0, 0));

        // A file edited in the working tree leaves `.git` as it was: seen at
        // the next `git status`, at most `RECHECK_EVERY` later.
        std::fs::write(work.join("app.txt"), "two\n").unwrap();
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(30)).await;
        assert_eq!((changed.len(), ran), (0, 0));
        let later = RECHECK_EVERY.as_secs();
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(later)).await;
        assert_eq!(ran, 1, "only git status");
        assert!(repo(changed).dirty);

        // Staged: the index changed, the report did not.
        sh(&work, &["add", "app.txt"]);
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 1)).await;
        assert_eq!((changed.len(), ran), (0, 1));

        // A commit: `status` and `log`.
        sh(&work, &["commit", "--quiet", "-m", "three"]);
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 2)).await;
        assert_eq!(ran, 2);
        let committed = repo(changed);
        assert_eq!(committed.head.unwrap().summary, "three");
        assert!(!committed.dirty);

        // Another remote: `status` and `config`.
        let elsewhere = root.join("elsewhere");
        sh(
            &work,
            &["remote", "set-url", "origin", elsewhere.to_str().unwrap()],
        );
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 3)).await;
        assert_eq!(ran, 2);
        assert_ne!(repo(changed).remote_url, first.remote_url);
        sh(&work, &["remote", "set-url", "origin", origin_url]);
        scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 4)).await;

        // A release tagged: `status` and `log`.
        sh(&work, &["tag", "v1.0.0"]);
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 5)).await;
        assert_eq!(ran, 2);
        assert_eq!(repo(changed).tag.as_deref(), Some("v1.0.0"));

        // Unchanged for a while: told checked, without git.
        let told = later + CHECKED_EVERY.as_secs();
        let (changed, checked, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(told)).await;
        assert_eq!((changed.len(), checked, ran), (0, vec![project.id], 0));
        let (_, checked, _) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 1)).await;
        assert!(checked.is_empty(), "not before `CHECKED_EVERY` again");

        // Fetched: read again and reported, with when.
        watchlist.fetched(project.id, None);
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 2)).await;
        assert_eq!(ran, 2);
        assert!(repo(changed).fetched_at.is_some());

        // A branch without an upstream: behind `origin/<branch>`, counted
        // with one more process (and its config changed).
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "upstream"],
        );
        sh(&work, &["fetch", "--quiet", "origin"]);
        sh(&work, &["branch", "--unset-upstream"]);
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 3)).await;
        assert_eq!(ran, 4);
        assert_eq!(repo(changed).behind, Some(1));
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 4)).await;
        assert_eq!((changed.len(), ran), (0, 0));

        // Every report again each `RESEND_EVERY`, without git: one the hub
        // failed to store does not stay lost.
        let resend = later + RESEND_EVERY.as_secs();
        let (changed, checked, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(resend)).await;
        assert_eq!((changed.len(), checked.len(), ran), (1, 0, 0));
        let (changed, _, _) = scan_at(&watchlist, &fs, &projects, &mut scans, at(resend + 1)).await;
        assert!(changed.is_empty());

        // Gone: reported as missing, and forgotten.
        std::fs::remove_dir_all(&work).unwrap();
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(resend + 2)).await;
        assert_eq!((changed[0].repo.as_ref(), ran), (None, 0));
        assert!(scans.repos.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn runs_git_only_for_what_changed_behind_a_git_file() {
        let root = temp_root("gitfile");
        let srv = root.join("srv");
        let main = srv.join("main");
        std::fs::create_dir_all(&main).unwrap();
        git_init(&main);
        sh(&main, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
        // A linked worktree, and a clone whose git folder is elsewhere: their
        // `.git` is a file naming the folder that holds their state.
        let (app, site) = (srv.join("app"), srv.join("site"));
        let separate = root.join("git").join("site.git");
        std::fs::create_dir_all(root.join("git")).unwrap();
        let path = |dir: &Path| dir.to_str().unwrap().to_owned();
        sh(
            &main,
            &["worktree", "add", "--quiet", "-b", "app", &path(&app)],
        );
        sh(
            &root,
            &[
                "clone",
                "--quiet",
                "--separate-git-dir",
                &path(&separate),
                &path(&main),
                &path(&site),
            ],
        );
        // Relative, as git writes it for a submodule or with
        // `--relative-paths`: an absolute one is a path on the server, which
        // the agent's own git doesn't share in this test.
        std::fs::write(app.join(".git"), "gitdir: ../main/.git/worktrees/app\n").unwrap();
        std::fs::write(site.join(".git"), "gitdir: ../../git/site.git\n").unwrap();

        let fs = HostFs::new(root.clone());
        let watchlist = Watchlist::with_fetch(held_fetch(&Arc::new(Semaphore::new(0))));
        let repo = |changed: Vec<ProjectReport>| {
            assert_eq!(changed.len(), 1, "{changed:?}");
            changed[0].repo.clone().expect("a repository")
        };
        // The worktree's branch has no upstream: `log`, then `rev-list`.
        for (name, branch, refs) in [("app", "app", 2), ("site", "main", 1)] {
            let dir = srv.join(name);
            let projects = [WatchedProject {
                id: Uuid::new_v4(),
                path: format!("/srv/{name}"),
                track: ProjectTrack::Branch,
            }];
            let mut scans = Scans::default();
            let at = test_clock();

            // First scan: `status`, the refs and the remote's address.
            let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(0)).await;
            assert_eq!(ran, 1 + refs + 1, "{name}");
            assert_eq!(repo(changed).branch.as_deref(), Some(branch), "{name}");

            // Nothing changed: no git.
            let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(15)).await;
            assert_eq!((changed.len(), ran), (0, 0), "{name}");

            // A commit, a release tagged, a checkout: seen at the next scan.
            sh(&dir, &["commit", "--quiet", "--allow-empty", "-m", "two"]);
            let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(30)).await;
            assert_eq!(ran, 1 + refs, "{name}");
            assert_eq!(repo(changed).head.unwrap().summary, "two", "{name}");
            sh(&dir, &["tag", "v1.0.0"]);
            let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(45)).await;
            assert_eq!(ran, 1 + refs, "{name}");
            assert_eq!(repo(changed).tag.as_deref(), Some("v1.0.0"), "{name}");
            sh(&dir, &["checkout", "--quiet", "-b", "next"]);
            let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(60)).await;
            assert_eq!(ran, 1 + 2, "{name}: a branch without an upstream");
            assert_eq!(repo(changed).branch.as_deref(), Some("next"), "{name}");
            let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(75)).await;
            assert_eq!((changed.len(), ran), (0, 0), "{name}");
        }

        // Its git folder past the server's root: git runs at every scan.
        let fs = HostFs::new(srv.clone());
        let projects = [WatchedProject {
            id: Uuid::new_v4(),
            path: "/site".into(),
            track: ProjectTrack::Branch,
        }];
        let mut scans = Scans::default();
        let at = test_clock();
        for secs in [0, 15] {
            let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(secs)).await;
            assert_eq!(ran, 4, "`status`, `log`, `rev-list` and `config`");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    /// The time `path` last changed, on the system's clock.
    fn modified(path: &Path) -> SystemTime {
        std::fs::metadata(path).unwrap().modified().unwrap()
    }

    #[tokio::test]
    async fn reads_again_what_changed_just_before_a_scan() {
        let root = temp_root("racy");
        let work = root.join("srv").join("app");
        std::fs::create_dir_all(&work).unwrap();
        git_init(&work);
        sh(&work, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
        let fs = HostFs::new(root.clone());
        let watchlist = Watchlist::with_fetch(held_fetch(&Arc::new(Semaphore::new(0))));
        let projects = [WatchedProject {
            id: Uuid::new_v4(),
            path: "/srv/app".into(),
            track: ProjectTrack::Branch,
        }];
        let mut scans = Scans::default();
        let start = Instant::now();
        let at = |secs: u64, wall: SystemTime| (start + Duration::from_secs(secs), wall);
        let git = work.join(".git");

        // Scanned right as git wrote: a ref or a commit made a moment later,
        // within the same tick of the file system's clock, would leave the
        // marks as they are. The next scan reads everything again: `status`,
        // `log`, `rev-list` for a branch without an upstream, and `config`.
        let just_written = modified(&git.join("config"));
        let (_, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(0, just_written)).await;
        assert_eq!(ran, 4);
        let settled = just_written + Duration::from_secs(60);
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(15, settled)).await;
        assert_eq!((changed.len(), ran), (0, 4));
        let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(30, settled)).await;
        assert_eq!(ran, 0, "trusted once settled");

        // Only the index changed just before: only `git status` runs again.
        std::fs::write(work.join("app.txt"), "one\n").unwrap();
        sh(&work, &["add", "app.txt"]);
        let staged = settled + Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(git.join("index"))
            .unwrap()
            .set_modified(staged)
            .unwrap();
        let (changed, _, ran) =
            scan_at(&watchlist, &fs, &projects, &mut scans, at(45, staged)).await;
        assert_eq!((changed.len(), ran), (1, 1));
        let settled = staged + Duration::from_secs(60);
        let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(60, settled)).await;
        assert_eq!(ran, 1);
        let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(75, settled)).await;
        assert_eq!(ran, 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_version_switch_holds_its_folder_until_it_ends() {
        let root = temp_root("switch");
        let (origin, app) = (root.join("origin"), root.join("app"));
        std::fs::create_dir_all(&origin).unwrap();
        git_init(&origin);
        sh(
            &origin,
            &["commit", "--quiet", "--allow-empty", "-m", "one"],
        );
        sh(&origin, &["tag", "v1"]);
        sh(&root, &["clone", "--quiet", "origin", "app"]);
        // Its remote answers a fetch once the file `go` is there.
        let slow = ": > ../fetching; until [ -e ../go ]; do sleep 0.05; done; git upload-pack";
        sh(&app, &["config", "remote.origin.uploadpack", slow]);

        let fs = HostFs::new(root.clone());
        let (watchlist, deployments) = (Watchlist::default(), Deployments::default());
        let (out, _reports) = mpsc::unbounded_channel();
        let (log, _output) = mpsc::channel(deploy::OUTPUT_QUEUE);
        let switch = || {
            let request = AgentRequest::Checkout {
                path: "/app".into(),
                project: Uuid::nil(),
                target: CheckoutTarget::Tag { name: "v1".into() },
                track: ProjectTrack::Branch,
            };
            answer(&fs, &watchlist, &deployments, &out, request)
        };
        let commands = ["true".to_owned()];
        let (first, refused) = tokio::join!(switch(), async {
            tokio::time::timeout(Duration::from_secs(30), async {
                while !root.join("fetching").exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the switch fetches");
            let refused = [
                switch().await,
                deploy::answer(&fs, &deployments, Uuid::nil(), "/app", &commands, &log).await,
            ];
            std::fs::write(root.join("go"), "").unwrap();
            refused
        });
        for reply in refused {
            let AgentReply::Error { code, .. } = reply else {
                panic!("not refused: {reply:?}");
            };
            assert_eq!(code, AgentError::DeployRunning);
        }
        // Free again once answered: the deployment that asked for the switch
        // runs its commands next.
        assert!(deployments.claim(&app).is_ok());
        for reply in [first, switch().await] {
            let AgentReply::Repo { repo: Some(repo) } = reply else {
                panic!("not switched: {reply:?}");
            };
            assert_eq!(repo.tag.as_deref(), Some("v1"));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_slow_fetch_holds_back_no_report() {
        let root = temp_root("slow-fetch");
        let projects = repos(&root, &["a", "b"]);
        let fs = HostFs::new(root.clone());
        let gate = Arc::new(Semaphore::new(0));
        let watchlist = Arc::new(Watchlist::with_fetch(held_fetch(&gate)));
        let (scanner, mut rx) = watch(&watchlist, &fs, &projects).await;
        let ids = |reports: &[ProjectReport]| {
            let mut ids: Vec<Uuid> = reports.iter().map(|r| r.id).collect();
            ids.sort();
            ids
        };
        let mut all: Vec<Uuid> = projects.iter().map(|p| p.id).collect();
        all.sort();

        // Both fetches hang: both projects are reported all the same.
        let first = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("reported while the fetches run")
            .unwrap();
        assert_eq!(ids(&first), all);
        assert!(
            first
                .iter()
                .all(|r| r.repo.as_ref().unwrap().fetched_at.is_none())
        );

        // One ends: its project is reported again at once, not at the next scan.
        gate.add_permits(1);
        let next = tokio::time::timeout(SCAN_EVERY / 2, rx.recv())
            .await
            .expect("reported once fetched")
            .unwrap();
        assert_eq!(next.len(), 1, "{next:?}");
        assert!(next[0].repo.as_ref().unwrap().fetched_at.is_some());

        scanner.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn fetches_a_few_projects_at_once() {
        let root = temp_root("fetches");
        let names: Vec<String> = (0..FETCHES_AT_ONCE + 2).map(|n| n.to_string()).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let projects = repos(&root, &names);
        let fs = HostFs::new(root.clone());
        let gate = Arc::new(Semaphore::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let watchlist = Arc::new(Watchlist::with_fetch(counted_fetch(&gate, &started)));
        let (scanner, mut rx) = watch(&watchlist, &fs, &projects).await;

        // Every project is reported while `FETCHES_AT_ONCE` fetches hang.
        let first = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("reported while the fetches run")
            .unwrap();
        assert_eq!(first.len(), projects.len());
        assert_eq!(started.load(Ordering::SeqCst), FETCHES_AT_ONCE);

        // One ends: another starts at once, still `FETCHES_AT_ONCE` in all.
        gate.add_permits(1);
        let next = tokio::time::timeout(SCAN_EVERY / 2, rx.recv())
            .await
            .expect("reported once fetched")
            .unwrap();
        assert_eq!(next.len(), 1, "{next:?}");
        assert_eq!(started.load(Ordering::SeqCst), FETCHES_AT_ONCE + 1);

        scanner.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
