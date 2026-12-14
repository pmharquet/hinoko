//! Answers the hub's requests and reports on the watched projects.

use std::{
    collections::HashMap,
    path::Path,
    sync::Mutex as SyncMutex,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, AgentRequest, FetchError, FetchFailure, FolderInfo,
    ProjectReport, ProjectTrack, RepoInfo, WatchedProject,
};
use tokio::sync::{Mutex, Notify, mpsc};
use uuid::Uuid;

use crate::{
    backups,
    files::{Failure, HostFs, is_repo},
    git, stack,
};

/// Interval between two scans of the watched projects.
const SCAN_EVERY: Duration = Duration::from_secs(15);
/// Interval between two fetches of a project from its remote.
const FETCH_EVERY: Duration = Duration::from_secs(10 * 60);
/// Longest interval between two fetches, reached by doubling `FETCH_EVERY`
/// each time in a row the remote refuses access.
const MAX_FETCH_EVERY: Duration = Duration::from_secs(6 * 60 * 60);

pub async fn answer(
    fs: &HostFs,
    watchlist: &Watchlist,
    out: &mpsc::UnboundedSender<AgentMessage>,
    request: AgentRequest,
) -> AgentReply {
    let result = match request {
        AgentRequest::ListDir { path } => fs
            .list_dir(&path)
            .map(|listing| AgentReply::Dir { listing }),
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
        } => backups::restore(fs, backup, &path, &archive, stack, out).await,
        AgentRequest::DeleteBackup { archive } => backups::delete(fs, &archive),
        AgentRequest::Checkout {
            path,
            project,
            target,
            track,
        } => match fs.resolve(&path) {
            Ok(dir) => match git::checkout(fs, &dir, &target).await {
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
        // Answered by `containers`, `deploy` and `proxy`.
        AgentRequest::Containers
        | AgentRequest::Container { .. }
        | AgentRequest::ContainerStats
        | AgentRequest::RemoveContainer { .. }
        | AgentRequest::PruneImages
        | AgentRequest::FollowLogs { .. }
        | AgentRequest::Deploy { .. }
        | AgentRequest::Proxy { .. } => Err(Failure::new(
            hinoko_protocol::AgentError::Other,
            "not a project request",
        )),
    };
    result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

/// The repository at `dir` (`path` on the server), or else the plain folder.
async fn inspect_folder(fs: &HostFs, dir: &Path, path: &str) -> Result<AgentReply, Failure> {
    let meta = std::fs::metadata(dir).map_err(|e| Failure::io(&e, path))?;
    if !meta.is_dir() {
        return Err(Failure::new(
            AgentError::NotADirectory,
            format!("{path}: not a folder"),
        ));
    }
    if is_repo(dir) {
        // A repository git cannot read is not taken for a plain folder.
        let repo = git::inspect(fs, dir, &ProjectTrack::Branch)
            .await
            .ok_or_else(|| Failure::new(AgentError::Git, "git cannot read this repository"))?;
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
    at: Option<DateTime<Utc>>,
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

/// The projects the hub asked to watch, and a signal to scan them right away.
#[derive(Default)]
pub struct Watchlist {
    projects: Mutex<Vec<WatchedProject>>,
    changed: Notify,
    fetches: SyncMutex<HashMap<Uuid, FetchState>>,
}

impl Watchlist {
    /// Records the outcome of a fetch of `project`.
    fn fetched(&self, project: Uuid, error: Option<&Failure>) {
        let mut fetches = self.fetches.lock().expect("fetches lock poisoned");
        let state = fetches.entry(project).or_default();
        state.tried = Some(Instant::now());
        match error {
            None => {
                state.at = Some(Utc::now());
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

    /// The repository, with what the last fetch said.
    async fn inspect(
        &self,
        fs: &HostFs,
        project: Uuid,
        dir: &Path,
        track: &ProjectTrack,
    ) -> Option<RepoInfo> {
        let mut repo = git::inspect(fs, dir, track).await?;
        let fetches = self.fetches.lock().expect("fetches lock poisoned");
        if let Some(state) = fetches.get(&project) {
            repo.fetched_at = state.at;
            repo.fetch_error.clone_from(&state.error);
        }
        Some(repo)
    }

    pub async fn replace(&self, projects: Vec<WatchedProject>) {
        *self.projects.lock().await = projects;
        self.changed.notify_one();
    }

    /// Scans the watched projects every `SCAN_EVERY`, and as soon as the list
    /// changes; hands each round's reports to `send`.
    pub async fn run(&self, fs: &HostFs, send: impl Fn(Vec<ProjectReport>)) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(SCAN_EVERY) => {}
                () = self.changed.notified() => {}
            }
            let projects = self.projects.lock().await.clone();
            if projects.is_empty() {
                continue;
            }
            let mut reports = Vec::with_capacity(projects.len());
            for project in &projects {
                reports.push(self.report(fs, project).await);
            }
            send(reports);
        }
    }

    /// What is at the project's path now: its repository, fetched first when
    /// due, or else the plain folder; neither when nothing is there.
    async fn report(&self, fs: &HostFs, project: &WatchedProject) -> ProjectReport {
        let mut report = ProjectReport {
            id: project.id,
            repo: None,
            folder: None,
        };
        let Ok(dir) = fs.resolve(&project.path) else {
            return report;
        };
        // A plain folder, or a missing one, is never fetched.
        if !is_repo(&dir) {
            report.folder = plain_folder(&dir);
            return report;
        }
        if self.fetch_due(project.id) {
            let result = git::fetch(fs, &dir).await;
            self.fetched(project.id, result.as_ref().err());
        }
        report.repo = self.inspect(fs, project.id, &dir, &project.track).await;
        report
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn git_init(dir: &Path) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["init", "--quiet"])
            .output()
            .expect("git runs");
        assert!(output.status.success(), "git init failed");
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

        let report = watchlist.report(&fs, &project).await;
        assert_eq!((report.repo, &report.folder), (None, &docker));
        let reply = inspect_folder(&fs, &site, "/srv/site").await.unwrap();
        assert!(
            matches!(&reply, AgentReply::Folder { repo: None, folder } if *folder == docker),
            "{reply:?}"
        );

        // It gains `.git`: a repository from the next scan on.
        git_init(&site);
        let report = watchlist.report(&fs, &project).await;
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
        let report = watchlist.report(&fs, &project).await;
        assert_eq!((report.repo, report.folder), (None, docker));
        std::fs::remove_dir_all(&site).unwrap();
        let report = watchlist.report(&fs, &project).await;
        assert_eq!((report.repo, report.folder), (None, None));
        let missing = inspect_folder(&fs, &site, "/srv/site").await.unwrap_err();
        assert_eq!(missing.code, AgentError::NotFound);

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
}
