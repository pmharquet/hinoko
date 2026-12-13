//! Answers the hub's requests and reports on the watched projects.

use std::{
    collections::HashMap,
    path::Path,
    sync::Mutex as SyncMutex,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentMessage, AgentReply, AgentRequest, FetchError, ProjectReport, ProjectTrack, RepoInfo,
    WatchedProject,
};
use tokio::sync::{Mutex, Notify, mpsc};
use uuid::Uuid;

use crate::{
    backups, deploy,
    files::{Failure, HostFs},
    git,
};

/// Interval between two scans of the watched projects.
const SCAN_EVERY: Duration = Duration::from_secs(15);
/// Interval between two fetches of a project from its remote.
const FETCH_EVERY: Duration = Duration::from_secs(10 * 60);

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
                repo: git::inspect(&dir, &ProjectTrack::Branch).await,
            }),
            Err(failure) => Err(failure),
        },
        AgentRequest::Clone { url, path } => match fs.resolve(&path) {
            Ok(dir) => git::clone(&url, &dir)
                .await
                .map(|repo| AgentReply::Repo { repo: Some(repo) }),
            Err(failure) => Err(failure),
        },
        AgentRequest::Log { path, limit } => match fs.resolve(&path) {
            Ok(dir) => git::log(&dir, limit)
                .await
                .map(|commits| AgentReply::Log { commits }),
            Err(failure) => Err(failure),
        },
        AgentRequest::Refs { path } => match fs.resolve(&path) {
            Ok(dir) => git::remote_refs(&dir)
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
                let result = git::fetch(&dir).await;
                watchlist.fetched(project, result.as_ref().err());
                Ok(AgentReply::Repo {
                    repo: watchlist.inspect(project, &dir, &track).await,
                })
            }
            Err(failure) => Err(failure),
        },
        AgentRequest::Deploy {
            deployment,
            path,
            commands,
        } => deploy::run(fs, deployment, &path, &commands, out)
            .await
            .map(|failed| AgentReply::Deployed { failed }),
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
            Ok(dir) => match git::checkout(&dir, &target).await {
                Ok(()) => {
                    // The checkout fetched first.
                    watchlist.fetched(project, None);
                    Ok(AgentReply::Repo {
                        repo: watchlist.inspect(project, &dir, &track).await,
                    })
                }
                Err(failure) => Err(failure),
            },
            Err(failure) => Err(failure),
        },
        // Answered by `containers` and `proxy`.
        AgentRequest::Containers
        | AgentRequest::Container { .. }
        | AgentRequest::FollowLogs { .. }
        | AgentRequest::Proxy { .. } => Err(Failure::new(
            hinoko_protocol::AgentError::Other,
            "not a project request",
        )),
    };
    result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

/// The outcome of a project's last fetch.
#[derive(Default)]
struct FetchState {
    /// Last attempt, successful or not: the next one waits `FETCH_EVERY`.
    tried: Option<Instant>,
    at: Option<DateTime<Utc>>,
    error: Option<FetchError>,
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
            }
            Some(failure) => state.error = Some(git::fetch_error(failure)),
        }
    }

    fn fetch_due(&self, project: Uuid) -> bool {
        let fetches = self.fetches.lock().expect("fetches lock poisoned");
        fetches
            .get(&project)
            .and_then(|s| s.tried)
            .is_none_or(|t| t.elapsed() >= FETCH_EVERY)
    }

    /// The repository, with what the last fetch said.
    async fn inspect(&self, project: Uuid, dir: &Path, track: &ProjectTrack) -> Option<RepoInfo> {
        let mut repo = git::inspect(dir, track).await?;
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
            for project in projects {
                let repo = match fs.resolve(&project.path) {
                    Ok(dir) => {
                        // A missing repository is not fetched (that would fail anyway).
                        if self.fetch_due(project.id) && crate::files::is_repo(&dir) {
                            let result = git::fetch(&dir).await;
                            self.fetched(project.id, result.as_ref().err());
                        }
                        self.inspect(project.id, &dir, &project.track).await
                    }
                    Err(_) => None,
                };
                reports.push(ProjectReport {
                    id: project.id,
                    repo,
                });
            }
            send(reports);
        }
    }
}
