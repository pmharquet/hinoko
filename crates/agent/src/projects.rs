//! Answers the hub's requests and reports on the watched projects.

use std::time::Duration;

use hinoko_protocol::{AgentReply, AgentRequest, ProjectReport, WatchedProject};
use tokio::sync::{Mutex, Notify};

use crate::{
    files::{Failure, HostFs},
    git,
};

/// Interval between two scans of the watched projects.
const SCAN_EVERY: Duration = Duration::from_secs(15);

pub async fn answer(fs: &HostFs, request: AgentRequest) -> AgentReply {
    let result = match request {
        AgentRequest::ListDir { path } => fs
            .list_dir(&path)
            .map(|listing| AgentReply::Dir { listing }),
        AgentRequest::InspectRepo { path } => match fs.resolve(&path) {
            Ok(dir) => Ok(AgentReply::Repo {
                repo: git::inspect(&dir).await,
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
    };
    result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

/// The projects the hub asked to watch, and a signal to scan them right away.
#[derive(Default)]
pub struct Watchlist {
    projects: Mutex<Vec<WatchedProject>>,
    changed: Notify,
}

impl Watchlist {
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
                    Ok(dir) => git::inspect(&dir).await,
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
