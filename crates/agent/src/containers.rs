//! Answers the hub's requests about Docker containers, and follows their logs.
//!
//! A followed log is read by its own task, which sends its lines in batches
//! through a bounded queue: when the hub's connection is slow, the task waits
//! and Docker keeps the rest in its log file, so a chatty container never
//! fills the agent's memory.
//!
//! The agent also checks the containers' restart counts now and then, and
//! tells the hub which ones their restart policy restarted.

use std::{collections::HashMap, sync::Mutex, time::Duration};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, AutoRestart, ContainerAction, ContainerInfo, LogLine,
    LogsEnd, MAX_LOG_STREAMS,
};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{
    docker::{Docker, LogReader},
    files::Failure,
};

/// How often a followed log sends what it read.
const FLUSH_EVERY: Duration = Duration::from_millis(150);
/// Most lines, and bytes of text, sent at once.
const MAX_BATCH_LINES: usize = 500;
const MAX_BATCH_BYTES: usize = 64 << 10;
/// Batches of every followed log waiting to be sent to the hub.
pub const LOG_QUEUE: usize = 32;
/// How often restart counts are checked.
const RESTARTS_EVERY: Duration = Duration::from_secs(30);

pub async fn list(docker: &Docker) -> AgentReply {
    reply(
        docker
            .list()
            .await
            .map(|containers| AgentReply::Containers { containers }),
    )
}

pub async fn act(docker: &Docker, container: &str, action: ContainerAction) -> AgentReply {
    reply(
        docker
            .act(container, action)
            .await
            .map(|container| AgentReply::Container { container }),
    )
}

fn reply(result: Result<AgentReply, Failure>) -> AgentReply {
    result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

/// The containers' restart counts at the previous check, by id; kept across
/// connections to the hub, so restarts during a disconnection are told after.
#[derive(Default)]
pub struct RestartWatch {
    counts: Option<HashMap<String, u32>>,
}

impl RestartWatch {
    /// The containers whose restart count grew since the previous check (the
    /// first check only takes note). A container that showed up meanwhile
    /// counts from zero; a count going down (reset by a manual start) is no
    /// restart.
    fn check(&mut self, containers: &[ContainerInfo]) -> Vec<AutoRestart> {
        let counts = containers
            .iter()
            .map(|c| (c.id.clone(), c.restart_count))
            .collect();
        let Some(previous) = self.counts.replace(counts) else {
            return Vec::new();
        };
        containers
            .iter()
            .filter_map(|c| {
                let before = previous.get(&c.id).copied().unwrap_or(0);
                (c.restart_count > before).then(|| AutoRestart {
                    container: c.name.clone(),
                    working_dir: c.working_dir.clone(),
                    compose_project: c.compose_project.clone(),
                    count: c.restart_count - before,
                })
            })
            .collect()
    }
}

/// Checks the restart counts every `RESTARTS_EVERY`, handing the restarts
/// found to `send`. Without Docker there is nothing to check.
pub async fn watch_restarts(
    docker: &Docker,
    watch: &Mutex<RestartWatch>,
    send: impl Fn(Vec<AutoRestart>),
) {
    let mut tick = tokio::time::interval(RESTARTS_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Ok(containers) = docker.list().await else {
            continue;
        };
        let restarts = watch
            .lock()
            .expect("watch lock poisoned")
            .check(&containers);
        if !restarts.is_empty() {
            send(restarts);
        }
    }
}

enum Stream {
    /// Waiting for Docker to send the log.
    Starting,
    Running(JoinHandle<()>),
}

/// The logs followed for the hub, by stream id; all stop with the connection.
pub struct LogStreams {
    out: mpsc::Sender<AgentMessage>,
    streams: Mutex<HashMap<u64, Stream>>,
}

impl LogStreams {
    pub fn new(out: mpsc::Sender<AgentMessage>) -> Self {
        Self {
            out,
            streams: Mutex::default(),
        }
    }

    /// Follows a container's log as `stream`.
    pub async fn start(
        &self,
        docker: &Docker,
        stream: u64,
        container: &str,
        tail: u32,
        since: Option<DateTime<Utc>>,
    ) -> AgentReply {
        {
            let mut streams = self.streams.lock().expect("streams lock poisoned");
            streams.retain(|_, s| !matches!(s, Stream::Running(task) if task.is_finished()));
            if streams.len() >= MAX_LOG_STREAMS {
                return AgentReply::Error {
                    code: AgentError::Busy,
                    message: format!("{MAX_LOG_STREAMS} logs are followed already"),
                };
            }
            streams.insert(stream, Stream::Starting);
        }
        let reader = match docker.follow(container, tail, since).await {
            Ok(reader) => reader,
            Err(Failure { code, message }) => {
                self.forget(stream);
                return AgentReply::Error { code, message };
            }
        };
        let mut streams = self.streams.lock().expect("streams lock poisoned");
        // Stopped while Docker was asked: the reader goes, nobody wants the lines.
        if let Some(entry) = streams.get_mut(&stream) {
            *entry = Stream::Running(tokio::spawn(pump(reader, stream, self.out.clone())));
        }
        AgentReply::Following
    }

    pub fn stop(&self, stream: u64) {
        self.forget(stream);
    }

    fn forget(&self, stream: u64) {
        let removed = self
            .streams
            .lock()
            .expect("streams lock poisoned")
            .remove(&stream);
        if let Some(Stream::Running(task)) = removed {
            task.abort();
        }
    }
}

impl Drop for LogStreams {
    fn drop(&mut self) {
        let streams = self.streams.get_mut().expect("streams lock poisoned");
        for stream in streams.values() {
            if let Stream::Running(task) = stream {
                task.abort();
            }
        }
    }
}

/// Sends a log's lines in batches until it ends, then says why.
async fn pump(mut reader: LogReader, stream: u64, out: mpsc::Sender<AgentMessage>) {
    let mut batch = Batch::default();
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let send = |lines| out.send(AgentMessage::Logs { stream, lines });
    let reason = loop {
        tokio::select! {
            next = reader.next() => match next {
                Some(Ok(lines)) => {
                    for line in lines {
                        if let Some(full) = batch.push(line)
                            && send(full).await.is_err()
                        {
                            return;
                        }
                    }
                }
                Some(Err(failure)) => {
                    tracing::debug!(message = %failure.message, "container log failed");
                    break LogsEnd::Failed;
                }
                None => break LogsEnd::Stopped,
            },
            _ = tick.tick() => {
                if let Some(lines) = batch.take()
                    && send(lines).await.is_err()
                {
                    return;
                }
            }
        }
    };
    if let Some(lines) = batch.take()
        && send(lines).await.is_err()
    {
        return;
    }
    let _ = out.send(AgentMessage::LogsEnded { stream, reason }).await;
}

#[derive(Default)]
struct Batch {
    lines: Vec<LogLine>,
    bytes: usize,
}

impl Batch {
    /// Adds a line; hands the batch back once full.
    fn push(&mut self, line: LogLine) -> Option<Vec<LogLine>> {
        self.bytes += line.text.len();
        self.lines.push(line);
        if self.lines.len() >= MAX_BATCH_LINES || self.bytes >= MAX_BATCH_BYTES {
            self.take()
        } else {
            None
        }
    }

    fn take(&mut self) -> Option<Vec<LogLine>> {
        self.bytes = 0;
        (!self.lines.is_empty()).then(|| std::mem::take(&mut self.lines))
    }
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::LogSource;

    use super::*;
    use crate::files::HostFs;

    fn line(text: &str) -> LogLine {
        LogLine {
            ts: None,
            source: LogSource::Stdout,
            text: text.into(),
        }
    }

    fn container(id: &str, restart_count: u32) -> ContainerInfo {
        ContainerInfo {
            id: id.into(),
            name: format!("{id}-name"),
            image: "busybox".into(),
            state: hinoko_protocol::ContainerState::Running,
            health: None,
            exit_code: None,
            ports: Vec::new(),
            compose_project: None,
            compose_service: None,
            working_dir: Some("/srv/app".into()),
            restart_count,
            created_at: DateTime::UNIX_EPOCH,
            started_at: None,
            finished_at: None,
        }
    }

    #[test]
    fn tells_restarts_done_by_docker() {
        let mut watch = RestartWatch::default();
        assert!(watch.check(&[container("a", 3)]).is_empty(), "first check");
        assert!(watch.check(&[container("a", 3)]).is_empty());
        let restarts = watch.check(&[container("a", 5), container("b", 1), container("c", 0)]);
        assert_eq!(
            restarts,
            [
                AutoRestart {
                    container: "a-name".into(),
                    working_dir: Some("/srv/app".into()),
                    compose_project: None,
                    count: 2
                },
                AutoRestart {
                    container: "b-name".into(),
                    working_dir: Some("/srv/app".into()),
                    compose_project: None,
                    count: 1
                },
            ]
        );
        // Started by hand: Docker counts from zero again.
        assert!(
            watch
                .check(&[container("a", 0), container("b", 1)])
                .is_empty()
        );
        assert_eq!(watch.check(&[container("a", 1)])[0].count, 1);
    }

    #[test]
    fn batches_by_lines_and_bytes() {
        let mut batch = Batch::default();
        for _ in 1..MAX_BATCH_LINES {
            assert!(batch.push(line("x")).is_none());
        }
        assert_eq!(batch.push(line("x")).unwrap().len(), MAX_BATCH_LINES);
        assert!(batch.take().is_none());
        assert!(batch.push(line("a")).is_none());
        let big = "y".repeat(MAX_BATCH_BYTES);
        assert_eq!(batch.push(line(&big)).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refuses_too_many_logs_and_forgets_failed_ones() {
        let (out, _rx) = mpsc::channel(1);
        let logs = LogStreams::new(out);
        let docker = Docker::new(HostFs::new(
            std::env::temp_dir().join("hinoko-no-docker-here"),
        ));
        let reply = logs.start(&docker, 1, "web", 10, None).await;
        assert!(matches!(
            reply,
            AgentReply::Error {
                code: AgentError::NoDocker,
                ..
            }
        ));
        assert!(logs.streams.lock().unwrap().is_empty());

        // Full: refused before asking Docker.
        logs.streams
            .lock()
            .unwrap()
            .extend((100..100 + MAX_LOG_STREAMS as u64).map(|id| (id, Stream::Starting)));
        let reply = logs.start(&docker, 2, "web", 10, None).await;
        assert!(matches!(
            reply,
            AgentReply::Error {
                code: AgentError::Busy,
                ..
            }
        ));
        logs.stop(100);
        assert_eq!(logs.streams.lock().unwrap().len(), MAX_LOG_STREAMS - 1);
    }
}
