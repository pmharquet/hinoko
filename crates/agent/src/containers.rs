//! Answers the hub's requests about Docker containers, and follows their logs.
//!
//! A followed log is read by its own task, which sends its lines in batches
//! through a bounded queue: when the hub's connection is slow, the task waits
//! and Docker keeps the rest in its log file, so a chatty container never
//! fills the agent's memory.

use std::{collections::HashMap, sync::Mutex, time::Duration};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, ContainerAction, LogLine, LogsEnd, MAX_LOG_STREAMS,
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
