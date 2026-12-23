//! The hub's side of one agent connection.

use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use hinoko_protocol::{AgentReply, AgentRequest, HubMessage, LogLine, LogsEnd, MAX_LOG_STREAMS};
use tokio::sync::{
    mpsc::{self, error::TrySendError},
    oneshot, watch,
};

/// A request sent to an agent, whose reply is still to come; none when the
/// connection was already gone.
pub struct SentRequest {
    id: u64,
    reply: Option<oneshot::Receiver<AgentReply>>,
}

/// Why a request to an agent got no answer.
#[derive(Debug)]
pub enum RequestError {
    /// The agent disconnected before answering.
    Disconnected,
    TimedOut,
}

/// Batches of a followed container log waiting for a slow browser; past
/// them, lines are dropped (and counted) rather than slowing the agent down.
const LOG_FEED: usize = 64;

/// What the follower of a container log receives.
#[derive(Debug)]
pub enum LogFeed {
    Lines {
        lines: Vec<LogLine>,
        /// Lines dropped before these, the follower being behind.
        dropped: u32,
    },
    Ended(LogsEnd),
}

struct LogRoute {
    feed: mpsc::Sender<LogFeed>,
    dropped: u32,
}

/// The hub's side of one agent connection: messages to send, the requests
/// waiting for their reply, and the container logs followed through it.
pub struct AgentLink {
    outgoing: mpsc::UnboundedSender<HubMessage>,
    pending: Mutex<HashMap<u64, oneshot::Sender<AgentReply>>>,
    next_id: AtomicU64,
    logs: Mutex<HashMap<u64, LogRoute>>,
    /// Becomes true when the connection is gone.
    closed: watch::Sender<bool>,
}

impl AgentLink {
    pub fn new(outgoing: mpsc::UnboundedSender<HubMessage>) -> Self {
        Self {
            outgoing,
            pending: Mutex::default(),
            next_id: AtomicU64::new(1),
            logs: Mutex::default(),
            closed: watch::Sender::new(false),
        }
    }

    /// A new log stream: its id, to follow a log with, and where its lines
    /// will come. None when the server already has the most logs followed.
    pub fn open_logs(&self) -> Option<(u64, mpsc::Receiver<LogFeed>)> {
        let mut logs = self.logs.lock().expect("logs lock poisoned");
        if logs.len() >= MAX_LOG_STREAMS {
            return None;
        }
        let stream = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (feed, lines) = mpsc::channel(LOG_FEED);
        logs.insert(stream, LogRoute { feed, dropped: 0 });
        Some((stream, lines))
    }

    /// Hands lines of a log to its follower. A log nobody follows any more is
    /// stopped on the agent.
    pub fn feed_logs(&self, stream: u64, lines: Vec<LogLine>) {
        let mut logs = self.logs.lock().expect("logs lock poisoned");
        let Some(route) = logs.get_mut(&stream) else {
            drop(logs);
            self.send(HubMessage::StopLogs { stream });
            return;
        };
        let count = u32::try_from(lines.len()).unwrap_or(u32::MAX);
        let dropped = route.dropped;
        match route.feed.try_send(LogFeed::Lines { lines, dropped }) {
            Ok(()) => route.dropped = 0,
            Err(TrySendError::Full(_)) => route.dropped = dropped.saturating_add(count),
            Err(TrySendError::Closed(_)) => {
                logs.remove(&stream);
                drop(logs);
                self.send(HubMessage::StopLogs { stream });
            }
        }
    }

    /// The agent ended a log: its follower learns why.
    pub fn end_logs(&self, stream: u64, reason: LogsEnd) {
        let route = self
            .logs
            .lock()
            .expect("logs lock poisoned")
            .remove(&stream);
        if let Some(route) = route {
            // After the lines still queued, however slow the follower.
            tokio::spawn(async move {
                let _ = route.feed.send(LogFeed::Ended(reason)).await;
            });
        }
    }

    /// The follower left: the agent stops reading the log.
    pub fn close_logs(&self, stream: u64) {
        let route = self
            .logs
            .lock()
            .expect("logs lock poisoned")
            .remove(&stream);
        if route.is_some() {
            self.send(HubMessage::StopLogs { stream });
        }
    }

    /// Sends a message; a closed connection drops it.
    pub fn send(&self, message: HubMessage) {
        let _ = self.outgoing.send(message);
    }

    /// Sends `request` and waits for the agent's reply.
    pub async fn request(
        &self,
        request: AgentRequest,
        timeout: Duration,
    ) -> Result<AgentReply, RequestError> {
        let sent = self.send_request(request);
        self.reply(sent, timeout).await
    }

    /// Sends `request` now: requests sent this way reach the agent in the
    /// order of the calls. Its reply is waited for with [`Self::reply`].
    pub fn send_request(&self, request: AgentRequest) -> SentRequest {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .expect("pending lock poisoned")
            .insert(id, tx);
        if self
            .outgoing
            .send(HubMessage::Request { id, request })
            .is_err()
        {
            self.forget(id);
            return SentRequest { id, reply: None };
        }
        SentRequest {
            id,
            reply: Some(rx),
        }
    }

    /// Waits for the reply to a request sent with [`Self::send_request`].
    pub async fn reply(
        &self,
        sent: SentRequest,
        timeout: Duration,
    ) -> Result<AgentReply, RequestError> {
        let Some(rx) = sent.reply else {
            return Err(RequestError::Disconnected);
        };
        let result = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(RequestError::Disconnected),
            Err(_) => Err(RequestError::TimedOut),
        };
        self.forget(sent.id);
        result
    }

    /// Hands a reply to the request waiting for it; replies nobody waits for
    /// any more (timed out) are dropped.
    pub fn resolve(&self, id: u64, reply: AgentReply) {
        let waiting = self
            .pending
            .lock()
            .expect("pending lock poisoned")
            .remove(&id);
        if let Some(tx) = waiting {
            let _ = tx.send(reply);
        }
    }

    /// Fails every waiting request: the connection is gone. Call it once the
    /// outgoing receiver is dropped, so no new request can start waiting.
    pub fn close(&self) {
        self.pending.lock().expect("pending lock poisoned").clear();
        // Their followers see the feed end: the server went offline.
        self.logs.lock().expect("logs lock poisoned").clear();
        self.closed.send_replace(true);
    }

    /// Waits until the connection is gone (see [`Self::close`]).
    pub async fn closed(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }

    fn forget(&self, id: u64) {
        self.pending
            .lock()
            .expect("pending lock poisoned")
            .remove(&id);
    }
}

#[cfg(test)]
mod log_tests {
    use hinoko_protocol::LogSource;

    use super::*;

    fn lines(n: usize) -> Vec<LogLine> {
        (0..n)
            .map(|i| LogLine {
                ts: None,
                source: LogSource::Stdout,
                text: i.to_string(),
            })
            .collect()
    }

    #[tokio::test]
    async fn relays_logs_and_drops_what_a_slow_follower_cannot_take() {
        let (tx, mut agent) = mpsc::unbounded_channel();
        let link = AgentLink::new(tx);
        let (stream, mut feed) = link.open_logs().unwrap();
        for _ in 0..LOG_FEED {
            link.feed_logs(stream, lines(2));
        }
        // The follower is behind: these are dropped, and counted.
        link.feed_logs(stream, lines(3));
        link.feed_logs(stream, lines(4));
        for _ in 0..LOG_FEED {
            assert!(matches!(
                feed.recv().await,
                Some(LogFeed::Lines { dropped: 0, .. })
            ));
        }
        link.feed_logs(stream, lines(1));
        assert!(matches!(
            feed.recv().await,
            Some(LogFeed::Lines { dropped: 7, .. })
        ));
        link.end_logs(stream, LogsEnd::Stopped);
        assert!(matches!(
            feed.recv().await,
            Some(LogFeed::Ended(LogsEnd::Stopped))
        ));
        assert!(feed.recv().await.is_none());
        // Ended by the agent: nothing to stop there.
        link.close_logs(stream);
        assert!(agent.try_recv().is_err());
    }

    #[tokio::test]
    async fn stops_logs_nobody_follows() {
        let (tx, mut agent) = mpsc::unbounded_channel();
        let link = AgentLink::new(tx);
        let (stream, feed) = link.open_logs().unwrap();
        link.close_logs(stream);
        assert!(matches!(
            agent.try_recv(),
            Ok(HubMessage::StopLogs { stream: s }) if s == stream
        ));
        // Lines still on their way are stopped again; so are those of a
        // follower that went away without closing.
        link.feed_logs(stream, lines(1));
        assert!(matches!(agent.try_recv(), Ok(HubMessage::StopLogs { .. })));
        let (other, gone) = link.open_logs().unwrap();
        drop(gone);
        link.feed_logs(other, lines(1));
        assert!(matches!(
            agent.try_recv(),
            Ok(HubMessage::StopLogs { stream: s }) if s == other
        ));
        drop(feed);
    }

    #[tokio::test]
    async fn caps_the_logs_followed_and_ends_them_with_the_connection() {
        let (tx, _agent) = mpsc::unbounded_channel();
        let link = AgentLink::new(tx);
        let mut feeds: Vec<_> = (0..MAX_LOG_STREAMS)
            .map(|_| link.open_logs().unwrap().1)
            .collect();
        assert!(link.open_logs().is_none());
        link.close();
        assert!(feeds[0].recv().await.is_none());
        assert!(link.open_logs().is_some());
    }
}
