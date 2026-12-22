use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use hinoko_protocol::{
    AgentReply, AgentRequest, HubMessage, LiveEvent, LogLine, LogsEnd, MAX_LOG_STREAMS,
    NetworkFacts, ServerNetwork, ServerSummary, Timestamp,
};
use sqlx::PgPool;
use tokio::sync::{
    broadcast,
    mpsc::{self, error::TrySendError},
    oneshot, watch,
};
use uuid::Uuid;

use crate::{live::LiveMessage, terminal::Terminals, vpn::Vpn};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    /// Whether the session cookie gets the `Secure` flag (HTTPS only).
    pub secure_cookie: bool,
    /// Password hash checked for unknown usernames, so login timing does not leak them.
    pub dummy_hash: Arc<str>,
    /// Fan-out of live events to connected web clients, each serialized once.
    pub live: broadcast::Sender<Arc<LiveMessage>>,
    /// Servers with an agent connected right now.
    pub online: Arc<RwLock<HashSet<Uuid>>>,
    /// The connection to each connected agent, to send it messages.
    pub agents: Arc<RwLock<HashMap<Uuid, Arc<AgentLink>>>>,
    /// What each agent last reported about its server's network.
    pub network: Arc<RwLock<HashMap<Uuid, ServerNetwork>>>,
    /// How far each server's clock is behind the hub's (negative: ahead), when
    /// its last sample came in.
    pub clocks: Arc<RwLock<HashMap<Uuid, time::Duration>>>,
    /// The terminals browsers have open on the servers.
    pub terminals: Arc<Terminals>,
    /// The embedded WireGuard interface, when VPN mode is on.
    pub vpn: Option<Arc<Vpn>>,
    /// The Argon2 computations running at once, capped.
    pub password_hashing: Arc<crate::auth::PasswordHashing>,
    /// Wrong passwords on sensitive account actions (password change, deletion).
    pub password_throttle: Arc<crate::auth::PasswordThrottle>,
    /// Failed sign-ins per client address.
    pub sign_in_throttle: Arc<crate::auth::SignInThrottle>,
    /// The token creating the first account asks for, while none exists.
    pub setup_token: Arc<crate::auth::SetupToken>,
    /// A reverse proxy in front of the hub sets `X-Forwarded-For`: the client
    /// address is read from it rather than from the TCP peer.
    pub trust_proxy: bool,
    /// Where this hub's own agent writes its key (`HINOKO_LOCAL_KEY_FILE`, a
    /// volume they share): only that agent's hinoko install becomes the
    /// built-in project.
    pub local_key_file: Option<Arc<std::path::Path>>,
    /// The Compose project of each connected local agent's own container: its
    /// containers belong to the built-in project, wherever Compose ran from.
    pub own_compose: Arc<RwLock<HashMap<Uuid, String>>>,
    /// Automatic container restarts told in the activity journal.
    pub restarts: Arc<crate::containers::RestartJournal>,
    /// The trend of each server's disk, for its forecast.
    pub trends: Arc<crate::resources::Trends>,
    /// The reverse proxy of each connected server: what was sent, what its
    /// agent said.
    pub proxies: Arc<crate::proxy::Proxies>,
    /// The hub's public base URL (`HINOKO_PUBLIC_URL`): scheme, host and port.
    pub public_url: Option<url::Url>,
    /// The backup download links given and not followed yet.
    pub downloads: Arc<crate::downloads::Downloads>,
    /// Where each agent reads SSH attempts from, and the hub's own attempts
    /// not written yet.
    pub attacks: Arc<crate::attacks::Attacks>,
    /// The offline databases that place addresses.
    pub geoip: Arc<crate::geoip::GeoIp>,
    /// What each connected agent says of its vulnerability scanner.
    pub scanners: Arc<crate::vulnerabilities::Scanners>,
    /// The sessions and agent tokens that ended, told to the connections
    /// standing on them.
    pub revocations: Arc<crate::revocations::Revocations>,
    /// What each connected server's firewall holds of the bans.
    pub bans: Arc<crate::bans::Bans>,
    /// The hub offers terminals (`HINOKO_TERMINAL`): the API refuses them
    /// otherwise.
    pub terminal: bool,
    /// The AI workspaces being made or with a terminal open, and their limits.
    pub workspaces: Arc<crate::workspaces::Live>,
}

impl AppState {
    pub fn new(db: PgPool, secure_cookie: bool) -> Self {
        let (live, _) = broadcast::channel(256);
        Self {
            db,
            secure_cookie,
            dummy_hash: crate::auth::hash_password("hinoko-dummy-password")
                .expect("argon2 hashing failed")
                .into(),
            live,
            online: Arc::default(),
            agents: Arc::default(),
            network: Arc::default(),
            clocks: Arc::default(),
            terminals: Arc::default(),
            vpn: None,
            password_hashing: Arc::default(),
            password_throttle: Arc::default(),
            sign_in_throttle: Arc::default(),
            setup_token: Arc::default(),
            trust_proxy: false,
            local_key_file: None,
            own_compose: Arc::default(),
            restarts: Arc::default(),
            trends: Arc::default(),
            proxies: Arc::default(),
            public_url: None,
            downloads: Arc::default(),
            attacks: Arc::default(),
            geoip: Arc::new(crate::geoip::GeoIp::none()),
            scanners: Arc::default(),
            revocations: Arc::default(),
            bans: Arc::default(),
            terminal: true,
            workspaces: Arc::default(),
        }
    }

    pub fn with_geoip(mut self, geoip: Arc<crate::geoip::GeoIp>) -> Self {
        self.geoip = geoip;
        self
    }

    pub fn with_public_url(mut self, url: Option<url::Url>) -> Self {
        self.public_url = url;
        self
    }

    pub fn with_local_key_file(mut self, file: Option<std::path::PathBuf>) -> Self {
        self.local_key_file = file.map(Into::into);
        self
    }

    /// Whether `key` is the one this hub's own agent wrote: that agent runs on
    /// this machine, in this install.
    pub fn is_local_agent(&self, key: Option<&str>) -> bool {
        match (&self.local_key_file, key) {
            (Some(file), Some(key)) => key_matches(file, key),
            _ => false,
        }
    }

    pub fn with_terminal(mut self, terminal: bool) -> Self {
        self.terminal = terminal;
        self
    }

    pub fn with_workspaces(mut self, workspaces: crate::workspaces::Live) -> Self {
        self.workspaces = Arc::new(workspaces);
        self
    }

    pub fn with_trust_proxy(mut self, trust_proxy: bool) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }

    pub fn with_vpn(mut self, vpn: Option<Arc<Vpn>>) -> Self {
        self.vpn = vpn;
        self
    }

    /// Adds what the database does not know: the state of the server's tunnel,
    /// and whether its agent opens terminals and runs AI workspaces.
    pub fn with_tunnel(&self, mut server: ServerSummary) -> ServerSummary {
        server.tunnel_up = self.vpn.as_ref().and_then(|v| v.tunnel_up(&server.name));
        let can = self.proxies.capabilities(server.id);
        server.terminal = !can.terminal_off;
        server.workspaces = can.workspaces;
        server
    }

    pub fn is_online(&self, id: Uuid) -> bool {
        self.online
            .read()
            .expect("online lock poisoned")
            .contains(&id)
    }

    pub fn set_online(&self, id: Uuid, online: bool) {
        let mut set = self.online.write().expect("online lock poisoned");
        if online {
            set.insert(id);
        } else {
            set.remove(&id);
        }
    }

    /// The connection to the server's agent, when it is connected.
    pub fn agent(&self, server_id: Uuid) -> Option<Arc<AgentLink>> {
        self.agents
            .read()
            .expect("agents lock poisoned")
            .get(&server_id)
            .cloned()
    }

    /// Makes `link` the connection of the server's agent. Returns whether it
    /// replaced one that did not end yet: `detach_agent` won't tell when that
    /// one does.
    pub fn attach_agent(&self, server_id: Uuid, link: Arc<AgentLink>) -> bool {
        self.agents
            .write()
            .expect("agents lock poisoned")
            .insert(server_id, link)
            .is_some()
    }

    /// Forgets `link`, unless a newer connection of the same server replaced it.
    /// Returns whether `link` was still the attached one: false when a newer
    /// connection of the same server has replaced it.
    pub fn detach_agent(&self, server_id: Uuid, link: &Arc<AgentLink>) -> bool {
        let mut agents = self.agents.write().expect("agents lock poisoned");
        if agents.get(&server_id).is_some_and(|l| Arc::ptr_eq(l, link)) {
            agents.remove(&server_id);
            self.set_own_compose(server_id, None);
            true
        } else {
            false
        }
    }

    /// Keeps (or forgets) the Compose project of the local agent's container.
    pub fn set_own_compose(&self, server_id: Uuid, name: Option<String>) {
        let mut own = self.own_compose.write().expect("own compose lock poisoned");
        match name {
            Some(name) => own.insert(server_id, name),
            None => own.remove(&server_id),
        };
    }

    /// The server of the agent that runs next to the hub, in hinoko's own
    /// Compose project, while it is connected.
    pub fn hub_server(&self) -> Option<Uuid> {
        self.own_compose
            .read()
            .expect("own compose lock poisoned")
            .keys()
            .min()
            .copied()
    }

    /// The Compose project of hinoko's own containers on `server_id`, while
    /// its local agent is connected.
    pub fn own_compose(&self, server_id: Uuid) -> Option<String> {
        self.own_compose
            .read()
            .expect("own compose lock poisoned")
            .get(&server_id)
            .cloned()
    }

    /// Keeps what the agent of `server_id` reports about its network.
    pub fn set_network(&self, server_id: Uuid, facts: NetworkFacts) {
        self.network.write().expect("network lock poisoned").insert(
            server_id,
            ServerNetwork {
                server_id,
                updated_at: Timestamp::now(),
                facts,
            },
        );
    }

    /// The network of every server that reported one, by server.
    pub fn networks(&self) -> Vec<ServerNetwork> {
        let mut all: Vec<_> = self
            .network
            .read()
            .expect("network lock poisoned")
            .values()
            .cloned()
            .collect();
        all.sort_by_key(|n| n.server_id);
        all
    }

    /// A sample of `server_id`, dated `ts` by its clock, came in at `now`.
    pub fn set_clock(&self, server_id: Uuid, ts: Timestamp, now: Timestamp) {
        self.clocks
            .write()
            .expect("clocks lock poisoned")
            .insert(server_id, now - ts);
    }

    /// The servers whose clock is known, and how many seconds each one is
    /// behind the hub's.
    pub fn clocks_behind(&self) -> (Vec<Uuid>, Vec<f64>) {
        self.clocks
            .read()
            .expect("clocks lock poisoned")
            .iter()
            .map(|(id, behind)| (*id, behind.as_seconds_f64()))
            .unzip()
    }

    /// Sends a live event; having no subscriber is not an error.
    pub fn publish(&self, event: LiveEvent) {
        // Nobody listens: not even worth serializing.
        if self.live.receiver_count() == 0 {
            return;
        }
        match LiveMessage::new(event) {
            Ok(message) => {
                let _ = self.live.send(Arc::new(message));
            }
            Err(err) => tracing::warn!(%err, "cannot serialize live event"),
        }
    }
}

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

/// Whether `file` holds `key`; an empty or unreadable file matches nothing.
fn key_matches(file: &std::path::Path, key: &str) -> bool {
    std::fs::read_to_string(file).is_ok_and(|written| {
        let written = written.trim();
        !written.is_empty() && written == key.trim()
    })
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

#[cfg(test)]
mod local_key_tests {
    use super::key_matches;

    #[test]
    fn matches_only_the_key_written_in_the_file() {
        let dir = std::env::temp_dir().join(format!("hinoko-key-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key");
        assert!(!key_matches(&file, "abc"), "no file yet");
        std::fs::write(&file, "abc\n").unwrap();
        assert!(key_matches(&file, "abc"));
        assert!(!key_matches(&file, "abd"));
        assert!(!key_matches(&file, ""));
        std::fs::write(&file, "").unwrap();
        assert!(!key_matches(&file, ""));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
