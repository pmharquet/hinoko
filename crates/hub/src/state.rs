use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock},
};

use hinoko_protocol::{LiveEvent, NetworkFacts, ServerNetwork, ServerSummary, Timestamp};
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{agents::link::AgentLink, live::LiveMessage, terminal::Terminals, vpn::Vpn};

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
    pub password_hashing: Arc<crate::accounts::auth::PasswordHashing>,
    /// Wrong passwords on sensitive account actions (password change, deletion).
    pub password_throttle: Arc<crate::accounts::auth::PasswordThrottle>,
    /// Failed sign-ins per client address.
    pub sign_in_throttle: Arc<crate::accounts::auth::SignInThrottle>,
    /// The token creating the first account asks for, while none exists.
    pub setup_token: Arc<crate::accounts::auth::SetupToken>,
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
    pub trends: Arc<crate::servers::resources::Trends>,
    /// The reverse proxy of each connected server: what was sent, what its
    /// agent said.
    pub proxies: Arc<crate::proxy::Proxies>,
    /// The hub's public base URL (`HINOKO_PUBLIC_URL`): scheme, host and port.
    pub public_url: Option<url::Url>,
    /// The backup download links given and not followed yet.
    pub downloads: Arc<crate::backups::downloads::Downloads>,
    /// Where each agent reads SSH attempts from, and the hub's own attempts
    /// not written yet.
    pub attacks: Arc<crate::protection::attacks::Attacks>,
    /// The offline databases that place addresses.
    pub geoip: Arc<crate::protection::geoip::GeoIp>,
    /// What each connected agent says of its vulnerability scanner.
    pub scanners: Arc<crate::protection::vulnerabilities::Scanners>,
    /// The sessions and agent tokens that ended, told to the connections
    /// standing on them.
    pub revocations: Arc<crate::accounts::revocations::Revocations>,
    /// What each connected server's firewall holds of the bans.
    pub bans: Arc<crate::protection::bans::Bans>,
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
            dummy_hash: crate::accounts::auth::hash_password("hinoko-dummy-password")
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
            geoip: Arc::new(crate::protection::geoip::GeoIp::none()),
            scanners: Arc::default(),
            revocations: Arc::default(),
            bans: Arc::default(),
            terminal: true,
            workspaces: Arc::default(),
        }
    }

    pub fn with_geoip(mut self, geoip: Arc<crate::protection::geoip::GeoIp>) -> Self {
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
    /// Returns whether `link` was still the attached one.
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

    /// The hub's time `at` on the server's own clock, which dates the kills and
    /// the traffic its agent tells; `at` itself while that clock is unknown, or
    /// past the last date a `Timestamp` holds.
    pub fn server_date(&self, server_id: Uuid, at: Timestamp) -> Timestamp {
        let behind = self.clock_behind(server_id).unwrap_or_default();
        at.checked_add(-behind).unwrap_or(at)
    }

    /// The same as its samples and usage reports are dated.
    pub fn sample_date(&self, server_id: Uuid, at: Timestamp) -> Timestamp {
        self.sample_time(server_id, at).unwrap_or(at)
    }

    /// The same as the attempts to get in are dated: at the hub's time at the
    /// latest, so a server ahead counts as on time.
    pub fn attempt_date(&self, server_id: Uuid, at: Timestamp) -> Timestamp {
        self.server_date(server_id, at).min(at)
    }

    /// A sample of `server_id`, dated `ts` by its clock, came in at `now`.
    pub fn set_clock(&self, server_id: Uuid, ts: Timestamp, now: Timestamp) {
        self.clocks
            .write()
            .expect("clocks lock poisoned")
            .insert(server_id, now - ts);
    }

    /// How far the server's clock is behind the hub's, negative when it is
    /// ahead; none until its first sample since the hub started.
    pub fn clock_behind(&self, server_id: Uuid) -> Option<time::Duration> {
        let clocks = self.clocks.read().expect("clocks lock poisoned");
        clocks.get(&server_id).copied()
    }

    /// The date a sample or a usage report of the server is kept with when it
    /// comes in at `now`: what the server's clock says, or `now` when it is
    /// ahead. None until its first sample since the hub started, nor before
    /// the first date a `Timestamp` holds: the agent dates its samples as it
    /// likes.
    pub fn sample_time(&self, server_id: Uuid, now: Timestamp) -> Option<Timestamp> {
        let behind = self.clock_behind(server_id)?;
        now.checked_add(-behind.max(time::Duration::ZERO))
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

    /// The same for what is kept at the hub's time at the latest (samples,
    /// usage reports, attempts to get in): a server ahead counts as on time.
    pub fn dates_behind(&self) -> (Vec<Uuid>, Vec<f64>) {
        let (servers, mut behind) = self.clocks_behind();
        for gap in &mut behind {
            *gap = gap.max(0.0);
        }
        (servers, behind)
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

/// Whether `file` holds `key`; an empty or unreadable file matches nothing.
fn key_matches(file: &std::path::Path, key: &str) -> bool {
    std::fs::read_to_string(file).is_ok_and(|written| {
        let written = written.trim();
        !written.is_empty() && written == key.trim()
    })
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[tokio::test]
    async fn reads_the_hubs_time_on_the_clock_of_a_server() {
        let db = PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
        let state = AppState::new(db, false);
        let id = Uuid::new_v4();
        let now = Timestamp::now();
        let at = now - time::Duration::hours(3);
        let dates = || {
            [
                state.server_date(id, at),
                state.sample_date(id, at),
                state.attempt_date(id, at),
            ]
        };
        assert_eq!(dates(), [at; 3], "unknown");
        let hour = time::Duration::HOUR;
        state.set_clock(id, now - hour, now);
        assert_eq!(dates(), [at - hour; 3], "behind");
        state.set_clock(id, now + hour, now);
        // Which date its samples are kept with, the agent's socket tells
        // (`agents::tests::a_servers_charts_end_with_what_it_just_told`).
        let [server, _, attempt] = dates();
        assert_eq!([server, attempt], [at + hour, at], "ahead");
        // Past the last date a `Timestamp` holds.
        state.set_clock(id, "9999-12-31T23:59:59Z".parse().unwrap(), at - hour);
        assert_eq!(dates(), [at; 3]);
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
