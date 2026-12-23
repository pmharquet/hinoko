//! The reverse proxy hinoko runs on this server: `hinoko-proxy`, a Caddy
//! container created through Docker's API, configured by the hub.
//!
//! The container shares the server's network (it listens on its ports 80 and
//! 443), runs with a read-only root file system, no capability but binding
//! those ports, and sees nothing of the server but its own folder,
//! `/var/lib/hinoko/proxy` (certificates, its last configuration). Caddy's
//! admin API listens only on a unix socket in that folder (`admin/`, mode
//! 0600): the agent reaches it through the server's mounted root and loads
//! the whole configuration at once (`POST /load`). Caddy saves the last one
//! it loaded and resumes it when the server restarts, without the agent.
//!
//! Each name routed gets its certificate from Caddy's default ACME issuers
//! (Let's Encrypt), no account email; a name under a wildcard gets its own when first asked for
//! (on-demand), once Caddy's own loopback endpoint says it is declared.
//! With `HINOKO_PROXY_LOCAL_CA`, Caddy's own certificate authority issues
//! them instead. No browser trusts it: it is for test stacks without public
//! DNS, such as the smoke test of CI.
//! Requests for any other name get no answer, and no response says what
//! answered (no `Server` header).
//!
//! A protected route (`ProxyRoute::gate`) asks the agent's sign-in gate
//! (`gate`, on a socket in that folder) about each request but those of its
//! open paths, and passes the user on in `X-Hinoko-User`, which no visitor
//! can send. The access token a script sends the gate (`X-Hinoko-Token`)
//! never reaches an app, nor the access log. A closed one is treated as a name not routed: no certificate,
//! no answer; unless it is served inside the hub's tunnel (`ProxyConfig::tunnel`):
//! then it is served, with the hub's certificate, to the connections the hub
//! relays alone. Those come with a PROXY protocol header saying who the
//! visitor is, read only from the hub's address; anyone else asking for that
//! name gets no certificate, and no answer.
//!
//! A route to a container (`ProxyRoute::container`) goes to the container's
//! address on a network the server reaches, which the agent looks up and
//! follows (see `upstreams`); while there is none, its name answers `502`.
//!
//! A route with allowed addresses (`ProxyRoute::allowed`) gives any other
//! client no answer, on both ports, like a name not routed; its certificate
//! is still presented. Behind Cloudflare (`ProxyConfig::trusted_proxies`),
//! the client is the visitor its edge names in `CF-Connecting-IP`. A route
//! with a request size limit (`ProxyRoute::max_request_mb`) answers `413` to
//! a larger body.
//!
//! A banned address (`ProxyConfig::banned`) gets no answer at all, on any
//! name, ahead of every route; behind Cloudflare, the visitor its edge names.
//! Until the ban's end (see `bans`): while the agent is away from the hub, it loads Caddy
//! again without the bans that ended (`lift_ended_bans`).
//!
//! A route that redirects (`ProxyRoute::redirect`) answers every request with
//! `308` or `307` to its destination, the path and query asked for after it
//! when it keeps them; behind the gate when protected, without the route's
//! response headers. Its name gets a certificate like any other.

use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

mod access_log;
mod traffic;

use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, BannedAddress, ContainerState, DomainRedirect,
    GATE_CALLBACK, GATE_COOKIE, GATE_TOKEN_HEADER, GATE_USER_HEADER, PortHolder, ProxyConfig,
    ProxyError, ProxyRoute, ProxyState, ProxyStatus, ProxyTunnel, ResponseHeader, RouteGate,
    Timestamp, TransportProtocol,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::{
    bans,
    docker::{Details, Docker, Mount},
    files::{Failure, HostFs},
    gate::{self, Gate},
    install,
    upstreams::{self, Lookup, Moves, Upstreams},
};

/// The container's name.
pub const NAME: &str = "hinoko-proxy";
/// The label telling hinoko's own proxy container from another of that name.
const ROLE_LABEL: &str = "hinoko.role";
const ROLE: &str = "proxy";
/// The image run unless `HINOKO_PROXY_IMAGE` says otherwise. Read `traffic`'s
/// comment before moving past Caddy 2.11: a later Caddy labels the requests
/// it counts differently.
pub const DEFAULT_IMAGE: &str =
    "caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7";
/// Set to `true`, Caddy's own certificate authority issues the certificates.
const LOCAL_CA_VAR: &str = "HINOKO_PROXY_LOCAL_CA";
/// The proxy's folder, relative to the server's root.
const DATA_DIR: &str = "var/lib/hinoko/proxy";
/// Where that folder is in the container.
const MOUNTED_AT: &str = "/hinoko";
/// Caddy's admin socket, relative to that folder.
const ADMIN_SOCKET: &str = "admin/caddy.sock";
/// The tag of the certificates of names served inside the hub's tunnel.
const TUNNEL_TAG: &str = "hinoko-tunnel";
/// A tag no certificate has: what visitors outside the tunnel get for them.
const NO_CERTIFICATE_TAG: &str = "hinoko-none";
/// The ports it listens on.
pub const PORTS: Ports = Ports {
    http: 80,
    https: 443,
    permission: 20190,
};
/// Longest wait for the image to be pulled.
const PULL_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Longest wait for a new container's admin socket.
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest wait for Caddy to load a configuration (it may stop old servers
/// gracefully first).
const LOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// Docker keeps the container's output in files of this size, and this many.
const LOG_MAX_SIZE: &str = "20m";
const LOG_MAX_FILES: &str = "5";
/// Interval between two looks at the container and at those of the routes,
/// in case Docker's events missed a change: they tell each one at once.
const WATCH_EVERY: Duration = Duration::from_secs(5 * 60);
/// Lines of a stopped container's output told.
const OUTPUT_LINES: u32 = 20;
/// The header Cloudflare names the visitor in, which no visitor can set
/// through it.
const CDN_CLIENT_HEADER: &str = "CF-Connecting-IP";
/// How often the proxy looks for bans that ended, and how long after its end
/// a ban is left to the hub, which sends the list without it when connected.
const ENDED_BANS_EVERY: Duration = Duration::from_secs(60);

/// The ports of the proxy: `PORTS`, others in tests.
#[derive(Debug, Clone, Copy)]
pub struct Ports {
    pub http: u16,
    pub https: u16,
    /// Loopback only: Caddy asks it whether a name under a wildcard is
    /// declared before getting it a certificate.
    pub permission: u16,
}

/// The proxy, across the connections to the hub.
pub struct Proxy {
    docker: Docker,
    fs: HostFs,
    image: String,
    /// Certificates from Caddy's own authority rather than Let's Encrypt.
    local_ca: bool,
    /// Orders what is said of the proxy: the higher, the newer.
    seq: AtomicU64,
    /// What the hub last asked for.
    wanted: Mutex<Option<ProxyConfig>>,
    /// What was last said.
    last: Mutex<Option<ProxyStatus>>,
    /// One change, or look, at a time.
    busy: tokio::sync::Mutex<()>,
    /// The sign-in gate of protected routes.
    gate: Arc<Gate>,
    /// Where Caddy was last loaded to send the routes to containers; none
    /// when unknown.
    loaded: Mutex<Option<Upstreams>>,
    /// The configuration Caddy last accepted from the agent; none when
    /// unknown.
    running: Mutex<Option<Value>>,
    /// The configurations Caddy may keep for their open streams.
    kept: Mutex<traffic::Kept>,
}

impl Proxy {
    pub fn new(docker: Docker, fs: HostFs, gate: Arc<Gate>) -> Self {
        let image = std::env::var("HINOKO_PROXY_IMAGE")
            .ok()
            .map(|i| i.trim().to_owned())
            .filter(|i| !i.is_empty())
            .unwrap_or_else(|| DEFAULT_IMAGE.to_owned());
        let local_ca = std::env::var(LOCAL_CA_VAR)
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if local_ca {
            tracing::warn!(
                var = LOCAL_CA_VAR,
                "the reverse proxy's certificates come from its own authority, which browsers do not trust"
            );
        }
        Self {
            docker,
            fs,
            image,
            local_ca,
            seq: AtomicU64::new(0),
            wanted: Mutex::new(None),
            last: Mutex::new(None),
            busy: tokio::sync::Mutex::new(()),
            gate,
            loaded: Mutex::new(None),
            running: Mutex::new(None),
            kept: Mutex::new(traffic::Kept::default()),
        }
    }

    /// Applies the hub's requests in the order they come, each answered once
    /// applied; requests that pile up meanwhile are applied as one, the last.
    /// Also looks at the container while it should run, and tells the hub
    /// when it stops or comes back, or when a container of the routes moved:
    /// when Docker says a container changed, and every `WATCH_EVERY`.
    /// For one connection.
    pub async fn run(
        self: Arc<Self>,
        mut requests: mpsc::UnboundedReceiver<(u64, ProxyConfig)>,
        out: mpsc::UnboundedSender<AgentMessage>,
    ) {
        let mut tick = tokio::time::interval(WATCH_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut moves = Moves::follow(self.docker.clone());
        let tell = |said: Option<(u64, ProxyStatus)>| {
            if let Some((seq, status)) = said {
                let _ = out.send(AgentMessage::ProxyStatus { seq, status });
            }
        };
        loop {
            tokio::select! {
                Some((id, config)) = requests.recv() => {
                    let mut ids = vec![id];
                    let mut config = config;
                    while let Ok((id, next)) = requests.try_recv() {
                        ids.push(id);
                        config = next;
                    }
                    let (seq, status) = self.apply(config).await;
                    for id in ids {
                        let reply = AgentReply::Proxy { seq, status: status.clone() };
                        let _ = out.send(AgentMessage::reply(id, reply));
                    }
                }
                _ = tick.tick() => {
                    tell(self.watch().await);
                    tell(self.refresh().await);
                }
                () = moves.next() => {
                    tell(self.watch().await);
                    tell(self.refresh().await);
                }
                else => return,
            }
        }
    }

    /// Loads Caddy again without the bans that ended, every
    /// `ENDED_BANS_EVERY`. Connected, the hub sends the list without them
    /// first; this is for while the agent is away from it. Across connections.
    pub async fn lift_ended_bans(self: Arc<Self>) {
        let mut tick = tokio::time::interval(ENDED_BANS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let _busy = self.busy.lock().await;
            let wanted = self.wanted.lock().expect("proxy lock poisoned").clone();
            let ended_by = bans::now() - ENDED_BANS_EVERY;
            let Some(config) = without_ended_bans(wanted, ended_by) else {
                continue;
            };
            *self.wanted.lock().expect("proxy lock poisoned") = Some(config.clone());
            tracing::info!("bans ended: the reverse proxy loads its routes again");
            let status = self.make(&config).await;
            self.said(status);
        }
    }

    /// Makes the proxy what `config` says: how it is then.
    async fn apply(&self, config: ProxyConfig) -> (u64, ProxyStatus) {
        let _busy = self.busy.lock().await;
        *self.wanted.lock().expect("proxy lock poisoned") = Some(config.clone());
        self.gate.set_entry(config.gate_url.clone());
        let status = self.make(&config).await;
        if let Some(error) = &status.error {
            tracing::warn!(?error, "reverse proxy");
        }
        self.said(status)
    }

    /// Looks at a container that should run: how it is, when that changed.
    async fn watch(&self) -> Option<(u64, ProxyStatus)> {
        let _busy = self.busy.lock().await;
        let wanted = self.wanted.lock().expect("proxy lock poisoned").clone();
        let wanted = wanted.filter(|w| w.enabled)?;
        let last = self.last.lock().expect("proxy lock poisoned").clone();
        let status = match self.docker.details(NAME).await {
            Err(failure) => failed(docker_error(failure)),
            // Removed behind hinoko's back while it ran: it comes back.
            Ok(None)
                if last
                    .as_ref()
                    .is_some_and(|l| l.state == ProxyState::Running) =>
            {
                self.make(&wanted).await
            }
            // It failed to start: the hub retries when asked.
            Ok(None) => return None,
            Ok(Some(container)) if !is_ours(&container) => failed(ProxyError::NameTaken),
            Ok(Some(container)) if container.state == ContainerState::Running => {
                match &last {
                    // Still the change it refused, if any.
                    Some(last) if last.state == ProxyState::Running => last.clone(),
                    // Back on its own: what it loaded is unknown, the next
                    // look at the containers loads them again. Caddy started
                    // again and keeps no older configuration.
                    _ => {
                        *self.loaded.lock().expect("proxy lock poisoned") = None;
                        *self.running.lock().expect("proxy lock poisoned") = None;
                        self.kept.lock().expect("proxy lock poisoned").clear();
                        running(&container, None)
                    }
                }
            }
            Ok(Some(container)) => self.stopped(&container).await,
        };
        let changed = last.as_ref() != Some(&status);
        let said = self.said(status);
        changed.then_some(said)
    }

    /// Looks the containers of the routes up again, and loads Caddy again
    /// when one moved: how the proxy is then, when that changed. Only while
    /// it runs what the hub asked for.
    async fn refresh(&self) -> Option<(u64, ProxyStatus)> {
        let _busy = self.busy.lock().await;
        let wanted = self.wanted.lock().expect("proxy lock poisoned").clone();
        let wanted =
            wanted.filter(|w| w.enabled && w.routes.iter().any(|r| r.container.is_some()))?;
        let last = self.last.lock().expect("proxy lock poisoned").clone();
        let last = last.filter(|l| l.state == ProxyState::Running && l.error.is_none())?;
        let lookup = upstreams::look_up(&self.docker, &wanted.routes)
            .await
            .ok()?;
        let loaded = self.loaded.lock().expect("proxy lock poisoned").clone();
        if loaded.as_ref() != Some(&lookup.upstreams) {
            let caddy = caddy_for(&wanted, &lookup.upstreams, self.local_ca);
            match self.reload(&caddy, &wanted.routes).await {
                Ok(()) => tracing::info!("a container of the routes moved: routes loaded again"),
                Err(Load::Refused(message)) => {
                    let error = Some(ProxyError::Caddy { message });
                    return Some(self.said(ProxyStatus { error, ..last }));
                }
                // The next look at the container sees to it.
                Err(Load::Unreachable(err)) => {
                    tracing::warn!(%err, "the reverse proxy does not answer");
                    return None;
                }
            }
            *self.loaded.lock().expect("proxy lock poisoned") = Some(lookup.upstreams);
        }
        (lookup.reports != last.containers).then(|| {
            self.said(ProxyStatus {
                containers: lookup.reports,
                ..last
            })
        })
    }

    /// Keeps where Caddy sends the routes to containers once it loaded them,
    /// and tells it in `status`.
    fn loaded(&self, mut status: ProxyStatus, lookup: Lookup) -> ProxyStatus {
        if status.state == ProxyState::Running && status.error.is_none() {
            *self.loaded.lock().expect("proxy lock poisoned") = Some(lookup.upstreams);
            status.containers = lookup.reports;
        }
        status
    }

    /// Numbers a status and keeps it as the last one said.
    fn said(&self, status: ProxyStatus) -> (u64, ProxyStatus) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        *self.last.lock().expect("proxy lock poisoned") = Some(status.clone());
        (seq, status)
    }

    async fn make(&self, config: &ProxyConfig) -> ProxyStatus {
        if self.docker.ping().await.is_err() {
            return unavailable(ProxyError::NoDocker);
        }
        let mount = match self.data_mount().await {
            Ok(mount) => mount,
            Err(error) => return unavailable(error),
        };
        let existing = match self.docker.details(NAME).await {
            Ok(existing) => existing,
            Err(failure) => return failed(docker_error(failure)),
        };
        if !config.enabled {
            return match existing.filter(is_ours) {
                Some(container) => match self.docker.remove(&container.id).await {
                    Ok(()) => stopped(),
                    Err(failure) => failed(docker_error(failure)),
                },
                None => stopped(),
            };
        }
        let tunnel = config.tunnel.as_ref();
        let gated = config
            .routes
            .iter()
            .any(|r| r.gate.is_some() && (!is_closed(r) || is_relayed(r, tunnel)));
        if gated {
            let dir = self.fs.root().join(DATA_DIR);
            if let Err(err) = self.gate.listen(&dir) {
                return failed(ProxyError::Docker {
                    message: format!("{}: {err}", dir.join(gate::SOCKET).display()),
                });
            }
        }
        let lookup = match upstreams::look_up(&self.docker, &config.routes).await {
            Ok(lookup) => lookup,
            // Those routes answer 502 until the next look.
            Err(failure) => {
                tracing::warn!(message = %failure.message, "cannot look up the containers of the routes");
                Lookup::default()
            }
        };
        let caddy = caddy_for(config, &lookup.upstreams, self.local_ca);
        let status = match existing {
            Some(container) if !is_ours(&container) => failed(ProxyError::NameTaken),
            Some(container) if can_keep(&container, &self.image) => {
                match self.reload(&caddy, &config.routes).await {
                    Ok(()) => running(&container, None),
                    // It keeps the routes it had.
                    Err(Load::Refused(message)) => {
                        running(&container, Some(ProxyError::Caddy { message }))
                    }
                    // Not answering: it starts over.
                    Err(Load::Unreachable(err)) => {
                        tracing::warn!(%err, "the reverse proxy does not answer");
                        self.create(&caddy, &mount, Some(container)).await
                    }
                }
            }
            other => self.create(&caddy, &mount, other).await,
        };
        self.loaded(status, lookup)
    }

    /// Replaces the container, if any, with a new one loaded with `caddy`.
    async fn create(&self, caddy: &Value, mount: &DataMount, old: Option<Details>) -> ProxyStatus {
        if let Some(old) = old
            && let Err(failure) = self.docker.remove(&old.id).await
        {
            return failed(docker_error(failure));
        }
        // Gone with the old container.
        self.kept.lock().expect("proxy lock poisoned").clear();
        match self.ports_taken().await {
            Ok(holders) if holders.is_empty() => {}
            Ok(holders) => return failed(ProxyError::PortsTaken { holders }),
            Err(failure) => return failed(docker_error(failure)),
        }
        let dir = self.fs.root().join(DATA_DIR);
        if let Err(err) = prepare(&dir) {
            return failed(ProxyError::Docker {
                message: format!("{}: {err}", dir.display()),
            });
        }
        match self.docker.has_image(&self.image).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(image = %self.image, "pulling the reverse proxy's image");
                if let Err(failure) = self.docker.pull(&self.image, PULL_TIMEOUT).await {
                    return failed(docker_error(failure));
                }
            }
            Err(failure) => return failed(docker_error(failure)),
        }
        let spec = container_spec(&self.image, mount);
        let id = match self.docker.create(NAME, &spec).await {
            Ok(id) => id,
            Err(failure) => return failed(docker_error(failure)),
        };
        if let Err(failure) = self.docker.start(&id).await {
            let _ = self.docker.remove(&id).await;
            return failed(docker_error(failure));
        }
        let socket = dir.join(ADMIN_SOCKET);
        if !wait_for(&socket).await {
            let output = self.output(&id).await;
            let _ = self.docker.remove(&id).await;
            return failed(ProxyError::Exited { output });
        }
        restrict(&socket);
        let error = match self.load(caddy).await {
            Ok(()) => None,
            Err(Load::Refused(message)) => Some(ProxyError::Caddy { message }),
            Err(Load::Unreachable(err)) => {
                tracing::warn!(%err, "the new reverse proxy does not answer");
                Some(ProxyError::Exited {
                    output: self.output(&id).await,
                })
            }
        };
        if let Some(error) = error {
            // A new proxy that refuses its routes would serve nothing.
            let _ = self.docker.remove(&id).await;
            return failed(error);
        }
        tracing::info!(image = %self.image, "reverse proxy started");
        match self.docker.details(&id).await {
            Ok(Some(container)) => running(&container, None),
            _ => ProxyStatus {
                state: ProxyState::Running,
                error: None,
                image: Some(self.image.clone()),
                containers: Vec::new(),
            },
        }
    }

    /// An existing container that does not run: why.
    async fn stopped(&self, container: &Details) -> ProxyStatus {
        ProxyStatus {
            state: ProxyState::Failed,
            error: Some(ProxyError::Exited {
                output: self.output(&container.id).await,
            }),
            image: Some(container.image.clone()),
            containers: Vec::new(),
        }
    }

    /// The container's last lines of output.
    async fn output(&self, id: &str) -> String {
        match self.docker.tail(id, OUTPUT_LINES).await {
            Ok(lines) => lines
                .into_iter()
                .map(|l| l.text)
                .collect::<Vec<_>>()
                .join("\n"),
            Err(failure) => failure.message,
        }
    }

    /// Loads `caddy` into the container that runs, and counts the
    /// configuration it replaces, with the hosts no route serves in its
    /// counters: Caddy keeps it while a stream opened on it stays open
    /// (`STREAM_CLOSE_DELAY`).
    async fn reload(&self, caddy: &Value, routes: &[ProxyRoute]) -> Result<(), Load> {
        // Caddy skips a configuration it already runs.
        let same = self.running.lock().expect("proxy lock poisoned").as_ref() == Some(caddy);
        let hosts = if same {
            None
        } else {
            Some(self.unknown_hosts_now(routes).await)
        };
        self.load(caddy).await?;
        if let Some(hosts) = hosts {
            self.kept
                .lock()
                .expect("proxy lock poisoned")
                .replaced(Timestamp::now(), hosts);
        }
        Ok(())
    }

    /// Loads the whole configuration through the admin socket.
    async fn load(&self, caddy: &Value) -> Result<(), Load> {
        let socket = self.fs.root().join(DATA_DIR).join(ADMIN_SOCKET);
        admin::post(&socket, "/load", caddy, LOAD_TIMEOUT, false).await?;
        *self.running.lock().expect("proxy lock poisoned") = Some(caddy.clone());
        Ok(())
    }

    /// Where the proxy's folder is on the Docker host, to mount it.
    async fn data_mount(&self) -> Result<DataMount, ProxyError> {
        let data = self.fs.root().join(DATA_DIR);
        let own = match install::own_id() {
            Some(id) => self.docker.details(&id).await.ok().flatten(),
            None => None,
        };
        match own {
            Some(container) => mount_for(&data, &container.mounts).ok_or(ProxyError::NoHostRoot),
            // Not in a container, or not one Docker knows: the server's own
            // folder, unless the agent sees only its own files.
            None if self.fs.root() == Path::new("/") && Path::new("/.dockerenv").exists() => {
                Err(ProxyError::NoHostRoot)
            }
            None => Ok(DataMount::Bind(format!("/{DATA_DIR}"))),
        }
    }

    /// What listens on the server's ports 80 and 443 (TCP).
    async fn ports_taken(&self) -> Result<Vec<PortHolder>, Failure> {
        let root = self.fs.root().to_path_buf();
        let facts = tokio::task::spawn_blocking(move || crate::network::collect(&root))
            .await
            .unwrap_or_default();
        let wanted = [PORTS.http, PORTS.https];
        let taken: Vec<_> = facts
            .listening
            .into_iter()
            .filter(|l| l.protocol == TransportProtocol::Tcp && wanted.contains(&l.port))
            .collect();
        if taken.is_empty() {
            return Ok(Vec::new());
        }
        let containers = self.docker.list().await.unwrap_or_default();
        let mut holders: Vec<PortHolder> = Vec::new();
        for listener in taken {
            let container = containers
                .iter()
                .find(|c| {
                    c.ports
                        .iter()
                        .any(|p| p.public == Some(listener.port) && p.protocol == "tcp")
                })
                .or_else(|| {
                    let id = listener
                        .pid
                        .and_then(|pid| container_of(self.fs.root(), pid))?;
                    containers.iter().find(|c| c.id.starts_with(&id))
                })
                .map(|c| c.name.clone());
            let holder = PortHolder {
                port: listener.port,
                container,
                process: listener.process,
                pid: listener.pid,
            };
            if !holders.contains(&holder) {
                holders.push(holder);
            }
        }
        holders.sort_by_key(|h| h.port);
        Ok(holders)
    }
}

/// How a folder of the server's is mounted into a container of hinoko's own:
/// the proxy's, or the firewall's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DataMount {
    /// A folder of the Docker host.
    Bind(String),
    /// A folder of a volume (the agent's root is a volume, in development).
    Volume { name: String, subpath: String },
}

impl DataMount {
    /// The entry of `HostConfig.Mounts` mounting it at `target`.
    pub(crate) fn spec(&self, target: &str) -> Value {
        match self {
            Self::Bind(source) => json!({
                "Type": "bind",
                "Source": source,
                "Target": target,
            }),
            Self::Volume { name, subpath } => json!({
                "Type": "volume",
                "Source": name,
                "Target": target,
                "VolumeOptions": { "Subpath": subpath },
            }),
        }
    }
}

/// How `data`, a path of the agent, is mounted from the Docker host, given
/// the agent's own mounts: through the one that holds it closest.
pub(crate) fn mount_for(data: &Path, mounts: &[Mount]) -> Option<DataMount> {
    let (mount, rest) = mounts
        .iter()
        .filter(|m| m.kind == "bind" || m.kind == "volume")
        .filter_map(|m| Some((m, data.strip_prefix(&m.destination).ok()?)))
        .max_by_key(|(m, _)| m.destination.len())?;
    let rest: Vec<String> = rest
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if mount.kind == "volume" {
        return Some(DataMount::Volume {
            name: mount.name.clone()?,
            subpath: rest.join("/"),
        });
    }
    let source = mount.source.trim_end_matches('/');
    Some(DataMount::Bind(format!("{source}/{}", rest.join("/"))))
}

fn is_ours(container: &Details) -> bool {
    container.labels.get(ROLE_LABEL).map(String::as_str) == Some(ROLE)
}

/// The running container is loaded with the new configuration as it is. Not
/// when it runs another image, or keeps every line it wrote: it starts over,
/// bounded.
fn can_keep(container: &Details, image: &str) -> bool {
    container.state == ContainerState::Running
        && container.image == image
        && !container.log.is_unbounded()
}

fn stopped() -> ProxyStatus {
    ProxyStatus {
        state: ProxyState::Stopped,
        error: None,
        image: None,
        containers: Vec::new(),
    }
}

fn unavailable(error: ProxyError) -> ProxyStatus {
    ProxyStatus {
        state: ProxyState::Unavailable,
        error: Some(error),
        image: None,
        containers: Vec::new(),
    }
}

fn failed(error: ProxyError) -> ProxyStatus {
    ProxyStatus {
        state: ProxyState::Failed,
        error: Some(error),
        image: None,
        containers: Vec::new(),
    }
}

fn running(container: &Details, error: Option<ProxyError>) -> ProxyStatus {
    ProxyStatus {
        state: ProxyState::Running,
        error,
        image: Some(container.image.clone()),
        containers: Vec::new(),
    }
}

fn docker_error(failure: Failure) -> ProxyError {
    match failure.code {
        AgentError::NoDocker => ProxyError::NoDocker,
        _ => ProxyError::Docker {
            message: failure.message,
        },
    }
}

/// What `docker create` gets: see the module's comment.
fn container_spec(image: &str, mount: &DataMount) -> Value {
    let mount = mount.spec(MOUNTED_AT);
    json!({
        "Image": image,
        "Cmd": ["caddy", "run", "--resume", "--config", format!("{MOUNTED_AT}/config/bootstrap.json")],
        "Env": [
            format!("XDG_DATA_HOME={MOUNTED_AT}/data"),
            format!("XDG_CONFIG_HOME={MOUNTED_AT}/config"),
        ],
        "Labels": { ROLE_LABEL: ROLE },
        "HostConfig": {
            "NetworkMode": "host",
            "RestartPolicy": { "Name": "unless-stopped" },
            "SecurityOpt": ["no-new-privileges:true"],
            "CapDrop": ["ALL"],
            "CapAdd": ["NET_BIND_SERVICE"],
            "ReadonlyRootfs": true,
            // The access log makes it write as much as the sites get visits.
            "LogConfig": { "Type": "json-file", "Config": { "max-size": LOG_MAX_SIZE, "max-file": LOG_MAX_FILES } },
            "Mounts": [mount],
        },
    })
}

/// Caddy's admin endpoint: the unix socket, readable by root alone. Every
/// configuration repeats it, or Caddy would go back to `localhost:2019`.
fn admin_listen() -> String {
    format!("unix/{MOUNTED_AT}/{ADMIN_SOCKET}|0600")
}

/// Prepares the proxy's folder for a new container: its subfolders, and the
/// configuration it starts from (the admin endpoint alone). What the previous
/// one left that could stop it from starting goes: its socket, and the last
/// configuration it saved (the routes are loaded right after).
fn prepare(dir: &Path) -> std::io::Result<()> {
    for sub in ["data", "config", "admin", "gate"] {
        let path = dir.join(sub);
        std::fs::create_dir_all(&path)?;
        restrict(&path);
    }
    restrict(dir);
    let bootstrap = json!({ "admin": { "listen": admin_listen() } });
    std::fs::write(dir.join("config/bootstrap.json"), bootstrap.to_string())?;
    for stale in [ADMIN_SOCKET, "config/caddy/autosave.json"] {
        match std::fs::remove_file(dir.join(stale)) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    Ok(())
}

/// Makes a file or folder of the proxy's readable by its owner alone.
#[cfg(unix)]
pub(crate) fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        let wanted = if meta.is_dir() { 0o700 } else { 0o600 };
        if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(wanted)) {
            tracing::warn!(path = %path.display(), %err, "cannot restrict access");
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn restrict(_path: &Path) {}

/// Waits for Caddy's admin socket to answer.
async fn wait_for(socket: &Path) -> bool {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        if admin::get(socket, "/config/").await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

/// The container a process runs in, from its cgroup: its id, or a prefix.
#[cfg(target_os = "linux")]
fn container_of(root: &Path, pid: u32) -> Option<String> {
    let candidates = [root.join("proc"), std::path::PathBuf::from("/proc")];
    let cgroup = candidates
        .iter()
        .find_map(|p| std::fs::read_to_string(p.join(pid.to_string()).join("cgroup")).ok())?;
    container_in_cgroup(&cgroup)
}

#[cfg(not(target_os = "linux"))]
fn container_of(_root: &Path, _pid: u32) -> Option<String> {
    None
}

/// The 64-hex container id in a `/proc/<pid>/cgroup`, if any
/// (`0::/system.slice/docker-<id>.scope`, `…/docker/<id>`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn container_in_cgroup(cgroup: &str) -> Option<String> {
    cgroup
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|part| part.len() == 64)
        .map(str::to_owned)
}

/// Why a configuration was not loaded.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
enum Load {
    /// Caddy refused it: what it said.
    Refused(String),
    /// Caddy did not answer.
    Unreachable(String),
}

/// Caddy's configuration: see the module's comment. `routes` come in the
/// order they are matched, exact names first; those to a container go where
/// `upstreams` says.
/// Caddy's configuration for what the hub asked: `caddy_config` with the
/// routes to containers sent to `upstreams`, the access log when it is on,
/// the requests counted by name when the hub asks for the traffic, and
/// Caddy's own certificate authority with `local_ca`. Every load goes
/// through it, those after a container moved included.
fn caddy_for(config: &ProxyConfig, upstreams: &Upstreams, local_ca: bool) -> Value {
    let tunnel = config.tunnel.as_ref();
    let mut caddy = caddy_config(&config.routes, tunnel, &PORTS, upstreams);
    trust_cdn(&mut caddy, &config.trusted_proxies);
    if config.access_log {
        access_log::apply(&mut caddy, &config.routes, tunnel);
    }
    if config.traffic {
        // Counted by name: see `traffic`.
        caddy["apps"]["http"]["metrics"] = json!({ "per_host": true });
    }
    if local_ca {
        use_local_ca(&mut caddy);
    }
    refuse_banned(&mut caddy, &config.banned, bans::now());
    caddy
}

/// `wanted`, when the proxy runs, without the bans that ended by `ended_by`;
/// none when no ban ended.
fn without_ended_bans(wanted: Option<ProxyConfig>, ended_by: Timestamp) -> Option<ProxyConfig> {
    let mut config = wanted.filter(|w| w.enabled)?;
    let before = config.banned.len();
    config.banned.retain(|b| b.until > ended_by);
    (config.banned.len() < before).then_some(config)
}

/// Gives the banned addresses no answer until their end, as of `now` on the
/// clock of `bans`, on both servers and every name, ahead of any route. Behind
/// Cloudflare (`trust_cdn`), the client is the visitor its edge names. Only
/// addresses get into the matcher.
fn refuse_banned(caddy: &mut Value, banned: &[BannedAddress], now: Timestamp) {
    let ranges: Vec<String> = banned
        .iter()
        .filter(|b| b.until > now)
        .filter_map(|b| b.address.parse::<std::net::IpAddr>().ok())
        .map(|a| a.to_canonical().to_string())
        .collect();
    if ranges.is_empty() {
        return;
    }
    let refused = json!({
        "match": [{ "client_ip": { "ranges": ranges } }],
        "handle": [{ "handler": "static_response", "abort": true }],
        "terminal": true,
    });
    for server in ["https", "http"] {
        if let Some(routes) = caddy["apps"]["http"]["servers"][server]["routes"].as_array_mut() {
            routes.insert(0, refused.clone());
        }
    }
}

/// Makes both servers read the client of a request from `ranges` (a CDN's
/// edge) in `CDN_CLIENT_HEADER`, for the allowed addresses of routes; from
/// anyone else, it is the connection's address. What apps get stays the
/// connection's (`to_app_headers`). Nothing without ranges.
fn trust_cdn(caddy: &mut Value, ranges: &[String]) {
    if ranges.is_empty() {
        return;
    }
    for server in ["https", "http"] {
        let server = &mut caddy["apps"]["http"]["servers"][server];
        server["trusted_proxies"] = json!({ "source": "static", "ranges": ranges });
        server["client_ip_headers"] = json!([CDN_CLIENT_HEADER]);
    }
}

/// Makes Caddy's own certificate authority (`pki`, `local`) issue every
/// certificate it gets, on demand ones included, instead of Let's Encrypt.
/// The names it automates outright fall to the last policy, which lists no
/// name. The tunnel's certificates are loaded, not issued: they stay.
fn use_local_ca(caddy: &mut Value) {
    let Some(tls) = caddy["apps"].get_mut("tls") else {
        return;
    };
    let internal = json!([{ "module": "internal" }]);
    let policies = &mut tls["automation"]["policies"];
    if !policies.is_array() {
        *policies = json!([]);
    }
    let policies = policies.as_array_mut().expect("set to an array above");
    for policy in policies.iter_mut() {
        policy["issuers"] = internal.clone();
    }
    policies.push(json!({ "issuers": internal }));
}

/// Spreads the requests of a `reverse_proxy` handler over its upstreams, round
/// robin. A request that cannot connect to one tries another, for a short time.
/// There is no passive health check on purpose: Caddy counts every round-trip
/// error as a failure, including the ones a visitor causes (a body over the
/// size limit), so one visitor could take a container out of its route.
/// The application's own `5xx` answers pass through.
///
/// With `sticky`, a session cookie the proxy sets keeps a visitor on the
/// container that first served them. Its value is an unkeyed hash of the
/// container's address and port: a visitor can work it out, so it is no secret
/// and gives no access. While the container
/// the cookie names is gone, the request goes round robin to the next one,
/// and the cookie follows it.
fn spread_over_upstreams(handler: &mut Value, sticky: bool) {
    let round_robin = json!({ "policy": "round_robin" });
    let policy = if sticky {
        json!({ "policy": "cookie", "name": STICKY_COOKIE, "fallback": round_robin })
    } else {
        round_robin
    };
    handler["load_balancing"] = json!({
        "selection_policy": policy,
        "try_duration": UPSTREAM_RETRY,
        "try_interval": "250ms",
    });
}

/// The cookie that keeps a visitor on one container (Caddy's own default
/// name): neutral, so it says nothing of hinoko.
const STICKY_COOKIE: &str = "lb";

/// How long a request may look for an upstream that answers: longer than
/// Caddy's dial timeout (3s), so a silent address still leaves time to move on.
const UPSTREAM_RETRY: &str = "7s";

/// How long an upgraded stream (a WebSocket) may outlive the configuration
/// that opened it. Every load of the configuration (a ban, a lift, a route
/// change) replaces the handlers, and Caddy force-closes the streams still
/// open on a replaced handler once this delay ends. It is long enough for
/// streams to end on their own. A new request follows the new configuration
/// at once.
///
/// Caddy keeps a replaced configuration, with its counters, while a stream
/// opened on it stays open: a visitor holding a stream on each could make it
/// keep one per load. The agent counts them (`traffic::Kept`). Past
/// `traffic::MAX_REPLACED` of them, or past `traffic::MAX_UNKNOWN_HOSTS` hosts
/// no route serves in their counters and the running one's together, it
/// replaces the proxy's container, which frees them all. It looks every
/// minute, and starts over at most once every `traffic::START_OVER_EVERY`.
/// Caddy so keeps at most `MAX_REPLACED` replaced configurations and
/// `MAX_UNKNOWN_HOSTS` such hosts, plus what loads and requests add until the
/// next look, or until a start-over may run again.
const STREAM_CLOSE_DELAY: time::Duration = time::Duration::hours(24);

/// `STREAM_CLOSE_DELAY` as Caddy reads it.
fn stream_close_delay() -> String {
    format!("{}s", STREAM_CLOSE_DELAY.whole_seconds())
}

pub fn caddy_config(
    routes: &[ProxyRoute],
    tunnel: Option<&ProxyTunnel>,
    ports: &Ports,
    upstreams: &Upstreams,
) -> Value {
    let (all_exact, all_wildcards): (Vec<&ProxyRoute>, Vec<&ProxyRoute>) =
        routes.iter().partition(|r| !r.hostname.starts_with("*."));
    // Closed routes are names not routed, but for a name they would cover.
    let (closed, exact): (Vec<&ProxyRoute>, Vec<&ProxyRoute>) =
        all_exact.iter().partition(|r| is_closed(r));
    let (closed_wildcards, wildcards): (Vec<&ProxyRoute>, Vec<&ProxyRoute>) =
        all_wildcards.iter().partition(|r| is_closed(r));
    let hosts: Vec<&str> = exact
        .iter()
        .chain(&wildcards)
        .map(|r| r.hostname.as_str())
        .collect();

    // No answer at all, not even an error page, for a name not routed.
    let abort_handler = json!({ "handler": "static_response", "abort": true });
    let abort = json!({ "handle": [abort_handler] });
    let hide = |deferred: bool| {
        json!({
            "handler": "headers",
            "response": { "delete": ["Server", "Via"], "deferred": deferred },
        })
    };
    let served = |r: &ProxyRoute, from: Option<&str>| {
        let mut matcher = json!({ "host": [r.hostname] });
        if let Some(subnet) = from {
            matcher["remote_ip"] = json!({ "ranges": [subnet] });
        }
        let app = match &r.redirect {
            Some(redirect) => redirect_answer(redirect),
            None => {
                let dials = upstreams.dials(r);
                let mut app = json!({
                    "handler": "reverse_proxy",
                    "upstreams": dials.iter().map(|d| json!({ "dial": d })).collect::<Vec<_>>(),
                    "headers": to_app_headers(),
                    "stream_close_delay": stream_close_delay(),
                });
                if dials.len() > 1 {
                    spread_over_upstreams(&mut app, r.sticky);
                }
                with_response_headers(&mut app, &r.headers);
                app
            }
        };
        let mut handle = vec![json!({
            "handler": "headers",
            // Only the gate says who the user is.
            "request": { "delete": USER_HEADER_NAMES },
            "response": { "delete": ["Server", "Via"], "deferred": true },
        })];
        if let Some(mb) = r.max_request_mb {
            // A larger body fails to read: `413`, through the error routes.
            handle.push(json!({ "handler": "request_body", "max_size": u64::from(mb) << 20 }));
        }
        handle.push(match &r.gate {
            Some(gate) => gated(gate, app),
            None => app,
        });
        json!({
            "match": [matcher],
            "handle": handle,
            "terminal": true,
        })
    };
    // Any client but the allowed ones gets no answer for the name. Exact
    // names routed on their own keep their own limits under a wildcard.
    let exact_names: Vec<&str> = all_exact.iter().map(|r| r.hostname.as_str()).collect();
    let refused = |r: &ProxyRoute| {
        if r.allowed.is_empty() {
            return None;
        }
        let mut not = vec![json!({ "client_ip": { "ranges": r.allowed } })];
        if r.hostname.starts_with("*.") && !exact_names.is_empty() {
            not.push(json!({ "host": exact_names }));
        }
        Some(json!({
            "match": [{ "host": [r.hostname], "not": not }],
            "handle": [abort_handler],
            "terminal": true,
        }))
    };
    let https_routes: Vec<Value> = all_exact
        .iter()
        .chain(&all_wildcards)
        .flat_map(|r| {
            if !is_closed(r) {
                return refused(r).into_iter().chain([served(r, None)]).collect();
            }
            // Not even a wildcard below it answers for that name.
            let closed = json!({
                "match": [{ "host": [r.hostname] }],
                "handle": [abort_handler],
                "terminal": true,
            });
            match tunnel.filter(|_| is_relayed(r, tunnel)) {
                Some(tunnel) => refused(r)
                    .into_iter()
                    .chain([served(r, Some(&tunnel.subnet)), closed])
                    .collect(),
                None => vec![closed],
            }
        })
        .chain([abort.clone()])
        .collect();

    // Not even the redirect for them.
    let mut http_routes: Vec<Value> = exact
        .iter()
        .chain(&wildcards)
        .filter_map(|r| refused(r))
        .collect();
    if !hosts.is_empty() {
        http_routes.push(json!({
            "match": [{ "host": hosts }],
            "handle": [
                hide(true),
                {
                    "handler": "static_response",
                    "status_code": 308,
                    "headers": { "Location": ["https://{http.request.host}{http.request.uri}"] },
                },
            ],
            "terminal": true,
        }));
    }
    http_routes.push(abort);

    let mut automatic_https = json!({ "disable_redirects": true });
    let closed_names: Vec<&str> = closed
        .iter()
        .chain(&closed_wildcards)
        .map(|r| r.hostname.as_str())
        .collect();
    if !closed_names.is_empty() {
        // Matched to be dropped, not to get a certificate.
        automatic_https["skip"] = json!(closed_names);
    }
    let relayed: Vec<&str> = closed
        .iter()
        .chain(&closed_wildcards)
        .filter(|r| is_relayed(r, tunnel))
        .map(|r| r.hostname.as_str())
        .collect();
    let policies = match tunnel.filter(|_| !relayed.is_empty()) {
        Some(tunnel) => json!([
            {
                "match": { "sni": relayed, "remote_ip": { "ranges": [tunnel.subnet] } },
                "certificate_selection": { "any_tag": [TUNNEL_TAG] },
            },
            // Anyone else asking for those names gets no certificate.
            {
                "match": { "sni": relayed },
                "certificate_selection": { "any_tag": [NO_CERTIFICATE_TAG] },
            },
            {},
        ]),
        None => json!([{}]),
    };
    let mut servers = json!({
        "https": {
            "listen": [format!(":{}", ports.https)],
            "tls_connection_policies": policies,
            // The redirects are the `http` server's, for routed names alone.
            "automatic_https": automatic_https,
            "routes": https_routes,
            // A failure (an upstream that does not answer) says no more.
            "errors": {
                "routes": [{
                    "handle": [
                        hide(false),
                        { "handler": "static_response", "status_code": "{http.error.status_code}" },
                    ],
                }],
            },
        },
        "http": {
            "listen": [format!(":{}", ports.http)],
            "routes": http_routes,
        },
    });
    if let Some(tunnel) = tunnel.filter(|_| !relayed.is_empty()) {
        // Who the visitor is, from the hub alone; others send TLS straight away.
        servers["https"]["listener_wrappers"] = json!([
            {
                "wrapper": "proxy_protocol",
                "timeout": "5s",
                "allow": [format!("{}/32", tunnel.relay)],
                "fallback_policy": "skip",
            },
            { "wrapper": "tls" },
        ]);
    }

    let mut tls = json!({});
    if !exact.is_empty() {
        // Named outright: a wildcard above them would otherwise take them.
        let names: Vec<&str> = exact.iter().map(|r| r.hostname.as_str()).collect();
        tls["certificates"] = json!({ "automate": names });
    }
    if let Some(tunnel) = tunnel.filter(|_| !relayed.is_empty()) {
        let loaded: Vec<Value> = tunnel
            .certificates
            .iter()
            .filter(|c| relayed.contains(&c.hostname.as_str()))
            .map(|c| json!({ "certificate": c.certificate, "key": c.key, "tags": [TUNNEL_TAG] }))
            .collect();
        tls["certificates"]["load_pem"] = json!(loaded);
    }
    if !wildcards.is_empty() {
        let subjects: Vec<&str> = wildcards.iter().map(|r| r.hostname.as_str()).collect();
        tls["automation"] = json!({
            "policies": [{ "subjects": subjects, "on_demand": true }],
            "on_demand": {
                "permission": {
                    "module": "http",
                    "endpoint": format!("http://127.0.0.1:{}/allowed", ports.permission),
                },
            },
        });
        servers["permission"] = permission_server(&exact, &wildcards, &closed, ports.permission);
    }

    let mut apps = json!({
        "http": {
            "http_port": ports.http,
            "https_port": ports.https,
            "servers": servers,
        },
        // Its internal CA would try to install itself in the read-only system.
        "pki": { "certificate_authorities": { "local": { "install_trust": false } } },
    });
    if tls.as_object().is_some_and(|t| !t.is_empty()) {
        apps["tls"] = tls;
    }
    json!({
        "admin": { "listen": admin_listen() },
        "apps": apps,
    })
}

/// The user header and its underscore spellings: many app servers (WSGI,
/// Rack) fold `X_Hinoko_User` into the same variable as `X-Hinoko-User`. The
/// default Caddy image already drops underscore names before any handler
/// runs; the delete covers another image or version. Go's canonical form
/// covers case.
const USER_HEADER_NAMES: [&str; 4] = [
    "X-Hinoko-User",
    "X_Hinoko_User",
    "X-Hinoko_User",
    "X_Hinoko-User",
];

/// The access token header and its underscore spellings, deleted like
/// `USER_HEADER_NAMES`: it is the gate's alone, and no app gets it, behind
/// the gate or not.
const TOKEN_HEADER_NAMES: [&str; 4] = [
    GATE_TOKEN_HEADER,
    "X_Hinoko_Token",
    "X-Hinoko_Token",
    "X_Hinoko-Token",
];

/// The underscore spellings of the headers `to_app_headers` sets: an app
/// server (WSGI, Rack) folds `X_Real_IP` into `X-Real-IP`'s variable, so one
/// left in would win over, or stand in for, the address set. Deleted like
/// `USER_HEADER_NAMES`; the dashed spellings are set, so replaced.
const SET_HEADER_SPOOFS: [&str; 12] = [
    "X_Real_IP",
    "X-Real_IP",
    "X_Real-IP",
    "X_Forwarded_For",
    "X-Forwarded_For",
    "X_Forwarded-For",
    "X_Forwarded_Proto",
    "X-Forwarded_Proto",
    "X_Forwarded-Proto",
    "X_Forwarded_Host",
    "X-Forwarded_Host",
    "X_Forwarded-Host",
];

/// Closed to everyone: see `RouteGate::closed`.
fn is_closed(route: &ProxyRoute) -> bool {
    route.gate.as_ref().is_some_and(|g| g.closed)
}

/// Closed, but served to the visitors the hub relays: see `RouteGate::tunnel`.
fn is_relayed(route: &ProxyRoute, tunnel: Option<&ProxyTunnel>) -> bool {
    tunnel.is_some() && route.gate.as_ref().is_some_and(|g| g.closed && g.tunnel)
}

/// The loopback server Caddy asks before getting a certificate on demand:
/// 200 for a declared name or a name one label under a declared wildcard,
/// 403 otherwise, and for a `closed` name under one.
fn permission_server(
    exact: &[&ProxyRoute],
    wildcards: &[&ProxyRoute],
    closed: &[&ProxyRoute],
    port: u16,
) -> Value {
    let allowed = json!({ "handler": "static_response", "status_code": 200 });
    let refused = json!({ "handler": "static_response", "status_code": 403 });
    let mut routes = Vec::new();
    if !closed.is_empty() {
        let names: Vec<&str> = closed.iter().map(|r| r.hostname.as_str()).collect();
        routes.push(json!({
            "match": [{ "path": ["/allowed"], "query": { "domain": names } }],
            "handle": [refused],
            "terminal": true,
        }));
    }
    if !exact.is_empty() {
        let names: Vec<&str> = exact.iter().map(|r| r.hostname.as_str()).collect();
        routes.push(json!({
            "match": [{ "path": ["/allowed"], "query": { "domain": names } }],
            "handle": [allowed],
            "terminal": true,
        }));
    }
    let bases: Vec<String> = wildcards
        .iter()
        .filter_map(|r| r.hostname.strip_prefix("*."))
        .map(regex_escape)
        .collect();
    routes.push(json!({
        "match": [{
            "path": ["/allowed"],
            "vars_regexp": {
                "{http.request.uri.query.domain}": {
                    "pattern": format!("(?i)^[a-z0-9-]+\\.(?:{})$", bases.join("|")),
                },
            },
        }],
        "handle": [allowed],
        "terminal": true,
    }));
    routes.push(json!({ "handle": [refused] }));
    json!({
        "listen": [format!("127.0.0.1:{port}")],
        "automatic_https": { "disable": true },
        "routes": routes,
    })
}

/// Makes the app's `reverse_proxy` handler set `headers` on the responses it
/// gets from the app, replacing the app's own value. They are set there and
/// not in a `headers` handler of the route so that only the app's answers
/// carry them: not the redirect to HTTPS, the gate's own answers or the
/// error routes.
fn with_response_headers(handler: &mut Value, headers: &[ResponseHeader]) {
    if headers.is_empty() {
        return;
    }
    let set: serde_json::Map<String, Value> = headers
        .iter()
        .map(|h| (h.name.clone(), json!([literal(&h.value)])))
        .collect();
    handler["headers"]["response"] = json!({ "set": set });
}

/// The answer of a route that redirects: `308` or `307`, to its destination
/// taken literally, followed by the path and query asked for when it keeps
/// them (`https://example.com/` and `/a?b=1` give `https://example.com/a?b=1`).
fn redirect_answer(redirect: &DomainRedirect) -> Value {
    let location = if redirect.keep_path {
        let base = redirect.to.trim_end_matches('/');
        format!("{}{{http.request.uri}}", literal(base))
    } else {
        literal(&redirect.to)
    };
    json!({
        "handler": "static_response",
        "status_code": if redirect.permanent { 308 } else { 307 },
        "headers": { "Location": [location] },
    })
}

/// `text` as Caddy takes it literally: its replacer reads `{...}` as a
/// placeholder (`{env.X}`, `{file.X}`...) in the values of a config, and
/// `\{` and `\}` stand for the braces themselves.
fn literal(text: &str) -> String {
    text.replace('{', "\\{").replace('}', "\\}")
}

/// The headers set on a request before an app gets it: `X-Real-IP` and
/// `X-Forwarded-For` are the connection's address (the visitor's when the hub
/// relays it through the tunnel), replacing any a visitor sent, with the
/// scheme and host asked for. Caddy sets the same `X-Forwarded-*` itself
/// while it trusts no proxy; written out, they stay so when it trusts a CDN
/// to name the visitor for allowed addresses (`trust_cdn`), which would
/// otherwise pass on what was sent through the CDN. The gate's access token
/// goes no further: the gate read it already.
fn to_app_headers() -> Value {
    let deleted: Vec<&str> = TOKEN_HEADER_NAMES
        .into_iter()
        .chain(SET_HEADER_SPOOFS)
        .collect();
    json!({
        "request": {
            "set": {
                "X-Real-IP": ["{http.request.remote.host}"],
                "X-Forwarded-For": ["{http.request.remote.host}"],
                "X-Forwarded-Proto": ["{http.request.scheme}"],
                "X-Forwarded-Host": ["{http.request.hostport}"],
            },
            "delete": deleted,
        },
    })
}

/// What a protected route does, `app` being the route to its port: the
/// callback path goes to the gate; open paths go to `app`; anything else
/// goes to `app` once the gate let it through, with the user it said. The
/// gate's cookie stays between the browser and the proxy.
fn gated(gate: &RouteGate, app: Value) -> Value {
    let dial = json!([{ "dial": format!("unix/{MOUNTED_AT}/{}", gate::SOCKET) }]);
    let strip_cookie = json!({
        "handler": "headers",
        "request": {
            "replace": {
                "Cookie": [
                    { "search_regexp": format!(r";\s*{GATE_COOKIE}=[^;]*"), "replace": "" },
                    { "search_regexp": format!(r"^\s*{GATE_COOKIE}=[^;]*(;\s*)?"), "replace": "" },
                ],
            },
        },
    });
    let mut routes = vec![json!({
        "match": [{ "path": [GATE_CALLBACK] }],
        "handle": [{
            "handler": "reverse_proxy",
            "upstreams": dial,
            "rewrite": { "uri": "/callback" },
            "headers": {
                "request": {
                    "set": {
                        "X-Forwarded-Host": ["{http.request.host}"],
                        "X-Forwarded-For": ["{http.request.remote.host}"],
                    },
                },
            },
        }],
        "terminal": true,
    })];
    if !gate.open_paths.is_empty() {
        let paths: Vec<String> = gate
            .open_paths
            .iter()
            .flat_map(|p| [p.clone(), format!("{p}/*")])
            .collect();
        routes.push(json!({
            "match": [{ "path": paths }],
            "handle": [strip_cookie.clone(), app.clone()],
            "terminal": true,
        }));
    }
    // Caddy's `forward_auth`, written out: a 2xx lets the request through
    // with the user; anything else is the answer.
    let user = format!("{{http.reverse_proxy.header.{GATE_USER_HEADER}}}");
    routes.push(json!({
        "handle": [
            {
                "handler": "reverse_proxy",
                "upstreams": dial,
                "rewrite": { "method": "GET", "uri": "/check" },
                "headers": {
                    "request": {
                        "set": {
                            "X-Forwarded-Host": ["{http.request.host}"],
                            "X-Forwarded-Method": ["{http.request.method}"],
                            "X-Forwarded-Uri": ["{http.request.uri}"],
                        },
                    },
                },
                "handle_response": [{
                    "match": { "status_code": [2] },
                    "routes": [
                        { "handle": [{ "handler": "vars" }] },
                        { "handle": [{ "handler": "headers", "request": { "delete": USER_HEADER_NAMES } }] },
                        {
                            "match": [{ "not": [{ "vars": { user.clone(): [""] } }] }],
                            "handle": [{
                                "handler": "headers",
                                "request": { "set": { GATE_USER_HEADER: [user] } },
                            }],
                        },
                    ],
                }],
            },
            strip_cookie,
            app,
        ],
    }));
    json!({ "handler": "subroute", "routes": routes })
}

fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Caddy's admin API, over its unix socket.
mod admin {
    use std::{path::Path, time::Duration};

    use super::Load;

    /// Why an answer of Caddy's was not read.
    #[derive(Debug)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub enum Unread {
        /// It is longer than the limit.
        TooLarge,
        /// Caddy did not answer, or refused: why.
        Failed(String),
    }

    impl From<Unread> for Load {
        fn from(unread: Unread) -> Self {
            match unread {
                Unread::TooLarge => Load::Unreachable("Caddy's answer is too long".into()),
                Unread::Failed(message) => Load::Unreachable(message),
            }
        }
    }

    /// Sends `body` to `path`. With `force`, Caddy loads a configuration
    /// even when it runs the same one already (`Cache-Control:
    /// must-revalidate`).
    #[cfg(unix)]
    pub async fn post(
        socket: &Path,
        path: &str,
        body: &serde_json::Value,
        timeout: Duration,
        force: bool,
    ) -> Result<(), Load> {
        let body = bytes::Bytes::from(body.to_string());
        let answer = tokio::time::timeout(
            timeout,
            send_limited(socket, hyper::Method::POST, path, body, 1 << 20, force),
        )
        .await
        .map_err(|_| Load::Unreachable("Caddy did not answer in time".into()))??;
        let (status, body) = answer;
        if status.is_success() {
            return Ok(());
        }
        Err(Load::Refused(refusal(&body)))
    }

    #[cfg(unix)]
    pub async fn get(socket: &Path, path: &str) -> Result<(), Load> {
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            send(socket, hyper::Method::GET, path, bytes::Bytes::new()),
        )
        .await
        .map_err(|_| Load::Unreachable("Caddy did not answer in time".into()))??;
        if answer.0.is_success() {
            Ok(())
        } else {
            Err(Load::Refused(refusal(&answer.1)))
        }
    }

    /// The text Caddy answers to `GET path`, up to `limit` bytes.
    #[cfg(unix)]
    pub async fn read(
        socket: &Path,
        path: &str,
        timeout: Duration,
        limit: usize,
    ) -> Result<String, Unread> {
        let (status, body) = tokio::time::timeout(
            timeout,
            send_limited(
                socket,
                hyper::Method::GET,
                path,
                bytes::Bytes::new(),
                limit,
                false,
            ),
        )
        .await
        .map_err(|_| Unread::Failed("Caddy did not answer in time".into()))??;
        if !status.is_success() {
            return Err(Unread::Failed(refusal(&body)));
        }
        String::from_utf8(body.to_vec()).map_err(|e| Unread::Failed(e.to_string()))
    }

    #[cfg(unix)]
    async fn send(
        socket: &Path,
        method: hyper::Method,
        path: &str,
        body: bytes::Bytes,
    ) -> Result<(hyper::StatusCode, bytes::Bytes), Load> {
        send_limited(socket, method, path, body, 1 << 20, false)
            .await
            .map_err(Load::from)
    }

    #[cfg(unix)]
    async fn send_limited(
        socket: &Path,
        method: hyper::Method,
        path: &str,
        body: bytes::Bytes,
        limit: usize,
        force: bool,
    ) -> Result<(hyper::StatusCode, bytes::Bytes), Unread> {
        use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
        use hyper_util::rt::TokioIo;

        let unreachable = |err: &dyn std::fmt::Display| Unread::Failed(err.to_string());
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|e| unreachable(&e))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| unreachable(&e))?;
        let connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        // The socket checks no origin; an empty Host is still refused.
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, "localhost")
            .header(hyper::header::CONTENT_TYPE, "application/json");
        if force {
            request = request.header(hyper::header::CACHE_CONTROL, "must-revalidate");
        }
        let request = request.body(Full::new(body)).map_err(|e| unreachable(&e))?;
        let result = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| unreachable(&e))?;
            let status = response.status();
            let body = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map_err(|e| {
                    if e.is::<LengthLimitError>() {
                        Unread::TooLarge
                    } else {
                        unreachable(&e)
                    }
                })?
                .to_bytes();
            Ok((status, body))
        }
        .await;
        connection.abort();
        result
    }

    #[cfg(not(unix))]
    pub async fn post(
        _socket: &Path,
        _path: &str,
        _body: &serde_json::Value,
        _timeout: Duration,
        _force: bool,
    ) -> Result<(), Load> {
        Err(Load::Unreachable(
            "Caddy is reached through a unix socket".into(),
        ))
    }

    #[cfg(not(unix))]
    pub async fn get(_socket: &Path, _path: &str) -> Result<(), Load> {
        Err(Load::Unreachable(
            "Caddy is reached through a unix socket".into(),
        ))
    }

    #[cfg(not(unix))]
    pub async fn read(
        _socket: &Path,
        _path: &str,
        _timeout: Duration,
        _limit: usize,
    ) -> Result<String, Unread> {
        Err(Unread::Failed(
            "Caddy is reached through a unix socket".into(),
        ))
    }

    /// What Caddy said when refusing: its `error`, or its answer.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn refusal(body: &[u8]) -> String {
        #[derive(serde::Deserialize)]
        struct Refusal {
            error: String,
        }
        match serde_json::from_slice::<Refusal>(body) {
            Ok(r) => r.error,
            Err(_) => String::from_utf8_lossy(body).trim().to_owned(),
        }
    }
}

#[cfg(test)]
mod tests;
