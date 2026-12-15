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
//! Until the ban's end: while the agent is away from the hub, it loads Caddy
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
            let ended_by = Timestamp::now() - ENDED_BANS_EVERY;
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
    refuse_banned(&mut caddy, &config.banned, Timestamp::now());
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

/// Gives the banned addresses no answer until their end, as of `now`, on
/// both servers and every name, ahead of any route. Behind Cloudflare
/// (`trust_cdn`), the client is the visitor its edge names. Only addresses
/// get into the matcher.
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
mod tests {
    use super::*;

    /// The configuration of routes to ports of the server alone.
    fn caddy_config(routes: &[ProxyRoute], tunnel: Option<&ProxyTunnel>, ports: &Ports) -> Value {
        super::caddy_config(routes, tunnel, ports, &Upstreams::default())
    }

    #[test]
    fn keeps_the_access_log_when_the_routes_are_loaded_again() {
        let config = ProxyConfig {
            enabled: true,
            routes: vec![route("app.example.com", 8080)],
            access_log: true,
            ..ProxyConfig::default()
        };
        let on = caddy_for(&config, &Upstreams::default(), false);
        assert!(on["logging"]["logs"].get("access").is_some());
        let config = ProxyConfig {
            access_log: false,
            ..config
        };
        assert!(
            caddy_for(&config, &Upstreams::default(), false)
                .get("logging")
                .is_none()
        );
    }

    #[test]
    fn counts_requests_by_name_when_the_hub_asks() {
        let config = ProxyConfig {
            enabled: true,
            routes: vec![route("app.example.com", 8080)],
            traffic: true,
            ..ProxyConfig::default()
        };
        let on = caddy_for(&config, &Upstreams::default(), false);
        assert_eq!(on["apps"]["http"]["metrics"], json!({ "per_host": true }));
        let off = ProxyConfig {
            traffic: false,
            ..config
        };
        assert!(
            caddy_for(&off, &Upstreams::default(), false)["apps"]["http"]
                .get("metrics")
                .is_none()
        );
    }

    /// Caddy counts a request under the first handler of each route it goes
    /// through: every route that serves a name starts with the one the agent
    /// reads (`traffic::COUNTED_HANDLER`); the others answer nothing, or only
    /// mark the request without serving it.
    #[test]
    fn every_route_serving_a_name_starts_with_the_counted_handler() {
        let mut capped = route("upload.example.com", 8083);
        capped.max_request_mb = Some(5);
        let mut redirected = route("old.example.com", 0);
        redirected.redirect = Some(DomainRedirect {
            to: "https://new.example.com/".into(),
            permanent: true,
            keep_path: true,
        });
        let config = ProxyConfig {
            enabled: true,
            routes: vec![
                route("app.example.com", 8080),
                protected("admin.example.com", 8081, &["/health"], false),
                protected("closed.example.com", 8082, &[], true),
                relayed("inside.example.com", 8084),
                limited("office.example.com", 8085, &["10.0.0.0/8"]),
                capped,
                redirected,
                route("*.example.org", 8086),
            ],
            gate_url: Some("https://hub.example.com/gate".into()),
            tunnel: Some(tunnel()),
            access_log: true,
            traffic: true,
            ..ProxyConfig::default()
        };
        let caddy = caddy_for(&config, &Upstreams::default(), false);
        let routes = caddy["apps"]["http"]["servers"]["https"]["routes"]
            .as_array()
            .unwrap();
        let mut counted = 0;
        for r in routes {
            let first = &r["handle"][0];
            let aborts = first["handler"] == "static_response" && first["abort"] == true;
            let marks = first["handler"] == "vars" && r.get("terminal").is_none();
            if !aborts && !marks {
                assert_eq!(first["handler"], traffic::COUNTED_HANDLER, "{r}");
                counted += 1;
            }
        }
        // Every route but the closed one.
        assert_eq!(counted, 7);
    }

    #[test]
    fn issues_every_certificate_from_the_local_ca_when_asked() {
        let config = ProxyConfig {
            enabled: true,
            routes: vec![route("app.example.com", 8080), route("*.example.org", 8081)],
            ..ProxyConfig::default()
        };
        let acme = caddy_for(&config, &Upstreams::default(), false);
        assert_eq!(
            acme["apps"]["tls"]["automation"]["policies"],
            json!([{ "subjects": ["*.example.org"], "on_demand": true }])
        );
        let local = caddy_for(&config, &Upstreams::default(), true);
        let internal = json!([{ "module": "internal" }]);
        assert_eq!(
            local["apps"]["tls"]["automation"]["policies"],
            json!([
                { "subjects": ["*.example.org"], "on_demand": true, "issuers": internal },
                { "issuers": internal },
            ])
        );
        // The same names, on demand under the wildcard as before.
        assert_eq!(
            local["apps"]["tls"]["certificates"],
            acme["apps"]["tls"]["certificates"]
        );
        assert_eq!(
            local["apps"]["tls"]["automation"]["on_demand"],
            acme["apps"]["tls"]["automation"]["on_demand"]
        );

        // Names alone: the policy that lists none takes them.
        let names = ProxyConfig {
            routes: vec![route("app.example.com", 8080)],
            ..config.clone()
        };
        let local = caddy_for(&names, &Upstreams::default(), true);
        assert_eq!(
            local["apps"]["tls"]["automation"],
            json!({ "policies": [{ "issuers": internal }] })
        );

        // No name, no certificate to issue.
        let empty = ProxyConfig {
            routes: Vec::new(),
            ..config
        };
        let local = caddy_for(&empty, &Upstreams::default(), true);
        assert!(local["apps"].get("tls").is_none());
    }

    fn route(hostname: &str, port: u16) -> ProxyRoute {
        ProxyRoute {
            hostname: hostname.into(),
            port,
            gate: None,
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        }
    }

    fn protected(hostname: &str, port: u16, open_paths: &[&str], closed: bool) -> ProxyRoute {
        ProxyRoute {
            gate: Some(RouteGate {
                open_paths: open_paths.iter().map(|p| (*p).to_owned()).collect(),
                closed,
                tunnel: false,
            }),
            ..route(hostname, port)
        }
    }

    fn sample() -> Value {
        caddy_config(
            &[
                route("app.example.com", 8080),
                route("api.example.org", 3000),
                route("*.example.com", 4000),
            ],
            None,
            &PORTS,
        )
    }

    #[test]
    fn listens_for_admin_on_a_private_socket_only() {
        let config = sample();
        assert_eq!(
            config["admin"],
            json!({ "listen": "unix//hinoko/admin/caddy.sock|0600" })
        );
        // No server listens on Caddy's default admin address either.
        let text = config.to_string();
        assert!(!text.contains("2019\""), "{text}");
        assert!(!text.contains("localhost:"), "{text}");
        let mut listens: Vec<&str> = config["apps"]["http"]["servers"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|s| s["listen"].as_array().unwrap())
            .map(|l| l.as_str().unwrap())
            .collect();
        listens.sort_unstable();
        assert_eq!(listens, ["127.0.0.1:20190", ":443", ":80"]);
    }

    #[test]
    fn routes_names_in_order_then_aborts() {
        let config = sample();
        let routes = config["apps"]["http"]["servers"]["https"]["routes"]
            .as_array()
            .unwrap();
        let hosts: Vec<&str> = routes
            .iter()
            .filter_map(|r| r["match"][0]["host"][0].as_str())
            .collect();
        assert_eq!(
            hosts,
            ["app.example.com", "api.example.org", "*.example.com"]
        );
        assert_eq!(
            routes[0]["handle"][1],
            json!({
                "handler": "reverse_proxy",
                "upstreams": [{ "dial": "127.0.0.1:8080" }],
                "headers": to_app_headers(),
                "stream_close_delay": stream_close_delay(),
            })
        );
        assert_eq!(
            routes[2]["handle"][1]["upstreams"][0]["dial"],
            "127.0.0.1:4000"
        );
        assert!(routes[..3].iter().all(|r| r["terminal"] == true));
        // Any other name: the connection is dropped, nothing is answered.
        let last = routes.last().unwrap();
        assert!(last.get("match").is_none());
        assert_eq!(
            last["handle"],
            json!([{ "handler": "static_response", "abort": true }])
        );
        let http = &config["apps"]["http"]["servers"]["http"]["routes"];
        assert_eq!(
            http[0]["match"][0]["host"],
            json!(["app.example.com", "api.example.org", "*.example.com"])
        );
        assert_eq!(http[0]["handle"][1]["status_code"], 308);
        assert_eq!(http[1], *last);
    }

    /// Caddy's replacer, as far as braces go: `\{` and `\}` are the braces
    /// themselves, any other `{...}` is a placeholder.
    fn unescape(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match (c, chars.peek()) {
                ('\\', Some('{' | '}')) => out.push(chars.next().unwrap()),
                ('{', _) | ('}', _) => panic!("placeholder left in {text:?}"),
                _ => out.push(c),
            }
        }
        out
    }

    fn headers(rows: &[(&str, &str)]) -> Vec<ResponseHeader> {
        rows.iter()
            .map(|(name, value)| ResponseHeader {
                name: (*name).into(),
                value: (*value).into(),
            })
            .collect()
    }

    #[test]
    fn sets_response_headers_on_the_apps_answers_only() {
        let mut open = route("www.example.com", 3000);
        open.headers = headers(&[
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ]);
        let mut gated = protected("admin.example.com", 8080, &["/health"], false);
        gated.headers = headers(&[("X-Frame-Options", "SAMEORIGIN")]);
        let plain = route("plain.example.com", 4000);
        let config = caddy_config(&[open, gated, plain], None, &PORTS);
        let https = &config["apps"]["http"]["servers"]["https"]["routes"];
        let set = &https[0]["handle"][1]["headers"]["response"]["set"];
        assert_eq!(
            *set,
            json!({ "X-Frame-Options": ["DENY"], "Referrer-Policy": ["no-referrer"] })
        );
        assert_eq!(https[0]["handle"][1]["handler"], "reverse_proxy");
        // The route's own handler only hides what the proxy says of itself.
        assert!(https[0]["handle"][0]["response"].get("set").is_none());
        // A protected route: the app's handler after sign-in, and on open
        // paths; never the gate's own requests.
        let sub = &https[1]["handle"][1]["routes"];
        let callback = &sub[0]["handle"][0];
        assert!(callback["headers"].get("response").is_none());
        let open_paths = &sub[1]["handle"][1];
        assert_eq!(
            open_paths["headers"]["response"]["set"],
            json!({ "X-Frame-Options": ["SAMEORIGIN"] })
        );
        let check = &sub[2]["handle"][0];
        assert!(check["headers"].get("response").is_none());
        assert_eq!(
            sub[2]["handle"][2]["headers"]["response"]["set"],
            json!({ "X-Frame-Options": ["SAMEORIGIN"] })
        );
        // Without response headers, the handler only sets the request's.
        assert_eq!(
            https[2]["handle"][1],
            json!({
                "handler": "reverse_proxy",
                "upstreams": [{ "dial": "127.0.0.1:4000" }],
                "headers": to_app_headers(),
                "stream_close_delay": stream_close_delay(),
            })
        );
        // The redirect and the abort route set nothing.
        let text = serde_json::to_string(&config["apps"]["http"]["servers"]["http"]).unwrap();
        assert!(!text.contains("X-Frame-Options"));
    }

    #[test]
    fn escapes_braces_so_a_value_is_taken_literally() {
        for value in [
            "{env.SECRET}",
            "{file./etc/passwd}",
            "{http.request.host}",
            "}{",
            r#"{"group":"a","max_age":10}"#,
            r"back\slash \{ keeps",
            "no braces at all",
        ] {
            let mut r = route("www.example.com", 3000);
            r.headers = headers(&[("Report-To", value)]);
            let config = caddy_config(&[r], None, &PORTS);
            let set = &config["apps"]["http"]["servers"]["https"]["routes"][0]["handle"][1]["headers"]
                ["response"]["set"]["Report-To"][0];
            assert_eq!(unescape(set.as_str().unwrap()), value);
        }
    }

    #[test]
    fn deletes_every_spelling_that_folds_to_the_user_header() {
        let fold = |n: &str| n.replace('_', "-").to_ascii_lowercase();
        let mut names = USER_HEADER_NAMES;
        for name in names {
            assert_eq!(fold(name), fold(GATE_USER_HEADER));
        }
        assert!(names.contains(&GATE_USER_HEADER));
        names.sort();
        assert!(names.windows(2).all(|w| w[0] != w[1]));
    }

    #[test]
    fn deletes_every_spelling_that_folds_to_the_token_header() {
        let fold = |n: &str| n.replace('_', "-").to_ascii_lowercase();
        let mut names = TOKEN_HEADER_NAMES;
        for name in names {
            assert_eq!(fold(name), fold(GATE_TOKEN_HEADER));
        }
        assert!(names.contains(&GATE_TOKEN_HEADER));
        names.sort();
        assert!(names.windows(2).all(|w| w[0] != w[1]));
    }

    #[test]
    fn deletes_every_underscore_spelling_of_the_headers_it_sets() {
        let headers = to_app_headers();
        let set = headers["request"]["set"].as_object().unwrap();
        let deleted: Vec<&str> = headers["request"]["delete"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for name in set.keys() {
            // Every spelling mixing `-` and `_` apart from the set one.
            let parts: Vec<&str> = name.split('-').collect();
            let seps = parts.len() - 1;
            for mask in 1..(1u32 << seps) {
                let mut spelling = parts[0].to_string();
                for (i, part) in parts[1..].iter().enumerate() {
                    spelling.push(if mask >> i & 1 == 1 { '_' } else { '-' });
                    spelling.push_str(part);
                }
                assert!(deleted.contains(&spelling.as_str()), "{spelling}");
            }
            assert!(!deleted.contains(&name.as_str()), "{name}");
        }
        let mut sorted = deleted.clone();
        sorted.sort();
        assert!(sorted.windows(2).all(|w| w[0] != w[1]));
    }

    #[test]
    fn says_nothing_of_itself() {
        let config = sample();
        let https = &config["apps"]["http"]["servers"]["https"];
        for route in https["routes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r.get("match").is_some())
        {
            assert_eq!(
                route["handle"][0],
                json!({
                    "handler": "headers",
                    "request": { "delete": ["X-Hinoko-User", "X_Hinoko_User", "X-Hinoko_User", "X_Hinoko-User"] },
                    "response": { "delete": ["Server", "Via"], "deferred": true },
                })
            );
        }
        assert_eq!(
            https["errors"]["routes"][0]["handle"][0]["response"]["delete"],
            json!(["Server", "Via"])
        );
        assert_eq!(
            config["apps"]["http"]["servers"]["http"]["routes"][0]["handle"][0]["response"]["delete"],
            json!(["Server", "Via"])
        );
    }

    /// Every handler forwarding to an app (not to the gate's socket).
    fn app_handlers<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
        match value {
            Value::Object(map) => {
                let dial = value["upstreams"][0]["dial"].as_str().unwrap_or_default();
                if map.get("handler") == Some(&json!("reverse_proxy")) && dial.starts_with("127.") {
                    found.push(value);
                }
                map.values().for_each(|v| app_handlers(v, found));
            }
            Value::Array(items) => items.iter().for_each(|v| app_handlers(v, found)),
            _ => {}
        }
    }

    #[test]
    fn delays_closing_streams_after_a_reload() {
        let config = sample();
        let mut handlers = Vec::new();
        app_handlers(&config, &mut handlers);
        assert_eq!(handlers.len(), 3);
        for handler in handlers {
            assert_eq!(handler["stream_close_delay"], "86400s");
        }
    }

    #[test]
    fn tells_every_app_the_visitors_address() {
        let config = caddy_config(
            &[
                route("plain.example.com", 8001),
                route("*.example.com", 8002),
                protected("gated.example.com", 8003, &["/health"], false),
                relayed("admin.example.com", 8004),
                relayed("*.internal.example", 8005),
            ],
            Some(&tunnel()),
            &PORTS,
        );
        let mut found = Vec::new();
        app_handlers(&config, &mut found);
        // Plain, wildcard, gated (open paths and signed in), relayed.
        assert!(found.len() >= 6, "{}", found.len());
        for handler in found {
            assert_eq!(
                handler["headers"],
                json!({
                    "request": {
                        "set": {
                            "X-Real-IP": ["{http.request.remote.host}"],
                            "X-Forwarded-For": ["{http.request.remote.host}"],
                            "X-Forwarded-Proto": ["{http.request.scheme}"],
                            "X-Forwarded-Host": ["{http.request.hostport}"],
                        },
                        "delete": [
                            "X-Hinoko-Token", "X_Hinoko_Token", "X-Hinoko_Token", "X_Hinoko-Token",
                            "X_Real_IP", "X-Real_IP", "X_Real-IP",
                            "X_Forwarded_For", "X-Forwarded_For", "X_Forwarded-For",
                            "X_Forwarded_Proto", "X-Forwarded_Proto", "X_Forwarded-Proto",
                            "X_Forwarded_Host", "X-Forwarded_Host", "X_Forwarded-Host",
                        ],
                    },
                }),
                "{handler}"
            );
        }
        // Caddy then trusts no proxy: the address is the connection's, or the
        // visitor's through the hub's PROXY header, never one they send. When
        // it trusts Cloudflare for allowed addresses, the headers above stay.
        let text = config.to_string();
        assert!(!text.contains("trusted_proxies"), "{text}");
        assert!(!text.contains("client_ip_headers"), "{text}");
        assert_eq!(
            config["apps"]["http"]["servers"]["https"]["listener_wrappers"][0]["allow"],
            json!(["10.73.0.1/32"])
        );
    }

    #[test]
    fn gets_certificates_for_names_and_on_demand_under_wildcards() {
        let config = sample();
        let tls = &config["apps"]["tls"];
        assert_eq!(
            tls["certificates"]["automate"],
            json!(["app.example.com", "api.example.org"])
        );
        assert_eq!(
            tls["automation"]["policies"],
            json!([{ "subjects": ["*.example.com"], "on_demand": true }])
        );
        assert_eq!(
            tls["automation"]["on_demand"]["permission"],
            json!({ "module": "http", "endpoint": "http://127.0.0.1:20190/allowed" })
        );
        let permission = &config["apps"]["http"]["servers"]["permission"];
        assert_eq!(permission["listen"], json!(["127.0.0.1:20190"]));
        assert_eq!(permission["automatic_https"], json!({ "disable": true }));
        let routes = permission["routes"].as_array().unwrap();
        assert_eq!(
            routes[0]["match"][0]["query"]["domain"],
            json!(["app.example.com", "api.example.org"])
        );
        assert_eq!(
            routes[1]["match"][0]["vars_regexp"]["{http.request.uri.query.domain}"]["pattern"],
            r"(?i)^[a-z0-9-]+\.(?:example\.com)$"
        );
        assert_eq!(routes[2]["handle"][0]["status_code"], 403);
        assert_eq!(
            config["apps"]["pki"]["certificate_authorities"]["local"]["install_trust"],
            false
        );
    }

    #[test]
    fn asks_the_gate_in_front_of_a_protected_route() {
        let config = caddy_config(
            &[
                protected(
                    "admin.example.com",
                    8080,
                    &["/health", "/api/public"],
                    false,
                ),
                route("www.example.com", 3000),
            ],
            None,
            &PORTS,
        );
        let routes = &config["apps"]["http"]["servers"]["https"]["routes"];
        let gated = &routes[0]["handle"][1];
        assert_eq!(gated["handler"], "subroute");
        let inner = gated["routes"].as_array().unwrap();
        assert_eq!(inner.len(), 3);
        let socket = json!([{ "dial": "unix//hinoko/gate/gate.sock" }]);

        // The callback path is the gate's: the app never sees it.
        assert_eq!(
            inner[0]["match"],
            json!([{ "path": ["/.hinoko/callback"] }])
        );
        assert_eq!(inner[0]["handle"][0]["upstreams"], socket);
        assert_eq!(
            inner[0]["handle"][0]["rewrite"],
            json!({ "uri": "/callback" })
        );
        assert_eq!(inner[0]["terminal"], true);

        // Open paths, and what is below them, go straight to the app.
        assert_eq!(
            inner[1]["match"],
            json!([{ "path": ["/health", "/health/*", "/api/public", "/api/public/*"] }])
        );
        assert_eq!(
            inner[1]["handle"][1]["upstreams"][0]["dial"],
            "127.0.0.1:8080"
        );

        // Anything else: the gate first, then the app with the user.
        let check = &inner[2]["handle"][0];
        assert!(inner[2].get("match").is_none());
        assert_eq!(check["upstreams"], socket);
        assert_eq!(
            check["rewrite"],
            json!({ "method": "GET", "uri": "/check" })
        );
        assert_eq!(
            check["headers"]["request"]["set"]["X-Forwarded-Uri"],
            json!(["{http.request.uri}"])
        );
        assert_eq!(
            check["handle_response"][0]["match"],
            json!({ "status_code": [2] })
        );
        // The gate's answer starts from no user, whatever the visitor sent.
        assert_eq!(
            check["handle_response"][0]["routes"][1]["handle"][0]["request"]["delete"],
            json!([
                "X-Hinoko-User",
                "X_Hinoko_User",
                "X-Hinoko_User",
                "X_Hinoko-User"
            ])
        );
        assert_eq!(
            check["handle_response"][0]["routes"][2]["handle"][0]["request"]["set"],
            json!({ "X-Hinoko-User": ["{http.reverse_proxy.header.X-Hinoko-User}"] })
        );
        let cookie = &inner[2]["handle"][1]["request"]["replace"]["Cookie"];
        assert_eq!(cookie.as_array().unwrap().len(), 2);
        assert_eq!(
            inner[2]["handle"][2]["upstreams"][0]["dial"],
            "127.0.0.1:8080"
        );
        // The gate reads the access token; the app, on open paths or past
        // the gate, never gets it.
        assert!(check["headers"]["request"].get("delete").is_none());
        for app in [&inner[1]["handle"][1], &inner[2]["handle"][2]] {
            assert_eq!(
                app["headers"]["request"]["delete"][0],
                json!("X-Hinoko-Token")
            );
        }

        // Visitors cannot say who they are, protected or not.
        for route in &routes.as_array().unwrap()[..2] {
            assert_eq!(
                route["handle"][0]["request"]["delete"],
                json!([
                    "X-Hinoko-User",
                    "X_Hinoko_User",
                    "X-Hinoko_User",
                    "X_Hinoko-User"
                ])
            );
        }
        assert_eq!(routes[1]["handle"][1]["handler"], "reverse_proxy");
        // Still routed and certified like any name.
        assert_eq!(
            config["apps"]["tls"]["certificates"]["automate"],
            json!(["admin.example.com", "www.example.com"])
        );
    }

    #[test]
    fn closes_a_closed_route_like_a_name_not_routed() {
        let config = caddy_config(
            &[
                protected("admin.example.com", 8080, &["/health"], true),
                route("www.example.com", 3000),
                route("*.example.com", 4000),
                protected("*.internal.example", 5000, &[], true),
            ],
            None,
            &PORTS,
        );
        let https = &config["apps"]["http"]["servers"]["https"];
        let routes = https["routes"].as_array().unwrap();
        // Dropped before the wildcard above it could take it.
        assert_eq!(
            routes[0]["match"],
            json!([{ "host": ["admin.example.com"] }])
        );
        assert_eq!(
            routes[0]["handle"],
            json!([{ "handler": "static_response", "abort": true }])
        );
        assert_eq!(routes[3]["handle"], routes[0]["handle"]);
        assert!(!config.to_string().contains("gate.sock"));
        // No certificate: not automated, nor on demand.
        assert_eq!(
            https["automatic_https"]["skip"],
            json!(["admin.example.com", "*.internal.example"])
        );
        let tls = &config["apps"]["tls"];
        assert_eq!(tls["certificates"]["automate"], json!(["www.example.com"]));
        assert_eq!(
            tls["automation"]["policies"][0]["subjects"],
            json!(["*.example.com"])
        );
        let permission = config["apps"]["http"]["servers"]["permission"]["routes"]
            .as_array()
            .unwrap();
        assert_eq!(
            permission[0]["match"][0]["query"]["domain"],
            json!(["admin.example.com"])
        );
        assert_eq!(permission[0]["handle"][0]["status_code"], 403);
        assert_eq!(
            permission[1]["match"][0]["query"]["domain"],
            json!(["www.example.com"])
        );
        // Nor a redirect on port 80.
        assert_eq!(
            config["apps"]["http"]["servers"]["http"]["routes"][0]["match"][0]["host"],
            json!(["www.example.com", "*.example.com"])
        );
    }

    fn relayed(hostname: &str, port: u16) -> ProxyRoute {
        ProxyRoute {
            gate: Some(RouteGate {
                open_paths: vec!["/health".into()],
                closed: true,
                tunnel: true,
            }),
            ..route(hostname, port)
        }
    }

    fn tunnel() -> ProxyTunnel {
        let cert = |hostname: &str| hinoko_protocol::TunnelCertificate {
            hostname: hostname.into(),
            certificate: format!("CERT {hostname}"),
            key: format!("KEY {hostname}"),
        };
        ProxyTunnel {
            relay: "10.73.0.1".into(),
            subnet: "10.73.0.0/24".into(),
            certificates: vec![cert("admin.example.com"), cert("*.internal.example")],
        }
    }

    #[test]
    fn serves_a_relayed_route_to_the_hubs_visitors_alone() {
        let routes = [
            relayed("admin.example.com", 8080),
            route("www.example.com", 3000),
            route("*.example.com", 4000),
            relayed("*.internal.example", 5000),
        ];
        let tunnel = tunnel();
        let config = caddy_config(&routes, Some(&tunnel), &PORTS);
        let https = &config["apps"]["http"]["servers"]["https"];
        let served = https["routes"].as_array().unwrap();
        // Through the gate, for the tunnel's addresses; dropped for anyone
        // else, before the wildcard above it could take it.
        assert_eq!(
            served[0]["match"],
            json!([{ "host": ["admin.example.com"], "remote_ip": { "ranges": ["10.73.0.0/24"] } }])
        );
        assert!(served[0].to_string().contains("gate.sock"));
        assert_eq!(
            served[1]["match"],
            json!([{ "host": ["admin.example.com"] }])
        );
        assert_eq!(
            served[1]["handle"],
            json!([{ "handler": "static_response", "abort": true }])
        );
        assert_eq!(served[4]["match"][0]["host"], json!(["*.internal.example"]));
        assert_eq!(served[5]["handle"], served[1]["handle"]);

        // Its certificate to the tunnel's addresses, none to anyone else.
        assert_eq!(
            https["tls_connection_policies"],
            json!([
                {
                    "match": {
                        "sni": ["admin.example.com", "*.internal.example"],
                        "remote_ip": { "ranges": ["10.73.0.0/24"] },
                    },
                    "certificate_selection": { "any_tag": ["hinoko-tunnel"] },
                },
                {
                    "match": { "sni": ["admin.example.com", "*.internal.example"] },
                    "certificate_selection": { "any_tag": ["hinoko-none"] },
                },
                {},
            ])
        );
        let loaded = &config["apps"]["tls"]["certificates"]["load_pem"];
        assert_eq!(loaded.as_array().unwrap().len(), 2);
        assert_eq!(
            loaded[0],
            json!({ "certificate": "CERT admin.example.com", "key": "KEY admin.example.com", "tags": ["hinoko-tunnel"] })
        );
        // From the hub's certificates only: no public authority is asked.
        assert_eq!(
            https["automatic_https"]["skip"],
            json!(["admin.example.com", "*.internal.example"])
        );
        assert_eq!(
            config["apps"]["tls"]["certificates"]["automate"],
            json!(["www.example.com"])
        );
        // Who the visitor is, from the hub alone.
        assert_eq!(
            https["listener_wrappers"],
            json!([
                {
                    "wrapper": "proxy_protocol",
                    "timeout": "5s",
                    "allow": ["10.73.0.1/32"],
                    "fallback_policy": "skip",
                },
                { "wrapper": "tls" },
            ])
        );
        // Nor a redirect on port 80, nor on-demand certificates.
        assert_eq!(
            config["apps"]["http"]["servers"]["http"]["routes"][0]["match"][0]["host"],
            json!(["www.example.com", "*.example.com"])
        );
        let permission = config["apps"]["http"]["servers"]["permission"]["routes"]
            .as_array()
            .unwrap();
        // The closed name under a wildcard is refused; the closed wildcard
        // is not among those allowed.
        assert_eq!(
            permission[0]["match"][0]["query"]["domain"],
            json!(["admin.example.com"])
        );
        assert_eq!(permission[0]["handle"][0]["status_code"], 403);
        assert!(!permission.last().unwrap().to_string().contains("internal"));

        // Without the hub's tunnel, they stay closed.
        let closed = caddy_config(&routes, None, &PORTS);
        let https = &closed["apps"]["http"]["servers"]["https"];
        assert_eq!(
            https["routes"][0]["match"],
            json!([{ "host": ["admin.example.com"] }])
        );
        assert_eq!(https["tls_connection_policies"], json!([{}]));
        assert!(https.get("listener_wrappers").is_none());
        assert!(
            closed["apps"]["tls"]["certificates"]
                .get("load_pem")
                .is_none()
        );
        assert!(!closed.to_string().contains("gate.sock"));
    }

    fn limited(hostname: &str, port: u16, allowed: &[&str]) -> ProxyRoute {
        ProxyRoute {
            allowed: allowed.iter().map(|a| (*a).to_owned()).collect(),
            ..route(hostname, port)
        }
    }

    #[test]
    fn gives_any_client_not_allowed_no_answer_on_both_ports() {
        let routes = [
            limited("app.example.com", 8080, &["203.0.113.0/24", "2001:db8::1"]),
            route("open.example.com", 3000),
            limited("*.example.com", 4000, &["198.51.100.7"]),
        ];
        let config = caddy_config(&routes, None, &PORTS);
        let https = config["apps"]["http"]["servers"]["https"]["routes"]
            .as_array()
            .unwrap();
        let abort = json!([{ "handler": "static_response", "abort": true }]);
        // Before the name's own route: nothing of it answers them.
        assert_eq!(
            https[0],
            json!({
                "match": [{
                    "host": ["app.example.com"],
                    "not": [{ "client_ip": { "ranges": ["203.0.113.0/24", "2001:db8::1"] } }],
                }],
                "handle": abort,
                "terminal": true,
            })
        );
        assert_eq!(https[1]["match"], json!([{ "host": ["app.example.com"] }]));
        assert_eq!(https[1]["handle"][1]["handler"], "reverse_proxy");
        assert_eq!(https[2]["match"], json!([{ "host": ["open.example.com"] }]));
        // A wildcard's leave the names routed on their own to their own limits.
        assert_eq!(
            https[3]["match"],
            json!([{
                "host": ["*.example.com"],
                "not": [
                    { "client_ip": { "ranges": ["198.51.100.7"] } },
                    { "host": ["app.example.com", "open.example.com"] },
                ],
            }])
        );
        assert_eq!(https[3]["handle"], abort);
        assert_eq!(https[4]["match"], json!([{ "host": ["*.example.com"] }]));
        assert_eq!(https[5]["handle"], abort);
        assert_eq!(https.len(), 6);
        // Not even the redirect to HTTPS.
        let http = config["apps"]["http"]["servers"]["http"]["routes"]
            .as_array()
            .unwrap();
        assert_eq!(http[0], https[0]);
        assert_eq!(http[1], https[3]);
        assert_eq!(http[2]["handle"][1]["status_code"], 308);
        assert_eq!(http[3]["handle"], abort);
        assert_eq!(http.len(), 4);
        // The client is the connection's address unless a CDN is trusted.
        assert!(
            config["apps"]["http"]["servers"]["https"]
                .get("trusted_proxies")
                .is_none()
        );
    }

    #[test]
    fn names_the_visitor_behind_cloudflare_from_its_ranges_alone() {
        let config = ProxyConfig {
            enabled: true,
            routes: vec![limited("app.example.com", 8080, &["203.0.113.7"])],
            trusted_proxies: vec!["173.245.48.0/20".into(), "2400:cb00::/32".into()],
            ..ProxyConfig::default()
        };
        let caddy = caddy_for(&config, &Upstreams::default(), false);
        for server in ["https", "http"] {
            let server = &caddy["apps"]["http"]["servers"][server];
            assert_eq!(
                server["trusted_proxies"],
                json!({ "source": "static", "ranges": ["173.245.48.0/20", "2400:cb00::/32"] })
            );
            assert_eq!(server["client_ip_headers"], json!(["CF-Connecting-IP"]));
        }
        let none = ProxyConfig {
            trusted_proxies: Vec::new(),
            ..config
        };
        let caddy = caddy_for(&none, &Upstreams::default(), false);
        assert!(
            caddy["apps"]["http"]["servers"]["https"]
                .get("client_ip_headers")
                .is_none()
        );
    }

    fn banned(address: &str, until: Timestamp) -> BannedAddress {
        BannedAddress {
            address: address.into(),
            until,
        }
    }

    #[test]
    fn gives_banned_addresses_no_answer_ahead_of_every_route() {
        let later = Timestamp::now() + time::Duration::hours(1);
        let config = ProxyConfig {
            enabled: true,
            routes: vec![route("app.example.com", 8080), route("*.example.org", 8081)],
            trusted_proxies: vec!["173.245.48.0/20".into()],
            banned: vec![
                banned("203.0.113.7", later),
                banned("::ffff:198.51.100.9", later),
                // Ended: no answer is refused any more.
                banned("203.0.113.8", Timestamp::now() - time::Duration::seconds(1)),
                // Never from the hub: only addresses reach the matcher.
                banned("{env.HOME}", later),
                banned("203.0.113.0/24", later),
            ],
            traffic: true,
            ..ProxyConfig::default()
        };
        let caddy = caddy_for(&config, &Upstreams::default(), false);
        let refused = json!({
            "match": [{ "client_ip": { "ranges": ["203.0.113.7", "198.51.100.9"] } }],
            "handle": [{ "handler": "static_response", "abort": true }],
            "terminal": true,
        });
        for server in ["https", "http"] {
            let server = &caddy["apps"]["http"]["servers"][server];
            assert_eq!(server["routes"][0], refused, "{server}");
            assert_eq!(
                server["routes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|r| **r == refused)
                    .count(),
                1
            );
            // The visitor Cloudflare names, not its edge.
            assert_eq!(server["client_ip_headers"], json!(["CF-Connecting-IP"]));
        }
        // No ban, no route.
        let none = caddy_for(
            &ProxyConfig {
                banned: Vec::new(),
                ..config
            },
            &Upstreams::default(),
            false,
        );
        let routes = none["apps"]["http"]["servers"]["https"]["routes"].to_string();
        assert!(!routes.contains("client_ip"), "{routes}");
    }

    #[test]
    fn loads_the_routes_again_without_the_bans_that_ended() {
        let now: Timestamp = "2026-12-14T10:00:00Z".parse().unwrap();
        let config = ProxyConfig {
            enabled: true,
            routes: vec![route("app.example.com", 8080)],
            banned: vec![
                banned("203.0.113.7", now - time::Duration::minutes(5)),
                banned("203.0.113.8", now + time::Duration::minutes(5)),
            ],
            ..ProxyConfig::default()
        };
        let left = without_ended_bans(Some(config.clone()), now).unwrap();
        assert_eq!(
            left.banned,
            [banned("203.0.113.8", now + time::Duration::minutes(5))]
        );
        assert_eq!(left.routes, config.routes);
        // Nothing ended, nothing asked yet, or a stopped proxy: nothing to load.
        assert_eq!(without_ended_bans(Some(left), now), None);
        assert_eq!(without_ended_bans(None, now), None);
        let stopped = ProxyConfig {
            enabled: false,
            ..config.clone()
        };
        assert_eq!(without_ended_bans(Some(stopped), now), None);
        // What Caddy gets leaves them out as soon as they end.
        let mut caddy = caddy_config(&config.routes, None, &PORTS);
        refuse_banned(&mut caddy, &config.banned, now);
        let routes = caddy["apps"]["http"]["servers"]["https"]["routes"].to_string();
        assert!(
            routes.contains("203.0.113.8") && !routes.contains("203.0.113.7"),
            "{routes}"
        );
    }

    #[test]
    fn applies_the_allowed_addresses_inside_the_tunnel_too() {
        let mut inside = relayed("admin.example.com", 8080);
        inside.allowed = vec!["10.73.0.5".into()];
        let mut shut = protected("shut.example.com", 8081, &[], true);
        shut.allowed = vec!["10.73.0.5".into()];
        let tunnel = tunnel();
        let config = caddy_config(&[inside, shut], Some(&tunnel), &PORTS);
        let https = config["apps"]["http"]["servers"]["https"]["routes"]
            .as_array()
            .unwrap();
        assert_eq!(
            https[0]["match"],
            json!([{ "host": ["admin.example.com"], "not": [{ "client_ip": { "ranges": ["10.73.0.5"] } }] }])
        );
        assert_eq!(
            https[1]["match"][0]["remote_ip"],
            json!({ "ranges": ["10.73.0.0/24"] })
        );
        assert_eq!(
            https[2]["match"],
            json!([{ "host": ["admin.example.com"] }])
        );
        // A name closed to everyone needs nothing more.
        assert_eq!(https[3]["match"], json!([{ "host": ["shut.example.com"] }]));
        assert_eq!(https.len(), 5);
        // Neither name is served on port 80.
        assert_eq!(
            config["apps"]["http"]["servers"]["http"]["routes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn caps_the_request_body_in_front_of_the_gate_and_the_app() {
        let mut open = route("upload.example.com", 3000);
        open.max_request_mb = Some(25);
        let mut gated = protected("admin.example.com", 8080, &["/hook"], false);
        gated.max_request_mb = Some(1);
        let plain = route("plain.example.com", 4000);
        let config = caddy_config(&[open, gated, plain], None, &PORTS);
        let https = &config["apps"]["http"]["servers"]["https"];
        let routes = &https["routes"];
        assert_eq!(
            routes[0]["handle"][1],
            json!({ "handler": "request_body", "max_size": 25 * 1024 * 1024 })
        );
        assert_eq!(routes[0]["handle"][2]["handler"], "reverse_proxy");
        // Open paths and requests let through by the gate alike.
        assert_eq!(routes[1]["handle"][1]["max_size"], 1024 * 1024);
        assert_eq!(routes[1]["handle"][2]["handler"], "subroute");
        assert_eq!(routes[2]["handle"].as_array().unwrap().len(), 2);
        // Too large: the error routes answer its status, `413`, alone.
        assert_eq!(
            https["errors"]["routes"][0]["handle"][1],
            json!({ "handler": "static_response", "status_code": "{http.error.status_code}" })
        );
        let mut largest = route("big.example.com", 3000);
        largest.max_request_mb = Some(10_240);
        let config = caddy_config(&[largest], None, &PORTS);
        assert_eq!(
            config["apps"]["http"]["servers"]["https"]["routes"][0]["handle"][1]["max_size"],
            10_737_418_240_u64
        );
    }

    fn to_container(hostname: &str, service: &str, port: u16) -> ProxyRoute {
        ProxyRoute {
            container: Some(hinoko_protocol::RouteContainer {
                working_dir: "/srv/app".into(),
                compose_project: None,
                service: service.into(),
            }),
            ..route(hostname, port)
        }
    }

    #[test]
    fn sends_routes_to_a_container_to_its_address_behind_the_gate_too() {
        let web = to_container("app.example.com", "web", 80);
        let upstreams: Upstreams = [(
            web.container.clone().unwrap(),
            vec!["172.18.0.5".to_owned()],
        )]
        .into_iter()
        .collect();
        let routes = [
            web,
            ProxyRoute {
                gate: protected("admin.example.com", 8080, &["/health"], false).gate,
                ..to_container("admin.example.com", "web", 8080)
            },
            to_container("gone.example.com", "worker", 80),
            route("port.example.com", 3000),
            to_container("*.example.com", "web", 80),
        ];
        let config = super::caddy_config(&routes, None, &PORTS, &upstreams);
        let https = config["apps"]["http"]["servers"]["https"]["routes"]
            .as_array()
            .unwrap();
        assert_eq!(
            https[0]["handle"][1],
            json!({
                "handler": "reverse_proxy",
                "upstreams": [{ "dial": "172.18.0.5:80" }],
                "headers": to_app_headers(),
                "stream_close_delay": stream_close_delay(),
            })
        );
        // Its open paths, and what the gate lets through.
        let gated = &https[1]["handle"][1]["routes"];
        assert_eq!(
            gated[1]["handle"][1]["upstreams"][0]["dial"],
            "172.18.0.5:8080"
        );
        assert_eq!(
            gated[2]["handle"][2]["upstreams"][0]["dial"],
            "172.18.0.5:8080"
        );
        // Not reached: nothing listens there, Caddy answers 502.
        assert_eq!(https[2]["handle"][1]["upstreams"][0]["dial"], "127.0.0.1:0");
        assert_eq!(
            https[3]["handle"][1]["upstreams"][0]["dial"],
            "127.0.0.1:3000"
        );
        assert_eq!(
            https[4]["handle"][1]["upstreams"][0]["dial"],
            "172.18.0.5:80"
        );
        // Named and certified like any route.
        assert_eq!(
            config["apps"]["tls"]["certificates"]["automate"],
            json!([
                "app.example.com",
                "admin.example.com",
                "gone.example.com",
                "port.example.com"
            ])
        );
        assert_eq!(
            config["apps"]["tls"]["automation"]["policies"][0]["subjects"],
            json!(["*.example.com"])
        );
    }

    #[test]
    fn spreads_a_route_over_every_container_of_its_service() {
        let web = to_container("app.example.com", "web", 80);
        let upstreams: Upstreams = [(
            web.container.clone().unwrap(),
            vec!["172.18.0.5".to_owned(), "172.18.0.6".to_owned()],
        )]
        .into_iter()
        .collect();
        let config = super::caddy_config(&[web], None, &PORTS, &upstreams);
        let handler = &config["apps"]["http"]["servers"]["https"]["routes"][0]["handle"][1];
        assert_eq!(
            handler["upstreams"],
            json!([{ "dial": "172.18.0.5:80" }, { "dial": "172.18.0.6:80" }])
        );
        assert_eq!(
            handler["load_balancing"]["selection_policy"],
            json!({ "policy": "round_robin" })
        );
        assert!(handler.get("health_checks").is_none());
    }

    #[test]
    fn keeps_a_visitor_on_one_container_of_a_sticky_route_only_when_it_is_spread() {
        let sticky = |hostname: &str, addresses: &[&str]| {
            let web = ProxyRoute {
                sticky: true,
                ..to_container(hostname, "web", 80)
            };
            let upstreams: Upstreams = [(
                web.container.clone().unwrap(),
                addresses.iter().map(|a| (*a).to_owned()).collect(),
            )]
            .into_iter()
            .collect();
            let config = super::caddy_config(&[web], None, &PORTS, &upstreams);
            config["apps"]["http"]["servers"]["https"]["routes"][0]["handle"][1].clone()
        };
        let spread = sticky("app.example.com", &["172.18.0.5", "172.18.0.6"]);
        // A session cookie, no `secret` (the value is not one) and no name that says what sets it, and
        // the next container round robin when the one it names is gone.
        assert_eq!(
            spread["load_balancing"]["selection_policy"],
            json!({
                "policy": "cookie",
                "name": "lb",
                "fallback": { "policy": "round_robin" },
            })
        );
        assert!(spread["load_balancing"]["selection_policy"]["max_age"].is_null());
        // Nothing to choose between with one container: no cookie.
        let single = sticky("app.example.com", &["172.18.0.5"]);
        assert!(single.get("load_balancing").is_none());
    }

    #[test]
    fn tells_where_the_containers_are_once_caddy_loaded_them() {
        let dir = std::env::temp_dir().join("hinoko-no-docker-here");
        let fs = HostFs::new(dir);
        let proxy = Proxy::new(Docker::new(fs.clone()), fs, Arc::default());
        let web = to_container("app.example.com", "web", 80);
        let lookup = Lookup {
            upstreams: [(web.container.unwrap(), vec!["172.18.0.5".to_owned()])]
                .into_iter()
                .collect(),
            reports: vec![hinoko_protocol::ContainerRoute {
                hostname: "app.example.com".into(),
                reach: hinoko_protocol::ContainerReach::Missing,
            }],
        };
        let running = ProxyStatus {
            state: ProxyState::Running,
            error: None,
            image: Some(DEFAULT_IMAGE.into()),
            containers: Vec::new(),
        };
        let told = proxy.loaded(running.clone(), lookup.clone());
        assert_eq!(told.containers, lookup.reports);
        let loaded = || proxy.loaded.lock().unwrap().clone();
        assert_eq!(loaded(), Some(lookup.upstreams.clone()));
        // Refused: Caddy keeps what it had.
        let refused = ProxyStatus {
            error: Some(ProxyError::Caddy {
                message: "bad".into(),
            }),
            ..running
        };
        assert!(
            proxy
                .loaded(refused, Lookup::default())
                .containers
                .is_empty()
        );
        assert_eq!(loaded(), Some(lookup.upstreams));
    }

    #[test]
    fn without_wildcards_has_no_on_demand_endpoint() {
        let config = caddy_config(&[route("app.example.com", 8080)], None, &PORTS);
        assert!(
            config["apps"]["http"]["servers"]
                .get("permission")
                .is_none()
        );
        assert!(config["apps"]["tls"].get("automation").is_none());
        let empty = caddy_config(&[], None, &PORTS);
        assert!(empty["apps"].get("tls").is_none());
        assert_eq!(
            empty["apps"]["http"]["servers"]["http"]["routes"],
            json!([{ "handle": [{ "handler": "static_response", "abort": true }] }])
        );
        assert_eq!(
            empty["admin"]["listen"],
            "unix//hinoko/admin/caddy.sock|0600"
        );
    }

    #[test]
    fn allows_one_label_under_several_wildcards() {
        let config = caddy_config(
            &[route("*.a-b.example", 1), route("*.example.org", 2)],
            None,
            &PORTS,
        );
        let routes = &config["apps"]["http"]["servers"]["permission"]["routes"];
        assert_eq!(
            routes[0]["match"][0]["vars_regexp"]["{http.request.uri.query.domain}"]["pattern"],
            r"(?i)^[a-z0-9-]+\.(?:a\-b\.example|example\.org)$"
        );
        assert_eq!(routes[1]["handle"][0]["status_code"], 403);
    }

    #[test]
    fn runs_locked_down() {
        let spec = container_spec(
            "caddy:2.11.9",
            &DataMount::Bind("/var/lib/hinoko/proxy".into()),
        );
        let host = &spec["HostConfig"];
        assert_eq!(host["NetworkMode"], "host");
        assert_eq!(host["RestartPolicy"]["Name"], "unless-stopped");
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges:true"]));
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["CapAdd"], json!(["NET_BIND_SERVICE"]));
        assert_eq!(host["ReadonlyRootfs"], true);
        assert_eq!(
            host["LogConfig"],
            json!({ "Type": "json-file", "Config": { "max-size": "20m", "max-file": "5" } })
        );
        assert_eq!(
            host["Mounts"],
            json!([{ "Type": "bind", "Source": "/var/lib/hinoko/proxy", "Target": "/hinoko" }])
        );
        assert!(host.get("Binds").is_none() && host.get("PortBindings").is_none());
        assert_eq!(spec["Labels"], json!({ "hinoko.role": "proxy" }));
        assert_eq!(
            spec["Cmd"],
            json!([
                "caddy",
                "run",
                "--resume",
                "--config",
                "/hinoko/config/bootstrap.json"
            ])
        );
        let volume = container_spec(
            "caddy:2",
            &DataMount::Volume {
                name: "hinoko_dev-host".into(),
                subpath: "var/lib/hinoko/proxy".into(),
            },
        );
        assert_eq!(
            volume["HostConfig"]["Mounts"][0]["VolumeOptions"],
            json!({ "Subpath": "var/lib/hinoko/proxy" })
        );
    }

    #[test]
    fn creates_again_a_container_that_keeps_all_its_output() {
        let log = |driver: &str, size: Option<&str>| crate::docker::LogConfig {
            driver: driver.into(),
            config: size.map(|s| [("max-size".to_owned(), s.to_owned())].into()),
        };
        let container = |log| Details {
            id: "abc".into(),
            state: ContainerState::Running,
            image: "caddy:2.11.9".into(),
            image_id: "sha256:c4dd".into(),
            labels: Default::default(),
            mounts: Vec::new(),
            log,
        };
        assert!(can_keep(
            &container(log("json-file", Some("20m"))),
            "caddy:2.11.9"
        ));
        // How an older agent made it.
        assert!(!can_keep(
            &container(log("json-file", None)),
            "caddy:2.11.9"
        ));
        assert!(!can_keep(
            &container(crate::docker::LogConfig::default()),
            "caddy:2.11.9"
        ));
        // The daemon or the user bounded it another way: left alone.
        assert!(can_keep(&container(log("local", None)), "caddy:2.11.9"));
        assert!(!can_keep(&container(log("local", None)), "caddy:2.11.10"));
    }

    #[test]
    fn default_image_is_pinned_by_digest() {
        let (reference, digest) = DEFAULT_IMAGE.split_once('@').unwrap();
        assert!(reference.starts_with("caddy:2."));
        let hex = digest.strip_prefix("sha256:").unwrap();
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
        // A container started from the bare tag is replaced once.
        let old = Details {
            id: "abc".into(),
            state: ContainerState::Running,
            image: reference.into(),
            image_id: "sha256:c4dd".into(),
            labels: Default::default(),
            mounts: Vec::new(),
            log: crate::docker::LogConfig {
                driver: "json-file".into(),
                config: Some([("max-size".to_owned(), "20m".to_owned())].into()),
            },
        };
        assert!(!can_keep(&old, DEFAULT_IMAGE));
    }

    #[test]
    fn finds_where_the_folder_comes_from() {
        let mount = |kind: &str, name: Option<&str>, source: &str, destination: &str| Mount {
            kind: kind.into(),
            name: name.map(Into::into),
            source: source.into(),
            destination: destination.into(),
        };
        let data = Path::new("/host/var/lib/hinoko/proxy");
        // Production: the server's root, bound.
        assert_eq!(
            mount_for(data, &[mount("bind", None, "/", "/host")]),
            Some(DataMount::Bind("/var/lib/hinoko/proxy".into()))
        );
        // Development: a volume, with the Docker socket bound inside it.
        assert_eq!(
            mount_for(
                data,
                &[
                    mount(
                        "volume",
                        Some("hinoko_dev-host"),
                        "/var/lib/docker/volumes/x/_data",
                        "/host"
                    ),
                    mount(
                        "bind",
                        None,
                        "/run/docker.sock",
                        "/host/var/run/docker.sock"
                    ),
                ]
            ),
            Some(DataMount::Volume {
                name: "hinoko_dev-host".into(),
                subpath: "var/lib/hinoko/proxy".into()
            })
        );
        // The closest mount wins.
        assert_eq!(
            mount_for(
                data,
                &[
                    mount("bind", None, "/", "/host"),
                    mount("bind", None, "/srv/hinoko-data/", "/host/var/lib/hinoko"),
                ]
            ),
            Some(DataMount::Bind("/srv/hinoko-data/proxy".into()))
        );
        // The root is the container's own: nothing to share.
        assert_eq!(
            mount_for(
                Path::new("/var/lib/hinoko/proxy"),
                &[mount("bind", None, "/", "/host")]
            ),
            None
        );
        assert_eq!(mount_for(data, &[mount("tmpfs", None, "", "/host")]), None);
    }

    #[test]
    fn finds_the_container_of_a_process() {
        let id = "a".repeat(64);
        assert_eq!(
            container_in_cgroup(&format!("0::/system.slice/docker-{id}.scope\n")),
            Some(id.clone())
        );
        assert_eq!(
            container_in_cgroup(&format!("12:pids:/docker/{id}\n")),
            Some(id)
        );
        assert_eq!(
            container_in_cgroup("0::/user.slice/user-1000.slice\n"),
            None
        );
    }

    #[test]
    fn reads_what_caddy_refused() {
        assert_eq!(
            admin::refusal(
                br#"{"error":"loading config: listen tcp :80: bind: address already in use"}"#
            ),
            "loading config: listen tcp :80: bind: address already in use"
        );
        assert_eq!(admin::refusal(b" 400 Bad Request\n"), "400 Bad Request");
    }

    #[test]
    fn hosts_in_a_container_never_listen_on_tcp_for_admin() {
        // The admin endpoint of the configuration it starts from, too.
        let dir = std::env::temp_dir().join(format!("hinoko-proxy-{}", uuid::Uuid::new_v4()));
        prepare(&dir).unwrap();
        let bootstrap: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("config/bootstrap.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            bootstrap,
            json!({ "admin": { "listen": "unix//hinoko/admin/caddy.sock|0600" } })
        );
        assert!(dir.join("data").is_dir() && dir.join("admin").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("admin"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn redirecting(hostname: &str, to: &str, permanent: bool, keep_path: bool) -> ProxyRoute {
        ProxyRoute {
            redirect: Some(DomainRedirect {
                to: to.into(),
                permanent,
                keep_path,
            }),
            ..route(hostname, 0)
        }
    }

    /// The handler answering the first route of the HTTPS server.
    fn first_answer(config: &Value) -> &Value {
        &config["apps"]["http"]["servers"]["https"]["routes"][0]["handle"][1]
    }

    #[test]
    fn answers_a_redirect_itself_and_gets_its_name_a_certificate() {
        let config = caddy_config(
            &[
                redirecting("www.example.com", "https://example.com/", true, true),
                redirecting(
                    "old.example.org",
                    "https://example.com/new?from=old",
                    false,
                    false,
                ),
                redirecting(
                    "*.legacy.example.com",
                    "https://example.com/legacy/",
                    true,
                    true,
                ),
            ],
            None,
            &PORTS,
        );
        let https = &config["apps"]["http"]["servers"]["https"]["routes"];
        assert_eq!(
            https[0]["handle"][1],
            json!({
                "handler": "static_response",
                "status_code": 308,
                "headers": { "Location": ["https://example.com{http.request.uri}"] },
            })
        );
        assert_eq!(
            https[1]["handle"][1],
            json!({
                "handler": "static_response",
                "status_code": 307,
                "headers": { "Location": ["https://example.com/new?from=old"] },
            })
        );
        assert_eq!(
            https[2]["handle"][1]["headers"]["Location"],
            json!(["https://example.com/legacy{http.request.uri}"])
        );
        // The server is never asked: no upstream at all.
        assert!(!config.to_string().contains("reverse_proxy"));
        // Certificates as for any name, and `http://` to `https://` first.
        assert_eq!(
            config["apps"]["tls"]["certificates"]["automate"],
            json!(["www.example.com", "old.example.org"])
        );
        assert_eq!(
            config["apps"]["tls"]["automation"]["policies"][0]["subjects"],
            json!(["*.legacy.example.com"])
        );
        let http = &config["apps"]["http"]["servers"]["http"]["routes"];
        assert_eq!(
            http[0]["match"][0]["host"],
            json!(["www.example.com", "old.example.org", "*.legacy.example.com"])
        );
    }

    #[test]
    fn takes_a_redirects_destination_literally() {
        let to = "https://example.com/?q={env.HOME}{file./etc/passwd}";
        let config = caddy_config(
            &[redirecting("www.example.com", to, true, false)],
            None,
            &PORTS,
        );
        let location = first_answer(&config)["headers"]["Location"][0]
            .as_str()
            .unwrap();
        assert_eq!(unescape(location), to);
        // Only the path asked for is a placeholder.
        let config = caddy_config(
            &[redirecting(
                "www.example.com",
                "https://example.com/{x}/",
                true,
                true,
            )],
            None,
            &PORTS,
        );
        assert_eq!(
            first_answer(&config)["headers"]["Location"],
            json!([r"https://example.com/\{x\}{http.request.uri}"])
        );
    }

    #[test]
    fn redirects_behind_the_gate_and_the_limits_without_response_headers() {
        let mut route = redirecting("www.example.com", "https://example.com/", true, true);
        route.gate = Some(RouteGate {
            open_paths: Vec::new(),
            closed: false,
            tunnel: false,
        });
        route.headers = headers(&[("X-Frame-Options", "DENY")]);
        route.allowed = vec!["203.0.113.0/24".into()];
        let config = caddy_config(&[route], None, &PORTS);
        let https = &config["apps"]["http"]["servers"]["https"]["routes"];
        // Anyone else gets no answer, not even the redirect.
        assert_eq!(
            https[0]["handle"],
            json!([{ "handler": "static_response", "abort": true }])
        );
        let gate = &https[1]["handle"][1];
        assert_eq!(gate["handler"], "subroute");
        let after_sign_in = gate["routes"].as_array().unwrap().last().unwrap();
        assert_eq!(after_sign_in["handle"][2]["status_code"], 308);
        assert!(!config.to_string().contains("X-Frame-Options"));
    }
}
