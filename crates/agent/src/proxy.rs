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
mod admin;
mod config;
mod traffic;

use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, ContainerState, PortHolder, ProxyConfig, ProxyError,
    ProxyRoute, ProxyState, ProxyStatus, Timestamp, TransportProtocol,
};
#[cfg(test)]
use hinoko_protocol::{
    BannedAddress, DomainRedirect, GATE_TOKEN_HEADER, GATE_USER_HEADER, ProxyTunnel,
    ResponseHeader, RouteGate,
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

use config::{STREAM_CLOSE_DELAY, TOKEN_HEADER_NAMES, caddy_for, is_closed, is_relayed};
#[cfg(test)]
use config::{USER_HEADER_NAMES, caddy_config, refuse_banned, stream_close_delay, to_app_headers};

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

/// `wanted`, when the proxy runs, without the bans that ended by `ended_by`;
/// none when no ban ended.
fn without_ended_bans(wanted: Option<ProxyConfig>, ended_by: Timestamp) -> Option<ProxyConfig> {
    let mut config = wanted.filter(|w| w.enabled)?;
    let before = config.banned.len();
    config.banned.retain(|b| b.until > ended_by);
    (config.banned.len() < before).then_some(config)
}

#[cfg(test)]
mod tests;
