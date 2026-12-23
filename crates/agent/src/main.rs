//! hinoko agent: runs on a server and streams its metrics to the hub.
//!
//! Configuration (environment):
//! - `HINOKO_HUB_URL`: hub agent endpoint, e.g. `wss://hinoko.example.com/api/agent`
//!   (`ws://` only to a private network or the VPN, unless `HINOKO_ALLOW_INSECURE_HUB=true`)
//! - `HINOKO_AGENT_TOKEN`: this server's own token, issued by `hinoko-hub token create`
//! - `HINOKO_SERVER_NAME`: informational only, the hub names the server after its token
//! - `HINOKO_HOST_ROOT`: where the server's root file system is mounted, `/` by
//!   default; projects and the file browser see the server through it
//! - `HINOKO_INSTALL_DIR`: the hinoko checkout on this server, for the built-in
//!   hinoko project; found from the agent's own Compose project when unset
//! - `HINOKO_BACKUP_DIR`: where project backups (and the hub's own agent's
//!   dumps of the hub's database) are written, a path on the server;
//!   `/var/backups/hinoko` by default
//! - `HINOKO_DOCKER_SOCKET`: the server's Docker socket, as seen by the agent;
//!   `<HINOKO_HOST_ROOT>/var/run/docker.sock` by default
//! - `HINOKO_PROXY_IMAGE`: the Caddy image of the reverse proxy hinoko runs on
//!   the server when enabled, `caddy:2.11.9` pinned by digest by default (see
//!   `proxy`); a plain `name:tag` works too
//! - `HINOKO_PROXY_LOCAL_CA`: `true` to get that proxy's certificates from its
//!   own certificate authority instead of Let's Encrypt, for test stacks
//! - `HINOKO_FIREWALL`: `false` to leave the server's firewall alone; banned
//!   addresses are then refused by the reverse proxy only (see `firewall`)
//! - `HINOKO_AGENT_TERMINAL`: `false` to refuse every terminal; deployment
//!   commands and cloning still run (see `terminal`). AI workspaces, driven
//!   from the terminal, are then refused too
//! - `HINOKO_AGENT_DATABASES`: `false` to refuse every read of a project's
//!   databases (see `databases`)
//! - `HINOKO_WORKSPACE_DIR`: where AI workspaces are made, a path on the
//!   server; `/var/lib/hinoko/workspaces` by default (see `workspaces`)
//! - `HINOKO_WORKSPACE_FIREWALL`: `false` to run AI workspaces without the
//!   firewall rules that keep them from the cloud's metadata address, which
//!   they need otherwise; for a dev stack, where `HINOKO_FIREWALL` is `false`

mod attacks;
mod backups;
mod bans;
mod collector;
mod compose;
mod containers;
mod databases;
mod deploy;
mod disk;
mod dns;
mod docker;
mod files;
mod firewall;
mod gate;
mod git;
mod host;
mod hub_addr;
mod install;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod network;
mod oom;
mod procfs;
mod projects;
mod proxy;
mod security;
mod settings;
mod stack;
mod terminal;
mod upstreams;
mod usage;
mod vulns;
mod workspaces;

use std::{env, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::Context;
use futures_util::{SinkExt, StreamExt};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, AgentRequest, HubMessage, SAMPLE_INTERVAL_SECS,
    USAGE_INTERVAL_SECS,
};
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc},
};
use tokio_tungstenite::{
    MaybeTlsStream,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use tracing_subscriber::EnvFilter;

use crate::{
    collector::Collector,
    containers::{ContainerWatch, LogStreams, Measures},
    databases::Databases,
    deploy::Deployments,
    docker::Docker,
    files::HostFs,
    firewall::Firewall,
    gate::Gate,
    projects::Watchlist,
    proxy::Proxy,
    terminal::Terminals,
    vulns::Scanner,
    workspaces::Workspaces,
};

const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Interval between two reads of the host's network: its addresses and
/// sockets, a few small files. The programs holding the sockets are found
/// again only when `network::OwnerScans` says so.
const NETWORK_EVERY: Duration = Duration::from_secs(30);

struct Config {
    hub_url: String,
    token: String,
    name: Option<String>,
    fs: HostFs,
    docker: Docker,
    /// The hinoko checkout on this server, when this agent runs from it.
    install_dir: Option<String>,
    /// The Compose project of this agent's own container.
    compose_project: Option<String>,
    /// Proves to the hub that this agent runs next to it (see `install`).
    local_key: Option<String>,
    /// The containers as Docker's events left them, across connections.
    containers: Arc<ContainerWatch>,
    /// The last measure of each running container.
    measures: Arc<Measures>,
    /// The reverse proxy, across connections.
    proxy: Arc<Proxy>,
    /// The firewall's banned addresses, across connections.
    firewall: Arc<Firewall>,
    /// The sign-in gate of the proxy's protected routes, across connections.
    gate: Arc<Gate>,
    /// The out-of-memory kills not told yet, across connections.
    oom: Arc<tokio::sync::Mutex<oom::Tracker>>,
    /// The attempts to get in not told yet, and where the reading of the
    /// logs stands, across connections.
    attacks: Arc<attacks::Attacks>,
    /// The last measure of each running container's usage, across connections.
    usage: Arc<tokio::sync::Mutex<usage::Meter>>,
    /// The vulnerability scanner and its last scan, across connections.
    scanner: Arc<Scanner>,
    /// Terminals may be opened (`HINOKO_AGENT_TERMINAL`).
    terminal: bool,
    /// The AI workspaces, across connections: none without terminals, nor
    /// elsewhere than on Linux.
    workspaces: Option<Arc<Workspaces>>,
    /// The projects' databases may be read (`HINOKO_AGENT_DATABASES`).
    databases_on: bool,
    /// The reads of databases running, across connections.
    databases: Arc<Databases>,
    /// What the running deployments, version switches, backups and restores
    /// hold, across connections.
    deployments: Deployments,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let fs = HostFs::new(PathBuf::from(
        env::var("HINOKO_HOST_ROOT").unwrap_or_else(|_| "/".into()),
    ));
    let attacks = Arc::new(attacks::Attacks::default());
    let gate = Arc::new(Gate::new(attacks.clone()));
    let mut config = Config {
        hub_url: env::var("HINOKO_HUB_URL").context("HINOKO_HUB_URL is not set")?,
        token: env::var("HINOKO_AGENT_TOKEN").context("HINOKO_AGENT_TOKEN is not set")?,
        name: env::var("HINOKO_SERVER_NAME")
            .ok()
            .filter(|n| !n.trim().is_empty()),
        docker: Docker::new(fs.clone()),
        proxy: Arc::new(Proxy::new(
            Docker::new(fs.clone()),
            fs.clone(),
            gate.clone(),
        )),
        firewall: Arc::new(Firewall::new(Docker::new(fs.clone()), fs.clone())),
        gate,
        fs: fs.clone(),
        install_dir: None,
        compose_project: None,
        local_key: install::write_local_key(),
        containers: Arc::default(),
        measures: Arc::default(),
        oom: Arc::new(tokio::sync::Mutex::new(oom::Tracker::now())),
        attacks,
        usage: Arc::default(),
        // Once the Compose project is known, below.
        scanner: Arc::new(Scanner::new(Docker::new(fs.clone()), None)),
        terminal: terminal::enabled(),
        workspaces: None,
        databases_on: databases::enabled(),
        databases: Arc::new(Databases::new(databases::enabled())),
        deployments: Deployments::default(),
    };
    if config.terminal && cfg!(unix) {
        let firewall = config.firewall.clone();
        let unguarded = !settings::is_on("HINOKO_WORKSPACE_FIREWALL");
        if unguarded {
            tracing::warn!(
                "HINOKO_WORKSPACE_FIREWALL is false: AI workspaces can reach the cloud's metadata address"
            );
        }
        let guard: workspaces::Guard = Arc::new(move || {
            let firewall = firewall.clone();
            Box::pin(async move {
                if unguarded {
                    return Ok(());
                }
                firewall.guard_workspaces(workspaces::BRIDGE).await
            })
        });
        config.workspaces = Some(Arc::new(Workspaces::new(
            config.docker.clone(),
            config.fs.clone(),
            guard,
        )));
    }
    config.install_dir = install::detect(&config.fs, &config.docker).await;
    if let Some(dir) = &config.install_dir {
        tracing::info!(%dir, "hinoko installed here");
    }
    config.compose_project = install::compose_project(&config.docker).await;
    if let Some(name) = &config.compose_project {
        tracing::info!(%name, "hinoko's Compose project");
    }
    config.scanner = Arc::new(Scanner::new(
        config.docker.clone(),
        config.compose_project.clone(),
    ));
    {
        let scanner = config.scanner.clone();
        tokio::spawn(async move { scanner.clean_up().await });
    }

    tokio::spawn(config.proxy.clone().lift_ended_bans());
    dns::relay(&config.fs).await;

    let mut collector = Collector::new().context("cannot read system information")?;
    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::select! {
            result = run(&config, &mut collector, &mut backoff) => {
                match result {
                    Ok(()) => tracing::warn!("hub closed the connection"),
                    Err(err) => tracing::warn!("hub connection ended: {err:#}"),
                }
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
        tracing::info!(?backoff, "reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// One connection to the hub; resets `backoff` once connected, so a hub
/// restart is followed by a quick reconnect rather than the last long delay.
async fn run(
    config: &Config,
    collector: &mut Collector,
    backoff: &mut Duration,
) -> anyhow::Result<()> {
    let approved = hub_addr::check(&config.hub_url).await?;
    let mut request = config.hub_url.as_str().into_client_request()?;
    request.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", config.token))?,
    );
    let (ws, _) = match approved {
        // A name that was resolved to approve it: connect to its private addresses only.
        Some(addrs) => {
            let stream = tokio::net::TcpStream::connect(&addrs[..])
                .await
                .context("cannot reach hub")?;
            tokio_tungstenite::client_async_tls(request, stream)
                .await
                .context("cannot reach hub")?
        }
        None => tokio_tungstenite::connect_async(request)
            .await
            .context("cannot reach hub")?,
    };
    *backoff = Duration::from_secs(1);
    // Never banned here: see `firewall::spare_hub`.
    let hub = hub_address(ws.get_ref());
    let (mut tx, mut rx) = ws.split();

    let mut hello = collector.hello(config.name.clone(), config.fs.root());
    hello.install_dir.clone_from(&config.install_dir);
    hello.compose_project.clone_from(&config.compose_project);
    hello.local_key.clone_from(&config.local_key);
    hello.terminal = config.terminal;
    hello.workspaces = config.workspaces.is_some();
    hello.databases = Some(config.databases_on);
    tracing::info!(name = %hello.name, url = %config.hub_url, "connected to hub");
    tx.send(Message::text(serde_json::to_string(&AgentMessage::Hello(
        hello,
    ))?))
    .await?;

    // Everything sent to the hub goes through one channel: metrics, scan
    // reports, replies to requests, which are answered in their own tasks, and
    // terminal output, which each terminal's window bounds; container logs
    // through their own, bounded; deployment output through its own, bounded,
    // with the replies to deployments after it, so the hub has the whole
    // output when it ends a deployment.
    let (out, mut outgoing) = mpsc::unbounded_channel::<AgentMessage>();
    let (deploy_out, mut deploy_in) = mpsc::channel::<AgentMessage>(deploy::OUTPUT_QUEUE);
    config.gate.connected(out.clone());
    // Handled here, in the order they come: a terminal exists before its input.
    let mut terminals = Terminals::new(
        config.fs.clone(),
        config.docker.clone(),
        out.clone(),
        config.terminal,
    );
    let (logs_out, mut logs_in) = mpsc::channel::<AgentMessage>(containers::LOG_QUEUE);
    let logs = Arc::new(LogStreams::new(logs_out));
    let watchlist = Arc::new(Watchlist::default());
    let scanner = {
        let (watchlist, fs, out) = (watchlist.clone(), config.fs.clone(), out.clone());
        AbortOnDrop(tokio::spawn(async move {
            watchlist
                .run(&fs, |projects, checked| {
                    let _ = out.send(AgentMessage::Projects { projects, checked });
                })
                .await;
        }))
    };

    let container_watch = {
        let (docker, watch, out) = (
            config.docker.clone(),
            config.containers.clone(),
            out.clone(),
        );
        AbortOnDrop(tokio::spawn(async move {
            containers::follow(&docker, &watch, |message| {
                let _ = out.send(message);
            })
            .await;
        }))
    };

    // Told each time the hub says someone shows the server's network.
    let network_shown = Arc::new(Notify::new());
    let _network = {
        let (root, out) = (config.fs.root().to_path_buf(), out.clone());
        let shown = network_shown.clone();
        AbortOnDrop(tokio::spawn(async move {
            report_network(root, out, &shown).await
        }))
    };

    let _security = {
        let (fs, docker, out) = (config.fs.clone(), config.docker.clone(), out.clone());
        let own = config.compose_project.clone();
        let next_to_hub = config.local_key.is_some();
        AbortOnDrop(tokio::spawn(async move {
            report_security(&fs, &docker, own.as_deref(), next_to_hub, &out).await;
        }))
    };

    let _disk = {
        let (fs, docker, out) = (config.fs.clone(), config.docker.clone(), out.clone());
        let watchlist = watchlist.clone();
        AbortOnDrop(tokio::spawn(async move {
            report_disk(&fs, &docker, &watchlist, &out).await
        }))
    };

    let _usage = {
        let (docker, meter, out) = (config.docker.clone(), config.usage.clone(), out.clone());
        AbortOnDrop(tokio::spawn(async move {
            report_usage(&docker, &meter, &out).await
        }))
    };

    let _oom = {
        let (root, docker) = (config.fs.root().to_path_buf(), config.docker.clone());
        let (tracker, out) = (config.oom.clone(), out.clone());
        AbortOnDrop(tokio::spawn(oom::watch(root, docker, tracker, out)))
    };

    let _attacks = {
        let (root, docker) = (config.fs.root().to_path_buf(), config.docker.clone());
        let (attacks, out) = (config.attacks.clone(), out.clone());
        AbortOnDrop(tokio::spawn(attacks::watch(root, docker, attacks, out)))
    };
    let _scanner = AbortOnDrop(tokio::spawn(config.scanner.clone().report(out.clone())));

    // Applied in the order they come, one at a time: not in a task each.
    let (proxy_requests, requests) = mpsc::unbounded_channel();
    let _proxy = {
        let (proxy, out) = (config.proxy.clone(), out.clone());
        AbortOnDrop(tokio::spawn(proxy.run(requests, out)))
    };
    let _traffic = {
        let (proxy, out) = (config.proxy.clone(), out.clone());
        AbortOnDrop(tokio::spawn(proxy.report_traffic(out)))
    };
    // Like the proxy's: in order, one at a time.
    let (firewall_requests, requests) = mpsc::unbounded_channel();
    let _firewall = {
        let (firewall, out) = (config.firewall.clone(), out.clone());
        AbortOnDrop(tokio::spawn(firewall.run(requests, out)))
    };

    let mut tick = tokio::time::interval(Duration::from_secs(SAMPLE_INTERVAL_SECS));
    tick.tick().await; // CPU usage needs two refreshes; skip the instant first tick.
    let result = loop {
        tokio::select! {
            _ = tick.tick() => {
                let _ = out.send(AgentMessage::Metrics(collector.sample()));
            }
            Some(message) = outgoing.recv() => {
                tx.send(Message::text(serde_json::to_string(&message)?)).await?;
            }
            Some(message) = logs_in.recv() => {
                tx.send(Message::text(serde_json::to_string(&message)?)).await?;
            }
            Some(message) = deploy_in.recv() => {
                tx.send(Message::text(serde_json::to_string(&message)?)).await?;
            }
            incoming = rx.next() => match incoming {
                Some(Ok(Message::Close(_))) | None => break Ok(()),
                Some(Err(err)) => break Err(err.into()),
                Some(Ok(Message::Text(text))) => match serde_json::from_str::<HubMessage>(&text) {
                    Ok(HubMessage::Watch { projects }) => watchlist.replace(projects).await,
                    Ok(HubMessage::Request { id, request: AgentRequest::Proxy { mut config } }) => {
                        firewall::spare_hub(&mut config.banned, hub);
                        bans::received(&mut config.banned);
                        let _ = proxy_requests.send((id, config));
                    }
                    Ok(HubMessage::Request { id, request: AgentRequest::Bans { bans: mut banned } }) => {
                        firewall::spare_hub(&mut banned, hub);
                        bans::received(&mut banned);
                        let _ = firewall_requests.send((id, banned));
                    }
                    Ok(HubMessage::Request { id, request: AgentRequest::Deploy { deployment, path, commands } }) => {
                        let (fs, out) = (config.fs.clone(), deploy_out.clone());
                        let deployments = config.deployments.clone();
                        tokio::spawn(async move {
                            let reply = deploy::answer(&fs, &deployments, deployment, &path, &commands, &out).await;
                            let _ = out.send(AgentMessage::reply(id, reply)).await;
                        });
                    }
                    Ok(HubMessage::Request { id, request }) => {
                        let (fs, out, watchlist) = (config.fs.clone(), out.clone(), watchlist.clone());
                        let (docker, logs) = (config.docker.clone(), logs.clone());
                        let watch = config.containers.clone();
                        let own = config.compose_project.clone();
                        let next_to_hub = config.local_key.is_some();
                        let measures = config.measures.clone();
                        let scanner = config.scanner.clone();
                        let proxy = config.proxy.clone();
                        let workspaces = config.workspaces.clone();
                        let databases = config.databases.clone();
                        let deployments = config.deployments.clone();
                        tokio::spawn(async move {
                            let reply = match request {
                                AgentRequest::Security => AgentReply::Security {
                                    report: security::report(&fs, &docker, own.as_deref(), next_to_hub)
                                        .await,
                                },
                                AgentRequest::Containers => containers::list(&docker, &watch).await,
                                AgentRequest::Container { container, action } => {
                                    containers::act(&docker, &container, action).await
                                }
                                AgentRequest::ContainerStats => containers::stats(&docker, &watch, &measures).await,
                                AgentRequest::RemoveContainer { container } => containers::delete(&docker, &container).await,
                                AgentRequest::PruneImages => containers::prune_images(&docker).await,
                                AgentRequest::ScanVulnerabilities { projects, one_off, exploited } => {
                                    scanner.start(projects, one_off, exploited).await
                                }
                                AgentRequest::DumpHub { backup, service, user, database } => {
                                    backups::dump_hub(&fs, &docker, own.as_deref(), backup, &service, &user, &database).await
                                }
                                AgentRequest::FollowLogs { stream, container, tail, since } => {
                                    logs.start(&docker, stream, &container, tail, since).await
                                }
                                AgentRequest::ProxyTop { hostname } => proxy.top(&hostname).await,
                                request @ (AgentRequest::CreateWorkspace { .. }
                                | AgentRequest::StartWorkspace { .. }
                                | AgentRequest::StopWorkspace { .. }
                                | AgentRequest::RemoveWorkspace { .. }
                                | AgentRequest::Workspaces { .. }
                                | AgentRequest::WorkspaceStatus { .. }
                                | AgentRequest::WorkspaceDiff { .. }
                                | AgentRequest::WorkspaceCommit { .. }
                                | AgentRequest::WorkspacePush { .. }) => match &workspaces {
                                    Some(workspaces) => workspaces.answer(request).await,
                                    None => AgentReply::Error {
                                        code: AgentError::NoWorkspace,
                                        message: "this agent runs no AI workspace".into(),
                                    },
                                },
                                AgentRequest::Databases { path, containers } => {
                                    databases.list(&fs, &docker, &path, containers).await
                                }
                                AgentRequest::Database { path, location, login, database, ask } => {
                                    let read = databases::Read { path, location, login, database, ask };
                                    databases.read(&fs, &docker, read).await
                                }
                                request => projects::answer(&fs, &watchlist, &deployments, &out, request).await,
                            };
                            let _ = out.send(AgentMessage::reply(id, reply));
                        });
                    }
                    Ok(HubMessage::Gate { id, answer }) => config.gate.answered(id, answer),
                    Ok(HubMessage::NetworkShown) => network_shown.notify_one(),
                    Ok(HubMessage::StopLogs { stream }) => logs.stop(stream),
                    Ok(HubMessage::TerminalOpen { session, cols, rows, container, attach }) => terminals.open(session, cols, rows, container, attach),
                    Ok(HubMessage::TerminalInput { session, data }) => terminals.input(session, data),
                    Ok(HubMessage::TerminalResize { session, cols, rows }) => terminals.resize(session, cols, rows),
                    Ok(HubMessage::TerminalAck { session }) => terminals.ack(session),
                    Ok(HubMessage::TerminalClose { session }) => terminals.close(session),
                    Err(err) => tracing::warn!(%err, "invalid hub message"),
                },
                Some(Ok(_)) => {}
            },
        }
    };
    drop(scanner);
    config.gate.disconnected();
    // The hub is gone: so are its terminals' shells.
    drop(terminals);
    drop(container_watch);
    // The logs still followed stop (once no request still holds them).
    drop(logs);
    result
}

/// The address of the hub at the other end of `stream`; none when unknown.
fn hub_address(stream: &MaybeTlsStream<TcpStream>) -> Option<IpAddr> {
    let tcp = match stream {
        MaybeTlsStream::Plain(tcp) => tcp,
        MaybeTlsStream::Rustls(tls) => tls.get_ref().0,
        _ => return None,
    };
    tcp.peer_addr().ok().map(|addr| addr.ip().to_canonical())
}

/// Sends the host's network facts now, then whenever they change. Reads
/// them every `NETWORK_EVERY`, and when the network is `shown` and that makes
/// finding the programs holding its sockets due.
async fn report_network(root: PathBuf, out: mpsc::UnboundedSender<AgentMessage>, shown: &Notify) {
    let mut last = None;
    let mut owners = network::Owners::default();
    let mut scans = network::OwnerScans::default();
    let mut tick = tokio::time::interval(NETWORK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let scan = tokio::select! {
            _ = tick.tick() => scans.due(std::time::Instant::now()),
            () = shown.notified() => {
                if !scans.shown(std::time::Instant::now()) {
                    continue;
                }
                true
            }
        };
        if scan {
            scans.scanned(std::time::Instant::now());
        }
        let dir = root.clone();
        let read = tokio::task::spawn_blocking(move || {
            let facts = network::read_with(&dir, &mut owners, scan).unwrap_or_default();
            (facts, owners)
        })
        .await;
        let Ok((facts, found)) = read else {
            owners = network::Owners::default();
            continue;
        };
        owners = found;
        if last.as_ref() != Some(&facts) {
            let _ = out.send(AgentMessage::Network(facts.clone()));
            last = Some(facts);
        }
    }
}

/// Sends the server's security checklist now, then every `security::CHECK_EVERY`.
async fn report_security(
    fs: &HostFs,
    docker: &Docker,
    own_compose: Option<&str>,
    next_to_hub: bool,
    out: &mpsc::UnboundedSender<AgentMessage>,
) {
    let mut tick = tokio::time::interval(security::CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let report = security::report(fs, docker, own_compose, next_to_hub).await;
        if out.send(AgentMessage::Security(report)).is_err() {
            return;
        }
    }
}

/// Sends the server's disk report now, then every `disk::REPORT_EVERY`, each
/// followed by the disk its projects take once the hub listed them (within
/// `disk::LIST_WAIT`).
async fn report_disk(
    fs: &HostFs,
    docker: &Docker,
    watchlist: &Watchlist,
    out: &mpsc::UnboundedSender<AgentMessage>,
) {
    let mut tick = tokio::time::interval(disk::REPORT_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let df = docker
            .system_df()
            .await
            .inspect_err(
                |failure| tracing::debug!(message = %failure.message, "no Docker disk use"),
            )
            .ok();
        let report = disk::report(fs.root(), df.as_deref());
        if out.send(AgentMessage::Disk(report)).is_err() {
            return;
        }
        // Not listed in time (the hub could not read them): none this time,
        // and the server's own report keeps its pace.
        let Some(projects) = watchlist.listed(disk::LIST_WAIT).await else {
            tracing::debug!("the hub listed no projects: no disk report by project");
            continue;
        };
        let report = disk::projects(fs, &projects, df.as_deref()).await;
        if out.send(AgentMessage::ProjectDisk(report)).is_err() {
            return;
        }
    }
}

/// Sends what the running containers used every `USAGE_INTERVAL_SECS`.
async fn report_usage(
    docker: &Docker,
    meter: &tokio::sync::Mutex<usage::Meter>,
    out: &mpsc::UnboundedSender<AgentMessage>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(USAGE_INTERVAL_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match meter.lock().await.measure(docker).await {
            Ok(Some(report)) => {
                if out.send(AgentMessage::Usage(report)).is_err() {
                    return;
                }
            }
            Ok(None) => {}
            Err(failure) => {
                tracing::debug!(message = %failure.message, "cannot measure the containers' usage");
            }
        }
    }
}

/// Stops a task when its connection ends.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
