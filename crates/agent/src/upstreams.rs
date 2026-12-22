//! Where the proxy sends the routes that lead to a container: the
//! container's address on one of its networks the server reaches.
//!
//! A route's container (`RouteContainer`) is the one Compose started for its
//! service from the project's folder, or, for the built-in project, in
//! hinoko's own Compose project; a container of `docker compose run` is no
//! service's. Among several, every running one is an upstream, by name.
//!
//! The proxy shares the server's network (`--network host`): it reaches a
//! container on a `bridge` network that is not internal, at its address
//! there, with no port published. Its networks are tried by name, IPv4
//! addresses first. A container that is missing, stopped, or only on other
//! networks (internal, `host`, `none`, overlay…) is not reached: its routes
//! answer `502`, as a port nobody listens on would, and the agent says why
//! (`ContainerReach`).
//!
//! The containers are looked up again when Docker says one started, stopped
//! or changed networks (`Moves`), and every 5 minutes in case an event was
//! missed; Caddy is loaded again only when an address changed.

use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use hinoko_protocol::{ContainerReach, ContainerRoute, ProxyRoute, RouteContainer, paths};
use serde::Deserialize;
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{docker::Docker, files::Failure};

/// Where a route whose container is not reached is sent: nothing listens on
/// port 0, so Caddy answers `502`.
pub const NOWHERE: &str = "127.0.0.1:0";
/// Compose's labels on the containers it creates.
const PROJECT_LABEL: &str = "com.docker.compose.project";
const SERVICE_LABEL: &str = "com.docker.compose.service";
const WORKING_DIR_LABEL: &str = "com.docker.compose.project.working_dir";
/// On the containers of `docker compose run`.
const ONEOFF_LABEL: &str = "com.docker.compose.oneoff";
/// The Docker events after which the containers are looked up again.
const EVENTS: &str = r#"{"type":["container","network"],"event":["start","die","destroy","pause","unpause","connect","disconnect"]}"#;
/// How long the events of one change (a container recreated: stopped,
/// removed, created, started) are let settle before looking again.
const SETTLE: Duration = Duration::from_millis(500);
/// Wait before following Docker's events again after they stopped.
const FOLLOW_AGAIN: Duration = Duration::from_secs(10);

/// The address the proxy dials for each container of the routes, by its
/// route's container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Upstreams {
    /// One per running container reached, by name: `172.18.0.5`,
    /// `[fd00::5]`.
    hosts: HashMap<RouteContainer, Vec<String>>,
}

impl Upstreams {
    /// Where the proxy sends the requests of `route`: each container of its
    /// service it reaches, else nowhere.
    pub fn dials(&self, route: &ProxyRoute) -> Vec<String> {
        match &route.container {
            None => vec![format!("127.0.0.1:{}", route.port)],
            Some(container) => match self.hosts.get(container) {
                Some(hosts) if !hosts.is_empty() => hosts
                    .iter()
                    .map(|host| format!("{host}:{}", route.port))
                    .collect(),
                _ => vec![NOWHERE.to_owned()],
            },
        }
    }
}

impl FromIterator<(RouteContainer, Vec<String>)> for Upstreams {
    fn from_iter<I: IntoIterator<Item = (RouteContainer, Vec<String>)>>(iter: I) -> Self {
        Self {
            hosts: iter.into_iter().collect(),
        }
    }
}

/// The containers of the routes, looked up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lookup {
    pub upstreams: Upstreams,
    /// Where each route to a container leads, in the order of the routes.
    pub reports: Vec<ContainerRoute>,
}

/// Looks up the containers of the routes; asks Docker nothing when no route
/// leads to a container.
pub async fn look_up(docker: &Docker, routes: &[ProxyRoute]) -> Result<Lookup, Failure> {
    if routes.iter().all(|r| r.container.is_none()) {
        return Ok(Lookup::default());
    }
    let containers: Vec<Summary> = docker.json("/containers/json?all=1").await?;
    let networks: Vec<Network> = docker.json("/networks").await?;
    Ok(resolve(routes, &containers, &networks))
}

/// Where each route to a container leads, given Docker's containers and
/// networks.
fn resolve(routes: &[ProxyRoute], containers: &[Summary], networks: &[Network]) -> Lookup {
    let mut lookup = Lookup::default();
    for route in routes {
        let Some(wanted) = &route.container else {
            continue;
        };
        let (reach, hosts) = reach(wanted, containers, networks);
        if !hosts.is_empty() {
            lookup.upstreams.hosts.insert(wanted.clone(), hosts);
        }
        lookup.reports.push(ContainerRoute {
            hostname: route.hostname.clone(),
            reach,
        });
    }
    lookup
}

/// Whether the proxy reaches the containers of `wanted`, and the hosts it
/// dials when it does: one per running container it reaches, by name.
fn reach(
    wanted: &RouteContainer,
    containers: &[Summary],
    networks: &[Network],
) -> (ContainerReach, Vec<String>) {
    let mut found: Vec<&Summary> = containers.iter().filter(|c| c.is_of(wanted)).collect();
    found.sort_by_key(|c| (!c.is_running(), c.name()));
    let Some(first) = found.first() else {
        return (ContainerReach::Missing, Vec::new());
    };
    if !first.is_running() {
        let container = first.name().to_owned();
        return (ContainerReach::Stopped { container }, Vec::new());
    }
    let mut reached = Vec::new();
    for c in found.iter().take_while(|c| c.is_running()) {
        if let Some(r) = address(c, networks) {
            reached.push((c.name().to_owned(), r));
        }
    }
    let Some((container, (network, _, address))) = reached.first().cloned() else {
        return (
            ContainerReach::Unreachable {
                container: first.name().to_owned(),
                networks: first.attached().map(|(n, _)| n.clone()).collect(),
            },
            Vec::new(),
        );
    };
    let replicas = u32::try_from(reached.len()).unwrap_or(u32::MAX);
    let hosts = reached.into_iter().map(|(_, (_, host, _))| host).collect();
    (
        ContainerReach::Reached {
            container,
            network,
            address,
            replicas,
        },
        hosts,
    )
}

/// The network, host and address at which the proxy reaches a running
/// container: its networks by name, IPv4 first.
fn address(found: &Summary, networks: &[Network]) -> Option<(String, String, String)> {
    let reachable: Vec<(&String, &Attachment)> = found
        .attached()
        .filter(|(name, a)| {
            networks
                .iter()
                .find(|n| n.id == a.network_id || (a.network_id.is_empty() && n.name == **name))
                .is_some_and(|n| n.driver == "bridge" && !n.internal)
        })
        .collect();
    // By name (the map is sorted), IPv4 first.
    let v4 = reachable
        .iter()
        .find(|(_, a)| !a.ip_address.is_empty())
        .map(|(name, a)| ((*name).clone(), a.ip_address.clone(), a.ip_address.clone()));
    v4.or_else(|| {
        reachable
            .iter()
            .find(|(_, a)| !a.global_ipv6_address.is_empty())
            .map(|(name, a)| {
                let address = a.global_ipv6_address.clone();
                ((*name).clone(), format!("[{address}]"), address)
            })
    })
}

/// Docker's events that may move a container of the routes: one message on
/// `next` per change, once it settled. Stops following them when dropped.
pub struct Moves {
    changes: mpsc::Receiver<()>,
    task: JoinHandle<()>,
}

impl Moves {
    pub fn follow(docker: Docker) -> Self {
        let (tx, changes) = mpsc::channel(1);
        Self {
            changes,
            task: tokio::spawn(follow(docker, tx)),
        }
    }

    /// The next change; never comes once Docker's events cannot be followed.
    pub async fn next(&mut self) {
        if self.changes.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for Moves {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Follows Docker's events, again `FOLLOW_AGAIN` after they stop or cannot
/// be followed (no Docker), and tells of each change once it settled.
async fn follow(docker: Docker, changes: mpsc::Sender<()>) {
    loop {
        if let Ok(mut events) = docker.events(EVENTS).await {
            while events.next().await.is_some() {
                let settled = tokio::time::sleep(SETTLE);
                tokio::pin!(settled);
                let mut open = true;
                while open {
                    tokio::select! {
                        () = &mut settled => break,
                        more = events.next() => open = more.is_some(),
                    }
                }
                // A look already asked for covers this change too.
                let _ = changes.try_send(());
                if !open {
                    break;
                }
            }
        }
        tokio::time::sleep(FOLLOW_AGAIN).await;
    }
}

// ---------------------------------------------------------------- answers

/// An item of `GET /containers/json`, as far as routing to it needs.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Summary {
    names: Vec<String>,
    state: String,
    labels: Option<HashMap<String, String>>,
    network_settings: Option<SummaryNetworks>,
}

impl Summary {
    /// Without Docker's leading slash.
    fn name(&self) -> &str {
        self.names.first().map_or("", |n| n.trim_start_matches('/'))
    }

    fn label(&self, key: &str) -> Option<&str> {
        self.labels.as_ref()?.get(key).map(String::as_str)
    }

    /// Its networks, by name.
    fn attached(&self) -> impl Iterator<Item = (&String, &Attachment)> {
        self.network_settings
            .as_ref()
            .and_then(|s| s.networks.as_ref())
            .into_iter()
            .flatten()
    }

    fn is_running(&self) -> bool {
        self.state == "running"
    }

    /// Whether Compose started it for the service of `wanted`.
    fn is_of(&self, wanted: &RouteContainer) -> bool {
        let oneoff = self
            .label(ONEOFF_LABEL)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let in_folder = self
            .label(WORKING_DIR_LABEL)
            .and_then(paths::normalize)
            .is_some_and(|dir| Some(dir) == paths::normalize(&wanted.working_dir));
        let in_project = wanted
            .compose_project
            .as_deref()
            .is_some_and(|p| self.label(PROJECT_LABEL) == Some(p));
        self.label(SERVICE_LABEL) == Some(wanted.service.as_str())
            && !oneoff
            && (in_folder || in_project)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct SummaryNetworks {
    /// By network name.
    networks: Option<BTreeMap<String, Attachment>>,
}

/// A container's place on a network.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Attachment {
    #[serde(rename = "NetworkID")]
    network_id: String,
    /// Empty while stopped.
    #[serde(rename = "IPAddress")]
    ip_address: String,
    #[serde(rename = "GlobalIPv6Address")]
    global_ipv6_address: String,
}

/// An item of `GET /networks`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Network {
    name: String,
    id: String,
    /// `bridge`, `host`, `null` (`none`), `overlay`, `macvlan`…
    driver: String,
    internal: bool,
}

#[cfg(test)]
mod tests;
