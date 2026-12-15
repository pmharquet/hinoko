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
mod tests {
    use super::*;

    /// Networks as Docker 29 lists them.
    const NETWORKS: &str = r#"[
        {"Name": "none", "Id": "8dd8", "Driver": "null", "Internal": false, "Scope": "local"},
        {"Name": "smoke_backend", "Id": "c260", "Driver": "bridge", "Internal": true, "Scope": "local"},
        {"Name": "host", "Id": "08b0", "Driver": "host", "Internal": false, "Scope": "local"},
        {"Name": "bridge", "Id": "8df3", "Driver": "bridge", "Internal": false, "Scope": "local"},
        {"Name": "smoke_default", "Id": "92ca", "Driver": "bridge", "Internal": false, "Scope": "local"},
        {"Name": "edge", "Id": "77aa", "Driver": "overlay", "Internal": false, "Scope": "swarm"},
        {"Name": "v6", "Id": "66bb", "Driver": "bridge", "Internal": false, "Scope": "local", "EnableIPv6": true}
    ]"#;

    /// A container as `GET /containers/json` lists it, with Compose's labels.
    fn summary(
        name: &str,
        service: &str,
        state: &str,
        networks: &[(&str, &str, &str, &str)],
    ) -> Summary {
        let networks: serde_json::Map<String, serde_json::Value> = networks
            .iter()
            .map(|(network, id, v4, v6)| {
                let attachment = serde_json::json!({
                    "IPAMConfig": null, "Links": null, "Aliases": null, "DriverOpts": null,
                    "GwPriority": 0, "NetworkID": id, "EndpointID": "", "Gateway": "",
                    "IPAddress": v4, "MacAddress": "", "IPPrefixLen": 16, "IPv6Gateway": "",
                    "GlobalIPv6Address": v6, "GlobalIPv6PrefixLen": 0, "DNSNames": null,
                });
                ((*network).to_owned(), attachment)
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "Id": format!("{name}-id"),
            "Names": [format!("/{name}")],
            "State": state,
            "Labels": {
                "com.docker.compose.oneoff": "False",
                "com.docker.compose.project": "smoke",
                "com.docker.compose.project.working_dir": "/srv/smoke",
                "com.docker.compose.service": service,
            },
            "HostConfig": { "NetworkMode": "smoke_default" },
            "NetworkSettings": { "Networks": networks },
        }))
        .unwrap()
    }

    fn networks() -> Vec<Network> {
        serde_json::from_str(NETWORKS).unwrap()
    }

    fn wanted(service: &str) -> RouteContainer {
        RouteContainer {
            working_dir: "/srv/smoke".into(),
            compose_project: None,
            service: service.into(),
        }
    }

    fn route(hostname: &str, service: &str, port: u16) -> ProxyRoute {
        ProxyRoute {
            hostname: hostname.into(),
            port,
            gate: None,
            container: Some(wanted(service)),
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        }
    }

    fn reached(container: &str, network: &str, address: &str) -> ContainerReach {
        ContainerReach::Reached {
            container: container.into(),
            network: network.into(),
            address: address.into(),
            replicas: 1,
        }
    }

    #[test]
    fn reaches_a_service_on_its_bridge_network_without_a_published_port() {
        let web = summary(
            "smoke-web-1",
            "web",
            "running",
            &[
                ("smoke_backend", "c260", "172.25.0.2", ""),
                ("smoke_default", "92ca", "172.23.0.2", ""),
            ],
        );
        let lookup = resolve(&[route("app.example.com", "web", 80)], &[web], &networks());
        assert_eq!(
            lookup.reports,
            [ContainerRoute {
                hostname: "app.example.com".into(),
                reach: reached("smoke-web-1", "smoke_default", "172.23.0.2"),
            }],
            "not on the internal network, though first by name"
        );
        assert_eq!(
            lookup.upstreams.dials(&route("app.example.com", "web", 80)),
            ["172.23.0.2:80"]
        );
    }

    #[test]
    fn refuses_networks_the_server_cannot_reach_and_names_them() {
        let only = |networks: &[(&str, &str, &str, &str)]| {
            let c = summary("smoke-db-1", "db", "running", networks);
            reach(&wanted("db"), &[c], &self::networks())
        };
        for networks in [
            &[("smoke_backend", "c260", "172.25.0.3", "")][..],
            &[("host", "08b0", "", "")],
            &[("none", "", "", "")],
            &[("edge", "77aa", "10.0.1.4", "")],
            &[],
        ] {
            let (reach, hosts) = only(networks);
            assert!(hosts.is_empty(), "{networks:?}");
            assert_eq!(
                reach,
                ContainerReach::Unreachable {
                    container: "smoke-db-1".into(),
                    networks: networks.iter().map(|n| n.0.to_owned()).collect(),
                }
            );
        }
        // A network Docker no longer lists is no way in either.
        let (reach, _) = only(&[("gone", "dead", "172.30.0.2", "")]);
        assert!(matches!(reach, ContainerReach::Unreachable { .. }));
    }

    #[test]
    fn prefers_ipv4_then_ipv6_in_brackets() {
        let both = summary(
            "smoke-web-1",
            "web",
            "running",
            &[
                ("smoke_default", "92ca", "172.23.0.2", ""),
                ("bridge", "8df3", "", "fd00::2"),
            ],
        );
        assert_eq!(
            reach(&wanted("web"), &[both], &networks()).1,
            ["172.23.0.2"],
            "IPv4 on a later network before IPv6 on an earlier one"
        );
        let v6 = summary(
            "smoke-web-1",
            "web",
            "running",
            &[("v6", "66bb", "", "fd00:6::5")],
        );
        let lookup = resolve(&[route("a.example.com", "web", 8080)], &[v6], &networks());
        assert_eq!(
            lookup.reports[0].reach,
            reached("smoke-web-1", "v6", "fd00:6::5")
        );
        assert_eq!(
            lookup.upstreams.dials(&route("a.example.com", "web", 8080)),
            ["[fd00:6::5]:8080"]
        );
    }

    #[test]
    fn says_a_service_is_missing_or_stopped_and_prefers_a_running_container() {
        let net = [("smoke_default", "92ca", "", "")];
        let stopped = summary("smoke-web-1", "web", "exited", &net);
        let (reach_of, hosts) = reach(&wanted("web"), &[stopped], &networks());
        assert_eq!(
            reach_of,
            ContainerReach::Stopped {
                container: "smoke-web-1".into()
            }
        );
        assert!(hosts.is_empty());
        for state in ["created", "paused", "restarting"] {
            let c = summary("smoke-web-1", "web", state, &net);
            assert!(matches!(
                reach(&wanted("web"), &[c], &networks()).0,
                ContainerReach::Stopped { .. }
            ));
        }
        assert_eq!(
            reach(
                &wanted("api"),
                &[summary("smoke-web-1", "web", "running", &net)],
                &networks()
            )
            .0,
            ContainerReach::Missing
        );

        // Scaled, or an old one left over: every running one, by name.
        let up = [("smoke_default", "92ca", "172.23.0.4", "")];
        let all = [
            summary("smoke-web-1", "web", "exited", &net),
            summary(
                "smoke-web-3",
                "web",
                "running",
                &[("smoke_default", "92ca", "172.23.0.5", "")],
            ),
            summary("smoke-web-2", "web", "running", &up),
        ];
        let (reach_of, hosts) = reach(&wanted("web"), &all, &networks());
        assert_eq!(
            reach_of,
            ContainerReach::Reached {
                container: "smoke-web-2".into(),
                network: "smoke_default".into(),
                address: "172.23.0.4".into(),
                replicas: 2,
            }
        );
        assert_eq!(hosts, ["172.23.0.4", "172.23.0.5"]);
    }

    #[test]
    fn skips_the_containers_it_does_not_reach_and_serves_the_others() {
        let isolated = summary(
            "smoke-web-1",
            "web",
            "running",
            &[("smoke_backend", "c260", "172.25.0.2", "")],
        );
        let up = summary(
            "smoke-web-2",
            "web",
            "running",
            &[("smoke_default", "92ca", "172.23.0.4", "")],
        );
        let (reach_of, hosts) = reach(&wanted("web"), &[isolated, up], &networks());
        assert_eq!(
            reach_of,
            reached("smoke-web-2", "smoke_default", "172.23.0.4")
        );
        assert_eq!(hosts, ["172.23.0.4"]);
    }

    #[test]
    fn finds_only_the_services_of_the_projects_folder() {
        let up = [("smoke_default", "92ca", "172.23.0.2", "")];
        let mut elsewhere = summary("other-web-1", "web", "running", &up);
        elsewhere
            .labels
            .as_mut()
            .unwrap()
            .insert(WORKING_DIR_LABEL.into(), "/srv/other".into());
        assert_eq!(
            reach(&wanted("web"), &[elsewhere], &networks()).0,
            ContainerReach::Missing
        );

        // `docker compose run web`: not the service's container.
        let mut oneoff = summary("smoke-web-run-1a2b", "web", "running", &up);
        oneoff
            .labels
            .as_mut()
            .unwrap()
            .insert(ONEOFF_LABEL.into(), "True".into());
        assert_eq!(
            reach(&wanted("web"), &[oneoff], &networks()).0,
            ContainerReach::Missing
        );

        // The folder as the hub or Compose spell it.
        let mut wanted_dir = wanted("web");
        wanted_dir.working_dir = "/srv/smoke/".into();
        let found = summary("smoke-web-1", "web", "running", &up);
        assert!(found.is_of(&wanted_dir));

        // The built-in project: hinoko's own Compose project, from wherever
        // Compose ran.
        let mut own = summary("hinoko-hub-1", "hub", "running", &up);
        let labels = own.labels.as_mut().unwrap();
        labels.insert(PROJECT_LABEL.into(), "hinoko".into());
        labels.insert(WORKING_DIR_LABEL.into(), "/opt/hinoko".into());
        let builtin = RouteContainer {
            working_dir: "/srv/hinoko".into(),
            compose_project: Some("hinoko".into()),
            service: "hub".into(),
        };
        assert!(own.is_of(&builtin));
        assert!(!own.is_of(&RouteContainer {
            compose_project: None,
            ..builtin
        }));
    }

    #[test]
    fn dials_ports_of_the_server_as_before_and_nowhere_when_not_reached() {
        let upstreams = Upstreams::default();
        let port = ProxyRoute {
            container: None,
            ..route("a.example.com", "web", 8080)
        };
        assert_eq!(upstreams.dials(&port), ["127.0.0.1:8080"]);
        assert_eq!(
            upstreams.dials(&route("a.example.com", "web", 8080)),
            [NOWHERE]
        );
    }

    #[test]
    fn reports_each_route_to_a_container_in_order() {
        let up = [("smoke_default", "92ca", "172.23.0.2", "")];
        let routes = [
            route("app.example.com", "web", 80),
            ProxyRoute {
                container: None,
                ..route("port.example.com", "web", 3000)
            },
            route("*.example.com", "web", 80),
            route("db.example.com", "db", 5432),
        ];
        let lookup = resolve(
            &routes,
            &[summary("smoke-web-1", "web", "running", &up)],
            &networks(),
        );
        let hosts: Vec<(&str, &ContainerReach)> = lookup
            .reports
            .iter()
            .map(|r| (r.hostname.as_str(), &r.reach))
            .collect();
        let web = reached("smoke-web-1", "smoke_default", "172.23.0.2");
        assert_eq!(
            hosts,
            [
                ("app.example.com", &web),
                ("*.example.com", &web),
                ("db.example.com", &ContainerReach::Missing),
            ]
        );
        assert_eq!(lookup.upstreams.dials(&routes[2]), ["172.23.0.2:80"]);
        assert_eq!(lookup.upstreams.dials(&routes[3]), [NOWHERE]);
        assert_eq!(
            resolve(&routes[1..2], &[], &[]),
            Lookup::default(),
            "no route to a container, nothing to look up"
        );
    }

    #[test]
    fn reads_what_docker_lists() {
        let listed: Vec<Summary> = serde_json::from_str(
            r#"[{"Id":"a1","Names":["/hinoko-smoke-110-stopped"],"State":"created",
                 "Labels":{"com.docker.compose.service":"job"},"HostConfig":{"NetworkMode":"none"},
                 "NetworkSettings":{"Networks":{"none":{"IPAMConfig":null,"Links":null,"Aliases":null,
                   "DriverOpts":null,"GwPriority":0,"NetworkID":"","EndpointID":"","Gateway":"",
                   "IPAddress":"","MacAddress":"","IPPrefixLen":0,"IPv6Gateway":"",
                   "GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":null}}}},
                {"Id":"b2","Names":["/bare"],"State":"running","Labels":null}]"#,
        )
        .unwrap();
        assert_eq!(listed[0].name(), "hinoko-smoke-110-stopped");
        assert!(!listed[0].is_running());
        assert_eq!(listed[1].label(SERVICE_LABEL), None);
        assert!(listed[1].network_settings.is_none());
        let networks = networks();
        assert!(
            networks
                .iter()
                .any(|n| n.name == "smoke_backend" && n.internal)
        );
    }

    #[tokio::test]
    async fn asks_docker_nothing_without_routes_to_containers() {
        let docker = Docker::new(crate::files::HostFs::new(
            std::env::temp_dir().join("hinoko-no-docker-here"),
        ));
        let port = ProxyRoute {
            container: None,
            ..route("a.example.com", "web", 8080)
        };
        // No Docker there: it would fail had it asked.
        assert_eq!(look_up(&docker, &[port]).await.unwrap(), Lookup::default());
    }
}
