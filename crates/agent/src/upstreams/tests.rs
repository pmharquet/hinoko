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
