use hinoko_protocol::{DomainHeaders, DomainLimits, DomainSticky, HubMessage, ResponseHeader};
use tokio::sync::mpsc;

use super::*;
use crate::{projects::tests::server, vpn::zones};

/// The routes of domains that lead to ports of the server.
fn routes(ordered: &[ProxyDomain], gates: &RouteGates) -> Vec<ProxyRoute> {
    super::routes(ordered, gates, &HashMap::new())
}

/// What the agent should make of a proxy without routes to containers.
fn desired(overview: &ProxyOverview, gates: &RouteGates) -> ProxyConfig {
    super::desired(overview, gates, &HashMap::new())
}

fn domain(hostname: &str, port: Option<u16>, publication: ProxyPublication) -> ProxyDomain {
    ProxyDomain {
        domain_id: Uuid::new_v4(),
        project_id: Uuid::from_u128(7),
        hostname: hostname.into(),
        port,
        container: None,
        publication,
        protected: false,
        headers: Vec::new(),
        limits: Default::default(),
        sticky: false,
        redirect: None,
    }
}

fn overlap(kind: OverlapKind) -> DomainOverlap {
    DomainOverlap {
        kind,
        domain_id: Uuid::new_v4(),
        hostname: "other.example.com".into(),
        project_id: Uuid::new_v4(),
        port: Some(8080),
        container: None,
        redirect: None,
    }
}

#[test]
fn publishes_a_port_that_is_its_projects_alone() {
    use ProxyPublication::*;
    assert_eq!(publication(Some(8080), &[], &[]), Published);
    assert_eq!(publication(None, &[], &[]), NoPort);
    assert_eq!(publication(Some(443), &[], &[]), ProxyPort);
    assert_eq!(publication(Some(80), &[], &[]), ProxyPort);
    assert_eq!(
        publication(Some(8080), &[overlap(OverlapKind::PortShared)], &[]),
        PortShared
    );
    assert_eq!(
        publication(Some(8080), &[], &[DomainProblem::PortOtherProject]),
        PortOtherProject
    );
    // A wildcard and a name below it are fine: the name wins for itself.
    assert_eq!(
        publication(
            Some(8080),
            &[
                overlap(OverlapKind::Overlap),
                overlap(OverlapKind::Redundant)
            ],
            &[
                DomainProblem::PortNotListening,
                DomainProblem::NotPointingToServer
            ]
        ),
        Published,
        "warnings that are not about whose port it is"
    );
    assert_eq!(
        publication(
            Some(8080),
            &[overlap(OverlapKind::PortShared)],
            &[DomainProblem::PortOtherProject]
        ),
        PortShared,
        "one reason, the first"
    );
}

#[test]
fn routes_exact_names_before_wildcards() {
    use ProxyPublication::*;
    let all = ordered(vec![
        domain("*.example.com", Some(3000), Published),
        domain("zeta.example.org", Some(8080), Published),
        domain("bare.example.org", None, NoPort),
        domain("*.alpha.example", Some(4000), Published),
        domain("api.example.com", Some(8080), Published),
        domain("shared.example.net", Some(9000), PortShared),
    ]);
    let names: Vec<&str> = all.iter().map(|d| d.hostname.as_str()).collect();
    assert_eq!(
        names,
        [
            "api.example.com",
            "zeta.example.org",
            "*.alpha.example",
            "*.example.com",
            "bare.example.org",
            "shared.example.net",
        ]
    );
    let route = |hostname: &str, port| ProxyRoute {
        hostname: hostname.into(),
        port,
        gate: None,
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert_eq!(
        routes(&all, &RouteGates::default()),
        [
            route("api.example.com", 8080),
            route("zeta.example.org", 8080),
            route("*.alpha.example", 4000),
            route("*.example.com", 3000),
        ]
    );
}

#[test]
fn closes_a_name_whose_limits_the_agent_cannot_apply() {
    use ProxyPublication::Published;
    let limited = |hostname: &str, port| ProxyDomain {
        limits: DomainLimits {
            allowed: vec!["203.0.113.0/24".into()],
            max_request_mb: Some(1),
        },
        ..domain(hostname, port, Published)
    };
    let all = ordered(outdated(
        vec![
            domain("*.example.com", Some(3000), Published),
            limited("a.example.com", Some(8080)),
            limited("*.limited.example", Some(4000)),
            domain("b.example.com", Some(8081), Published),
        ],
        true,
        Capabilities {
            gate: true,
            ..Capabilities::default()
        },
    ));
    let gates = RouteGates {
        supported: true,
        ..RouteGates::default()
    };
    let closed = RouteGate {
        open_paths: Vec::new(),
        closed: true,
        tunnel: false,
    };
    let routes = routes(&all, &gates);
    let names: Vec<(&str, Option<&RouteGate>)> = routes
        .iter()
        .map(|r| (r.hostname.as_str(), r.gate.as_ref()))
        .collect();
    // Exact names first: no wildcard above serves the closed one.
    assert_eq!(
        names,
        [
            ("b.example.com", None),
            ("a.example.com", Some(&closed)),
            ("*.example.com", None),
            ("*.limited.example", Some(&closed)),
        ]
    );
    assert!(
        routes
            .iter()
            .all(|r| r.allowed.is_empty() && r.max_request_mb.is_none()),
        "nothing the agent would ignore"
    );
    // An agent without the gate cannot close it: left out.
    let without_gate = routes_of(&all, &RouteGates::default());
    assert_eq!(without_gate, ["b.example.com", "*.example.com"]);
}

#[test]
fn sends_the_sticky_option_of_a_domain_to_its_route() {
    use ProxyPublication::Published;
    let all = [
        ProxyDomain {
            sticky: true,
            ..domain("a.example.com", Some(8080), Published)
        },
        domain("b.example.com", Some(8081), Published),
    ];
    let routes = routes(&all, &RouteGates::default());
    let sticky: Vec<(&str, bool)> = routes
        .iter()
        .map(|r| (r.hostname.as_str(), r.sticky))
        .collect();
    assert_eq!(sticky, [("a.example.com", true), ("b.example.com", false)]);
}

fn routes_of(all: &[ProxyDomain], gates: &RouteGates) -> Vec<String> {
    routes(all, gates).into_iter().map(|r| r.hostname).collect()
}

#[test]
fn redirects_through_an_agent_that_can_and_closes_the_name_on_one_that_cannot() {
    use ProxyPublication::Published;
    let to = DomainRedirect {
        to: "https://example.com/".into(),
        permanent: true,
        keep_path: true,
    };
    let redirecting = ProxyDomain {
        redirect: Some(to.clone()),
        headers: vec![hinoko_protocol::ResponseHeader {
            name: "X-Frame-Options".into(),
            value: "DENY".into(),
        }],
        limits: DomainLimits {
            allowed: vec!["203.0.113.0/24".into()],
            max_request_mb: None,
        },
        ..domain("www.example.com", None, Published)
    };
    assert_eq!(
        target_publication(None, None, Some(&to), &[], &[]),
        Published
    );
    let gates = RouteGates {
        supported: true,
        ..RouteGates::default()
    };
    let all = vec![
        redirecting.clone(),
        domain("*.example.com", Some(3000), Published),
    ];
    let can = Capabilities {
        gate: true,
        limits: true,
        redirects: true,
        ..Capabilities::default()
    };
    let served = routes(&ordered(outdated(all.clone(), true, can)), &gates);
    // No port, and no response headers: the proxy answers it.
    assert_eq!(
        served[0],
        ProxyRoute {
            hostname: "www.example.com".into(),
            port: 0,
            gate: None,
            container: None,
            headers: Vec::new(),
            allowed: vec!["203.0.113.0/24".into()],
            max_request_mb: None,
            redirect: Some(to),
            sticky: false,
        }
    );

    // An older agent would send its requests to port 0: closed instead,
    // so the wildcard does not serve it either.
    let old = Capabilities {
        redirects: false,
        ..can
    };
    let all = ordered(outdated(all, true, old));
    assert_eq!(all[1].publication, ProxyPublication::RedirectUnsupported);
    let routes = routes(&all, &gates);
    assert_eq!(
        routes
            .iter()
            .map(|r| (r.hostname.as_str(), r.gate.as_ref().map(|g| g.closed)))
            .collect::<Vec<_>>(),
        [("www.example.com", Some(true)), ("*.example.com", None)]
    );
    assert!(routes.iter().all(|r| r.redirect.is_none()));
    // An agent without the gate cannot close it: left out.
    assert_eq!(routes_of(&all, &RouteGates::default()), ["*.example.com"]);
}

#[test]
fn sends_no_routes_while_disabled() {
    let overview = |enabled| ProxyOverview {
        server_id: Uuid::nil(),
        enabled,
        status: None,
        applying: false,
        access_log: false,
        access_log_outdated: false,
        domains: vec![domain(
            "a.example.com",
            Some(8080),
            ProxyPublication::Published,
        )],
        headers_unsupported: false,
        limits_unsupported: false,
    };
    let gates = RouteGates::default();
    assert_eq!(desired(&overview(true), &gates).routes.len(), 1);
    assert_eq!(desired(&overview(false), &gates), ProxyConfig::default());
}

#[test]
fn gives_banned_addresses_no_answer_with_cloudflare_trusted_to_name_them() {
    let overview = |enabled| ProxyOverview {
        server_id: Uuid::nil(),
        enabled,
        status: None,
        applying: false,
        access_log: false,
        access_log_outdated: false,
        domains: vec![domain(
            "a.example.com",
            Some(8080),
            ProxyPublication::Published,
        )],
        headers_unsupported: false,
        limits_unsupported: false,
    };
    let gates = RouteGates::default();
    let ban = BannedAddress {
        address: "203.0.113.7".into(),
        until: "2026-12-14T10:00:00Z".parse().unwrap(),
        left_ms: Some(60_000),
    };
    let mut config = desired(&overview(true), &gates);
    assert!(config.banned.is_empty() && config.trusted_proxies.is_empty());
    with_bans(&mut config, vec![ban.clone()]);
    assert_eq!(config.banned, std::slice::from_ref(&ban));
    assert_eq!(config.trusted_proxies, cdn::trusted_proxies());

    // A stopped proxy answers nobody anyway; no ban, nothing changes.
    let mut stopped = desired(&overview(false), &gates);
    with_bans(&mut stopped, vec![ban]);
    assert_eq!(stopped, ProxyConfig::default());
    let mut none = desired(&overview(true), &gates);
    with_bans(&mut none, Vec::new());
    assert_eq!(none, desired(&overview(true), &gates));
}

#[test]
fn sends_the_access_log_only_to_an_agent_that_has_it() {
    let overview = |access_log, access_log_outdated| ProxyOverview {
        server_id: Uuid::nil(),
        enabled: true,
        status: None,
        applying: false,
        access_log,
        access_log_outdated,
        domains: Vec::new(),
        headers_unsupported: false,
        limits_unsupported: false,
    };
    let gates = RouteGates::default();
    assert!(desired(&overview(true, false), &gates).access_log);
    assert!(!desired(&overview(true, true), &gates).access_log);
    assert!(!desired(&overview(false, false), &gates).access_log);
}

#[test]
fn puts_the_gate_in_front_of_protected_domains_only_for_an_agent_that_has_it() {
    let project = Uuid::from_u128(7);
    let protected = |hostname: &str| ProxyDomain {
        protected: true,
        ..domain(hostname, Some(8080), ProxyPublication::Published)
    };
    let overview = ProxyOverview {
        server_id: Uuid::nil(),
        enabled: true,
        status: None,
        applying: false,
        access_log: false,
        access_log_outdated: false,
        domains: vec![
            protected("admin.example.com"),
            domain("www.example.com", Some(3000), ProxyPublication::Published),
        ],
        headers_unsupported: false,
        limits_unsupported: false,
    };
    let mut gates = RouteGates {
        supported: true,
        closed: false,
        tunnel: None,
        zones: zones::for_tests(&["example.com"]),
        entry: Some("https://hinoko.example.com/api/gate/authorize".into()),
        open_paths: HashMap::from([(project, vec!["/health".to_owned()])]),
    };
    let config = desired(&overview, &gates);
    assert_eq!(
        config.routes[0].gate,
        Some(RouteGate {
            open_paths: vec!["/health".into()],
            closed: false,
            tunnel: false,
        })
    );
    assert_eq!(config.routes[1].gate, None);
    assert_eq!(
        config.gate_url.as_deref(),
        Some("https://hinoko.example.com/api/gate/authorize")
    );

    // Tunnel-only: closed to everyone, nothing left open.
    gates.closed = true;
    let config = desired(&overview, &gates);
    assert_eq!(
        config.routes[0].gate,
        Some(RouteGate {
            open_paths: Vec::new(),
            closed: true,
            tunnel: false,
        })
    );

    // Tunnel-only, and the hub relays its visitors: served to them alone,
    // open paths included.
    gates.tunnel = Some(gate::TunnelPath {
        dial: "10.73.0.2".parse().unwrap(),
        relay: "10.73.0.1".parse().unwrap(),
        subnet: "10.73.0.0/24".into(),
    });
    let config = desired(&overview, &gates);
    assert_eq!(
        config.routes[0].gate,
        Some(RouteGate {
            open_paths: vec!["/health".into()],
            closed: true,
            tunnel: true,
        })
    );
    assert_eq!(config.routes[1].gate, None);
    assert_eq!(
        config.tunnel,
        Some(ProxyTunnel {
            relay: "10.73.0.1".into(),
            subnet: "10.73.0.0/24".into(),
            certificates: Vec::new(),
        })
    );
    assert_eq!(tunnel_names(&config), ["admin.example.com"]);

    // Outside the tunnel's zones: closed to its visitors too.
    gates.zones = zones::for_tests(&["example.org"]);
    let config = desired(&overview, &gates);
    assert_eq!(
        config.routes[0].gate,
        Some(RouteGate {
            open_paths: Vec::new(),
            closed: true,
            tunnel: false,
        })
    );
    assert_eq!(config.tunnel, None);
    assert!(tunnel_names(&config).is_empty());
    gates.zones = zones::for_tests(&["example.com"]);
    gates.tunnel = None;

    // An older agent would serve it to anyone: it is left out.
    gates.supported = false;
    let config = desired(&overview, &gates);
    let hosts: Vec<&str> = config.routes.iter().map(|r| r.hostname.as_str()).collect();
    assert_eq!(hosts, ["www.example.com"]);
    assert_eq!(config.gate_url, None, "no gate, no entry");
}

#[test]
fn tells_a_failure_the_same_way_each_time() {
    let taken = ProxyError::PortsTaken {
        holders: vec![
            PortHolder {
                port: 80,
                container: None,
                process: Some("nginx".into()),
                pid: Some(1234),
            },
            PortHolder {
                port: 443,
                container: Some("web-1".into()),
                process: Some("docker-proxy".into()),
                pid: Some(99),
            },
        ],
    };
    assert_eq!(
        failure(&taken),
        ("ports_taken", Some("80: nginx (1234), 443: web-1".into()))
    );
    assert_eq!(failure(&ProxyError::NoDocker), ("no_docker", None));
    let running = |error| ProxyStatus {
        state: ProxyState::Running,
        error,
        image: None,
        containers: Vec::new(),
    };
    assert!(failure_of(&running(None)).is_none());
    assert!(failure_of(&running(Some(ProxyError::NoDocker))).is_some());
    let stopped = ProxyStatus {
        state: ProxyState::Stopped,
        error: Some(ProxyError::NoDocker),
        image: None,
        containers: Vec::new(),
    };
    assert!(failure_of(&stopped).is_none(), "disabled: nothing to tell");
}

#[test]
fn keeps_since_when_an_agent_cannot_count_while_it_is_connected() {
    let proxies = Proxies::default();
    let id = Uuid::new_v4();
    assert_eq!(proxies.traffic_stopped(id), None);
    let since: Timestamp = "2026-12-14T10:00:02Z".parse().unwrap();
    proxies.counting(id, Some(since));
    assert_eq!(proxies.traffic_stopped(id), Some(since));
    proxies.counting(id, None);
    assert_eq!(proxies.traffic_stopped(id), None);
    // A new connection counts until its agent says otherwise.
    proxies.counting(id, Some(since));
    proxies.forget(id);
    assert_eq!(proxies.traffic_stopped(id), None);
}

fn status(state: ProxyState) -> ProxyStatus {
    ProxyStatus {
        state,
        error: None,
        image: None,
        containers: Vec::new(),
    }
}

#[test]
fn tells_since_when_a_running_proxy_is_counted() {
    let proxies = Proxies::default();
    let id = Uuid::new_v4();
    let counted = || proxies.counted_since(id, Timestamp::now());
    let can = |traffic| Capabilities {
        traffic,
        ..Capabilities::default()
    };
    proxies.set_capabilities(id, Some(can(true)));
    assert!(!counted(), "connected, its proxy still unknown");
    let before = Timestamp::now() - time::Duration::seconds(1);
    proxies.report(id, 1, status(ProxyState::Running));
    assert!(counted());
    assert!(!proxies.counted_since(id, before), "not for so long");

    // Its counters cannot be read, then can again.
    proxies.counting(id, Some(before));
    assert!(!counted());
    proxies.counting(id, None);
    assert!(counted());
    assert!(!proxies.counted_since(id, before));

    proxies.report(id, 2, status(ProxyState::Failed));
    assert!(!counted(), "it does not run");
    proxies.report(id, 3, status(ProxyState::Running));
    assert!(counted());
    proxies.set_capabilities(id, Some(can(false)));
    assert!(!counted(), "an agent too old to count");
    proxies.set_capabilities(id, Some(can(true)));
    proxies.forget(id);
    assert!(!counted(), "disconnected");
}

#[test]
fn keeps_the_newest_status() {
    let proxies = Proxies::default();
    let id = Uuid::new_v4();
    assert!(proxies.report(id, 2, status(ProxyState::Running)));
    assert!(
        !proxies.report(id, 1, status(ProxyState::Failed)),
        "an older answer, read late"
    );
    assert_eq!(
        proxies.runtime(id).0.map(|s| s.state),
        Some(ProxyState::Running)
    );
    proxies.forget(id);
    assert_eq!(proxies.runtime(id), (None, false));
    assert!(
        proxies.report(id, 1, status(ProxyState::Stopped)),
        "a new connection"
    );
}

/// Adds a project with one domain per `(hostname, port)`.
async fn project_with(
    db: &PgPool,
    server_id: Uuid,
    path: &str,
    domains: &[(&str, Option<i32>)],
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', $3, 'ready')")
            .bind(id)
            .bind(server_id)
            .bind(path)
            .execute(db)
            .await
            .unwrap();
    for (hostname, port) in domains {
        sqlx::query("INSERT INTO domains (id, project_id, hostname, port) VALUES ($1, $2, $3, $4)")
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(hostname)
            .bind(port)
            .execute(db)
            .await
            .unwrap();
    }
    id
}

fn user() -> CurrentUser {
    CurrentUser {
        id: Uuid::new_v4(),
        username: "ada".into(),
        role: hinoko_protocol::AccountRole::Admin,
        preferences: Default::default(),
        session_id: Uuid::new_v4(),
    }
}

/// Enables or disables the server's proxy as a signed-in user would.
async fn switch(state: &AppState, server_id: Uuid, enabled: bool) -> ProxyOverview {
    let user = user();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin')",
    )
    .bind(user.id)
    .bind(format!("ada-{}", user.id.simple()))
    .execute(&state.db)
    .await
    .unwrap();
    set(
        State(state.clone()),
        Extension(user),
        Path(server_id),
        Json(ProxySetting { enabled }),
    )
    .await
    .unwrap()
    .0
}

/// The next proxy request the agent got.
fn next_config(agent: &mut mpsc::UnboundedReceiver<HubMessage>) -> Option<(u64, ProxyConfig)> {
    match agent.try_recv() {
        Ok(HubMessage::Request {
            id,
            request: AgentRequest::Proxy { config },
        }) => Some((id, config)),
        Ok(other) => panic!("unexpected message {other:?}"),
        Err(_) => None,
    }
}

async fn kinds(db: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn enabling_pushes_the_routes_and_is_journaled(db: PgPool) {
    let server_id = server(&db).await;
    project_with(
        &db,
        server_id,
        "/srv/a",
        &[
            ("*.example.com", Some(3000)),
            ("app.example.com", Some(8080)),
            ("bare.example.com", None),
        ],
    )
    .await;
    let state = AppState::new(db.clone(), false);
    let (tx, mut agent) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(server_id, link.clone());

    // Disabled: the agent learns it on connect, with no routes.
    connected(
        &state,
        server_id,
        Capabilities {
            gate: true,
            ..Capabilities::default()
        },
    )
    .await;
    let (first, config) = next_config(&mut agent).unwrap();
    assert_eq!(config, ProxyConfig::default());
    let stopped = ProxyStatus {
        state: ProxyState::Stopped,
        error: None,
        image: None,
        containers: Vec::new(),
    };
    link.resolve(
        first,
        AgentReply::Proxy {
            seq: 1,
            status: stopped,
        },
    );

    let overview = switch(&state, server_id, true).await;
    assert!(overview.enabled && overview.applying);
    let (id, config) = next_config(&mut agent).unwrap();
    assert!(config.enabled);
    let hosts: Vec<&str> = config.routes.iter().map(|r| r.hostname.as_str()).collect();
    assert_eq!(hosts, ["app.example.com", "*.example.com"]);
    assert_eq!(
        overview
            .domains
            .last()
            .map(|d| (d.hostname.as_str(), d.publication)),
        Some(("bare.example.com", ProxyPublication::NoPort))
    );
    assert_eq!(kinds(&db).await, ["proxy_enabled"]);

    // The agent answers: running.
    let running = ProxyStatus {
        state: ProxyState::Running,
        error: None,
        image: Some("caddy:2".into()),
        containers: Vec::new(),
    };
    link.resolve(
        id,
        AgentReply::Proxy {
            seq: 2,
            status: running.clone(),
        },
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let now = overview_of(&state, server_id).await;
    assert_eq!((now.status, now.applying), (Some(running), false));

    // Nothing changed: nothing is sent; a change of route is.
    assert!(sync(&state, server_id, false).await.is_some());
    assert!(next_config(&mut agent).is_none());
    sqlx::query("UPDATE domains SET port = 4000 WHERE hostname = 'bare.example.com'")
        .execute(&db)
        .await
        .unwrap();
    sync(&state, server_id, false).await;
    let (_, config) = next_config(&mut agent).unwrap();
    assert_eq!(config.routes.len(), 3);

    // Enabling again only applies again; disabling is journaled.
    switch(&state, server_id, true).await;
    assert!(next_config(&mut agent).is_some());
    switch(&state, server_id, false).await;
    assert_eq!(next_config(&mut agent).unwrap().1, ProxyConfig::default());
    assert_eq!(kinds(&db).await, ["proxy_enabled", "proxy_disabled"]);
    let err = set(
        State(state.clone()),
        Extension(user()),
        Path(Uuid::new_v4()),
        Json(ProxySetting { enabled: true }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        axum::response::IntoResponse::into_response(err).status(),
        axum::http::StatusCode::NOT_FOUND
    );
}

/// Turns the access log on or off as a signed-in user would.
async fn log_access(state: &AppState, server_id: Uuid, enabled: bool) -> ProxyOverview {
    let user = user();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin')",
    )
    .bind(user.id)
    .bind(format!("ada-{}", user.id.simple()))
    .execute(&state.db)
    .await
    .unwrap();
    set_access_log(
        State(state.clone()),
        Extension(user),
        Path(server_id),
        Json(ProxyAccessLogSetting { enabled }),
    )
    .await
    .unwrap()
    .0
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_access_log_is_sent_live_and_journaled(db: PgPool) {
    let server_id = server(&db).await;
    project_with(&db, server_id, "/srv/a", &[("app.example.com", Some(8080))]).await;
    let state = AppState::new(db.clone(), false);
    let (tx, mut agent) = mpsc::unbounded_channel();
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    let can = Capabilities {
        access_log: true,
        ..Capabilities::default()
    };
    connected(&state, server_id, can).await;
    next_config(&mut agent).unwrap();
    switch(&state, server_id, true).await;
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(config.enabled && !config.access_log, "off by default");

    // On: sent at once, without a restart, and journaled.
    let overview = log_access(&state, server_id, true).await;
    assert!(overview.access_log && !overview.access_log_outdated);
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(config.enabled && config.access_log);
    assert_eq!(config.routes.len(), 1, "the routes stay");
    // The same value again: nothing is sent or journaled.
    log_access(&state, server_id, true).await;
    assert!(next_config(&mut agent).is_none());
    assert!(overview_of(&state, server_id).await.access_log);

    let overview = log_access(&state, server_id, false).await;
    assert!(!overview.access_log);
    assert!(!next_config(&mut agent).unwrap().1.access_log);
    assert_eq!(
        kinds(&db).await,
        [
            "proxy_enabled",
            "proxy_access_log_enabled",
            "proxy_access_log_disabled"
        ]
    );

    // An agent that cannot write it is not sent it, and the web is told.
    connected(&state, server_id, Capabilities::default()).await;
    next_config(&mut agent).unwrap();
    let overview = log_access(&state, server_id, true).await;
    assert!(overview.access_log && overview.access_log_outdated);
    assert!(next_config(&mut agent).is_none(), "nothing changed for it");
    // Off the server, nobody is outdated.
    disconnected(&state, server_id).await;
    let overview = overview_of(&state, server_id).await;
    assert!(overview.access_log && !overview.access_log_outdated);

    let err = set_access_log(
        State(state.clone()),
        Extension(user()),
        Path(Uuid::new_v4()),
        Json(ProxyAccessLogSetting { enabled: true }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        axum::response::IntoResponse::into_response(err).status(),
        axum::http::StatusCode::NOT_FOUND
    );
}

async fn overview_of(state: &AppState, server_id: Uuid) -> ProxyOverview {
    overview(state, server_id).await.unwrap().unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_ban_goes_out_once_with_the_time_it_has_left(db: PgPool) {
    let server_id = server(&db).await;
    project_with(&db, server_id, "/srv/a", &[("app.example.com", Some(8080))]).await;
    let state = AppState::new(db.clone(), false);
    let (tx, mut agent) = mpsc::unbounded_channel();
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    let can = Capabilities {
        bans: true,
        ..Capabilities::default()
    };
    connected(&state, server_id, can).await;
    next_config(&mut agent).unwrap();
    switch(&state, server_id, true).await;
    next_config(&mut agent).unwrap();
    // The server's clock is wrong: it changes nothing to what is sent.
    let now = Timestamp::now();
    state.set_clock(server_id, now - time::Duration::hours(3), now);
    let ban = async |minutes: i32| {
        sqlx::query(
            "INSERT INTO bans (address, until) \
             VALUES ('203.0.113.7', now() + make_interval(mins => $1)) \
             ON CONFLICT (address) DO UPDATE SET until = EXCLUDED.until",
        )
        .bind(minutes)
        .execute(&db)
        .await
        .unwrap();
        sync(&state, server_id, false).await.unwrap();
    };
    ban(60).await;
    let (_, config) = next_config(&mut agent).unwrap();
    let left = config.banned[0].left_ms.expect("the time left");
    assert!((3_540_000..=3_600_000).contains(&left), "{left}");

    // Less time left is no change: Caddy isn't loaded again for it.
    tokio::time::sleep(Duration::from_millis(20)).await;
    sync(&state, server_id, false).await.unwrap();
    assert!(next_config(&mut agent).is_none());
    // Asked for anyway, it says the time left then.
    sync(&state, server_id, true).await.unwrap();
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(config.banned[0].left_ms.unwrap() < left);
    // Another end is a change.
    ban(120).await;
    let (_, config) = next_config(&mut agent).unwrap();
    let left = config.banned[0].left_ms.expect("the time left");
    assert!((7_140_000..=7_200_000).contains(&left), "{left}");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn journals_each_failure_once(db: PgPool) {
    let server_id = server(&db).await;
    let state = AppState::new(db.clone(), false);
    let failed = |port| ProxyStatus {
        state: ProxyState::Failed,
        error: Some(ProxyError::PortsTaken {
            holders: vec![PortHolder {
                port,
                container: None,
                process: Some("nginx".into()),
                pid: Some(1),
            }],
        }),
        image: None,
        containers: Vec::new(),
    };
    // Disabled: a failure is nobody's business.
    reported(&state, server_id, 1, failed(80)).await;
    assert!(kinds(&db).await.is_empty());

    set_enabled(&db, server_id, true).await.unwrap();
    reported(&state, server_id, 2, failed(80)).await;
    reported(&state, server_id, 3, failed(80)).await;
    assert_eq!(kinds(&db).await, ["proxy_failed"], "the same failure");
    reported(&state, server_id, 4, failed(443)).await;
    assert_eq!(kinds(&db).await.len(), 2, "another one");
    let running = ProxyStatus {
        state: ProxyState::Running,
        error: None,
        image: None,
        containers: Vec::new(),
    };
    reported(&state, server_id, 5, running).await;
    reported(&state, server_id, 6, failed(443)).await;
    assert_eq!(kinds(&db).await.len(), 3, "failing again after running");

    let details: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM activity ORDER BY id DESC LIMIT 1")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(details["error"], "ports_taken");
    assert_eq!(details["message"], "443: nginx (1)");

    // Disabling forgets it: enabled again, the same failure is told again.
    set_enabled(&db, server_id, false).await.unwrap();
    set_enabled(&db, server_id, true).await.unwrap();
    reported(&state, server_id, 7, failed(443)).await;
    assert_eq!(kinds(&db).await.len(), 4);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn domains_say_whether_the_proxy_serves_them(db: PgPool) {
    let server_id = server(&db).await;
    let a = project_with(&db, server_id, "/srv/a", &[("a.example.com", Some(8080))]).await;
    project_with(
        &db,
        server_id,
        "/srv/b",
        &[("b.example.com", Some(8080)), ("c.example.com", Some(3000))],
    )
    .await;
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();

    let found = domains::of_server(&db, server_id).await.unwrap();
    let of = |name: &str| {
        found
            .iter()
            .find(|d| d.hostname == name)
            .unwrap()
            .publication
    };
    assert_eq!(of("a.example.com"), ProxyPublication::PortShared);
    assert_eq!(of("b.example.com"), ProxyPublication::PortShared);
    assert_eq!(of("c.example.com"), ProxyPublication::Published);
    assert!(
        domains::of_server(&db, Uuid::new_v4())
            .await
            .unwrap()
            .is_empty()
    );

    // Enabling tells every domain of the server; they carry it.
    switch(&state, server_id, true).await;
    let mut told = Vec::new();
    while let Ok(message) = live.try_recv() {
        if let LiveEvent::DomainUpdated { domain } = &message.event {
            told.push((domain.hostname.clone(), domain.proxy));
        }
    }
    told.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(
        told,
        [
            (
                "a.example.com".to_owned(),
                Some(ProxyPublication::PortShared)
            ),
            (
                "b.example.com".to_owned(),
                Some(ProxyPublication::PortShared)
            ),
            (
                "c.example.com".to_owned(),
                Some(ProxyPublication::Published)
            ),
        ]
    );
    // The project's other domains have it removed with it.
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(a)
        .execute(&db)
        .await
        .unwrap();
    let routes = routes(
        &overview_of(&state, server_id).await.domains,
        &RouteGates::default(),
    );
    assert_eq!(routes.len(), 2, "b.example.com has its port to itself now");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn response_headers_reach_the_agent_that_can_set_them(db: PgPool) {
    let server_id = server(&db).await;
    let project = project_with(&db, server_id, "/srv/a", &[("a.example.com", Some(8080))]).await;
    let domain_id: Uuid = sqlx::query_scalar("SELECT id FROM domains WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();
    switch(&state, server_id, true).await;
    let (tx, mut agent) = mpsc::unbounded_channel();
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    let can = Capabilities {
        gate: true,
        headers: true,
        ..Capabilities::default()
    };
    connected(&state, server_id, can).await;
    assert!(
        next_config(&mut agent).unwrap().1.routes[0]
            .headers
            .is_empty()
    );

    let put = |rows: &[(&str, &str)]| {
        let state = state.clone();
        let body = DomainHeaders {
            headers: rows
                .iter()
                .map(|(name, value)| ResponseHeader {
                    name: (*name).into(),
                    value: (*value).into(),
                })
                .collect(),
        };
        async move {
            let user = user();
            sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin') ON CONFLICT DO NOTHING")
                    .bind(user.id)
                    .bind(format!("ada-{}", user.id.simple()))
                    .execute(&state.db)
                    .await
                    .unwrap();
            domains::set_headers(State(state), Extension(user), Path(domain_id), Json(body)).await
        }
    };
    let rows = [
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
    ];
    let summary = put(&rows).await.unwrap().0;
    assert_eq!(
        summary
            .headers
            .iter()
            .map(|h| h.name.as_str())
            .collect::<Vec<_>>(),
        ["X-Frame-Options", "Referrer-Policy"]
    );
    let (_, config) = next_config(&mut agent).unwrap();
    assert_eq!(config.routes[0].headers, summary.headers);
    let mut told = false;
    while let Ok(message) = live.try_recv() {
        told |= matches!(&message.event, LiveEvent::DomainUpdated { domain } if domain.headers.len() == 2);
    }
    assert!(told, "the web clients are told");
    let details: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'domain_headers_changed'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(details["headers"], "X-Frame-Options,Referrer-Policy");
    assert_eq!(details["domain"], "a.example.com");
    assert!(
        !details.to_string().contains("DENY"),
        "values are not journaled"
    );

    // The same list again: nothing is sent or journaled.
    let _ = put(&rows).await.unwrap();
    assert!(next_config(&mut agent).is_none());
    assert_eq!(
        kinds(&db)
            .await
            .iter()
            .filter(|k| *k == "domain_headers_changed")
            .count(),
        1
    );

    // Refused: nothing changes.
    let refused = put(&[("Server", "x")]).await.unwrap_err();
    assert_eq!(
        axum::response::IntoResponse::into_response(refused).status(),
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        overview_of(&state, server_id).await.domains[0]
            .headers
            .len(),
        2
    );
    let unknown = domains::set_headers(
        State(state.clone()),
        Extension(user()),
        Path(Uuid::new_v4()),
        Json(DomainHeaders {
            headers: Vec::new(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        axum::response::IntoResponse::into_response(unknown).status(),
        axum::http::StatusCode::NOT_FOUND
    );

    // An agent too old for them still gets the route, without them.
    connected(
        &state,
        server_id,
        Capabilities {
            headers: false,
            ..can
        },
    )
    .await;
    let overview = overview_of(&state, server_id).await;
    assert!(overview.headers_unsupported);
    assert_eq!(overview.domains[0].headers.len(), 2, "kept, to show");
    let (_, config) = next_config(&mut agent).unwrap();
    assert_eq!(config.routes.len(), 1);
    assert!(config.routes[0].headers.is_empty());
    connected(&state, server_id, can).await;
    assert!(!overview_of(&state, server_id).await.headers_unsupported);
    assert_eq!(
        next_config(&mut agent).unwrap().1.routes[0].headers.len(),
        2
    );

    // Cleared: back to none, journaled without names.
    let _ = put(&[("", "")]).await.unwrap();
    assert!(
        next_config(&mut agent).unwrap().1.routes[0]
            .headers
            .is_empty()
    );
    let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM activity WHERE kind = 'domain_headers_changed' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(details.get("headers").is_none());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_sticky_option_reaches_the_agent_and_the_journal(db: PgPool) {
    let server_id = server(&db).await;
    let project = project_with(&db, server_id, "/srv/a", &[("a.example.com", Some(8080))]).await;
    let domain_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM domains WHERE project_id = $1 AND hostname = 'a.example.com'",
    )
    .bind(project)
    .fetch_one(&db)
    .await
    .unwrap();
    let state = AppState::new(db.clone(), false);
    switch(&state, server_id, true).await;
    let (tx, mut agent) = mpsc::unbounded_channel();
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    connected(&state, server_id, Capabilities::default()).await;
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(!config.routes[0].sticky, "off by default");

    let user = user();
    sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin') ON CONFLICT DO NOTHING")
            .bind(user.id)
            .bind(format!("ada-{}", user.id.simple()))
            .execute(&db)
            .await
            .unwrap();
    let put = |sticky: bool| {
        domains::set_sticky(
            State(state.clone()),
            Extension(user.clone()),
            Path(domain_id),
            Json(DomainSticky { sticky }),
        )
    };
    assert!(put(true).await.unwrap().0.sticky);
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(config.routes[0].sticky);
    let details: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'domain_sticky_changed'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(details["domain"], "a.example.com");
    assert_eq!(details["sticky"], "true");

    // Unchanged: nothing is sent or journaled.
    let _ = put(true).await.unwrap();
    assert!(next_config(&mut agent).is_none());

    assert!(!put(false).await.unwrap().0.sticky);
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(!config.routes[0].sticky);
    let unknown = domains::set_sticky(
        State(state.clone()),
        Extension(user.clone()),
        Path(Uuid::new_v4()),
        Json(DomainSticky { sticky: true }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        axum::response::IntoResponse::into_response(unknown).status(),
        axum::http::StatusCode::NOT_FOUND
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn limits_reach_only_an_agent_that_applies_them(db: PgPool) {
    let server_id = server(&db).await;
    let project = project_with(
        &db,
        server_id,
        "/srv/a",
        &[("a.example.com", Some(8080)), ("b.example.com", Some(8081))],
    )
    .await;
    let domain_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM domains WHERE project_id = $1 AND hostname = 'a.example.com'",
    )
    .bind(project)
    .fetch_one(&db)
    .await
    .unwrap();
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();
    switch(&state, server_id, true).await;
    let (tx, mut agent) = mpsc::unbounded_channel();
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    let can = Capabilities {
        limits: true,
        ..Capabilities::default()
    };
    connected(&state, server_id, can).await;
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(
        config.trusted_proxies.is_empty(),
        "no allowed addresses yet"
    );

    let put = |allowed: &[&str], max_request_mb: Option<u32>| {
        let state = state.clone();
        let body = DomainLimits {
            allowed: allowed.iter().map(|a| (*a).to_owned()).collect(),
            max_request_mb,
        };
        async move {
            let user = user();
            sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin') ON CONFLICT DO NOTHING")
                    .bind(user.id)
                    .bind(format!("ada-{}", user.id.simple()))
                    .execute(&state.db)
                    .await
                    .unwrap();
            domains::set_limits(State(state), Extension(user), Path(domain_id), Json(body)).await
        }
    };
    let summary = put(&["203.0.113.9/24", " 2001:db8::1 ", ""], Some(5))
        .await
        .unwrap()
        .0;
    let stored = DomainLimits {
        allowed: vec!["203.0.113.0/24".into(), "2001:db8::1".into()],
        max_request_mb: Some(5),
    };
    assert_eq!(summary.limits, stored);
    let (_, config) = next_config(&mut agent).unwrap();
    let a = config
        .routes
        .iter()
        .find(|r| r.hostname == "a.example.com")
        .unwrap();
    assert_eq!(a.allowed, stored.allowed);
    assert_eq!(a.max_request_mb, Some(5));
    let b = config
        .routes
        .iter()
        .find(|r| r.hostname == "b.example.com")
        .unwrap();
    assert!(b.allowed.is_empty() && b.max_request_mb.is_none());
    assert_eq!(
        config.trusted_proxies,
        cdn::trusted_proxies(),
        "the visitor behind Cloudflare is the one matched"
    );
    let mut told = false;
    while let Ok(message) = live.try_recv() {
        told |= matches!(&message.event, LiveEvent::DomainUpdated { domain } if domain.limits == stored);
    }
    assert!(told, "the web clients are told");
    let details: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'domain_limits_changed'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(details["domain"], "a.example.com");
    assert_eq!(details["addresses"], "203.0.113.0/24, 2001:db8::1");
    assert_eq!(details["max_request_mb"], "5");

    // The same limits, written another way: nothing is sent or journaled.
    let _ = put(
        &["203.0.113.0/24", "2001:db8::1/128", "203.0.113.0/24"],
        Some(5),
    )
    .await
    .unwrap();
    assert!(next_config(&mut agent).is_none());
    assert_eq!(
        kinds(&db)
            .await
            .iter()
            .filter(|k| *k == "domain_limits_changed")
            .count(),
        1
    );

    // Refused: nothing changes.
    for (allowed, mb) in [
        (vec!["example.com", "10.0.0.0/33"], None),
        (vec!["10.0.0.1"], Some(0)),
    ] {
        let refused = put(&allowed[..], mb).await.unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    assert!(next_config(&mut agent).is_none());
    let unknown = domains::set_limits(
        State(state.clone()),
        Extension(user()),
        Path(Uuid::new_v4()),
        Json(DomainLimits::default()),
    )
    .await
    .unwrap_err();
    assert_eq!(
        axum::response::IntoResponse::into_response(unknown).status(),
        axum::http::StatusCode::NOT_FOUND
    );

    // An agent too old for them would serve the domain to anyone: it is
    // left out, the other one stays.
    connected(&state, server_id, Capabilities::default()).await;
    let overview = overview_of(&state, server_id).await;
    assert!(overview.limits_unsupported);
    let publication = |hostname: &str| {
        overview
            .domains
            .iter()
            .find(|d| d.hostname == hostname)
            .unwrap()
            .publication
    };
    assert_eq!(
        publication("a.example.com"),
        ProxyPublication::LimitsUnsupported
    );
    assert_eq!(publication("b.example.com"), ProxyPublication::Published);
    let (_, config) = next_config(&mut agent).unwrap();
    assert_eq!(
        config
            .routes
            .iter()
            .map(|r| r.hostname.as_str())
            .collect::<Vec<_>>(),
        ["b.example.com"]
    );
    assert!(config.trusted_proxies.is_empty());

    // One with the gate closes its name instead, so that no wildcard
    // above serves it.
    let gate = Capabilities {
        gate: true,
        ..Capabilities::default()
    };
    connected(&state, server_id, gate).await;
    let (_, config) = next_config(&mut agent).unwrap();
    let closed = RouteGate {
        open_paths: Vec::new(),
        closed: true,
        tunnel: false,
    };
    let routes: Vec<(&str, Option<&RouteGate>, &[String])> = config
        .routes
        .iter()
        .map(|r| (r.hostname.as_str(), r.gate.as_ref(), r.allowed.as_slice()))
        .collect();
    assert_eq!(
        routes,
        [
            ("b.example.com", None, &[][..]),
            ("a.example.com", Some(&closed), &[][..]),
        ]
    );
    assert!(config.trusted_proxies.is_empty());
    assert!(config.routes[1].max_request_mb.is_none());
    assert!(overview_of(&state, server_id).await.limits_unsupported);

    // A size limit alone does not need Cloudflare's ranges.
    connected(&state, server_id, can).await;
    while next_config(&mut agent).is_some() {}
    let _ = put(&[], Some(1)).await.unwrap();
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(config.trusted_proxies.is_empty());
    assert_eq!(config.routes[0].max_request_mb, Some(1));

    // Cleared: back to anyone, journaled without addresses nor size.
    let _ = put(&[], None).await.unwrap();
    let (_, config) = next_config(&mut agent).unwrap();
    assert!(
        config
            .routes
            .iter()
            .all(|r| r.allowed.is_empty() && r.max_request_mb.is_none())
    );
    let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM activity WHERE kind = 'domain_limits_changed' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(details.get("addresses").is_none());
    assert!(details.get("max_request_mb").is_none());
}

#[tokio::test]
async fn an_answer_to_an_old_connection_is_dropped() {
    let pool = PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
    let state = AppState::new(pool, false);
    let id = Uuid::new_v4();
    let (tx, _rx) = mpsc::unbounded_channel();
    let old = Arc::new(AgentLink::new(tx));
    let (tx, _rx2) = mpsc::unbounded_channel();
    state.attach_agent(id, Arc::new(AgentLink::new(tx)));
    state.proxies.with(id, |r| r.pending = 1);
    let status = ProxyStatus {
        state: ProxyState::Running,
        error: None,
        image: None,
        containers: Vec::new(),
    };
    answered(&state, id, &old, Ok(AgentReply::Proxy { seq: 9, status })).await;
    assert_eq!(state.proxies.runtime(id), (None, true));
}

fn to_container(hostname: &str, project_id: Uuid, service: &str, port: u16) -> ProxyDomain {
    ProxyDomain {
        project_id,
        container: Some(DomainContainer {
            service: service.into(),
            port,
        }),
        ..domain(hostname, None, ProxyPublication::Published)
    }
}

#[test]
fn a_container_is_published_unless_the_agent_cannot_route_to_it() {
    let web = DomainContainer {
        service: "web".into(),
        port: 80,
    };
    let shared = [overlap(OverlapKind::PortShared)];
    let problems = [DomainProblem::PortOtherProject];
    assert_eq!(
        target_publication(None, Some(&web), None, &shared, &problems),
        ProxyPublication::Published
    );
    assert_eq!(
        target_publication(Some(8080), None, None, &shared, &[]),
        ProxyPublication::PortShared
    );
    assert_eq!(
        target_publication(None, None, None, &[], &[]),
        ProxyPublication::NoPort
    );

    let all = vec![
        to_container("app.example.com", Uuid::from_u128(7), "web", 80),
        domain("port.example.com", Some(3000), ProxyPublication::Published),
    ];
    let can = Capabilities {
        containers: true,
        ..Capabilities::default()
    };
    assert_eq!(outdated(all.clone(), true, can), all);
    // No agent: what it can do is unknown, nothing is sent anyway.
    assert_eq!(outdated(all.clone(), false, Capabilities::default()), all);
    let marked = outdated(all, true, Capabilities::default());
    assert_eq!(
        marked.iter().map(|d| d.publication).collect::<Vec<_>>(),
        [ProxyPublication::AgentOutdated, ProxyPublication::Published]
    );
}

#[test]
fn routes_to_containers_name_their_projects_folder() {
    let (app, own, gone) = (Uuid::from_u128(7), Uuid::from_u128(8), Uuid::from_u128(9));
    let folders = HashMap::from([
        (
            app,
            Folder {
                path: "/srv/app".into(),
                compose_project: None,
            },
        ),
        (
            own,
            Folder {
                path: "/opt/hinoko".into(),
                compose_project: Some("hinoko".into()),
            },
        ),
    ]);
    let all = ordered(vec![
        to_container("app.example.com", app, "web", 80),
        to_container("*.example.com", app, "web", 80),
        to_container("hub.example.com", own, "hub", 8080),
        // Its project went meanwhile.
        to_container("gone.example.com", gone, "web", 80),
        domain("port.example.com", Some(3000), ProxyPublication::Published),
        ProxyDomain {
            publication: ProxyPublication::AgentOutdated,
            ..to_container("old.example.com", app, "web", 80)
        },
    ]);
    let in_folder = |dir: &str, compose_project: Option<&str>, service: &str| {
        Some(RouteContainer {
            working_dir: dir.into(),
            compose_project: compose_project.map(Into::into),
            service: service.into(),
        })
    };
    let route = |hostname: &str, port, container| ProxyRoute {
        hostname: hostname.into(),
        port,
        gate: None,
        container,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert_eq!(
        super::routes(&all, &RouteGates::default(), &folders),
        [
            route("app.example.com", 80, in_folder("/srv/app", None, "web")),
            route(
                "hub.example.com",
                8080,
                in_folder("/opt/hinoko", Some("hinoko"), "hub")
            ),
            route("port.example.com", 3000, None),
            route("*.example.com", 80, in_folder("/srv/app", None, "web")),
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn only_an_agent_that_can_gets_routes_to_containers(db: PgPool) {
    let server_id = server(&db).await;
    let project_id = project_with(
        &db,
        server_id,
        "/srv/app",
        &[("port.example.com", Some(3000))],
    )
    .await;
    sqlx::query(
        "INSERT INTO domains (id, project_id, hostname, container_service, container_port)
             VALUES ($1, $2, 'app.example.com', 'web', 80)",
    )
    .bind(Uuid::new_v4())
    .bind(project_id)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("UPDATE servers SET proxy_enabled = true WHERE id = $1")
        .bind(server_id)
        .execute(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), false);
    let hostnames = |config: &ProxyConfig| {
        config
            .routes
            .iter()
            .map(|r| (r.hostname.clone(), r.container.clone()))
            .collect::<Vec<_>>()
    };

    // Before 0.3.0: the domain is left out, and says why.
    let (tx, mut agent) = mpsc::unbounded_channel();
    announced(&state, server_id, Capabilities::default());
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    connected(&state, server_id, Capabilities::default()).await;
    let (_, config) = next_config(&mut agent).unwrap();
    assert_eq!(hostnames(&config), [("port.example.com".into(), None)]);
    let publication = |overview: &ProxyOverview, hostname: &str| {
        overview
            .domains
            .iter()
            .find(|d| d.hostname == hostname)
            .map(|d| d.publication)
    };
    let overview = overview_of(&state, server_id).await;
    assert_eq!(
        publication(&overview, "app.example.com"),
        Some(ProxyPublication::AgentOutdated)
    );

    // A newer agent, of hinoko's own install: its Compose project too.
    sqlx::query("UPDATE projects SET builtin = true WHERE id = $1")
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();
    state.set_own_compose(server_id, Some("hinoko".into()));
    let can = Capabilities {
        containers: true,
        ..Capabilities::default()
    };
    let (tx, mut agent) = mpsc::unbounded_channel();
    announced(&state, server_id, can);
    state.attach_agent(server_id, Arc::new(AgentLink::new(tx)));
    connected(&state, server_id, can).await;
    let (_, config) = next_config(&mut agent).unwrap();
    let web = RouteContainer {
        working_dir: "/srv/app".into(),
        compose_project: Some("hinoko".into()),
        service: "web".into(),
    };
    assert_eq!(
        hostnames(&config),
        [
            ("app.example.com".into(), Some(web)),
            ("port.example.com".into(), None),
        ]
    );
    assert_eq!(config.routes[0].port, 80);
    let overview = overview_of(&state, server_id).await;
    assert_eq!(
        publication(&overview, "app.example.com"),
        Some(ProxyPublication::Published)
    );
    // Offline: what the next agent can do is unknown.
    disconnected(&state, server_id).await;
    assert_eq!(
        state.proxies.capabilities(server_id),
        Capabilities::default()
    );
}
