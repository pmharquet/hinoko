use serde::Serialize;
use uuid::Uuid;

use super::*;

#[test]
fn hello_compose_project_is_optional() {
    let hello = |extra: &str| {
        format!(
            r#"{{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"{extra}}}"#
        )
    };
    // An older agent does not send it.
    let old: AgentHello = serde_json::from_str(&hello("")).unwrap();
    assert_eq!(old.compose_project, None);
    let new: AgentHello = serde_json::from_str(&hello(r#","compose_project":"hinoko""#)).unwrap();
    assert_eq!(new.compose_project.as_deref(), Some("hinoko"));
}

#[test]
fn plain_folders_are_unknown_to_older_peers() {
    // An older agent does not announce them, nor report them.
    let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.2.1"}"#,
        )
        .unwrap();
    assert!(!hello.folders);
    let old: ProjectReport =
        serde_json::from_str(r#"{"id":"00000000-0000-4000-8000-000000000001","repo":null}"#)
            .unwrap();
    assert_eq!(old.folder, None);
    // A missing project says nothing an older hub would not expect.
    let missing = ProjectReport {
        id: old.id,
        repo: None,
        folder: None,
    };
    assert!(!serde_json_like(&missing).contains("folder"));
    let request = AgentRequest::InspectFolder {
        path: "/srv/site".into(),
    };
    assert_eq!(
        serde_json_like(&request),
        r#"{"kind":"inspect_folder","path":"/srv/site"}"#
    );
}

#[test]
fn checked_projects_are_unknown_to_older_peers() {
    // An older agent reports every project after each scan, and says
    // nothing of the others.
    let old: AgentMessage = serde_json::from_str(r#"{"type":"projects","projects":[]}"#).unwrap();
    assert!(matches!(old, AgentMessage::Projects { checked, .. } if checked.is_empty()));
    // Nothing checked: nothing an older hub would not expect.
    let quiet = AgentMessage::Projects {
        projects: Vec::new(),
        checked: Vec::new(),
    };
    assert_eq!(
        serde_json::to_string(&quiet).unwrap(),
        r#"{"type":"projects","projects":[]}"#
    );
    let id = Uuid::from_u128(1);
    let told = AgentMessage::Projects {
        projects: Vec::new(),
        checked: vec![id],
    };
    let json = serde_json::to_string(&told).unwrap();
    assert!(
        matches!(serde_json::from_str(&json).unwrap(), AgentMessage::Projects { checked, .. } if checked == [id])
    );
}

#[test]
fn response_headers_are_optional_for_old_peers() {
    let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.2.1"}"#;
    assert!(!serde_json::from_str::<AgentHello>(hello).unwrap().headers);
    // A route without headers says nothing of them; an old agent reads it.
    let route = ProxyRoute {
        hostname: "a.example.com".into(),
        port: 8080,
        gate: None,
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert!(!serde_json::to_string(&route).unwrap().contains("headers"));
    let old = r#"{"hostname":"a.example.com","port":8080}"#;
    assert_eq!(serde_json::from_str::<ProxyRoute>(old).unwrap(), route);
}

#[test]
fn limits_travel_only_when_set_and_old_agents_say_nothing_of_them() {
    let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
    assert!(!serde_json::from_str::<AgentHello>(hello).unwrap().limits);
    let mut route = ProxyRoute {
        hostname: "a.example.com".into(),
        port: 8080,
        gate: None,
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert_eq!(
        serde_json_like(&route),
        r#"{"hostname":"a.example.com","port":8080}"#
    );
    route.allowed = vec!["203.0.113.0/24".into(), "2001:db8::1".into()];
    route.max_request_mb = Some(10);
    assert_eq!(
        serde_json_like(&route),
        r#"{"hostname":"a.example.com","port":8080,"allowed":["203.0.113.0/24","2001:db8::1"],"max_request_mb":10}"#
    );
    // An older hub sends neither: anyone, no limit.
    let config: ProxyConfig = serde_json::from_str(
        r#"{"enabled":true,"routes":[{"hostname":"a.example.com","port":1}]}"#,
    )
    .unwrap();
    assert!(config.trusted_proxies.is_empty());
    assert!(config.routes[0].allowed.is_empty());
    assert_eq!(config.routes[0].max_request_mb, None);
    // A domain stored before them has none.
    let limits: DomainLimits =
        serde_json::from_str(r#"{"allowed":[],"max_request_mb":null}"#).unwrap();
    assert!(limits.is_empty());
}

#[test]
fn a_redirect_travels_only_when_set_and_old_agents_say_nothing_of_it() {
    let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
    assert!(!serde_json::from_str::<AgentHello>(hello).unwrap().redirects);
    let mut route = ProxyRoute {
        hostname: "www.example.com".into(),
        port: 0,
        gate: None,
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert_eq!(
        serde_json_like(&route),
        r#"{"hostname":"www.example.com","port":0}"#
    );
    route.redirect = Some(DomainRedirect {
        to: "https://example.com/".into(),
        permanent: true,
        keep_path: true,
    });
    assert_eq!(
        serde_json_like(&route),
        r#"{"hostname":"www.example.com","port":0,"redirect":{"to":"https://example.com/","permanent":true,"keep_path":true}}"#
    );
    // A body or a domain from before redirects has none.
    let body: DomainPort = serde_json::from_str(r#"{"port":8080}"#).unwrap();
    assert!(body.redirect.is_none());
    let body: NewDomains = serde_json::from_str(r#"{"hostnames":"a.example.com"}"#).unwrap();
    assert!(body.redirect.is_none());
}

#[test]
fn agent_message_is_tagged() {
    let msg = AgentMessage::Metrics(MetricSample {
        ts: Timestamp::from_unix_seconds(0).unwrap(),
        cpu: 12.5,
        mem_used: 1,
        disk_used: 2,
        net_rx: 3,
        net_tx: 4,
        uptime_secs: 5,
        load1: Some(0.5),
        ..MetricSample::default()
    });
    let json = serde_json_like(&msg);
    assert!(json.contains(r#""type":"metrics""#), "{json}");
}

#[test]
fn a_sample_of_an_older_agent_has_no_pressure_figures() {
    let old = r#"{"type":"metrics","ts":"2026-01-01T00:00:00Z","cpu":1.5,"mem_used":1,
            "disk_used":2,"net_rx":3,"net_tx":4,"uptime_secs":5}"#;
    let AgentMessage::Metrics(sample) = serde_json::from_str(old).unwrap() else {
        panic!("not a sample");
    };
    assert_eq!(sample.uptime_secs, 5);
    assert!(sample.load1.is_none() && sample.steal.is_none() && sample.swap_used.is_none());
}

#[test]
fn hub_requests_are_tagged() {
    let msg = HubMessage::Request {
        id: 7,
        request: AgentRequest::ListDir {
            path: "/srv".into(),
        },
    };
    assert_eq!(
        serde_json_like(&msg),
        r#"{"type":"request","id":7,"request":{"kind":"list_dir","path":"/srv"}}"#
    );
    let reply: AgentMessage = serde_json::from_str(
        r#"{"type":"reply","id":7,"reply":{"kind":"error","code":"not_found","message":"x"}}"#,
    )
    .unwrap();
    assert!(matches!(
        reply,
        AgentMessage::Reply {
            id: 7,
            reply: AgentReply::Error {
                code: AgentError::NotFound,
                ..
            },
            error: None,
        }
    ));
}

#[test]
fn new_error_codes_reach_older_hubs_as_their_fallback() {
    let reply = AgentMessage::reply(
        3,
        AgentReply::Error {
            code: AgentError::UnsafeRepository,
            message: "x".into(),
        },
    );
    let json = serde_json_like(&reply);
    assert_eq!(
        json,
        r#"{"type":"reply","id":3,"reply":{"kind":"error","code":"not_a_repository","message":"x"},"error":"unsafe_repository"}"#
    );
    // An older hub reads the fallback; this one the exact code.
    let read = |json: &str| match serde_json::from_str::<AgentMessage>(json).unwrap() {
        AgentMessage::Reply { reply, error, .. } => match reply.with_error(error) {
            AgentReply::Error { code, .. } => code,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    assert_eq!(read(&json), AgentError::UnsafeRepository);
    // A code this hub doesn't know leaves the fallback.
    let newer = json.replace("unsafe_repository", "from_the_future");
    assert_eq!(read(&newer), AgentError::NotARepository);
    // A code every hub knows goes as is, with nothing apart.
    let known = AgentMessage::reply(
        4,
        AgentReply::Error {
            code: AgentError::NotFound,
            message: "x".into(),
        },
    );
    assert!(!serde_json_like(&known).contains(r#""error":"#));
    assert_eq!(read(&serde_json_like(&known)), AgentError::NotFound);
    // No scanner: older hubs read `NotFound`, as before.
    let missing = serde_json_like(&AgentMessage::reply(
        5,
        AgentReply::Error {
            code: AgentError::NoScanner,
            message: "x".into(),
        },
    ));
    assert!(missing.contains(r#""code":"not_found""#));
    assert_eq!(read(&missing), AgentError::NoScanner);
    // The codes of AI workspaces and deployments.
    for (code, older) in [
        (AgentError::NoWorkspace, "not_found"),
        (AgentError::WorkspaceStopped, "docker"),
        (AgentError::NothingToCommit, "git"),
        (AgentError::PushRejected, "git"),
        (AgentError::DeployRunning, "other"),
        (AgentError::BackupRunning, "other"),
    ] {
        let json = serde_json_like(&AgentMessage::reply(
            6,
            AgentReply::Error {
                code,
                message: "x".into(),
            },
        ));
        assert!(json.contains(&format!(r#""code":"{older}""#)), "{json}");
        assert_eq!(read(&json), code);
    }
}

#[test]
fn workspaces_travel_only_to_agents_that_run_them() {
    let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.4.3"}"#;
    assert!(
        !serde_json::from_str::<AgentHello>(hello)
            .unwrap()
            .workspaces
    );
    let open = |attach| HubMessage::TerminalOpen {
        session: Uuid::nil(),
        cols: 80,
        rows: 24,
        container: Some("hinoko-workspace-1".into()),
        attach,
    };
    // A plain container terminal reads as before.
    assert!(!serde_json_like(&open(None)).contains("attach"));
    let json = serde_json_like(&open(Some(WorkspaceSession::Agent)));
    assert!(
        json.ends_with(r#""container":"hinoko-workspace-1","attach":"agent"}"#),
        "{json}"
    );
    assert!(matches!(
        serde_json::from_str(&json).unwrap(),
        HubMessage::TerminalOpen {
            attach: Some(WorkspaceSession::Agent),
            ..
        }
    ));
    let request = HubMessage::Request {
        id: 7,
        request: AgentRequest::RemoveWorkspace {
            workspace: Uuid::nil(),
            delete_files: true,
        },
    };
    assert_eq!(
        serde_json_like(&request),
        r#"{"type":"request","id":7,"request":{"kind":"remove_workspace","workspace":"00000000-0000-0000-0000-000000000000","delete_files":true}}"#
    );
}

#[test]
fn a_scan_says_one_off_only_when_it_is() {
    let scan = |one_off| {
        serde_json::to_value(AgentRequest::ScanVulnerabilities {
            projects: Vec::new(),
            one_off,
            exploited: Vec::new(),
        })
        .unwrap()
    };
    assert!(scan(false).get("one_off").is_none());
    assert_eq!(scan(true)["one_off"], true);
    // A request of an older hub scans in the scanner alone.
    let mut older = scan(false);
    older.as_object_mut().unwrap().remove("one_off");
    assert!(matches!(
        serde_json::from_value(older).unwrap(),
        AgentRequest::ScanVulnerabilities { one_off: false, .. }
    ));
}

#[test]
fn a_scan_says_what_is_exploited_only_when_it_is_known() {
    let scan = |exploited: &[&str]| {
        serde_json::to_value(AgentRequest::ScanVulnerabilities {
            projects: Vec::new(),
            one_off: false,
            exploited: exploited.iter().map(|&id| id.into()).collect(),
        })
        .unwrap()
    };
    assert_eq!(
        scan(&["CVE-2024-3094"])["exploited"],
        serde_json::json!(["CVE-2024-3094"])
    );
    // Like the request of an older hub, which names none.
    let unknown = scan(&[]);
    assert!(unknown.get("exploited").is_none());
    let AgentRequest::ScanVulnerabilities { exploited, .. } =
        serde_json::from_value(unknown).unwrap()
    else {
        panic!("not a scan");
    };
    assert!(exploited.is_empty());

    // An older agent does not say how many findings it left out.
    let location: ScannedLocation = serde_json::from_value(serde_json::json!({
        "location": {"kind": "host"}, "error": null, "os": null, "packages": 1, "findings": [],
    }))
    .unwrap();
    assert_eq!(location.left_out, 0);
}

#[test]
fn container_messages_are_tagged() {
    let msg = HubMessage::Request {
        id: 3,
        request: AgentRequest::Container {
            container: "web".into(),
            action: ContainerAction::Restart,
        },
    };
    assert_eq!(
        serde_json_like(&msg),
        r#"{"type":"request","id":3,"request":{"kind":"container","container":"web","action":"restart"}}"#
    );
    assert_eq!(
        serde_json_like(&HubMessage::StopLogs { stream: 9 }),
        r#"{"type":"stop_logs","stream":9}"#
    );
    let ended: AgentMessage =
        serde_json::from_str(r#"{"type":"logs_ended","stream":9,"reason":"stopped"}"#).unwrap();
    assert!(matches!(
        ended,
        AgentMessage::LogsEnded {
            stream: 9,
            reason: LogsEnd::Stopped
        }
    ));
    assert_eq!(
        serde_json_like(&ContainerLogEvent::Ended {
            reason: LogsEnd::NoDocker
        }),
        r#"{"type":"ended","reason":"no_docker"}"#
    );
}

#[test]
fn terminals_count_as_enabled_unless_said_otherwise() {
    let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
    // An older agent says nothing: its terminal is on.
    assert!(serde_json::from_str::<AgentHello>(hello).unwrap().terminal);
    let off = hello.replace(
        r#""agent_version":"0.3.0""#,
        r#""agent_version":"0.3.0","terminal":false"#,
    );
    assert!(!serde_json::from_str::<AgentHello>(&off).unwrap().terminal);
    let status: AuthStatus =
        serde_json::from_str(r#"{"setup_required":false,"user":null}"#).unwrap();
    assert!(status.terminal);
}

#[test]
fn container_tools_travel_only_to_agents_that_have_them() {
    let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
    assert!(
        !serde_json::from_str::<AgentHello>(hello)
            .unwrap()
            .container_tools
    );
    // The server's terminal says nothing of containers: an older agent
    // reads it as before.
    let server = HubMessage::TerminalOpen {
        session: Uuid::nil(),
        cols: 80,
        rows: 24,
        container: None,
        attach: None,
    };
    assert_eq!(
        serde_json_like(&server),
        r#"{"type":"terminal_open","session":"00000000-0000-0000-0000-000000000000","cols":80,"rows":24}"#
    );
    let shell = HubMessage::TerminalOpen {
        session: Uuid::nil(),
        cols: 80,
        rows: 24,
        container: Some("web".into()),
        attach: None,
    };
    assert!(serde_json_like(&shell).ends_with(r#""rows":24,"container":"web"}"#));
    for (request, json) in [
        (
            AgentRequest::ContainerStats,
            r#"{"kind":"container_stats"}"#,
        ),
        (
            AgentRequest::RemoveContainer {
                container: "web".into(),
            },
            r#"{"kind":"remove_container","container":"web"}"#,
        ),
        (AgentRequest::PruneImages, r#"{"kind":"prune_images"}"#),
    ] {
        assert_eq!(serde_json_like(&request), json);
    }
    let stats: AgentReply = serde_json::from_str(
            r#"{"kind":"container_stats","stats":[{"id":"a1","name":"web","cpu":12.5,"memory":1048576,"memory_limit":2097152}]}"#,
        )
        .unwrap();
    assert!(matches!(stats, AgentReply::ContainerStats { stats } if stats[0].cpu == Some(12.5)));
    let pruned: AgentReply =
        serde_json::from_str(r#"{"kind":"images_pruned","pruned":{"space":42}}"#).unwrap();
    assert!(
        matches!(pruned, AgentReply::ImagesPruned { pruned } if pruned == PrunedImages { space: 42 })
    );
    let running: AgentReply =
        serde_json::from_str(r#"{"kind":"error","code":"container_running","message":"x"}"#)
            .unwrap();
    assert!(matches!(
        running,
        AgentReply::Error {
            code: AgentError::ContainerRunning,
            ..
        }
    ));
}

#[test]
fn proxy_messages_are_tagged() {
    let msg = HubMessage::Request {
        id: 4,
        request: AgentRequest::Proxy {
            config: ProxyConfig {
                enabled: true,
                routes: vec![ProxyRoute {
                    hostname: "*.example.com".into(),
                    port: 8080,
                    gate: None,
                    container: None,
                    headers: Vec::new(),
                    allowed: Vec::new(),
                    max_request_mb: None,
                    redirect: None,
                    sticky: false,
                }],
                gate_url: None,
                tunnel: None,
                access_log: false,
                trusted_proxies: Vec::new(),
                traffic: false,
                banned: Vec::new(),
            },
        },
    };
    assert_eq!(
        serde_json_like(&msg),
        r#"{"type":"request","id":4,"request":{"kind":"proxy","config":{"enabled":true,"routes":[{"hostname":"*.example.com","port":8080}]}}}"#
    );
    let status = ProxyStatus {
        state: ProxyState::Failed,
        error: Some(ProxyError::PortsTaken {
            holders: vec![PortHolder {
                port: 80,
                container: None,
                process: Some("nginx".into()),
                pid: Some(12),
            }],
        }),
        image: None,
        containers: Vec::new(),
    };
    let json = serde_json_like(&AgentMessage::ProxyStatus { seq: 2, status });
    assert_eq!(
        json,
        r#"{"type":"proxy_status","seq":2,"status":{"state":"failed","error":{"kind":"ports_taken","holders":[{"port":80,"container":null,"process":"nginx","pid":12}]},"image":null}}"#
    );
    let reply: AgentMessage = serde_json::from_str(
            r#"{"type":"reply","id":4,"reply":{"kind":"proxy","seq":1,"status":{"state":"running","error":{"kind":"no_docker"},"image":"caddy:2"}}}"#,
        )
        .unwrap();
    assert!(matches!(
        reply,
        AgentMessage::Reply {
            reply: AgentReply::Proxy {
                seq: 1,
                status: ProxyStatus {
                    state: ProxyState::Running,
                    error: Some(ProxyError::NoDocker),
                    ..
                }
            },
            ..
        }
    ));
}

#[test]
fn gate_messages_are_tagged_and_older_peers_still_read() {
    let route = ProxyRoute {
        hostname: "app.example.com".into(),
        port: 8080,
        gate: Some(RouteGate {
            open_paths: vec!["/health".into()],
            closed: false,
            tunnel: false,
        }),
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert_eq!(
        serde_json_like(&route),
        r#"{"hostname":"app.example.com","port":8080,"gate":{"open_paths":["/health"],"closed":false,"tunnel":false}}"#
    );
    // An older hub says nothing of the tunnel: closed stays closed.
    let gate: RouteGate = serde_json::from_str(r#"{"open_paths":[],"closed":true}"#).unwrap();
    assert!(gate.closed && !gate.tunnel);
    // An older hub sends neither the gate nor its entry.
    let config: ProxyConfig = serde_json::from_str(
        r#"{"enabled":true,"routes":[{"hostname":"a.example.com","port":1}]}"#,
    )
    .unwrap();
    assert_eq!(config.routes[0].gate, None);
    assert_eq!(config.gate_url, None);
    assert_eq!(config.tunnel, None);
    // An older agent does not say it has the gate.
    let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
    assert!(!hello.gate);
    assert!(!hello.tunnel);
    assert!(!hello.gate_tokens);

    let token = AgentMessage::Gate {
        id: 6,
        query: GateQuery::Token {
            host: "api.example.com".into(),
            token: "hk_t".into(),
        },
    };
    assert_eq!(
        serde_json_like(&token),
        r#"{"type":"gate","id":6,"query":{"kind":"token","host":"api.example.com","token":"hk_t"}}"#
    );

    let ask = AgentMessage::Gate {
        id: 5,
        query: GateQuery::Check {
            host: "app.example.com".into(),
            token: "t".into(),
        },
    };
    assert_eq!(
        serde_json_like(&ask),
        r#"{"type":"gate","id":5,"query":{"kind":"check","host":"app.example.com","token":"t"}}"#
    );
    let answer: HubMessage = serde_json::from_str(
        r#"{"type":"gate","id":5,"answer":{"kind":"allowed","username":"ada"}}"#,
    )
    .unwrap();
    assert!(matches!(
        answer,
        HubMessage::Gate {
            id: 5,
            answer: GateAnswer::Allowed { .. }
        }
    ));
}

#[test]
fn container_routes_and_their_reach_travel_only_when_there_are_some() {
    let route = ProxyRoute {
        hostname: "app.example.com".into(),
        port: 8080,
        gate: None,
        container: Some(RouteContainer {
            working_dir: "/srv/app".into(),
            compose_project: None,
            service: "web".into(),
        }),
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    };
    assert_eq!(
        serde_json_like(&route),
        r#"{"hostname":"app.example.com","port":8080,"container":{"working_dir":"/srv/app","service":"web"}}"#
    );
    // An older agent says nothing of containers, nor of where they are.
    let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.2.1"}"#,
        )
        .unwrap();
    assert!(!hello.containers);
    let status: ProxyStatus =
        serde_json::from_str(r#"{"state":"running","error":null,"image":"caddy:2"}"#).unwrap();
    assert!(status.containers.is_empty());
    assert!(!serde_json_like(&status).contains("containers"));

    let status = ProxyStatus {
        containers: vec![
            ContainerRoute {
                hostname: "app.example.com".into(),
                reach: ContainerReach::Reached {
                    container: "app-web-1".into(),
                    network: "app_default".into(),
                    address: "172.18.0.5".into(),
                    replicas: 3,
                },
            },
            ContainerRoute {
                hostname: "db.example.com".into(),
                reach: ContainerReach::Unreachable {
                    container: "app-db-1".into(),
                    networks: vec!["backend".into()],
                },
            },
        ],
        ..status
    };
    let json = serde_json_like(&status);
    assert!(
            json.ends_with(r#""containers":[{"hostname":"app.example.com","reach":{"kind":"reached","container":"app-web-1","network":"app_default","address":"172.18.0.5","replicas":3}},{"hostname":"db.example.com","reach":{"kind":"unreachable","container":"app-db-1","networks":["backend"]}}]}"#),
            "{json}"
        );
    assert_eq!(serde_json::from_str::<ProxyStatus>(&json).unwrap(), status);
    // An older agent counts no containers: one.
    let old: ContainerReach = serde_json::from_str(
        r#"{"kind":"reached","container":"a","network":"n","address":"172.18.0.5"}"#,
    )
    .unwrap();
    assert!(matches!(old, ContainerReach::Reached { replicas: 1, .. }));

    // A domain's target: a port, or a container, never both (the hub checks).
    let body: DomainPort =
        serde_json::from_str(r#"{"port":null,"container":{"service":"web","port":80}}"#).unwrap();
    assert_eq!(
        body.container,
        Some(DomainContainer {
            service: "web".into(),
            port: 80
        })
    );
    let body: DomainPort = serde_json::from_str(r#"{"port":8080}"#).unwrap();
    assert_eq!((body.port, body.container), (Some(8080), None));
}

#[test]
fn access_log_is_sent_when_on_and_older_peers_still_read() {
    let config = ProxyConfig {
        access_log: true,
        ..ProxyConfig::default()
    };
    assert_eq!(
        serde_json_like(&config),
        r#"{"enabled":false,"routes":[],"access_log":true}"#
    );
    // Off, the message is the one an older agent already reads.
    assert_eq!(
        serde_json_like(&ProxyConfig::default()),
        r#"{"enabled":false,"routes":[]}"#
    );
    let older: ProxyConfig = serde_json::from_str(r#"{"enabled":true,"routes":[]}"#).unwrap();
    assert!(!older.access_log);
    // An older agent does not say it can write the log.
    let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
    assert!(!hello.access_log);
}

#[test]
fn bans_are_sent_to_agents_that_apply_them_and_older_peers_still_read() {
    let config = ProxyConfig {
        banned: vec![BannedAddress {
            address: "203.0.113.7".into(),
            until: "2026-12-14T10:00:00Z".parse().unwrap(),
            left_ms: None,
        }],
        ..ProxyConfig::default()
    };
    assert_eq!(
        serde_json_like(&config),
        r#"{"enabled":false,"routes":[],"banned":[{"address":"203.0.113.7","until":"2026-12-14T10:00:00Z"}]}"#
    );
    let older: ProxyConfig = serde_json::from_str(r#"{"enabled":true,"routes":[]}"#).unwrap();
    assert!(older.banned.is_empty());
    // An older agent does not say it applies bans: it gets none.
    let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
    assert!(!hello.bans);

    let request = HubMessage::Request {
        id: 9,
        request: AgentRequest::Bans {
            bans: vec![BannedAddress {
                address: "2001:db8::7".into(),
                until: "2026-12-15T10:00:00Z".parse().unwrap(),
                left_ms: Some(3_600_000),
            }],
        },
    };
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        serde_json::json!({
            "type": "request",
            "id": 9,
            "request": {
                "kind": "bans",
                "bans": [{
                    "address": "2001:db8::7",
                    "until": "2026-12-15T10:00:00Z",
                    "left_ms": 3_600_000,
                }],
            },
        })
    );
    // An older agent reads the end alone, and an older hub sends no more.
    #[derive(serde::Deserialize)]
    struct Older {
        address: String,
        until: Timestamp,
    }
    let HubMessage::Request {
        request: AgentRequest::Bans { bans },
        ..
    } = request
    else {
        panic!("the bans");
    };
    let sent = serde_json::to_string(&bans[0]).unwrap();
    let older: Older = serde_json::from_str(&sent).unwrap();
    assert_eq!(
        (older.address, older.until),
        (bans[0].address.clone(), bans[0].until)
    );
    let older: BannedAddress =
        serde_json::from_str(r#"{"address":"2001:db8::7","until":"2026-12-15T10:00:00Z"}"#)
            .unwrap();
    assert_eq!(older.left_ms, None);
    let reply = AgentMessage::reply(
        9,
        AgentReply::Bans {
            firewall: FirewallStatus::Failed {
                message: "nft: not found".into(),
            },
        },
    );
    assert_eq!(
        serde_json::to_value(&reply).unwrap(),
        serde_json::json!({
            "type": "reply",
            "id": 9,
            "reply": {
                "kind": "bans",
                "firewall": { "state": "failed", "message": "nft: not found" },
            },
        })
    );
}

#[test]
fn traffic_is_asked_and_told_and_older_peers_still_read() {
    let config = ProxyConfig {
        traffic: true,
        ..ProxyConfig::default()
    };
    assert_eq!(
        serde_json_like(&config),
        r#"{"enabled":false,"routes":[],"traffic":true}"#
    );
    let older: ProxyConfig = serde_json::from_str(r#"{"enabled":true,"routes":[]}"#).unwrap();
    assert!(!older.traffic);
    let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
    assert!(!hello.traffic);

    let told = AgentMessage::ProxyTraffic {
        minute: "2026-12-14T10:00:00Z".parse().unwrap(),
        routes: vec![RouteTraffic {
            hostname: "app.example.com".into(),
            requests: 3,
            status_2xx: 2,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: 1,
            latency_p50_ms: Some(2.5),
            latency_p95_ms: None,
            bytes_in: 10,
            bytes_out: 20,
        }],
    };
    let json = serde_json_like(&told);
    assert!(json.starts_with(r#"{"type":"proxy_traffic","minute":"2026-12-14T10:00:00Z","#));
    let back: AgentMessage = serde_json::from_str(&json).unwrap();
    assert!(matches!(back, AgentMessage::ProxyTraffic { routes, .. } if routes[0].status_5xx == 1));
    let stopped = AgentMessage::ProxyCounting {
        stopped_since: Some("2026-12-14T10:00:02Z".parse().unwrap()),
    };
    assert_eq!(
        serde_json_like(&stopped),
        r#"{"type":"proxy_counting","stopped_since":"2026-12-14T10:00:02Z"}"#
    );

    let asked = AgentRequest::ProxyTop {
        hostname: "*.example.com".into(),
    };
    assert_eq!(
        serde_json_like(&asked),
        r#"{"kind":"proxy_top","hostname":"*.example.com"}"#
    );
    // Thresholds saved before the server error alert get its default.
    let thresholds: AlertThresholds =
        serde_json::from_str(r#"{"offline_minutes":5,"disk_percent":90}"#).unwrap();
    assert_eq!(thresholds.error_percent, 5);
}

#[test]
fn terminal_bytes_travel_as_base64() {
    let msg = HubMessage::TerminalInput {
        session: Uuid::nil(),
        data: vec![0, 0x1b, b'[', 0xff],
    };
    let json = serde_json_like(&msg);
    assert_eq!(
        json,
        r#"{"type":"terminal_input","session":"00000000-0000-0000-0000-000000000000","data":"ABtb/w=="}"#
    );
    let back: HubMessage = serde_json::from_str(&json).unwrap();
    assert!(
        matches!(back, HubMessage::TerminalInput { data, .. } if data == [0, 0x1b, b'[', 0xff])
    );
    let bad = r#"{"type":"terminal_output","session":"00000000-0000-0000-0000-000000000000","data":"not base64!"}"#;
    assert!(serde_json::from_str::<AgentMessage>(bad).is_err());
}

#[test]
fn terminal_web_messages_are_tagged() {
    let resize: TerminalCommand =
        serde_json::from_str(r#"{"type":"resize","cols":80,"rows":24}"#).unwrap();
    assert_eq!(resize, TerminalCommand::Resize { cols: 80, rows: 24 });
    let ack: TerminalCommand = serde_json::from_str(r#"{"type":"ack"}"#).unwrap();
    assert_eq!(ack, TerminalCommand::Ack);
    let ended = TerminalEvent::Ended {
        reason: TerminalEnd::ServerOffline,
        exit_code: None,
        detail: None,
    };
    assert_eq!(
        serde_json_like(&ended),
        r#"{"type":"ended","reason":"server_offline","exit_code":null,"detail":null}"#
    );
}

#[test]
fn container_names_cannot_escape_the_api() {
    for ok in ["web", "hinoko-hub-1", "app_db.1", "4f1c2a9b8e7d"] {
        assert!(is_container_name(ok), "{ok}");
    }
    for bad in [
        "",
        "..",
        ".x",
        "-x",
        "a/b",
        "a?b",
        "a b",
        "é",
        &"x".repeat(129),
    ] {
        assert!(!is_container_name(bad), "{bad}");
    }
}

#[test]
fn range_uses_short_names() {
    assert_eq!(serde_json_like(&MetricRange::Day), r#""24h""#);
}

#[test]
fn profile_update_tells_null_from_missing() {
    let update: ProfileUpdate = serde_json::from_str(r#"{"locale":null}"#).unwrap();
    assert_eq!(update.locale, Some(None));
    assert_eq!(update.username, None);
    let update: ProfileUpdate = serde_json::from_str(r#"{"username":"a"}"#).unwrap();
    assert_eq!(update.locale, None);
    let update: ProfileUpdate = serde_json::from_str(r#"{"locale":"fr"}"#).unwrap();
    assert_eq!(update.locale, Some(Some("fr".into())));
    let update: ProfileUpdate =
        serde_json::from_str(r#"{"date_format":"ymd","time_format":null}"#).unwrap();
    assert_eq!(update.date_format, Some(Some(DateFormat::Ymd)));
    assert_eq!(update.time_format, Some(None));
    assert!(serde_json::from_str::<ProfileUpdate>(r#"{"time_format":"h36"}"#).is_err());
}

#[test]
fn domain_checks_stored_before_cdns_still_read() {
    let stored = r#"{"checked_at":"2026-12-01T10:00:00Z","addresses":["203.0.113.5"],"points_to_server":true,"dns_error":null,"https":null,"certificate":null}"#;
    let check: DomainCheck = serde_json::from_str(stored).unwrap();
    assert_eq!((check.cdn, check.origin), (None, None));

    let behind = DomainCheck {
        cdn: Some(Cdn::Cloudflare),
        origin: Some(OriginCheck {
            addresses: vec!["203.0.113.5".into()],
            https: HttpsCheck {
                status: Some(200),
                error: None,
                latency_ms: Some(12),
            },
            certificate: None,
        }),
        ..check
    };
    let json = serde_json_like(&behind);
    assert!(json.contains(r#""cdn":"cloudflare""#), "{json}");
    assert_eq!(serde_json::from_str::<DomainCheck>(&json).unwrap(), behind);
    assert_eq!(
        serde_json_like(&DomainProblem::OriginCertExpiring),
        r#""origin_cert_expiring""#
    );
    assert_eq!(
        serde_json_like(&DomainProblem::OriginBlocked),
        r#""origin_blocked""#
    );
}

fn serde_json_like<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap()
}
