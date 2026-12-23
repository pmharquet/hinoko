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
        left_ms: None,
    }
}

#[test]
fn gives_banned_addresses_no_answer_ahead_of_every_route() {
    let later = bans::now() + time::Duration::hours(1);
    let config = ProxyConfig {
        enabled: true,
        routes: vec![route("app.example.com", 8080), route("*.example.org", 8081)],
        trusted_proxies: vec!["173.245.48.0/20".into()],
        banned: vec![
            banned("203.0.113.7", later),
            banned("::ffff:198.51.100.9", later),
            // Ended: no answer is refused any more.
            banned("203.0.113.8", bans::now() - time::Duration::seconds(1)),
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
    let bootstrap: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("config/bootstrap.json")).unwrap())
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
