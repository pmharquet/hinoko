//! The configuration Caddy is loaded with, made from what the hub asked for:
//! see the comment of `proxy`.

use hinoko_protocol::{
    BannedAddress, DomainRedirect, GATE_CALLBACK, GATE_COOKIE, GATE_TOKEN_HEADER, GATE_USER_HEADER,
    ProxyConfig, ProxyRoute, ProxyTunnel, ResponseHeader, RouteGate, Timestamp,
};
use serde_json::{Value, json};

use super::{MOUNTED_AT, PORTS, Ports, access_log, admin_listen};
use crate::{bans, gate, upstreams::Upstreams};

/// The tag of the certificates of names served inside the hub's tunnel.
const TUNNEL_TAG: &str = "hinoko-tunnel";
/// A tag no certificate has: what visitors outside the tunnel get for them.
const NO_CERTIFICATE_TAG: &str = "hinoko-none";
/// The header Cloudflare names the visitor in, which no visitor can set
/// through it.
const CDN_CLIENT_HEADER: &str = "CF-Connecting-IP";

/// Caddy's configuration: see the module's comment. `routes` come in the
/// order they are matched, exact names first; those to a container go where
/// `upstreams` says.
/// Caddy's configuration for what the hub asked: `caddy_config` with the
/// routes to containers sent to `upstreams`, the access log when it is on,
/// the requests counted by name when the hub asks for the traffic, and
/// Caddy's own certificate authority with `local_ca`. Every load goes
/// through it, those after a container moved included.
pub(super) fn caddy_for(config: &ProxyConfig, upstreams: &Upstreams, local_ca: bool) -> Value {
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

/// Gives the banned addresses no answer until their end, as of `now` on the
/// clock of `bans`, on both servers and every name, ahead of any route. Behind
/// Cloudflare (`trust_cdn`), the client is the visitor its edge names. Only
/// addresses get into the matcher.
pub(super) fn refuse_banned(caddy: &mut Value, banned: &[BannedAddress], now: Timestamp) {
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
pub(super) const STREAM_CLOSE_DELAY: time::Duration = time::Duration::hours(24);

/// `STREAM_CLOSE_DELAY` as Caddy reads it.
pub(super) fn stream_close_delay() -> String {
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
pub(super) const USER_HEADER_NAMES: [&str; 4] = [
    "X-Hinoko-User",
    "X_Hinoko_User",
    "X-Hinoko_User",
    "X_Hinoko-User",
];

/// The access token header and its underscore spellings, deleted like
/// `USER_HEADER_NAMES`: it is the gate's alone, and no app gets it, behind
/// the gate or not.
pub(super) const TOKEN_HEADER_NAMES: [&str; 4] = [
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
pub(super) fn is_closed(route: &ProxyRoute) -> bool {
    route.gate.as_ref().is_some_and(|g| g.closed)
}

/// Closed, but served to the visitors the hub relays: see `RouteGate::tunnel`.
pub(super) fn is_relayed(route: &ProxyRoute, tunnel: Option<&ProxyTunnel>) -> bool {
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
pub(super) fn to_app_headers() -> Value {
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
