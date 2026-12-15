//! The access log: Caddy writes each request for a routed name to its
//! standard output, one JSON line each, which Docker keeps like any other
//! container output (the Logs page reads `hinoko-proxy`). Caddy's own
//! messages stay on its error output.
//!
//! Left to Caddy's defaults, a line holds the time (`ts`), the request
//! (`host`, `method`, `uri`, `remote_ip`, `client_ip`, headers) and the
//! answer (`status`, `duration`, `size`). Caddy replaces the `Cookie`,
//! `Authorization`, `Proxy-Authorization` and `Set-Cookie` headers with
//! `REDACTED`; `should_log_credentials` is never set. So is the gate's access
//! token (`X-Hinoko-Token`, and its underscore spellings), through a filter
//! of the log's encoder. The sign-in code of the gate's callback never
//! reaches the log: those requests are skipped.

use hinoko_protocol::{GATE_CALLBACK, ProxyRoute, ProxyTunnel};
use serde_json::{Value, json};

use super::{TOKEN_HEADER_NAMES, is_closed, is_relayed};

/// The logger the requests of routed names go to: `http.log.access.hinoko`.
const LOGGER: &str = "hinoko";
/// The log writing them, in Caddy's `logging` section.
const LOG: &str = "access";

/// Adds the access log to the configuration `caddy_config` made for `routes`.
pub fn apply(caddy: &mut Value, routes: &[ProxyRoute], tunnel: Option<&ProxyTunnel>) {
    let served: Vec<&ProxyRoute> = routes
        .iter()
        .filter(|r| !is_closed(r) || is_relayed(r, tunnel))
        .collect();
    if served.is_empty() {
        return;
    }
    // Requests for any other name (scanners hitting the address) are not logged.
    let names: serde_json::Map<String, Value> = served
        .iter()
        .map(|r| (r.hostname.clone(), json!([LOGGER])))
        .collect();
    // The callback carries the sign-in code in its query.
    let gated: Vec<&str> = served
        .iter()
        .filter(|r| r.gate.is_some())
        .map(|r| r.hostname.as_str())
        .collect();
    for server in ["https", "http"] {
        let server = &mut caddy["apps"]["http"]["servers"][server];
        server["logs"] = json!({ "logger_names": names, "skip_unmapped_hosts": true });
        if !gated.is_empty() {
            let skip = json!({
                "match": [{ "host": gated, "path": [GATE_CALLBACK] }],
                "handle": [{ "handler": "vars", "log_skip": true }],
            });
            if let Some(list) = server["routes"].as_array_mut() {
                list.insert(0, skip);
            }
        }
    }
    caddy["logging"] = json!({
        "logs": {
            // Everything but the access log, to the error output as before.
            "default": { "exclude": [format!("http.log.access.{LOGGER}")] },
            LOG: {
                "writer": { "output": "stdout" },
                "encoder": {
                    "format": "filter",
                    "wrap": { "format": "json" },
                    "fields": redacted_tokens(),
                },
                "include": [format!("http.log.access.{LOGGER}")],
            },
        },
    });
}

/// The encoder's filters replacing the access token with `REDACTED`, like
/// Caddy does for credentials. A line names each header as Go stores it.
fn redacted_tokens() -> Value {
    let fields: serde_json::Map<String, Value> = TOKEN_HEADER_NAMES
        .iter()
        .map(|name| {
            let field = format!("request>headers>{}", canonical(name));
            (field, json!({ "filter": "replace", "value": "REDACTED" }))
        })
        .collect();
    Value::Object(fields)
}

/// A header name in Go's canonical form (`textproto.CanonicalMIMEHeaderKey`):
/// a letter first or after `-` uppercase, others lowercase.
fn canonical(name: &str) -> String {
    let mut upper = true;
    name.chars()
        .map(|c| {
            let c = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = c == '-';
            c
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::RouteGate;

    use super::super::{PORTS, caddy_config};
    use super::*;

    fn route(hostname: &str, gate: Option<RouteGate>) -> ProxyRoute {
        ProxyRoute {
            hostname: hostname.into(),
            port: 8080,
            gate,
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        }
    }

    fn gate(closed: bool, tunnel: bool) -> RouteGate {
        RouteGate {
            open_paths: Vec::new(),
            closed,
            tunnel,
        }
    }

    fn logged(routes: &[ProxyRoute], tunnel: Option<&ProxyTunnel>) -> Value {
        let mut caddy = caddy_config(routes, tunnel, &PORTS, &Default::default());
        apply(&mut caddy, routes, tunnel);
        caddy
    }

    #[test]
    fn logs_each_request_for_a_routed_name_to_its_output() {
        let caddy = logged(
            &[route("app.example.com", None), route("*.example.org", None)],
            None,
        );
        for server in ["https", "http"] {
            assert_eq!(
                caddy["apps"]["http"]["servers"][server]["logs"],
                json!({
                    "logger_names": {
                        "app.example.com": ["hinoko"],
                        "*.example.org": ["hinoko"],
                    },
                    "skip_unmapped_hosts": true,
                }),
                "{server}"
            );
        }
        let logs = &caddy["logging"]["logs"];
        assert_eq!(logs["access"]["writer"], json!({ "output": "stdout" }));
        let redacted = json!({ "filter": "replace", "value": "REDACTED" });
        assert_eq!(
            logs["access"]["encoder"],
            json!({
                "format": "filter",
                "wrap": { "format": "json" },
                "fields": {
                    "request>headers>X-Hinoko-Token": redacted,
                    "request>headers>X_hinoko_token": redacted,
                    "request>headers>X-Hinoko_token": redacted,
                    "request>headers>X_hinoko-Token": redacted,
                },
            })
        );
        assert_eq!(logs["access"]["include"], json!(["http.log.access.hinoko"]));
        // Caddy's own messages stay where they were.
        assert_eq!(
            logs["default"],
            json!({ "exclude": ["http.log.access.hinoko"] })
        );
        assert!(logs["default"].get("writer").is_none());
    }

    #[test]
    fn logs_nothing_unless_asked() {
        let routes = [route("app.example.com", None)];
        let caddy = caddy_config(&routes, None, &PORTS, &Default::default());
        assert!(caddy.get("logging").is_none());
        assert!(
            caddy["apps"]["http"]["servers"]["https"]
                .get("logs")
                .is_none()
        );
        // Nothing routed, nothing to log.
        let mut empty = caddy_config(&[], None, &PORTS, &Default::default());
        let before = empty.clone();
        apply(&mut empty, &[], None);
        assert_eq!(empty, before);
    }

    #[test]
    fn never_logs_the_sign_in_code() {
        let caddy = logged(
            &[
                route("app.example.com", Some(gate(false, false))),
                route("open.example.com", None),
            ],
            None,
        );
        for server in ["https", "http"] {
            let first = &caddy["apps"]["http"]["servers"][server]["routes"][0];
            assert_eq!(
                first["match"],
                json!([{ "host": ["app.example.com"], "path": ["/.hinoko/callback"] }]),
                "{server}"
            );
            assert_eq!(
                first["handle"],
                json!([{ "handler": "vars", "log_skip": true }])
            );
            // Not terminal: the request goes on to the gate.
            assert!(first.get("terminal").is_none());
        }
        // Credentials are redacted by Caddy as long as nothing asks otherwise.
        assert!(!caddy.to_string().contains("should_log_credentials"));
        // No gate, no callback to skip.
        let plain = logged(&[route("open.example.com", None)], None);
        assert_eq!(
            plain["apps"]["http"]["servers"]["https"]["routes"][0]["match"],
            json!([{ "host": ["open.example.com"] }])
        );
    }

    #[test]
    fn leaves_closed_names_unlogged_unless_the_tunnel_serves_them() {
        let tunnel = ProxyTunnel {
            relay: "10.73.0.1".into(),
            subnet: "10.73.0.0/24".into(),
            certificates: Vec::new(),
        };
        let routes = [
            route("closed.example.com", Some(gate(true, false))),
            route("relayed.example.com", Some(gate(true, true))),
        ];
        let caddy = logged(&routes, Some(&tunnel));
        let names = &caddy["apps"]["http"]["servers"]["https"]["logs"]["logger_names"];
        assert_eq!(names, &json!({ "relayed.example.com": ["hinoko"] }));
        // The tunnel's visitors keep their own address (PROXY protocol).
        let wrappers = &caddy["apps"]["http"]["servers"]["https"]["listener_wrappers"];
        assert_eq!(wrappers[0]["wrapper"], "proxy_protocol");
        // Only closed names: nothing is logged.
        let closed = logged(&routes[..1], None);
        assert!(closed.get("logging").is_none());
    }
}
