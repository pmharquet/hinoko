//! Wire types of the servers' reverse proxy: its config, its state and what it
//! served.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{
    BannedAddress, DomainContainer, DomainLimits, DomainRedirect, ResponseHeader, Timestamp,
};

/// Whether a server's reverse proxy serves a domain, or why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProxyPublication {
    /// A route leads it to its port on the server, or to its container, or
    /// answers its redirect.
    Published,
    /// It leads to no port and no container, and redirects nowhere.
    NoPort,
    /// Its port is 80 or 443, the proxy's own.
    ProxyPort,
    /// A domain of another project leads to the same port of the server
    /// (`OverlapKind::PortShared`).
    PortShared,
    /// A container of another project publishes its port
    /// (`DomainProblem::PortOtherProject`).
    PortOtherProject,
    /// It leads to a container, which the connected agent is too old to
    /// route to: left out until the agent is updated.
    AgentOutdated,
    /// It has limits (`DomainLimits`), which the connected agent is too old
    /// to apply: closed to everyone until the agent is updated, rather than
    /// served to anyone.
    LimitsUnsupported,
    /// It redirects, which the connected agent is too old to do: left out
    /// until the agent is updated.
    RedirectUnsupported,
}

/// A route of a server's reverse proxy: requests for `hostname` go to the
/// server's own `port`, on `127.0.0.1`; or, with `container`, to that port
/// of the container, at its address; or, with `redirect`, the proxy answers
/// them with a redirect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyRoute {
    /// A name, or a wildcard (`*.example.com`) covering one label below.
    pub hostname: String,
    pub port: u16,
    /// Requests need a hinoko sign-in before reaching the port; none: open
    /// to anyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub gate: Option<RouteGate>,
    /// The container the agent looks up and sends the requests to; none: a
    /// port of the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub container: Option<RouteContainer>,
    /// Headers set on the app's responses, replacing its own; an agent without
    /// `AgentHello::headers` is sent none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<ResponseHeader>,
    /// The client addresses served (`DomainLimits::allowed`); empty: anyone.
    /// Only an agent with `AgentHello::limits` gets a route that has some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    /// Largest request body, in MiB (`DomainLimits::max_request_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_request_mb: Option<u32>,
    /// Where the proxy redirects the requests, instead of sending them to a
    /// port (then 0) or a container; only an agent with
    /// `AgentHello::redirects` gets such a route. Response headers do not
    /// apply to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub redirect: Option<DomainRedirect>,
    /// With `container` spread over several containers, a cookie set by the
    /// proxy keeps a visitor on the one that served them (`DomainSticky`).
    /// An older agent ignores it and keeps spreading round robin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sticky: bool,
}

/// The container of a route: the one Compose started for `service` from the
/// project's folder (`working_dir`), or, for the built-in project, in
/// hinoko's own Compose project (`compose_project`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RouteContainer {
    pub working_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub compose_project: Option<String>,
    pub service: String,
}

/// The sign-in gate in front of a route (see `ProjectGate`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RouteGate {
    /// Paths reached without signing in, each with everything below it.
    pub open_paths: Vec<String>,
    /// Closed to every visitor: no route, no certificate, no answer. The
    /// hub only answers inside its tunnel, and so do protected domains.
    #[serde(default)]
    pub closed: bool,
    /// Closed, but served to the visitors the hub relays from its tunnel
    /// (`ProxyConfig::tunnel`). Sent along with `closed`, which an agent
    /// without the tunnel keeps to.
    #[serde(default)]
    pub tunnel: bool,
}

/// What a server's reverse proxy should be, as the hub wants it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub enabled: bool,
    /// Exact names first, then wildcards: the first route matching a request
    /// serves it, so a name wins over the wildcard above it.
    pub routes: Vec<ProxyRoute>,
    /// Where the gate sends a visitor who is not signed in: the hub's gate
    /// entry, with the page asked for in `url`. None: they are refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_url: Option<String>,
    /// How the routes of `RouteGate::tunnel` are served; none: they stay closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<ProxyTunnel>,
    /// Caddy writes each request for a routed name to the proxy's output, one
    /// JSON line each (`ProxyOverview::access_log`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub access_log: bool,
    /// Cloudflare's address ranges, sent when a route has allowed addresses:
    /// a request from them comes from the visitor its `CF-Connecting-IP`
    /// header names, which those addresses are matched against.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    /// Caddy counts the requests of each routed name (its per-host metrics),
    /// and the agent sends what each route served every minute
    /// (`AgentMessage::ProxyTraffic`). An older agent ignores it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub traffic: bool,
    /// Banned addresses: the proxy gives them no answer, on every name,
    /// until each ban's end (`BannedAddress::left_ms`), even while its agent is away from the hub.
    /// Behind Cloudflare (`trusted_proxies`), the visitor its edge names.
    /// Sent only to an agent that announces `AgentHello::bans`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banned: Vec<BannedAddress>,
}

/// What the reverse proxy served for one route during a count: the requests
/// for its name, or for the names its wildcard covers that no route of their
/// own serves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteTraffic {
    /// The route's name, or wildcard, as the hub sent it.
    pub hostname: String,
    pub requests: u64,
    /// Answers by status class.
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    /// The median and 95th percentile of the time to answer, in
    /// milliseconds, read from Caddy's histogram: an estimate within its
    /// buckets. None without requests.
    pub latency_p50_ms: Option<f64>,
    pub latency_p95_ms: Option<f64>,
    /// Bytes received (requests, headers included) and sent (response bodies).
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// The paths and clients a route was asked by most often, among the last
/// lines of the access log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TrafficTop {
    /// The requests of the route among the lines read.
    #[ts(type = "number")]
    pub requests: u64,
    /// When the oldest of those requests was served; none without requests.
    pub since: Option<Timestamp>,
    /// The most asked paths, without their query, the most first.
    pub paths: Vec<TopEntry>,
    /// The clients that asked most, by address, the most first.
    pub clients: Vec<TopEntry>,
}

/// A path or a client, and how many requests it counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TopEntry {
    pub value: String,
    #[ts(type = "number")]
    pub requests: u64,
}

/// How a server's proxy serves protected routes inside the hub's tunnel. The
/// hub relays the visitors of those names from its tunnel to the proxy,
/// telling who each one is with a PROXY protocol header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTunnel {
    /// The address the hub's connections come from: PROXY headers are read
    /// from it alone.
    pub relay: String,
    /// The tunnel's subnet (`10.73.0.0/24`): the visitors who are served.
    pub subnet: String,
    /// The certificates of those names, from the hub's own authority: no
    /// public authority is asked for them.
    pub certificates: Vec<TunnelCertificate>,
}

/// A certificate of the hub's authority for one name (or wildcard).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCertificate {
    pub hostname: String,
    /// PEM.
    pub certificate: String,
    /// PEM (PKCS#8).
    pub key: String,
}

impl std::fmt::Debug for TunnelCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelCertificate")
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

/// How a server's reverse proxy is, as its agent sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyStatus {
    pub state: ProxyState,
    /// Why it failed or cannot run; on a running proxy, why the last change
    /// was not applied (it keeps the routes it had).
    pub error: Option<ProxyError>,
    /// The image `hinoko-proxy` runs, when it exists (`caddy:2.11.9`).
    pub image: Option<String>,
    /// Where the routes to a container lead, one per name, once loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ContainerRoute>,
}

/// Where the proxy sends the requests of a route to a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerRoute {
    pub hostname: String,
    pub reach: ContainerReach,
}

fn one_replica() -> u32 {
    1
}

/// Whether the proxy reaches the container of a route, or why it answers
/// `502` instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerReach {
    /// At `address` (IPv4, else IPv6) on its bridge network `network`: the
    /// first of the `replicas` running containers of the service it reaches,
    /// among which the proxy spreads the requests.
    Reached {
        container: String,
        network: String,
        address: String,
        /// One for an agent that does not say.
        #[serde(default = "one_replica")]
        replicas: u32,
    },
    /// No container of the project runs that service, stopped or not.
    Missing,
    /// Its container does not run.
    Stopped { container: String },
    /// Its container is only on networks the server cannot reach (internal,
    /// `host`, `none`, another driver than `bridge`): these.
    Unreachable {
        container: String,
        networks: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProxyState {
    /// The server cannot run it (see `error`): nothing to enable.
    Unavailable,
    /// Not running: disabled.
    Stopped,
    Running,
    /// It should run but does not (see `error`).
    Failed,
}

/// Why a server's reverse proxy failed or cannot run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProxyError {
    /// Port 80 or 443 is taken by something else: nothing was started.
    PortsTaken { holders: Vec<PortHolder> },
    /// The agent cannot reach Docker on the server.
    NoDocker,
    /// The agent runs in a container without the server's files
    /// (`HINOKO_HOST_ROOT`), which it shares with the proxy.
    NoHostRoot,
    /// A container named `hinoko-proxy` exists that hinoko did not create.
    NameTaken,
    /// Docker refused or failed to pull, create or start the container.
    Docker { message: String },
    /// Caddy refused the configuration.
    Caddy { message: String },
    /// The container stopped, or keeps restarting: its last output.
    Exited { output: String },
}

/// What listens on a port the reverse proxy needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PortHolder {
    pub port: u16,
    /// The container publishing or holding it, when Docker knows one.
    pub container: Option<String>,
    /// The program holding the socket, when it could be found.
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// A domain of a server's projects, as its reverse proxy sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyDomain {
    pub domain_id: Uuid,
    pub project_id: Uuid,
    pub hostname: String,
    pub port: Option<u16>,
    #[serde(default)]
    pub container: Option<DomainContainer>,
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
    pub publication: ProxyPublication,
    /// Its project asks for a hinoko sign-in (`ProjectGate`).
    pub protected: bool,
    /// The response headers it sets, in order (`ResponseHeader`).
    #[serde(default)]
    pub headers: Vec<ResponseHeader>,
    /// Who may reach it and how large a request may be.
    #[serde(default)]
    pub limits: DomainLimits,
    /// A visitor stays on the same container of its service (`ProxyRoute::sticky`).
    #[serde(default)]
    pub sticky: bool,
}

/// A server's reverse proxy: `GET` and `PUT /api/servers/{id}/proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyOverview {
    pub server_id: Uuid,
    /// Whether hinoko runs it on the server.
    pub enabled: bool,
    /// What the agent last said; none while the server is offline, or until
    /// it answered.
    pub status: Option<ProxyStatus>,
    /// A change was sent to the agent, which has not answered yet.
    pub applying: bool,
    /// The domains of the server's projects: those it serves first, in the
    /// order of its routes, then the others by name.
    pub domains: Vec<ProxyDomain>,
    /// The access log is on for this server: its proxy writes each request
    /// it serves to its output.
    pub access_log: bool,
    /// The access log is on but the connected agent is too old to write it.
    pub access_log_outdated: bool,
    /// The agent is connected but too old to set response headers: domains
    /// with headers are served without them.
    #[serde(default)]
    pub headers_unsupported: bool,
    /// The agent is connected but too old to apply access limits: domains
    /// with limits are closed to everyone (`ProxyPublication::LimitsUnsupported`).
    #[serde(default)]
    pub limits_unsupported: bool,
}

/// Body of `PUT /api/servers/{id}/proxy/access-log`: sending the current
/// value again changes nothing.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyAccessLogSetting {
    pub enabled: bool,
}

/// Body of `PUT /api/servers/{id}/proxy`. Sending the current value again
/// applies it again (to retry after a failure).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxySetting {
    pub enabled: bool,
}
