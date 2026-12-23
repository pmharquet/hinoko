//! Wire types of the projects' domains: their settings, checks and history.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{ProxyPublication, Timestamp, TrafficTop};

/// Body of `POST /api/projects/{id}/domains`: added all together, or none.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewDomains {
    /// One or more names, separated by commas, spaces or new lines.
    /// `*.example.com` covers every name one label below `example.com`.
    #[serde(alias = "hostname")]
    pub hostnames: String,
    /// The port of the project's server they all lead to.
    #[serde(default)]
    pub port: Option<u16>,
    /// Or the container of the project they all lead to.
    #[serde(default)]
    pub container: Option<DomainContainer>,
    /// Or where they all redirect.
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
}

/// Body of `PUT /api/domains/{id}/port`: the port of the server or the
/// container the domain leads to, or where it redirects; none to clear it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainPort {
    pub port: Option<u16>,
    #[serde(default)]
    pub container: Option<DomainContainer>,
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
}

/// Where a domain sends its visitors instead of an app: another domain or an
/// HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainRedirect {
    /// An HTTPS URL as the hub writes it (`https://example.com/`). In a body,
    /// a domain name alone stands for its root (`example.com`).
    pub to: String,
    /// `308 Permanent Redirect`, else `307 Temporary Redirect`.
    pub permanent: bool,
    /// The path and query asked for follow the path of `to`
    /// (`/a?b=1` goes to `https://example.com/a?b=1`); else every request
    /// goes to `to` itself.
    pub keep_path: bool,
}

/// Longest redirect destination, as the hub writes it.
pub const MAX_REDIRECT_LEN: usize = 2048;

/// A container of a domain's project and the port it listens on inside it:
/// where the domain leads instead of a port of the server, with no port
/// published on the server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainContainer {
    /// Its Compose service (`com.docker.compose.service`): the container may
    /// be recreated, the service stays.
    pub service: String,
    /// The port inside the container.
    pub port: u16,
}

/// A response header a domain sets on its app's answers, replacing the app's
/// own value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ResponseHeader {
    pub name: String,
    pub value: String,
}

/// Body of `PUT /api/domains/{id}/headers`: the whole ordered list, which
/// replaces the current one; empty to clear it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainHeaders {
    pub headers: Vec<ResponseHeader>,
}

/// Body of `PUT /api/domains/{id}/sticky`: whether a visitor stays on the
/// same container when the domain's service runs several.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainSticky {
    pub sticky: bool,
}

/// Most response headers per domain.
pub const MAX_RESPONSE_HEADERS: usize = 20;

/// Body of `PUT /api/domains/{id}/limits`, and what a domain has: who may
/// reach it and how large a request may be. Both replace the current ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainLimits {
    /// The client addresses served, IPs and CIDR ranges (IPv4 or IPv6); any
    /// other client gets no answer, its connection closed. Empty: anyone.
    pub allowed: Vec<String>,
    /// Largest request body, in MiB (1 to `MAX_REQUEST_MB`): a larger one
    /// gets `413`. None: no limit.
    pub max_request_mb: Option<u32>,
}

impl DomainLimits {
    /// Neither limit is set.
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty() && self.max_request_mb.is_none()
    }
}

/// Answer to `POST /api/domains/{id}/limits/lockout`: whether the allowed
/// addresses typed would close the domain to the one who asks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct LimitsLockout {
    /// The address the domain's proxy checks for this request, when no entry
    /// covers it. None when they cover it, when the list is empty, and when the
    /// hub cannot tell which address the proxy checks.
    pub refused: Option<String>,
}

/// Most allowed addresses per domain.
pub const MAX_ALLOWED_ADDRESSES: usize = 50;
/// Largest request size limit, in MiB.
pub const MAX_REQUEST_MB: u32 = 10_240;

/// Answer (422) to a `POST /api/projects/{id}/domains` of which a name was
/// refused: nothing was added.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainsRefused {
    /// Always `domains_refused`.
    pub error: String,
    /// Each refused name, in the order of the list.
    pub refused: Vec<DomainRefusal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainRefusal {
    /// The name as it was read from the list (lowercase).
    pub hostname: String,
    pub reason: DomainRefusalReason,
    /// The project that already has the name (`taken`).
    pub project_id: Option<Uuid>,
}

/// Why a name of a list of domains was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DomainRefusalReason {
    /// Not a public domain name.
    Invalid,
    /// A `*` other than the whole leftmost label (`a.*.example.com`, `*example.com`).
    WildcardMisplaced,
    /// A wildcard right above a public suffix (`*.com`, `*.co.uk`).
    WildcardTooBroad,
    /// A project already has this name.
    Taken,
    /// Over the most domains a project can have.
    TooMany,
}

/// A domain of a project and the result of its last check.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainSummary {
    pub id: Uuid,
    pub project_id: Uuid,
    /// A name, or a wildcard (`*.example.com`) covering every name one label below.
    pub hostname: String,
    /// The domain shown under the project's name.
    pub primary: bool,
    /// The port of the project's server it leads to: the entry point it is for.
    pub port: Option<u16>,
    /// Or the container of the project it leads to.
    #[serde(default)]
    pub container: Option<DomainContainer>,
    /// Or where it redirects.
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
    pub created_at: Timestamp,
    pub status: DomainStatus,
    /// What is wrong, when `status` is not ok.
    pub problems: Vec<DomainProblem>,
    pub check: Option<DomainCheck>,
    /// The domains of any project that cover the same names: a wildcard and
    /// a name right below it. Warnings, they leave `status` as it is.
    pub overlaps: Vec<DomainOverlap>,
    /// Whether the reverse proxy of the project's server serves it, or why
    /// not; none while that server's proxy is disabled.
    pub proxy: Option<ProxyPublication>,
    /// Its project asks for a hinoko sign-in (`ProjectGate`).
    pub protected: bool,
    /// The response headers it sets, in order (`ResponseHeader`).
    #[serde(default)]
    pub headers: Vec<ResponseHeader>,
    /// Who may reach it and how large a request may be.
    #[serde(default)]
    pub limits: DomainLimits,
    /// A visitor stays on the same container of its service while it runs
    /// (`ProxyRoute::sticky`).
    #[serde(default)]
    pub sticky: bool,
}

/// Another domain covering names of this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainOverlap {
    pub kind: OverlapKind,
    /// The other domain.
    pub domain_id: Uuid,
    pub hostname: String,
    pub project_id: Uuid,
    pub port: Option<u16>,
    #[serde(default)]
    pub container: Option<DomainContainer>,
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum OverlapKind {
    /// A wildcard and a name it covers lead to two projects or ports: for
    /// that name, the exact one wins. On both domains.
    Overlap,
    /// On a name only: the wildcard covering it leads to the same project and
    /// port, so the name adds nothing.
    Redundant,
    /// Another project's domain leads to the same port of the same server,
    /// while a port is the entry point of one project. Names one domain per
    /// other project.
    PortShared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DomainStatus {
    /// Not checked yet.
    Pending,
    Ok,
    /// Reachable, but needs a look: certificate expiring soon, DNS not pointing to the server.
    Attention,
    Down,
}

/// Why a domain is not simply ok.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DomainProblem {
    /// Down: the name has no address.
    DnsNotFound,
    DnsTimeout,
    DnsFailed,
    ConnectFailed,
    ConnectTimeout,
    /// Down: the TLS handshake failed.
    TlsFailed,
    /// Down: the certificate is expired, for another name or not trusted.
    CertInvalid,
    RequestTimeout,
    RequestFailed,
    /// Down: the site answered with a 5xx status.
    ServerError,
    /// Attention: the name points somewhere else than the project's server.
    NotPointingToServer,
    /// Attention: the certificate expires within 14 days.
    CertExpiring,
    /// Attention: nothing listens on the domain's port on the server.
    PortNotListening,
    /// Attention: a container of another project publishes the domain's port.
    PortOtherProject,
    /// Down, behind a CDN: the project's server itself cannot be reached
    /// over HTTPS (TLS handshake or request failed, or no connection while
    /// the check through the CDN fails too).
    OriginUnreachable,
    /// Down, behind a CDN: the server's own certificate is not valid.
    OriginCertInvalid,
    /// Down, behind a CDN: the server itself answered with a 5xx status.
    OriginServerError,
    /// Attention, behind a CDN: the server's own certificate expires within 14 days.
    OriginCertExpiring,
    /// Attention, behind a CDN: the hub could not connect to the project's
    /// server itself (connection refused or timed out) while the name is
    /// served through the CDN: often a firewall that only lets the CDN in.
    OriginBlocked,
    /// Never a problem, only why an HTTPS check has no status: the domain
    /// has allowed addresses, and its proxy closed the hub's request without
    /// an answer, as it does for any client not among them. The certificate
    /// is still checked; the app's answer is not.
    HubNotAllowed,
}

/// What one check of a domain found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainCheck {
    pub checked_at: Timestamp,
    /// The name looked up in place of a wildcard: a random one right below it.
    #[serde(default)]
    pub probe: Option<String>,
    /// The A and AAAA records.
    pub addresses: Vec<String>,
    /// Whether one of them is an address of the project's server; unknown when the server's addresses are.
    pub points_to_server: Option<bool>,
    /// Why the name could not be resolved.
    pub dns_error: Option<DomainProblem>,
    /// The HTTPS request; absent when the name has no address.
    pub https: Option<HttpsCheck>,
    pub certificate: Option<CertificateInfo>,
    /// The domain's port on the server, when it has one.
    #[serde(default)]
    pub port: Option<PortCheck>,
    /// The CDN the name is served through: its addresses are the CDN's, or
    /// the CDN's and the server's. `https` and `certificate` then describe
    /// the CDN's edge.
    #[serde(default)]
    pub cdn: Option<Cdn>,
    /// Behind a CDN: what the project's server answered itself; none when
    /// the hub knows no public address of it.
    #[serde(default)]
    pub origin: Option<OriginCheck>,
}

/// A content delivery network a domain can be served through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum Cdn {
    Cloudflare,
}

/// The HTTPS request and certificate of a domain behind a CDN, at the
/// project's server itself: its own public address, with the domain as the
/// TLS name and `Host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OriginCheck {
    /// The server's public addresses tried, in order.
    pub addresses: Vec<String>,
    pub https: HttpsCheck,
    pub certificate: Option<CertificateInfo>,
}

/// What the server does with a domain's port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PortCheck {
    pub port: u16,
    /// Something listens on it (TCP); unknown until the server reported its network.
    pub listening: Option<bool>,
    /// The running container that publishes it, when Docker says one does.
    pub container: Option<String>,
    /// The project that container belongs to, when it is one of hinoko's.
    #[serde(default)]
    pub container_project: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct HttpsCheck {
    /// The HTTP status of `GET /`, not followed through redirects.
    pub status: Option<u16>,
    /// Why there is no status.
    pub error: Option<DomainProblem>,
    /// From connecting to the first byte of the answer.
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CertificateInfo {
    /// Who issued it (organization, else common name).
    pub issuer: String,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    /// Trusted, matching the name and not expired.
    pub valid: bool,
    /// What the verification said when it is not valid.
    pub error: Option<String>,
}

/// Answer of `GET /api/domains/{id}/history`: a domain's traffic and checks
/// over a period, in equal slots (the period of a `MetricRange`), and its
/// uptime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainHistory {
    /// Whether the traffic of the domain is counted now.
    pub counting: TrafficCounting,
    /// Since when nothing is counted, while `counting` is `Stopped`.
    pub stopped_since: Option<Timestamp>,
    /// End of the traffic's period, on the clock that dates it: the server's.
    /// The hub dates the checks.
    pub traffic_until: Timestamp,
    /// The slots with traffic, oldest first; a slot without is left out.
    pub traffic: Vec<TrafficPoint>,
    /// The slots with checks, oldest first; a slot without is left out.
    pub checks: Vec<CheckPoint>,
    pub uptime: Uptime,
}

/// Whether hinoko counts the traffic of a domain, or why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TrafficCounting {
    /// Its server's proxy serves it and counts its requests, or will once
    /// its agent connects.
    Counting,
    /// hinoko's reverse proxy does not serve it: its requests go elsewhere.
    NotProxied,
    /// The connected agent of its server is too old to count requests.
    AgentOutdated,
    /// Its server's proxy serves it, but the agent cannot read the proxy's
    /// counters: its requests are not counted for now.
    Stopped,
}

/// What the proxy served for a domain during a slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TrafficPoint {
    /// The start of the slot.
    pub ts: Timestamp,
    #[ts(type = "number")]
    pub requests: u64,
    #[ts(type = "number")]
    pub status_2xx: u64,
    #[ts(type = "number")]
    pub status_3xx: u64,
    #[ts(type = "number")]
    pub status_4xx: u64,
    #[ts(type = "number")]
    pub status_5xx: u64,
    /// Time to answer, in milliseconds: the minutes' percentiles weighted by
    /// their requests.
    pub latency_p50_ms: Option<f64>,
    pub latency_p95_ms: Option<f64>,
    #[ts(type = "number")]
    pub bytes_in: u64,
    #[ts(type = "number")]
    pub bytes_out: u64,
}

/// The checks of a domain during a slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CheckPoint {
    /// The start of the slot.
    pub ts: Timestamp,
    pub checks: u32,
    /// Those that found it down.
    pub down: u32,
    /// The average time of its HTTPS answers, in milliseconds; none when
    /// nothing answered.
    pub latency_ms: Option<f64>,
}

/// The share of a domain's checks that did not find it down, in percent,
/// over the last 24 hours, 7 days and 30 days; none without a check in that
/// period. Time without checks (the hub stopped) does not count.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Uptime {
    pub day: Option<f64>,
    pub week: Option<f64>,
    pub month: Option<f64>,
}

/// Answer of `GET /api/domains/{id}/top`: the paths and clients asked most
/// often, when the access log of the domain's server is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainTop {
    /// The access log of the domain's server is on (`ProxyOverview::access_log`).
    pub access_log: bool,
    /// What its last lines hold; none while the access log is off.
    pub top: Option<TrafficTop>,
}
