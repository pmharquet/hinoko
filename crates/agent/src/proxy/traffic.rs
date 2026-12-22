//! What the proxy serves, for each route: Caddy counts the requests of each
//! name it serves (its per-host metrics, `apps.http.metrics.per_host`), and
//! the agent reads those counters on the admin socket every minute. Reading
//! them reloads nothing and parses no log.
//!
//! Caddy counts a request once for each route of the `https` server it goes
//! through, under the name of that route's first handler. Every route that
//! serves a name starts with `COUNTED_HANDLER`; the others either answer
//! nothing (not counted) or only mark the request (the access log's skip), so
//! the agent reads that handler's counters alone. Requests on port 80 only get
//! redirected: they are left out.
//!
//! Caddy starts every counter from zero with each configuration it loads, and
//! when it starts again. The agent sends what grew since its last look, by
//! route: the route's name, or the wildcard covering a name no route of its
//! own serves. When Caddy loaded a configuration since (its
//! `caddy_config_last_reload_success_timestamp_seconds` changed), or a
//! counter shrank, all of it is new.
//!
//! Caddy 2.11 keeps counters for every name an HTTPS request asks for, with
//! the port the client wrote: anyone can make it keep more of them, asking
//! for names no route serves or for a routed name with any port. Caddy also
//! keeps a configuration a load replaced, counters included, while a stream
//! opened on it stays open (`STREAM_CLOSE_DELAY`): the agent counts those
//! (`Kept`), with the names no route serves in their counters, read before
//! each load. Past `MAX_UNKNOWN_HOSTS` such names in the running
//! configuration's counters and the kept ones' together, once its counters
//! outgrow `MAX_METRICS`, or past `MAX_REPLACED` kept configurations, the
//! agent replaces the proxy's container with a new one running the same
//! configuration. That starts the counters over and frees what Caddy kept, at
//! most once every `START_OVER_EVERY`. It drops open WebSocket connections.
//! A load would not free anything while a stream opened before it stays
//! open. While the counters cannot be read, the hub is told since when
//! nothing is counted (`AgentMessage::ProxyCounting`).
//!
//! A later Caddy labels a request with its name alone, without the port, and
//! counts the names that no host matcher names outright, those under a
//! wildcard, as `_other` unless `observe_catchall_hosts` is set: check this
//! module before `DEFAULT_IMAGE` moves past 2.11.
//!
//! The most asked paths and clients come from the access log, when it is on:
//! its last lines, read when the hub asks.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use hinoko_protocol::{
    AgentMessage, AgentReply, ContainerState, MAX_LOG_TAIL, ProxyRoute, ProxyState, RouteTraffic,
    Timestamp, TopEntry, TrafficTop,
};
use serde::Deserialize;
use tokio::sync::mpsc;

use super::{
    ADMIN_SOCKET, DATA_DIR, Load, NAME, Proxy, STREAM_CLOSE_DELAY,
    admin::{self, Unread},
    is_ours,
};

/// The handler every route serving a name starts with (`caddy_config`).
pub const COUNTED_HANDLER: &str = "headers";
/// The server of the routes, as Caddy labels it.
const SERVER: &str = "https";
/// The host Caddy counts the requests of names it keeps no counters for
/// under.
const OTHER_HOSTS: &str = "_other";
/// Time between two looks at the counters.
const COUNT_EVERY: time::Duration = time::Duration::minutes(1);
/// How long after the minute starts the counters are read, so a look a
/// little early still falls in the right minute.
const READ_AFTER: Duration = Duration::from_secs(2);
/// Longest wait for Caddy's counters.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest answer read: Caddy's counters for every name it serves.
pub const MAX_METRICS: usize = 16 << 20;
/// Hosts Caddy may keep counters for that no route serves as they are
/// (other names, or routed names with a port), in the running configuration
/// and the kept ones together, before the agent starts the proxy over.
pub const MAX_UNKNOWN_HOSTS: usize = 1000;
/// Configurations Caddy may keep for the streams opened on them (`Kept`)
/// before the agent starts the proxy over.
pub const MAX_REPLACED: usize = 50;
/// Shortest time between two starts over of the proxy.
pub const START_OVER_EVERY: time::Duration = time::Duration::minutes(10);
/// Entries in each list of `TrafficTop`.
const TOP: usize = 10;

impl Proxy {
    /// Sends what each route served, every minute, while the proxy runs and
    /// the hub asks for it, and whether its counters can be read. For one
    /// connection: stops when it ends.
    pub async fn report_traffic(self: Arc<Self>, out: mpsc::UnboundedSender<AgentMessage>) {
        let mut counter = Counter::default();
        let mut health = Health::default();
        // Whether the hub was told.
        let tell = |stopped_since| {
            out.send(AgentMessage::ProxyCounting { stopped_since })
                .is_ok()
        };
        loop {
            tokio::time::sleep(until_next_minute(Timestamp::now())).await;
            if out.is_closed() {
                return;
            }
            let now = Timestamp::now();
            let looked = match self.counted_routes() {
                None => Looked::Idle,
                Some(routes) => {
                    let socket = self.fs.root().join(DATA_DIR).join(ADMIN_SOCKET);
                    match admin::read(&socket, "/metrics", READ_TIMEOUT, MAX_METRICS).await {
                        Ok(text) => {
                            let read = parse(&text);
                            if read.load_failed {
                                // Its admin socket shows the counters of the
                                // configuration it refused, not of the one
                                // serving.
                                Looked::Failed("Caddy refused its last configuration".into())
                            } else {
                                let unknown = read.unknown_hosts(&hostnames(&routes));
                                if let Some((minute, served)) = counter.count(now, read, &routes)
                                    && !served.is_empty()
                                    && out
                                        .send(AgentMessage::ProxyTraffic {
                                            minute,
                                            routes: served,
                                        })
                                        .is_err()
                                {
                                    return;
                                }
                                Looked::Read { unknown }
                            }
                        }
                        Err(Unread::TooLarge) => Looked::TooLarge,
                        Err(Unread::Failed(err)) => Looked::Failed(err),
                    }
                }
            };
            let replaced = self.replaced(now);
            let next = health.after(now, &looked, replaced);
            if let Some(Some(since)) = next.tell {
                tracing::warn!(?looked, %since, "the reverse proxy's requests are not counted");
            }
            let mut started_over = false;
            if next.start_over {
                match self.start_over().await {
                    Ok(()) => {
                        tracing::warn!(
                            ?looked,
                            ?replaced,
                            "the reverse proxy kept too many names or configurations: replaced its container"
                        );
                        health.started_over(now);
                        counter.started_over(now);
                        started_over = true;
                    }
                    Err(err) => {
                        tracing::warn!(
                            ?looked,
                            ?replaced,
                            ?err,
                            "cannot replace the reverse proxy's container"
                        );
                    }
                }
            }
            if looked == Looked::Idle || (!started_over && !matches!(looked, Looked::Read { .. })) {
                counter.forget();
            }
            if let Some(stopped_since) = next.tell
                && !tell(stopped_since)
            {
                return;
            }
        }
    }

    /// The routes to count, while the proxy runs what the hub asked for and
    /// the hub asks for their traffic.
    fn counted_routes(&self) -> Option<Vec<ProxyRoute>> {
        let wanted = self.wanted.lock().expect("proxy lock poisoned").clone()?;
        let running = self
            .last
            .lock()
            .expect("proxy lock poisoned")
            .as_ref()
            .is_some_and(|l| l.state == ProxyState::Running);
        (wanted.enabled && wanted.traffic && running).then_some(wanted.routes)
    }

    /// What Caddy keeps of the configurations it replaced, while it runs.
    fn replaced(&self, now: Timestamp) -> Replaced {
        let runs = self
            .last
            .lock()
            .expect("proxy lock poisoned")
            .as_ref()
            .is_some_and(|l| l.state == ProxyState::Running);
        if !runs {
            return Replaced::default();
        }
        self.kept.lock().expect("proxy lock poisoned").at(now)
    }

    /// The hosts no route of `routes` serves in Caddy's counters now, before
    /// a load replaces them; more than `MAX_UNKNOWN_HOSTS` past `MAX_METRICS`.
    /// Zero when they cannot be read: Caddy does not answer, or shows the
    /// counters of a configuration it refused.
    pub(super) async fn unknown_hosts_now(&self, routes: &[ProxyRoute]) -> usize {
        let socket = self.fs.root().join(DATA_DIR).join(ADMIN_SOCKET);
        match admin::read(&socket, "/metrics", READ_TIMEOUT, MAX_METRICS).await {
            Ok(text) => {
                let read = parse(&text);
                if read.load_failed {
                    0
                } else {
                    read.unknown_hosts(&hostnames(routes))
                }
            }
            Err(Unread::TooLarge) => MAX_UNKNOWN_HOSTS + 1,
            Err(Unread::Failed(_)) => 0,
        }
    }

    /// Replaces the proxy's container with a new one running the
    /// configuration Caddy last accepted, rather than the hub's last one,
    /// which Caddy may have refused. It starts every counter from zero and
    /// frees the configurations Caddy kept (`Kept`). A load would free none
    /// while a stream opened before it stays open (`STREAM_CLOSE_DELAY`).
    async fn start_over(&self) -> Result<(), Load> {
        let _busy = self.busy.lock().await;
        let caddy = self
            .running
            .lock()
            .expect("proxy lock poisoned")
            .clone()
            .ok_or_else(|| Load::Unreachable("what Caddy runs is unknown".into()))?;
        let mount = self
            .data_mount()
            .await
            .map_err(|e| Load::Unreachable(format!("{e:?}")))?;
        let existing = self
            .docker
            .details(NAME)
            .await
            .map_err(|f| Load::Unreachable(f.message))?
            .filter(|c| is_ours(c) && c.state == ContainerState::Running)
            .ok_or_else(|| Load::Unreachable("the proxy's container does not run".into()))?;
        let status = self.create(&caddy, &mount, Some(existing)).await;
        match status.error {
            // `watch` brings it back, as for a container removed behind
            // hinoko's back.
            Some(error) => Err(Load::Unreachable(format!("{error:?}"))),
            None => Ok(()),
        }
    }

    /// The paths and clients that asked for the route `hostname` most often,
    /// among the last lines of the proxy's output.
    pub async fn top(&self, hostname: &str) -> AgentReply {
        let routes = self
            .wanted
            .lock()
            .expect("proxy lock poisoned")
            .as_ref()
            .map(|w| hostnames(&w.routes))
            .unwrap_or_default();
        match self.docker.tail(NAME, MAX_LOG_TAIL).await {
            Ok(lines) => AgentReply::ProxyTop {
                top: top_of(lines.iter().map(|l| l.text.as_str()), hostname, &routes),
            },
            Err(failure) => AgentReply::Error {
                code: failure.code,
                message: failure.message,
            },
        }
    }
}

// ---------------------------------------------------------------- health

/// What a look at Caddy's counters found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Looked {
    /// They were read, with that many hosts no route serves as they are.
    Read { unknown: usize },
    /// They are larger than `MAX_METRICS`.
    TooLarge,
    /// They could not be read: why.
    Failed(String),
    /// Nothing to count: the proxy is off, or the hub does not ask.
    Idle,
}

/// What to do after a look.
#[derive(Debug, PartialEq, Eq)]
pub struct Next {
    /// What to tell the hub (`AgentMessage::ProxyCounting`), when it is
    /// news: since when nothing is counted, or none when counting goes on
    /// again.
    pub tell: Option<Option<Timestamp>>,
    /// Replace the proxy's container (`Proxy::start_over`).
    pub start_over: bool,
}

/// Whether the counters can be read, as the hub was told, and when the agent
/// last started the proxy over.
#[derive(Debug, Default)]
pub struct Health {
    /// The last look that read them.
    read: Option<Timestamp>,
    /// Since when nothing is counted, while so: the last look that read
    /// them, or the first that could not.
    stopped: Option<Timestamp>,
    started_over: Option<Timestamp>,
}

impl Health {
    /// After a look at `now`, with what Caddy keeps of the configurations it
    /// replaced: whether counting stopped or goes on again, and whether Caddy
    /// keeps too many names or configurations, the most once every
    /// `START_OVER_EVERY`.
    pub fn after(&mut self, now: Timestamp, looked: &Looked, replaced: Replaced) -> Next {
        let tell = match looked {
            Looked::Read { .. } => {
                self.read = Some(now);
                self.stopped.take().map(|_| None)
            }
            // No longer stopped: nothing is to be counted.
            Looked::Idle => {
                self.read = None;
                self.stopped.take().map(|_| None)
            }
            Looked::TooLarge | Looked::Failed(_) if self.stopped.is_none() => {
                let since = self.read.unwrap_or(now);
                self.stopped = Some(since);
                Some(Some(since))
            }
            Looked::TooLarge | Looked::Failed(_) => None,
        };
        let unknown = match looked {
            Looked::Read { unknown } => *unknown,
            Looked::TooLarge => MAX_UNKNOWN_HOSTS + 1,
            Looked::Failed(_) | Looked::Idle => 0,
        };
        let crowded = unknown.saturating_add(replaced.hosts) > MAX_UNKNOWN_HOSTS
            || replaced.configs > MAX_REPLACED;
        let start_over = crowded
            && self
                .started_over
                .is_none_or(|at| now - at >= START_OVER_EVERY);
        Next { tell, start_over }
    }

    /// The proxy started over at `now`.
    pub fn started_over(&mut self, now: Timestamp) {
        self.started_over = Some(now);
    }
}

/// The configurations Caddy may keep beside the one it runs: each load
/// replaces one, and Caddy keeps it while a stream opened on it stays open,
/// at most `STREAM_CLOSE_DELAY` after. A new container keeps none.
#[derive(Debug, Default)]
pub struct Kept {
    /// When each was replaced, and the hosts no route serves its counters
    /// held then.
    replaced: VecDeque<(Timestamp, usize)>,
}

impl Kept {
    /// A load at `now` replaced a configuration whose counters held `hosts`
    /// hosts no route serves.
    pub fn replaced(&mut self, now: Timestamp, hosts: usize) {
        self.replaced.push_back((now, hosts));
    }

    /// A new container runs: what the old one kept is gone.
    pub fn clear(&mut self) {
        self.replaced.clear();
    }

    /// What Caddy may still keep at `now`. A configuration replaced
    /// `STREAM_CLOSE_DELAY` ago has closed its streams.
    pub fn at(&mut self, now: Timestamp) -> Replaced {
        while self
            .replaced
            .front()
            .is_some_and(|(at, _)| now - *at >= STREAM_CLOSE_DELAY)
        {
            self.replaced.pop_front();
        }
        Replaced {
            configs: self.replaced.len(),
            hosts: self
                .replaced
                .iter()
                .fold(0, |sum, (_, hosts)| sum.saturating_add(*hosts)),
        }
    }
}

/// What Caddy keeps of the configurations it replaced (`Kept::at`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Replaced {
    /// How many.
    pub configs: usize,
    /// The hosts no route serves in their counters, together.
    pub hosts: usize,
}

/// How long until `READ_AFTER` past the next minute.
fn until_next_minute(now: Timestamp) -> Duration {
    let next = now.truncate(COUNT_EVERY) + COUNT_EVERY;
    Duration::try_from(next - now).unwrap_or_default() + READ_AFTER
}

// ---------------------------------------------------------------- counters

/// Caddy's counters for one name, as last read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counters {
    /// Requests by status code.
    by_code: BTreeMap<u16, f64>,
    /// Requests answered within each bound, in seconds (cumulative, as
    /// Prometheus gives them), `+Inf` last.
    buckets: Vec<(f64, f64)>,
    bytes_in: f64,
    bytes_out: f64,
}

impl Counters {
    fn requests(&self) -> f64 {
        self.by_code.values().sum()
    }

    fn add_bucket(&mut self, bound: f64, count: f64) {
        match self.buckets.iter_mut().find(|(b, _)| *b == bound) {
            Some((_, c)) => *c += count,
            None => {
                self.buckets.push((bound, count));
                self.buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
            }
        }
    }

    /// What grew since `before`; all of it when a counter shrank (Caddy
    /// started again) or without `before` (a name new since).
    fn since(&self, before: Option<&Self>) -> Self {
        let Some(before) = before.filter(|b| !self.shrank_from(b)) else {
            return self.clone();
        };
        let minus = |now: f64, then: f64| (now - then).max(0.0);
        Self {
            by_code: self
                .by_code
                .iter()
                .map(|(code, n)| {
                    (
                        *code,
                        minus(*n, before.by_code.get(code).copied().unwrap_or(0.0)),
                    )
                })
                .collect(),
            buckets: self
                .buckets
                .iter()
                .map(|(bound, n)| {
                    let then = before
                        .buckets
                        .iter()
                        .find(|(b, _)| b == bound)
                        .map_or(0.0, |(_, c)| *c);
                    (*bound, minus(*n, then))
                })
                .collect(),
            bytes_in: minus(self.bytes_in, before.bytes_in),
            bytes_out: minus(self.bytes_out, before.bytes_out),
        }
    }

    fn shrank_from(&self, before: &Self) -> bool {
        self.requests() < before.requests()
            || self.bytes_in < before.bytes_in
            || self.bytes_out < before.bytes_out
            || before
                .by_code
                .iter()
                .any(|(code, n)| self.by_code.get(code).copied().unwrap_or(0.0) < *n)
    }

    fn add(&mut self, other: &Self) {
        for (code, n) in &other.by_code {
            *self.by_code.entry(*code).or_default() += n;
        }
        for (bound, n) in &other.buckets {
            self.add_bucket(*bound, *n);
        }
        self.bytes_in += other.bytes_in;
        self.bytes_out += other.bytes_out;
    }

    fn class(&self, class: u16) -> u64 {
        to_count(
            self.by_code
                .iter()
                .filter(|(code, _)| **code / 100 == class)
                .map(|(_, n)| n)
                .sum(),
        )
    }

    fn served(&self, hostname: String) -> RouteTraffic {
        RouteTraffic {
            hostname,
            requests: to_count(self.requests()),
            status_2xx: self.class(2),
            status_3xx: self.class(3),
            status_4xx: self.class(4),
            status_5xx: self.class(5),
            latency_p50_ms: quantile(&self.buckets, 0.5).map(|s| s * 1000.0),
            latency_p95_ms: quantile(&self.buckets, 0.95).map(|s| s * 1000.0),
            bytes_in: to_count(self.bytes_in),
            bytes_out: to_count(self.bytes_out),
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn to_count(value: f64) -> u64 {
    value.max(0.0).round() as u64
}

/// The `q` quantile of the requests counted in cumulative `buckets` (upper
/// bound, count), like Prometheus' `histogram_quantile`: linear within the
/// bucket it falls in, the highest finite bound when past it. None without
/// requests.
pub fn quantile(buckets: &[(f64, f64)], q: f64) -> Option<f64> {
    let total = buckets.last()?.1;
    if total <= 0.0 {
        return None;
    }
    let rank = q * total;
    let mut lower = (0.0, 0.0);
    for &(bound, count) in buckets {
        if count >= rank {
            if bound.is_infinite() {
                return Some(lower.0);
            }
            let within = count - lower.1;
            let share = if within > 0.0 {
                (rank - lower.1) / within
            } else {
                1.0
            };
            return Some(lower.0 + (bound - lower.0) * share);
        }
        lower = (bound, count);
    }
    Some(lower.0)
}

/// What the agent reads of Caddy's metrics.
#[derive(Debug, Default)]
pub struct Read {
    /// The counters of the routes serving names, by name (lowercase, without
    /// a port).
    by_host: HashMap<String, Counters>,
    /// Every host Caddy keeps counters for, as it labels them, but
    /// `OTHER_HOSTS`.
    hosts: HashSet<String>,
    /// When Caddy last loaded a configuration, in seconds since the epoch:
    /// every counter started from zero then.
    loaded_at: Option<f64>,
    /// Caddy's last load of a configuration failed.
    load_failed: bool,
}

impl Read {
    /// The hosts Caddy keeps counters for that no route serves as they are:
    /// other names, and routed names with a port.
    pub fn unknown_hosts(&self, routes: &[String]) -> usize {
        self.hosts
            .iter()
            .filter(|h| route_of(h, routes).is_none())
            .count()
    }
}

/// Caddy's counters of the routes serving names, and what tells how far to
/// trust them, from its metrics in Prometheus' text format.
pub fn parse(text: &str) -> Read {
    let mut read = Read::default();
    let found = &mut read.by_host;
    for line in text.lines() {
        let Some((name, labels, value)) = sample(line) else {
            continue;
        };
        match name {
            "caddy_config_last_reload_success_timestamp_seconds" => read.loaded_at = Some(value),
            "caddy_config_last_reload_successful" => read.load_failed = value < 0.5,
            _ => {}
        }
        if let Some(host) = label(&labels, "host")
            && name.starts_with("caddy_http_")
            && host != OTHER_HOSTS
            && !read.hosts.contains(host)
        {
            read.hosts.insert(host.to_owned());
        }
        let wanted = matches!(
            name,
            "caddy_http_request_duration_seconds_count"
                | "caddy_http_request_duration_seconds_bucket"
                | "caddy_http_request_size_bytes_sum"
                | "caddy_http_response_size_bytes_sum"
        );
        if !wanted
            || label(&labels, "server") != Some(SERVER)
            || label(&labels, "handler") != Some(COUNTED_HANDLER)
        {
            continue;
        }
        let Some(host) = label(&labels, "host").and_then(host_name) else {
            continue;
        };
        let counters = found.entry(host).or_default();
        match name {
            "caddy_http_request_duration_seconds_count" => {
                let code = label(&labels, "code")
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                *counters.by_code.entry(code).or_default() += value;
            }
            "caddy_http_request_duration_seconds_bucket" => {
                let bound = match label(&labels, "le") {
                    Some("+Inf") => f64::INFINITY,
                    Some(le) => match le.parse() {
                        Ok(bound) => bound,
                        Err(_) => continue,
                    },
                    None => continue,
                };
                counters.add_bucket(bound, value);
            }
            "caddy_http_request_size_bytes_sum" => counters.bytes_in += value,
            _ => counters.bytes_out += value,
        }
    }
    read
}

/// The labels of a sample: name and value.
type Labels<'a> = Vec<(&'a str, String)>;

/// A line of Prometheus' text format: the metric's name, its labels and its
/// value; none for a comment, a blank line or a line it cannot read.
fn sample(line: &str) -> Option<(&str, Labels<'_>, f64)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (name, rest) = line.split_at(line.find(['{', ' '])?);
    let (labels, rest) = match rest.strip_prefix('{') {
        Some(inside) => {
            let (labels, end) = labels_of(inside)?;
            (labels, &inside[end..])
        }
        None => (Vec::new(), rest),
    };
    let value = rest.split_whitespace().next()?;
    let value = match value {
        "+Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        v => v.parse().ok()?,
    };
    value.is_finite().then_some((name, labels, value))
}

/// The labels inside `{…}`, and where the text after the `}` starts.
fn labels_of(text: &str) -> Option<(Labels<'_>, usize)> {
    let mut labels = Vec::new();
    let mut at = 0;
    let bytes = text.as_bytes();
    loop {
        while bytes.get(at).is_some_and(|b| *b == b',' || *b == b' ') {
            at += 1;
        }
        if bytes.get(at) == Some(&b'}') {
            return Some((labels, at + 1));
        }
        let eq = at + text[at..].find('=')?;
        let key = text[at..eq].trim();
        if bytes.get(eq + 1) != Some(&b'"') {
            return None;
        }
        let mut value = String::new();
        let mut i = eq + 2;
        loop {
            match *bytes.get(i)? {
                b'"' => break,
                b'\\' => {
                    match *bytes.get(i + 1)? {
                        b'n' => value.push('\n'),
                        other => value.push(char::from(other)),
                    }
                    i += 2;
                }
                _ => {
                    let c = text[i..].chars().next()?;
                    value.push(c);
                    i += c.len_utf8();
                }
            }
        }
        labels.push((key, value));
        at = i + 1;
    }
}

fn label<'a>(labels: &'a [(&str, String)], key: &str) -> Option<&'a str> {
    labels
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

/// A request's host as a name: lowercase, without its port or final dot.
/// None for Caddy's `_other` and anything not a name.
fn host_name(host: &str) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host.as_str(),
    };
    let name = name.trim_end_matches('.');
    let valid = name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid.then(|| name.to_owned())
}

/// The names of the routes, as the hub sent them.
fn hostnames(routes: &[ProxyRoute]) -> Vec<String> {
    routes.iter().map(|r| r.hostname.clone()).collect()
}

/// The route serving `host`: the one of that name, else the wildcard one
/// label above it.
pub fn route_of<'a>(host: &str, routes: &'a [String]) -> Option<&'a str> {
    if let Some(exact) = routes.iter().find(|r| r.as_str() == host) {
        return Some(exact);
    }
    let (_, base) = host.split_once('.')?;
    routes
        .iter()
        .find(|r| r.strip_prefix("*.") == Some(base))
        .map(String::as_str)
}

/// Caddy's counters as last read.
#[derive(Debug)]
struct Baseline {
    /// When they were read, or started over.
    at: Timestamp,
    /// When Caddy had last loaded a configuration then.
    loaded_at: Option<f64>,
    /// The counters, by name; none once they started over at the agent's
    /// request, until the next read.
    by_host: Option<HashMap<String, Counters>>,
}

/// The counters as last read, and what grew since.
#[derive(Debug, Default)]
pub struct Counter {
    last: Option<Baseline>,
}

impl Counter {
    /// Starts again from the next read: the counters could not be read, so
    /// what grows meanwhile is not told.
    pub fn forget(&mut self) {
        self.last = None;
    }

    /// Caddy started its counters over at `now`, at the agent's request: the
    /// next read tells everything counted since, once it shows that load.
    pub fn started_over(&mut self, now: Timestamp) {
        let loaded_at = self.last.as_ref().and_then(|b| b.loaded_at);
        self.last = Some(Baseline {
            at: now,
            loaded_at,
            by_host: None,
        });
    }

    /// Keeps the counters read at `now`, and tells what each route served
    /// since the last read, with the minute that read was in; nothing on the
    /// first read.
    pub fn count(
        &mut self,
        now: Timestamp,
        read: Read,
        routes: &[ProxyRoute],
    ) -> Option<(Timestamp, Vec<RouteTraffic>)> {
        let names = hostnames(routes);
        let before = self.last.replace(Baseline {
            at: now,
            loaded_at: read.loaded_at,
            by_host: Some(read.by_host),
        })?;
        let after = self
            .last
            .as_ref()
            .and_then(|b| b.by_host.as_ref())
            .expect("set above");
        let none = HashMap::new();
        // Caddy loaded a configuration since: every counter is new.
        let since = if read.loaded_at == before.loaded_at {
            // Started over, but Caddy did not load anything: nothing to tell.
            before.by_host.as_ref()?
        } else {
            &none
        };
        let mut by_route: BTreeMap<&str, Counters> = BTreeMap::new();
        for (host, counters) in after {
            let Some(route) = route_of(host, &names) else {
                continue;
            };
            let grown = counters.since(since.get(host));
            by_route.entry(route).or_default().add(&grown);
        }
        let served = by_route
            .into_iter()
            .map(|(route, counters)| counters.served(route.to_owned()))
            .filter(|t| t.requests > 0)
            .collect();
        let minute = before.at.truncate(COUNT_EVERY);
        Some((minute, served))
    }
}

// ---------------------------------------------------------------- top paths

/// A line of the access log, as far as the top lists go.
#[derive(Deserialize)]
struct Logged {
    logger: Option<String>,
    ts: Option<f64>,
    request: Option<Request>,
}

#[derive(Deserialize)]
struct Request {
    host: Option<String>,
    uri: Option<String>,
    client_ip: Option<String>,
    remote_ip: Option<String>,
}

/// The paths and clients of `hostname` among the access log `lines`, the most
/// frequent first; other lines (Caddy's messages, other routes) are skipped.
pub fn top_of<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    hostname: &str,
    routes: &[String],
) -> TrafficTop {
    let own = [hostname.to_owned()];
    let routes = if routes.iter().any(|r| r == hostname) {
        routes
    } else {
        &own[..]
    };
    let mut paths: HashMap<String, u64> = HashMap::new();
    let mut clients: HashMap<String, u64> = HashMap::new();
    let mut requests = 0;
    let mut since: Option<f64> = None;
    for line in lines {
        let Ok(logged) = serde_json::from_str::<Logged>(line.trim()) else {
            continue;
        };
        if !logged
            .logger
            .as_deref()
            .is_some_and(|l| l.starts_with("http.log.access"))
        {
            continue;
        }
        let Some(request) = logged.request else {
            continue;
        };
        let host = request.host.as_deref().and_then(host_name);
        if host.as_deref().and_then(|h| route_of(h, routes)) != Some(hostname) {
            continue;
        }
        requests += 1;
        if let Some(ts) = logged.ts {
            since = Some(since.map_or(ts, |s| s.min(ts)));
        }
        if let Some(uri) = request.uri {
            let path = uri.split(['?', '#']).next().unwrap_or_default();
            *paths.entry(path.to_owned()).or_default() += 1;
        }
        if let Some(client) = request.client_ip.or(request.remote_ip) {
            *clients.entry(client).or_default() += 1;
        }
    }
    TrafficTop {
        requests,
        since: since.and_then(timestamp),
        paths: most(paths),
        clients: most(clients),
    }
}

#[allow(clippy::cast_possible_truncation)]
fn timestamp(seconds: f64) -> Option<Timestamp> {
    let whole = seconds.floor();
    let nanos = ((seconds - whole) * 1e9).round().clamp(0.0, 999_999_999.0);
    Timestamp::from_unix(whole as i64, nanos as u32)
}

/// The `TOP` entries counting the most requests, then by value.
fn most(counts: HashMap<String, u64>) -> Vec<TopEntry> {
    let mut entries: Vec<TopEntry> = counts
        .into_iter()
        .map(|(value, requests)| TopEntry { value, requests })
        .collect();
    entries.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.value.cmp(&b.value)));
    entries.truncate(TOP);
    entries
}

#[cfg(test)]
mod tests;
