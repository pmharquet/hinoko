//! The reverse proxy's access log (see `proxy::access_log`): the JSON lines
//! Caddy writes to the standard output of `hinoko-proxy` while the log is
//! on, read through Docker from the time of the last line read. Lines of the
//! error output, Caddy's own messages, only move that time on.
//!
//! A request for a path only scanners ask for (`Probe::Always`) counts as one
//! attempt, whatever the answer. A request for a page of an app the server
//! may run (`Probe::App`) counts when it gets a client error (`4xx`): the app
//! is not there. Other client errors count once an address gets `BURST` of
//! them within `BURST_WINDOW`: one event, with their number.

use std::{collections::HashMap, net::IpAddr, time::Duration};

use hinoko_protocol::{AttackKind, LogLine, LogSource, Timestamp};
use serde::Deserialize;

use super::{Read, address};
use crate::{docker::Docker, files::Failure, proxy};

/// Entries read at once from the end of the log, error output included.
/// Docker counts them from its end, so a read that gets as many may have
/// missed older ones: the log is then read again from the last line read on
/// (`AccessLog::forward`).
const MOST_LINES: u32 = 5_000;
/// Most lines of a read from the last line read on: the next read goes on
/// from the last of them.
const MOST_FORWARD: usize = 50_000;
/// Longest read from the last line read on.
const FORWARD_TIME: Duration = Duration::from_secs(20);
/// Client errors to one address within `BURST_WINDOW` that make a burst.
const BURST: u32 = 30;
const BURST_WINDOW: time::Duration = time::Duration::seconds(60);
/// Addresses followed at once for bursts.
const MOST_WINDOWS: usize = 10_000;

/// Parts of the paths only scanners ask for, lowercase: secrets and version
/// control left on a web root, and known exploits. No page of an app links
/// there.
const ALWAYS: &[&str] = &[
    "/.env",
    "/.git/",
    "/.git",
    "/.svn/",
    "/.hg/",
    "/.aws/",
    "/.ssh/",
    "/.docker/",
    "/.vscode/",
    "/.idea/",
    "/.ds_store",
    "/.htaccess",
    "/.htpasswd",
    "/id_rsa",
    "/wp-config",
    "/eval-stdin.php",
    "/vendor/phpunit/",
];

/// Parts of the paths of apps a server may run, lowercase: their admin
/// pages, assets and health checks. Scanners probe them on every server, but
/// visitors of the app load them too.
const APP: &[&str] = &[
    "/wp-login.php",
    "/wp-admin",
    "/wp-includes/",
    "/wp-content/plugins/",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma/",
    "/myadmin/",
    "/adminer",
    "/phpinfo",
    "/info.php",
    "/cgi-bin/",
    "/boaform/",
    "/hnap1",
    "/actuator/",
    "/server-status",
    "/solr/admin",
    "/manager/html",
    "/jenkins/script",
    "/owa/auth/",
    "/ecp/",
    "/autodiscover/autodiscover.xml",
    "/remote/login",
    "/global-protect/",
    "/console/login",
    "/setup.cgi",
];

/// A path that scanners probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// Only scanners ask for it: it counts whatever the answer.
    Always,
    /// An app's: it counts when the answer is a client error.
    App,
}

/// Whether scanners probe `path`, and how: it holds a part of `ALWAYS` or
/// `APP`, or climbs out of the web root (`../`, encoded or not), which no
/// browser sends.
fn probe(path: &str) -> Option<Probe> {
    let lower = path.to_ascii_lowercase();
    let decoded = lower.replace("%2e", ".").replace("%2f", "/");
    let holds = |p: &&str| {
        lower.contains(*p)
            && (!p.ends_with(".env") || ends_part(&lower, p))
            && (*p != "/.git" || ends_part(&lower, p))
    };
    if decoded.contains("../") || decoded.contains("/..;") || ALWAYS.iter().any(holds) {
        Some(Probe::Always)
    } else if APP.iter().any(holds) {
        Some(Probe::App)
    } else {
        None
    }
}

/// Whether `part` ends a part of `path` where it appears: `/.env` in
/// `/.env` or `/.env.local`, not in `/.envoy`.
fn ends_part(path: &str, part: &str) -> bool {
    path.match_indices(part).any(|(at, _)| {
        matches!(
            path[at + part.len()..].chars().next(),
            None | Some('/' | '.' | '?' | '~' | '_' | '-')
        )
    })
}

/// A line of the access log, as far as it is read.
#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(default)]
    logger: String,
    request: Request,
    status: u16,
}

#[derive(Debug, Deserialize)]
struct Request {
    /// The visitor, behind trusted proxies; Caddy 2.7+.
    client_ip: Option<String>,
    remote_ip: Option<String>,
    host: Option<String>,
    uri: Option<String>,
}

/// A request the log holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Logged {
    at: Timestamp,
    address: IpAddr,
    host: Option<String>,
    path: String,
    status: u16,
}

impl Logged {
    /// A line of the access log; none for another of Caddy's.
    fn parse(at: Timestamp, text: &str) -> Option<Self> {
        let entry: Entry = serde_json::from_str(text).ok()?;
        if !entry.logger.starts_with("http.log.access") {
            return None;
        }
        let client = entry.request.client_ip.or(entry.request.remote_ip)?;
        let uri = entry.request.uri.unwrap_or_default();
        let path = uri.split(['?', '#']).next().unwrap_or_default();
        Some(Self {
            at,
            address: address(&client)?,
            host: entry.request.host.map(|h| {
                h.rsplit_once(':')
                    .map_or(h.clone(), |(name, _)| name.to_owned())
            }),
            path: path.to_owned(),
            status: entry.status,
        })
    }
}

/// An address's client errors within a window.
#[derive(Debug, Clone)]
struct Window {
    start: Timestamp,
    count: u32,
    host: Option<String>,
}

/// The access log, read bit by bit.
pub struct AccessLog {
    /// The time of the last line read, of either output.
    since: Timestamp,
    windows: HashMap<IpAddr, Window>,
}

impl AccessLog {
    /// Reads from `now` on.
    pub fn new(now: Timestamp) -> Self {
        Self {
            since: now,
            windows: HashMap::new(),
        }
    }

    /// The attempts logged since the last read. Nothing without the proxy.
    ///
    /// Cut at any of its awaits, when the hub's connection ends, it leaves
    /// the log as it was: the next read goes over the same lines.
    pub async fn read(&mut self, docker: &Docker, now: Timestamp) -> Vec<Read> {
        let page = match docker
            .lines_since(proxy::NAME, self.since, MOST_LINES)
            .await
        {
            Ok(page) => page,
            Err(failure) => {
                tracing::debug!(message = %failure.message, "cannot read the access log");
                return self.events(Vec::new(), now);
            }
        };
        // As many entries as asked: older lines may lie between the last one
        // read and the page. Read on from the last one read instead, in order.
        let forward = if page.full {
            Some(self.forward(docker, now).await)
        } else {
            None
        };
        let (logged, horizon) = self.settle(page.lines, forward, now);
        self.events(logged, horizon)
    }

    /// The requests a read keeps, from the page of the last lines or from
    /// the read in order that followed a full one, and the time the log was
    /// read up to. Moves `since` past them.
    fn settle(
        &mut self,
        page: Vec<LogLine>,
        forward: Option<Result<Forward, Failure>>,
        now: Timestamp,
    ) -> (Vec<Logged>, Timestamp) {
        match forward {
            None => (take(page, &mut self.since, now), now),
            Some(Ok(read)) if read.since > self.since || !read.more => {
                self.since = read.since;
                // The log goes on past the lines read: their bursts may too.
                let horizon = if read.more { read.since } else { now };
                (read.logged, horizon)
            }
            Some(outcome) => {
                let message = outcome.err().map(|f| f.message).unwrap_or_default();
                tracing::warn!(
                    %message,
                    "the access log could not be read in order: requests before its last {MOST_LINES} lines are skipped"
                );
                (take(page, &mut self.since, now), now)
            }
        }
    }

    /// The lines from the last one read on, the oldest first: up to
    /// `MOST_FORWARD` of them, within `FORWARD_TIME`. Leaves `since` to
    /// `settle`, after the last await.
    async fn forward(&self, docker: &Docker, now: Timestamp) -> Result<Forward, Failure> {
        let mut reader = docker.lines_between(proxy::NAME, self.since, now).await?;
        let deadline = tokio::time::Instant::now() + FORWARD_TIME;
        let mut read = Forward {
            logged: Vec::new(),
            since: self.since,
            more: true,
        };
        let mut lines_read = 0;
        loop {
            match tokio::time::timeout_at(deadline, reader.next()).await {
                Ok(None) => {
                    read.more = false;
                    return Ok(read);
                }
                Ok(Some(Ok(lines))) => {
                    lines_read += lines.len();
                    read.logged.extend(take(lines, &mut read.since, now));
                    if lines_read >= MOST_FORWARD {
                        return Ok(read);
                    }
                }
                // Out of time, or cut: the next read goes on from the last line.
                Err(_) | Ok(Some(Err(_))) => return Ok(read),
            }
        }
    }

    /// The attempts among `logged`, and the bursts over by `horizon`: the
    /// time the log was read up to.
    fn events(&mut self, logged: Vec<Logged>, horizon: Timestamp) -> Vec<Read> {
        let mut found = Vec::new();
        for request in logged {
            let client_error = (400..500).contains(&request.status);
            match probe(&request.path) {
                Some(Probe::Always) => found.push(scanner(request)),
                Some(Probe::App) if client_error => found.push(scanner(request)),
                _ if client_error => self.client_error(&request, &mut found),
                _ => {}
            }
        }
        let over: Vec<IpAddr> = self
            .windows
            .iter()
            .filter(|(_, w)| horizon - w.start >= BURST_WINDOW)
            .map(|(a, _)| *a)
            .collect();
        for address in over {
            if let Some(window) = self.windows.remove(&address) {
                found.extend(burst(address, window));
            }
        }
        found
    }

    fn client_error(&mut self, request: &Logged, found: &mut Vec<Read>) {
        if let Some(window) = self.windows.get_mut(&request.address) {
            if request.at - window.start < BURST_WINDOW {
                window.count += 1;
                return;
            }
            let ended = std::mem::replace(
                window,
                Window {
                    start: request.at,
                    count: 1,
                    host: request.host.clone(),
                },
            );
            found.extend(burst(request.address, ended));
            return;
        }
        if self.windows.len() >= MOST_WINDOWS {
            return;
        }
        self.windows.insert(
            request.address,
            Window {
                start: request.at,
                count: 1,
                host: request.host.clone(),
            },
        );
    }
}

/// A read of the access log in order, from the last line read on.
#[derive(Debug)]
struct Forward {
    logged: Vec<Logged>,
    /// The time of its last line, or of the last line read before it.
    since: Timestamp,
    /// The log holds more lines.
    more: bool,
}

/// The requests among `lines`, those of the standard output. Moves `since`
/// to the time of the last line of either output: the next read starts past
/// it, even while the access log is off and only Caddy's own messages come.
fn take(lines: Vec<LogLine>, since: &mut Timestamp, now: Timestamp) -> Vec<Logged> {
    let mut logged = Vec::new();
    for line in lines {
        if let Some(ts) = line.ts {
            *since = (*since).max(ts);
        }
        if line.source == LogSource::Stdout {
            logged.extend(Logged::parse(line.ts.unwrap_or(now), &line.text));
        }
    }
    logged
}

/// A request for a path that scanners probe.
fn scanner(request: Logged) -> Read {
    Read {
        at: request.at,
        kind: AttackKind::HttpScanner,
        address: request.address,
        username: None,
        path: Some(request.path),
        host: request.host,
        count: 1,
    }
}

/// The event of a window, if it holds a burst.
fn burst(address: IpAddr, window: Window) -> Option<Read> {
    (window.count >= BURST).then_some(Read {
        at: window.start,
        kind: AttackKind::HttpErrors,
        address,
        username: None,
        path: None,
        host: window.host,
        count: window.count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_unix_seconds(1_765_530_000 + seconds).unwrap()
    }

    fn line(client: &str, uri: &str, status: u16) -> String {
        format!(
            r#"{{"level":"info","ts":1765530000.5,"logger":"http.log.access.hinoko","msg":"handled request","request":{{"remote_ip":"10.0.0.1","remote_port":"51234","client_ip":"{client}","proto":"HTTP/1.1","method":"GET","host":"app.example.com:443","uri":"{uri}","headers":{{"User-Agent":["curl/8.5.0"]}}}},"bytes_read":0,"user_id":"","duration":0.0012,"size":0,"status":{status},"resp_headers":{{}}}}"#
        )
    }

    #[test]
    fn reads_the_lines_of_the_access_log() {
        let logged = Logged::parse(at(0), &line("203.0.113.7", "/.env?x=1", 404)).unwrap();
        assert_eq!(
            logged,
            Logged {
                at: at(0),
                address: "203.0.113.7".parse().unwrap(),
                host: Some("app.example.com".into()),
                path: "/.env".into(),
                status: 404,
            }
        );
        // Caddy's own messages, and anything else, are not requests.
        let own = r#"{"level":"info","ts":1765530000.5,"logger":"tls.obtain","msg":"certificate obtained"}"#;
        assert_eq!(Logged::parse(at(0), own), None);
        assert_eq!(Logged::parse(at(0), "not json"), None);
        // Before client_ip, the peer.
        let old = r#"{"logger":"http.log.access.hinoko","request":{"remote_ip":"198.51.100.4","host":"a.example.com","uri":"/"},"status":200}"#;
        assert_eq!(
            Logged::parse(at(0), old).map(|l| l.address),
            "198.51.100.4".parse().ok()
        );
    }

    #[test]
    fn knows_the_paths_scanners_probe() {
        for path in [
            "/.env",
            "/.env.production",
            "/api/.env",
            "/.git/config",
            "/.git",
            "/.aws/credentials",
            "/wp-config.php.bak",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/static/../../etc/passwd",
            "/static/%2e%2e/%2e%2e/etc/passwd",
        ] {
            assert_eq!(probe(path), Some(Probe::Always), "{path}");
        }
        for path in [
            "/wp-login.php",
            "/blog/wp-admin/setup-config.php",
            "/wp-includes/js/jquery/jquery.min.js",
            "/xmlrpc.php",
            "/phpMyAdmin/index.php",
            "/cgi-bin/luci/;stok=/locale",
            "/actuator/health",
        ] {
            assert_eq!(probe(path), Some(Probe::App), "{path}");
        }
        for path in [
            "/",
            "/index.html",
            "/api/users/42",
            "/.envoy/config",
            "/.github-pages",
            "/assets/app.js",
            "/environment",
            "/.well-known/acme-challenge/abc",
        ] {
            assert_eq!(probe(path), None, "{path}");
        }
    }

    fn logged(seconds: i64, client: &str, path: &str, status: u16) -> Logged {
        Logged {
            at: at(seconds),
            address: client.parse().unwrap(),
            host: Some("app.example.com".into()),
            path: path.into(),
            status,
        }
    }

    #[test]
    fn counts_secrets_whatever_the_answer_and_apps_where_they_are_not() {
        let mut log = AccessLog::new(at(0));
        let found = log.events(
            vec![
                logged(1, "203.0.113.7", "/.env", 200),
                logged(2, "203.0.113.7", "/wp-login.php", 404),
                logged(3, "203.0.113.7", "/", 200),
                // A WordPress site's own pages and assets, and a health check.
                logged(4, "192.0.2.1", "/wp-includes/js/jquery/jquery.min.js", 200),
                logged(5, "192.0.2.1", "/wp-admin/admin-ajax.php", 302),
                logged(6, "192.0.2.2", "/actuator/health", 200),
            ],
            at(6),
        );
        let paths: Vec<_> = found.iter().map(|r| r.path.as_deref().unwrap()).collect();
        assert_eq!(paths, ["/.env", "/wp-login.php"]);
        assert!(found.iter().all(|r| r.kind == AttackKind::HttpScanner));
        assert!(
            log.windows.is_empty(),
            "a probe is no client error of a burst"
        );
    }

    #[test]
    fn counts_a_burst_of_client_errors_once_it_is_over() {
        let mut log = AccessLog::new(at(0));
        let errors: Vec<Logged> = (0..40)
            .map(|i| logged(i, "198.51.100.4", &format!("/page/{i}"), 404))
            .chain((0..10).map(|i| logged(i, "192.0.2.1", "/missing", 404)))
            .collect();
        assert!(
            log.events(errors, at(40)).is_empty(),
            "still within its window"
        );
        let found = log.events(Vec::new(), at(61));
        assert_eq!(found.len(), 1, "a few errors are no burst");
        assert_eq!(found[0].kind, AttackKind::HttpErrors);
        assert_eq!(found[0].address, "198.51.100.4".parse::<IpAddr>().unwrap());
        assert_eq!(found[0].count, 40);
        assert_eq!(found[0].at, at(0));
        assert!(log.windows.is_empty());

        // A new window starts after the last one: its errors count apart.
        let later: Vec<Logged> = (100..135)
            .map(|i| logged(i, "198.51.100.4", "/x", 403))
            .collect();
        let found = log.events(later, at(140));
        assert!(found.is_empty());
        assert_eq!(log.events(Vec::new(), at(200))[0].count, 35);
    }

    fn stamped(seconds: Option<i64>, uri: &str) -> LogLine {
        LogLine {
            ts: seconds.map(at),
            source: LogSource::Stdout,
            text: line("203.0.113.7", uri, 404),
        }
    }

    #[test]
    fn goes_on_from_the_last_line_read() {
        let mut since = at(0);
        let logged = take(
            vec![
                stamped(Some(3), "/.env"),
                stamped(Some(5), "/a"),
                // Without its time, it is dated now and moves nothing.
                stamped(None, "/b"),
            ],
            &mut since,
            at(60),
        );
        assert_eq!(since, at(5));
        let dated: Vec<_> = logged.iter().map(|l| l.at).collect();
        assert_eq!(dated, [at(3), at(5), at(60)]);
    }

    fn paths(logged: &[Logged]) -> Vec<&str> {
        logged.iter().map(|l| l.path.as_str()).collect()
    }

    /// A line of Caddy's error output.
    fn error(seconds: i64, text: String) -> LogLine {
        LogLine {
            ts: Some(at(seconds)),
            source: LogSource::Stderr,
            text,
        }
    }

    fn upstream_down() -> String {
        r#"{"level":"error","ts":1765530000.5,"logger":"http.log.error","msg":"dial tcp 10.0.0.5:80: connect: connection refused","status":502}"#.into()
    }

    #[test]
    fn goes_past_the_error_output_without_reading_it() {
        let mut since = at(0);
        let logged = take(
            vec![
                stamped(Some(3), "/.env"),
                error(4, upstream_down()),
                // Shaped like one or not, a line of the error output is no request.
                error(7, line("203.0.113.7", "/.git/config", 404)),
            ],
            &mut since,
            at(60),
        );
        assert_eq!(paths(&logged), ["/.env"]);
        assert_eq!(since, at(7));
    }

    #[test]
    fn moves_on_past_a_page_of_the_error_output_alone() {
        // The access log is off: only Caddy's own messages come. The next
        // read starts past them, not at the agent's start.
        let page = || {
            (1..=3)
                .map(|s| error(s, upstream_down()))
                .collect::<Vec<_>>()
        };
        let mut log = AccessLog::new(at(0));
        let (logged, horizon) = log.settle(page(), None, at(60));
        assert!(logged.is_empty());
        assert_eq!((log.since, horizon), (at(3), at(60)));

        // A full page of them: the read in order goes past them too.
        let mut log = AccessLog::new(at(0));
        let mut read = Forward {
            logged: Vec::new(),
            since: log.since,
            more: false,
        };
        read.logged = take(page(), &mut read.since, at(60));
        let (logged, _) = log.settle(page(), Some(Ok(read)), at(60));
        assert!(logged.is_empty());
        assert_eq!(log.since, at(3));

        // When that read fails, the page alone moves it.
        let mut log = AccessLog::new(at(0));
        let failed = Failure::new(hinoko_protocol::AgentError::Docker, "cut");
        let (logged, _) = log.settle(page(), Some(Err(failed)), at(60));
        assert!(logged.is_empty());
        assert_eq!(log.since, at(3));
    }

    #[test]
    fn keeps_the_page_when_it_holds_every_line() {
        let mut log = AccessLog::new(at(0));
        let page = vec![stamped(Some(3), "/a"), stamped(Some(5), "/b")];
        let (logged, horizon) = log.settle(page, None, at(60));
        assert_eq!(paths(&logged), ["/a", "/b"]);
        assert_eq!((log.since, horizon), (at(5), at(60)));
    }

    #[test]
    fn keeps_the_read_in_order_after_a_full_page() {
        let page = || vec![stamped(Some(50), "/last")];
        let forward = |since: i64, more: bool| Forward {
            logged: vec![logged(2, "203.0.113.7", "/first", 404)],
            since: at(since),
            more,
        };

        // The log goes on: bursts are over only up to the last line read.
        let mut log = AccessLog::new(at(0));
        let (logged, horizon) = log.settle(page(), Some(Ok(forward(20, true))), at(60));
        assert_eq!(paths(&logged), ["/first"]);
        assert_eq!((log.since, horizon), (at(20), at(20)));

        // The whole log read: up to now.
        let mut log = AccessLog::new(at(0));
        let (logged, horizon) = log.settle(page(), Some(Ok(forward(20, false))), at(60));
        assert_eq!(paths(&logged), ["/first"]);
        assert_eq!((log.since, horizon), (at(20), at(60)));
    }

    #[test]
    fn falls_back_on_the_page_when_the_read_in_order_fails() {
        let page = || vec![stamped(Some(50), "/last")];
        let stuck = Forward {
            logged: Vec::new(),
            since: at(0),
            more: true,
        };
        let failed = Failure::new(hinoko_protocol::AgentError::Docker, "cut");
        for forward in [Ok(stuck), Err(failed)] {
            let mut log = AccessLog::new(at(0));
            let (logged, horizon) = log.settle(page(), Some(forward), at(60));
            assert_eq!(paths(&logged), ["/last"]);
            assert_eq!((log.since, horizon), (at(50), at(60)));
        }
    }
}
