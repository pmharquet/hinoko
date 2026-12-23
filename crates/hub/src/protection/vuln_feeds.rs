//! The feeds that rate what the servers' scanners find, downloaded every day
//! once a server has sent a scan, whole, so nothing tells their source what
//! the servers run:
//!
//! - CISA's Known Exploited Vulnerabilities catalog (`HINOKO_KEV_URL`): the
//!   vulnerabilities exploited in the wild;
//! - FIRST's EPSS scores (`HINOKO_EPSS_URL`, a CSV file, gzipped or not): the
//!   probability of an exploitation within 30 days;
//! - endoflife.date's release cycles of the products the scanner looks for
//!   (`HINOKO_EOL_URL`, `<url>/<product>.json`).
//!
//! A failed download keeps what the last one brought, and is tried again an
//! hour later.

use std::{collections::HashMap, io::Read, sync::Arc, sync::OnceLock, time::Duration};

use anyhow::{Context, anyhow, bail};
use hinoko_protocol::{LiveEvent, Timestamp, VulnFeed, VulnFeedStatus};
use rustls::{ClientConfig, pki_types::ServerName};
use serde::Deserialize;
use sqlx::PgPool;
use time::{Date, macros::format_description};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::state::AppState;

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const EOL_URL: &str = "https://endoflife.date/api";

/// The products of endoflife.date the agents report (`InstalledSoftware`).
pub const EOL_PRODUCTS: &[&str] = &[
    "almalinux",
    "alpine-linux",
    "amazon-linux",
    "apache-http-server",
    "centos",
    "debian",
    "fedora",
    "go",
    "mariadb",
    "mongodb",
    "mysql",
    "nginx",
    "nodejs",
    "oracle-linux",
    "php",
    "postgresql",
    "python",
    "redis",
    "rhel",
    "rocky-linux",
    "ruby",
    "ubuntu",
];

/// How old a feed may get before it is downloaded again.
const REFRESH_EVERY: time::Duration = time::Duration::hours(24);
/// How long after a failed download it is tried again.
const RETRY_AFTER: time::Duration = time::Duration::hours(1);
/// How often the feeds are looked at, when no scan comes meanwhile.
const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// Longest download of one file.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// Largest file downloaded, once uncompressed.
const MAX_DOWNLOAD: usize = 128 << 20;
const MAX_REDIRECTS: usize = 5;
/// Most exploited vulnerabilities named to an agent, well past what CISA's
/// catalog holds.
const MAX_EXPLOITED: i64 = 5_000;
/// Longest error kept.
const MAX_ERROR: usize = 300;

/// Where the feeds are downloaded from.
#[derive(Debug, Clone)]
pub struct Sources {
    pub kev: Url,
    pub epss: Url,
    /// Without its trailing slash: `<eol>/<product>.json`.
    pub eol: String,
}

impl Sources {
    /// The official sources, or those the environment names instead (a
    /// mirror, test files).
    pub fn from_env() -> anyhow::Result<Self> {
        let var = |name: &str, default: &str| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| default.to_owned())
        };
        let eol = var("HINOKO_EOL_URL", EOL_URL)
            .trim_end_matches('/')
            .to_owned();
        Url::parse(&format!("{eol}/php.json")).context("HINOKO_EOL_URL")?;
        Ok(Self {
            kev: Url::parse(&var("HINOKO_KEV_URL", KEV_URL)).context("HINOKO_KEV_URL")?,
            epss: Url::parse(&var("HINOKO_EPSS_URL", EPSS_URL)).context("HINOKO_EPSS_URL")?,
            eol,
        })
    }
}

/// Downloads each feed when it is due, as long as some server sent a scan.
pub async fn maintain(state: AppState) {
    let sources = match Sources::from_env() {
        Ok(sources) => sources,
        Err(err) => {
            tracing::error!("vulnerability feeds off: {err:#}");
            return;
        }
    };
    loop {
        tokio::select! {
            () = tokio::time::sleep(CHECK_EVERY) => {}
            () = state.scanners.scan_stored() => {}
        }
        refresh_due(&state, &sources).await;
    }
}

/// Downloads the feeds that are due.
pub async fn refresh_due(state: &AppState, sources: &Sources) {
    match any_scan(&state.db).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(err) => {
            tracing::warn!(%err, "vulnerability feeds: cannot read the scans");
            return;
        }
    }
    for feed in VulnFeed::ALL {
        match due(&state.db, feed, Timestamp::now()).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(err) => {
                tracing::warn!(%err, "vulnerability feeds: cannot read their state");
                return;
            }
        }
        let (refreshed, error) = match refresh(&state.db, sources, feed).await {
            Ok(done) => {
                tracing::info!(
                    feed = feed.as_str(),
                    count = done.count,
                    "vulnerability feed downloaded"
                );
                if let Some(failed) = &done.failed {
                    tracing::warn!(feed = feed.as_str(), "vulnerability feed: {failed}");
                }
                (true, done.failed)
            }
            Err(err) => {
                tracing::warn!(feed = feed.as_str(), "vulnerability feed: {err:#}");
                (false, Some(format!("{err:#}")))
            }
        };
        if let Err(err) = record(&state.db, feed, refreshed, error.as_deref()).await {
            tracing::warn!(%err, "vulnerability feeds: cannot keep their state");
        }
        state.publish(LiveEvent::VulnerabilitiesChanged);
    }
}

async fn any_scan(db: &PgPool) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vulnerability_scans)")
        .fetch_one(db)
        .await
}

/// Whether the feed is to be downloaded: older than a day, and not tried
/// within the hour.
async fn due(db: &PgPool, feed: VulnFeed, now: Timestamp) -> sqlx::Result<bool> {
    let row: Option<(Option<Timestamp>, Timestamp)> = sqlx::query_as(
        "SELECT refreshed_at, attempted_at FROM vulnerability_feeds WHERE feed = $1",
    )
    .bind(feed.as_str())
    .fetch_optional(db)
    .await?;
    Ok(match row {
        None => true,
        Some((refreshed_at, attempted_at)) => {
            refreshed_at.is_none_or(|at| now - at >= REFRESH_EVERY)
                && now - attempted_at >= RETRY_AFTER
        }
    })
}

/// Keeps a try at downloading a feed: whether it brought the feed, and what
/// failed, even of a feed it brought (some products of endoflife.date).
async fn record(
    db: &PgPool,
    feed: VulnFeed,
    refreshed: bool,
    error: Option<&str>,
) -> sqlx::Result<()> {
    let error = error.map(|err| err.chars().take(MAX_ERROR).collect::<String>());
    sqlx::query(
        "INSERT INTO vulnerability_feeds (feed, refreshed_at, attempted_at, error) \
         VALUES ($1, CASE WHEN $2 THEN now() END, now(), $3) \
         ON CONFLICT (feed) DO UPDATE SET \
             refreshed_at = COALESCE(EXCLUDED.refreshed_at, vulnerability_feeds.refreshed_at), \
             attempted_at = EXCLUDED.attempted_at, error = EXCLUDED.error",
    )
    .bind(feed.as_str())
    .bind(refreshed)
    .bind(error)
    .execute(db)
    .await?;
    Ok(())
}

/// When each feed was last downloaded, in `VulnFeed::ALL`'s order.
pub async fn statuses(db: &PgPool) -> sqlx::Result<Vec<VulnFeedStatus>> {
    let rows: Vec<(String, Option<Timestamp>, Option<String>)> =
        sqlx::query_as("SELECT feed, refreshed_at, error FROM vulnerability_feeds")
            .fetch_all(db)
            .await?;
    let mut known: HashMap<VulnFeed, (Option<Timestamp>, Option<String>)> = rows
        .into_iter()
        .filter_map(|(feed, at, error)| Some((VulnFeed::parse(&feed)?, (at, error))))
        .collect();
    Ok(VulnFeed::ALL
        .into_iter()
        .map(|feed| {
            let (refreshed_at, error) = known.remove(&feed).unwrap_or_default();
            VulnFeedStatus {
                feed,
                refreshed_at,
                error,
            }
        })
        .collect())
}

/// A feed downloaded.
#[derive(Debug)]
pub struct Downloaded {
    /// How many entries it holds.
    pub count: usize,
    /// The products of endoflife.date that did not come while others did:
    /// what failed of each.
    pub failed: Option<String>,
}

impl Downloaded {
    fn whole(count: usize) -> Self {
        Self {
            count,
            failed: None,
        }
    }
}

/// Downloads a feed and replaces what was kept of it.
pub async fn refresh(db: &PgPool, sources: &Sources, feed: VulnFeed) -> anyhow::Result<Downloaded> {
    match feed {
        VulnFeed::Kev => {
            let entries = parse_kev(&get(&sources.kev).await?)?;
            store_kev(db, &entries).await?;
            Ok(Downloaded::whole(entries.len()))
        }
        VulnFeed::Epss => {
            let body = gunzip(get(&sources.epss).await?)?;
            let scores = parse_epss(&body)?;
            store_epss(db, &scores).await?;
            Ok(Downloaded::whole(scores.len()))
        }
        VulnFeed::EndOfLife => {
            let mut count = 0;
            let mut stored = 0;
            let mut failed = Vec::new();
            for product in EOL_PRODUCTS {
                let url = Url::parse(&format!("{}/{product}.json", sources.eol))?;
                let cycles = match get(&url).await.and_then(|body| parse_eol(&body)) {
                    Ok(cycles) => cycles,
                    Err(err) => {
                        failed.push(format!("{product}: {err:#}"));
                        continue;
                    }
                };
                store_eol(db, product, &cycles).await?;
                count += cycles.len();
                stored += 1;
            }
            // One product missing (renamed, dropped) leaves the others in use:
            // the feed waits a day, not an hour, with what failed.
            if stored == 0 {
                bail!(failed.join("; "));
            }
            Ok(Downloaded {
                count,
                failed: (!failed.is_empty()).then(|| failed.join("; ")),
            })
        }
    }
}

// ---------------------------------------------------------------- parsing

/// An exploited vulnerability of CISA's catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kev {
    pub cve: String,
    pub name: String,
    pub added_on: Date,
    pub ransomware: bool,
}

fn parse_kev(body: &[u8]) -> anyhow::Result<Vec<Kev>> {
    #[derive(Deserialize)]
    struct Catalog {
        vulnerabilities: Vec<Entry>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        #[serde(rename = "cveID")]
        cve_id: String,
        #[serde(default)]
        vulnerability_name: String,
        #[serde(with = "hinoko_protocol::iso_date")]
        date_added: Date,
        #[serde(default)]
        known_ransomware_campaign_use: String,
    }
    let catalog: Catalog =
        serde_json::from_slice(body).context("not CISA's catalog of exploited vulnerabilities")?;
    let mut entries: Vec<Kev> = catalog
        .vulnerabilities
        .into_iter()
        .filter(|e| e.cve_id.starts_with("CVE-"))
        .map(|e| Kev {
            cve: e.cve_id,
            name: e.vulnerability_name,
            added_on: e.date_added,
            ransomware: e
                .known_ransomware_campaign_use
                .eq_ignore_ascii_case("known"),
        })
        .collect();
    if entries.is_empty() {
        bail!("the catalog of exploited vulnerabilities is empty");
    }
    entries.sort_by(|a, b| a.cve.cmp(&b.cve));
    entries.dedup_by(|a, b| a.cve == b.cve);
    Ok(entries)
}

/// An EPSS score: a CVE, the probability of its exploitation, its percentile.
pub type Epss = (String, f32, f32);

/// The CSV of the scores: a `#model_version…` comment, a `cve,epss,percentile`
/// header, then a line per CVE.
fn parse_epss(body: &[u8]) -> anyhow::Result<Vec<Epss>> {
    let text = std::str::from_utf8(body).context("the EPSS scores are not text")?;
    let mut scores = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("cve,") {
            continue;
        }
        let mut fields = line.split(',');
        let (Some(cve), Some(score), Some(percentile)) =
            (fields.next(), fields.next(), fields.next())
        else {
            bail!("not a line of EPSS scores: {line}");
        };
        let (Ok(score), Ok(percentile)) = (score.parse::<f32>(), percentile.parse::<f32>()) else {
            bail!("not a line of EPSS scores: {line}");
        };
        if cve.starts_with("CVE-") && (0.0..=1.0).contains(&score) {
            scores.push((cve.to_owned(), score, percentile.clamp(0.0, 1.0)));
        }
    }
    if scores.is_empty() {
        bail!("no EPSS score in the file");
    }
    scores.sort_by(|a, b| a.0.cmp(&b.0));
    scores.dedup_by(|a, b| a.0 == b.0);
    Ok(scores)
}

/// A release cycle of a product: when its support ends, or that it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle {
    pub cycle: String,
    pub ends_on: Option<Date>,
    pub ended: bool,
}

fn parse_eol(body: &[u8]) -> anyhow::Result<Vec<Cycle>> {
    let entries: Vec<serde_json::Value> =
        serde_json::from_slice(body).context("not a list of release cycles")?;
    let cycles: Vec<Cycle> = entries
        .iter()
        .filter_map(|entry| {
            let cycle = match entry.get("cycle")? {
                serde_json::Value::String(cycle) => cycle.trim().to_owned(),
                serde_json::Value::Number(cycle) => cycle.to_string(),
                _ => return None,
            };
            let (ends_on, ended) = match entry.get("eol") {
                Some(serde_json::Value::String(date)) => {
                    let day = format_description!("[year]-[month]-[day]");
                    (Date::parse(date, day).ok(), false)
                }
                Some(serde_json::Value::Bool(ended)) => (None, *ended),
                _ => (None, false),
            };
            (!cycle.is_empty()).then_some(Cycle {
                cycle,
                ends_on,
                ended,
            })
        })
        .collect();
    if cycles.is_empty() {
        bail!("no release cycle");
    }
    Ok(cycles)
}

/// The file itself when it is not gzipped.
fn gunzip(body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    if !body.starts_with(&[0x1f, 0x8b]) {
        return Ok(body);
    }
    let mut text = Vec::new();
    flate2::read::MultiGzDecoder::new(&body[..])
        .take(MAX_DOWNLOAD as u64 + 1)
        .read_to_end(&mut text)
        .context("cannot uncompress the file")?;
    if text.len() > MAX_DOWNLOAD {
        bail!("the file is over {MAX_DOWNLOAD} bytes");
    }
    Ok(text)
}

// ---------------------------------------------------------------- storing

async fn store_kev(db: &PgPool, entries: &[Kev]) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM kev_vulnerabilities")
        .execute(&mut *tx)
        .await?;
    for chunk in entries.chunks(5_000) {
        let cves: Vec<&str> = chunk.iter().map(|e| e.cve.as_str()).collect();
        let names: Vec<&str> = chunk.iter().map(|e| e.name.as_str()).collect();
        let added: Vec<Date> = chunk.iter().map(|e| e.added_on).collect();
        let ransomware: Vec<bool> = chunk.iter().map(|e| e.ransomware).collect();
        sqlx::query(
            "INSERT INTO kev_vulnerabilities (cve, name, added_on, ransomware) \
             SELECT * FROM UNNEST($1::text[], $2::text[], $3::date[], $4::bool[])",
        )
        .bind(&cves)
        .bind(&names)
        .bind(&added)
        .bind(&ransomware)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

async fn store_epss(db: &PgPool, scores: &[Epss]) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("TRUNCATE epss_scores")
        .execute(&mut *tx)
        .await?;
    for chunk in scores.chunks(20_000) {
        let cves: Vec<&str> = chunk.iter().map(|s| s.0.as_str()).collect();
        let values: Vec<f32> = chunk.iter().map(|s| s.1).collect();
        let percentiles: Vec<f32> = chunk.iter().map(|s| s.2).collect();
        sqlx::query(
            "INSERT INTO epss_scores (cve, score, percentile) \
             SELECT * FROM UNNEST($1::text[], $2::real[], $3::real[])",
        )
        .bind(&cves)
        .bind(&values)
        .bind(&percentiles)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

async fn store_eol(db: &PgPool, product: &str, cycles: &[Cycle]) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM end_of_life_cycles WHERE product = $1")
        .bind(product)
        .execute(&mut *tx)
        .await?;
    let names: Vec<&str> = cycles.iter().map(|c| c.cycle.as_str()).collect();
    let ends: Vec<Option<Date>> = cycles.iter().map(|c| c.ends_on).collect();
    let ended: Vec<bool> = cycles.iter().map(|c| c.ended).collect();
    sqlx::query(
        "INSERT INTO end_of_life_cycles (product, cycle, ends_on, ended) \
         SELECT $1, * FROM UNNEST($2::text[], $3::date[], $4::bool[]) \
         ON CONFLICT (product, cycle) DO NOTHING",
    )
    .bind(product)
    .bind(&names)
    .bind(&ends)
    .bind(&ended)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// The vulnerabilities of CISA's catalog, the latest added first; empty
/// until it is downloaded.
pub async fn exploited(db: &PgPool) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT cve FROM kev_vulnerabilities ORDER BY added_on DESC, cve LIMIT $1")
        .bind(MAX_EXPLOITED)
        .fetch_all(db)
        .await
}

/// Every release cycle kept, by product.
pub async fn cycles(db: &PgPool) -> sqlx::Result<HashMap<String, Vec<Cycle>>> {
    let rows: Vec<(String, String, Option<Date>, bool)> =
        sqlx::query_as("SELECT product, cycle, ends_on, ended FROM end_of_life_cycles")
            .fetch_all(db)
            .await?;
    let mut by_product: HashMap<String, Vec<Cycle>> = HashMap::new();
    for (product, cycle, ends_on, ended) in rows {
        by_product.entry(product).or_default().push(Cycle {
            cycle,
            ends_on,
            ended,
        });
    }
    Ok(by_product)
}

// ---------------------------------------------------------------- downloading

/// `GET url`: its body when the answer is `200`, after redirects.
async fn get(url: &Url) -> anyhow::Result<Vec<u8>> {
    let mut url = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        let answer = tokio::time::timeout(DOWNLOAD_TIMEOUT, get_once(&url))
            .await
            .map_err(|_| anyhow!("{url}: no answer within {DOWNLOAD_TIMEOUT:?}"))?
            .with_context(|| url.to_string())?;
        match answer {
            Answer::Body(body) => return Ok(body),
            Answer::Redirect(location) => url = follow(&url, &location)?,
        }
    }
    bail!("{url}: too many redirects")
}

/// Where a redirect from `url` leads, never from HTTPS down to plain HTTP.
fn follow(url: &Url, location: &str) -> anyhow::Result<Url> {
    let next = url
        .join(location)
        .with_context(|| format!("{url}: redirected to {location}"))?;
    if url.scheme() == "https" && next.scheme() != "https" {
        bail!("{url}: redirected to {next}, without HTTPS");
    }
    Ok(next)
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Body(Vec<u8>),
    Redirect(String),
}

async fn get_once(url: &Url) -> anyhow::Result<Answer> {
    let host = url.host_str().ok_or_else(|| anyhow!("no host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("no port"))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: hinoko\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    let tcp = TcpStream::connect((bare, port)).await?;
    let (answer, complete) = match url.scheme() {
        "https" => {
            let name = ServerName::try_from(bare.to_owned())?;
            let tls = TlsConnector::from(tls_config()).connect(name, tcp).await?;
            exchange(tls, request.as_bytes()).await?
        }
        "http" => exchange(tcp, request.as_bytes()).await?,
        other => bail!("unsupported scheme {other}"),
    };
    answered(&answer, complete)
}

/// Sends the request, then reads the answer to its end; whether the
/// connection closed cleanly.
async fn exchange<S>(mut stream: S, request: &[u8]) -> anyhow::Result<(Vec<u8>, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request).await?;
    let mut answer = Vec::new();
    let mut chunk = vec![0u8; 64 << 10];
    let complete = loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break true,
            Ok(n) => answer.extend_from_slice(&chunk[..n]),
            // Closed without a TLS goodbye: only a body that says its length counts.
            Err(_) => break false,
        }
        if answer.len() > MAX_DOWNLOAD + (64 << 10) {
            bail!("the answer is over {MAX_DOWNLOAD} bytes");
        }
    };
    Ok((answer, complete))
}

/// The body of a `200` answer, or where a redirect leads.
fn answered(answer: &[u8], complete: bool) -> anyhow::Result<Answer> {
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("no complete answer"))?;
    let head = std::str::from_utf8(&answer[..end])?;
    let rest = &answer[end + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| anyhow!("no HTTP answer"))?
        .to_owned();
    let headers: Vec<(&str, &str)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    };
    if ["301", "302", "303", "307", "308"].contains(&status.as_str()) {
        let location = header("location").ok_or_else(|| anyhow!("redirected nowhere"))?;
        return Ok(Answer::Redirect(location.to_owned()));
    }
    if status != "200" {
        bail!("answered {status}");
    }
    let chunked = header("transfer-encoding").is_some_and(|v| {
        v.split(',')
            .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
    });
    let body = if chunked {
        crate::proxy::cdn::dechunk(rest).ok_or_else(|| anyhow!("the answer is cut short"))?
    } else if let Some(length) = header("content-length") {
        let length: usize = length.parse()?;
        rest.get(..length)
            .ok_or_else(|| anyhow!("the answer is cut short"))?
            .to_vec()
    } else if complete {
        rest.to_vec()
    } else {
        bail!("the connection closed before the end of the answer");
    };
    Ok(Answer::Body(body))
}

fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let config = ClientConfig::builder_with_provider(crate::http::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("ring supports the default protocol versions")
                .with_root_certificates(crate::http::tls::roots())
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use time::macros::date;
    use tokio::net::TcpListener;

    use super::*;

    pub(crate) const KEV: &str = include_str!("../../fixtures/kev.json");
    pub(crate) const EPSS: &str = include_str!("../../fixtures/epss.csv");
    pub(crate) const PHP: &str = include_str!("../../fixtures/eol-php.json");

    #[test]
    fn follows_no_redirect_from_https_down_to_http() {
        let from = Url::parse("https://www.cisa.gov/feeds/kev.json").unwrap();
        let to = |location: &str| follow(&from, location).map(String::from);
        assert_eq!(
            to("/v2/kev.json").unwrap(),
            "https://www.cisa.gov/v2/kev.json"
        );
        assert_eq!(
            to("https://mirror.example/kev.json").unwrap(),
            "https://mirror.example/kev.json"
        );
        assert!(to("http://www.cisa.gov/feeds/kev.json").is_err());
        // A mirror on plain HTTP, set by the operator, may redirect there.
        let mirror = Url::parse("http://mirror.lan/kev.json").unwrap();
        assert_eq!(
            String::from(follow(&mirror, "/kev-2.json").unwrap()),
            "http://mirror.lan/kev-2.json"
        );
    }

    #[test]
    fn reads_the_catalog_of_exploited_vulnerabilities() {
        let entries = parse_kev(KEV.as_bytes()).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[2],
            Kev {
                cve: "CVE-2024-3094".into(),
                name: "XZ Utils Embedded Malicious Code Vulnerability".into(),
                added_on: date!(2024 - 04 - 01),
                ransomware: false,
            }
        );
        assert!(entries[0].ransomware);
        assert!(parse_kev(br#"{"vulnerabilities":[]}"#).is_err());
        assert!(parse_kev(b"<html>").is_err());
    }

    #[test]
    fn reads_the_epss_scores_gzipped_or_not() {
        let scores = parse_epss(EPSS.as_bytes()).unwrap();
        assert_eq!(scores.len(), 4);
        assert_eq!(scores[3], ("CVE-2024-3094".to_owned(), 0.84, 0.99));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(EPSS.as_bytes()).unwrap();
        let unzipped = gunzip(gz.finish().unwrap()).unwrap();
        assert_eq!(parse_epss(&unzipped).unwrap(), scores);
        assert!(parse_epss(b"cve,epss,percentile\n").is_err());
        assert!(parse_epss(b"CVE-2024-1,high,0.5\n").is_err());
    }

    #[test]
    fn reads_release_cycles() {
        let cycles = parse_eol(PHP.as_bytes()).unwrap();
        assert_eq!(
            cycles,
            vec![
                Cycle {
                    cycle: "8.4".into(),
                    ends_on: Some(date!(2028 - 12 - 31)),
                    ended: false
                },
                Cycle {
                    cycle: "8.1".into(),
                    ends_on: Some(date!(2025 - 12 - 31)),
                    ended: false
                },
                Cycle {
                    cycle: "7.4".into(),
                    ends_on: Some(date!(2022 - 11 - 28)),
                    ended: false
                },
                Cycle {
                    cycle: "5".into(),
                    ends_on: None,
                    ended: true
                },
            ]
        );
        assert!(parse_eol(b"[]").is_err());
    }

    /// A server answering each connection with the next of `answers`.
    async fn serve(answers: Vec<Vec<u8>>) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            for answer in answers {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut seen = Vec::new();
                let mut chunk = [0u8; 1024];
                while !seen.ends_with(b"\r\n\r\n") {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    seen.extend_from_slice(&chunk[..n]);
                }
                socket.write_all(&answer).await.unwrap();
            }
        });
        url
    }

    #[tokio::test]
    async fn downloads_after_a_redirect() {
        let url = serve(vec![
            b"HTTP/1.1 301 Moved\r\nLocation: /feeds/kev.json\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec(),
        ])
        .await;
        assert_eq!(get(&url.join("kev").unwrap()).await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn refuses_an_answer_that_is_not_200() {
        let url = serve(vec![
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ])
        .await;
        let err = get(&url).await.unwrap_err();
        assert!(format!("{err:#}").contains("answered 404"), "{err:#}");
    }

    #[test]
    fn reads_the_sources_from_the_environment() {
        let sources = Sources::from_env().unwrap();
        assert!(sources.eol.starts_with("http"));
        assert!(!sources.eol.ends_with('/'));
    }

    /// Serves the fixtures as the feeds, and the release cycles of PHP only.
    pub(crate) async fn fixture_sources() -> Sources {
        let ok = |body: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        };
        let mut answers = vec![ok(KEV), ok(EPSS)];
        for product in EOL_PRODUCTS {
            answers.push(if *product == "php" {
                ok(PHP)
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
            });
        }
        let base = serve(answers).await;
        Sources {
            kev: base.join("kev.json").unwrap(),
            epss: base.join("epss.csv").unwrap(),
            eol: base.join("eol").unwrap().to_string(),
        }
    }

    /// Serves not one release cycle: every product answers 404.
    async fn fixture_sources_without_eol() -> Sources {
        let missing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let base = serve(vec![missing; EOL_PRODUCTS.len()]).await;
        Sources {
            kev: base.join("kev.json").unwrap(),
            epss: base.join("epss.csv").unwrap(),
            eol: base.join("eol").unwrap().to_string(),
        }
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_feeds_and_when_they_were_downloaded(db: PgPool) {
        let sources = fixture_sources().await;
        let kev = refresh(&db, &sources, VulnFeed::Kev).await.unwrap();
        assert_eq!((kev.count, kev.failed), (3, None));
        assert_eq!(
            refresh(&db, &sources, VulnFeed::Epss).await.unwrap().count,
            4
        );
        // PHP came, the other products did not: downloaded, with what failed.
        let eol = refresh(&db, &sources, VulnFeed::EndOfLife).await.unwrap();
        assert_eq!(eol.count, 4);
        let failed = eol.failed.unwrap();
        assert!(failed.contains("nodejs: "), "{failed}");
        assert!(!failed.contains("php: "), "{failed}");
        assert_eq!(cycles(&db).await.unwrap()["php"].len(), 4);
        let added: Date = sqlx::query_scalar(
            "SELECT added_on FROM kev_vulnerabilities WHERE cve = 'CVE-2024-3094'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(added, date!(2024 - 04 - 01));

        let now = Timestamp::now();
        // Past the database's clock at the time of `record`.
        let later = |delay| now + delay + time::Duration::minutes(1);
        assert!(due(&db, VulnFeed::Kev, now).await.unwrap());
        record(&db, VulnFeed::Kev, true, None).await.unwrap();
        record(&db, VulnFeed::Epss, false, Some("answered 404"))
            .await
            .unwrap();
        record(&db, VulnFeed::EndOfLife, true, Some("nodejs: answered 404"))
            .await
            .unwrap();
        assert!(!due(&db, VulnFeed::Kev, now).await.unwrap());
        assert!(due(&db, VulnFeed::Kev, later(REFRESH_EVERY)).await.unwrap());
        // A failed download waits an hour before the next try.
        assert!(!due(&db, VulnFeed::Epss, now).await.unwrap());
        assert!(due(&db, VulnFeed::Epss, later(RETRY_AFTER)).await.unwrap());
        // A partial one waits a day, like a whole one.
        assert!(
            !due(&db, VulnFeed::EndOfLife, later(RETRY_AFTER))
                .await
                .unwrap()
        );
        assert!(
            due(&db, VulnFeed::EndOfLife, later(REFRESH_EVERY))
                .await
                .unwrap()
        );
        // A later failure keeps when the last download succeeded.
        record(&db, VulnFeed::Kev, false, Some("answered 503"))
            .await
            .unwrap();
        let statuses = statuses(&db).await.unwrap();
        assert_eq!(statuses[0].feed, VulnFeed::Kev);
        assert!(statuses[0].refreshed_at.is_some());
        assert_eq!(statuses[0].error.as_deref(), Some("answered 503"));
        assert_eq!(statuses[1].refreshed_at, None);
        assert_eq!(statuses[1].error.as_deref(), Some("answered 404"));
        assert!(statuses[2].refreshed_at.is_some());
        assert_eq!(statuses[2].error.as_deref(), Some("nodejs: answered 404"));
        // Not one product came: the feed failed.
        let none = fixture_sources_without_eol().await;
        let err = refresh(&db, &none, VulnFeed::EndOfLife).await.unwrap_err();
        assert!(format!("{err}").contains("php: "), "{err}");
    }
}
