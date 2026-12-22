//! Who tries to get in and from where (`/api/attacks`): the attempts the
//! agents collect on their servers (SSH, their reverse proxy) and those the
//! hub sees itself (wrong passwords at its sign-in, connections its
//! tunnel-only listener closes).
//!
//! Each batch is kept twice: as told (`attack_events`, `RAW_KEPT`), and
//! counted per hour and address (`attack_hourly`) and per hour and username
//! or path (`attack_targets_hourly`), kept as long as the metrics. The page
//! reads the hourly counts; addresses are placed when it is drawn, from the
//! hub's offline databases (`geoip`), never stored with them.
//!
//! The alert drawn from them is here too: a server getting far more attempts
//! in the last hour than usual (`spikes`).

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Mutex, RwLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use hinoko_protocol::{
    AlertKind, AttackAddress, AttackBucket, AttackCountry, AttackEvent, AttackKind,
    AttackKindCount, AttackNetwork, AttackPlace, AttackRange, AttackReport, AttackServer,
    AttackSource, AttackTarget, MAX_ATTACK_EVENTS, MAX_ATTACK_HOST, MAX_ATTACK_PATH,
    MAX_ATTACK_USERNAME, SAMPLE_INTERVAL_SECS, SshLog, Timestamp,
};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    accounts::auth::truncate,
    alerts::Condition,
    http::error::ApiError,
    protection::geoip::{self, GeoIp},
    state::AppState,
};

/// How long the attempts are kept as told.
pub const RAW_KEPT: time::Duration = time::Duration::days(3);
/// Time between two writes of the hub's own attempts.
const FLUSH_EVERY: Duration = Duration::from_secs(15);
/// Most of the hub's own attempts waiting to be written; past it they are dropped.
const MOST_PENDING: usize = 20_000;
/// Rows of each top list.
const TOP: usize = 10;
/// Most addresses placed for a report, the most active first.
const MOST_PLACED: i64 = 50_000;
/// A server's attempts in the last hour open an alert from this many…
const SPIKE_FLOOR: i64 = 200;
/// …and from this many times its usual hourly attempts…
const SPIKE_FACTOR: f64 = 5.0;
/// …averaged over this long before the last hour. An open alert holds above
/// half of what opens it…
const SPIKE_USUAL: time::Duration = time::Duration::days(7);
/// …and until the server reported over the last hour: at least this many
/// samples, 9 in 10 of what it holds, so that its agent may restart.
const SPIKE_SAMPLES: i64 =
    time::Duration::HOUR.whole_seconds() / SAMPLE_INTERVAL_SECS.cast_signed() * 9 / 10;

pub fn router() -> Router<AppState> {
    Router::new().route("/attacks", get(report))
}

/// The kinds whose target is a username (when the log names one), and those
/// whose target is a path.
const USERNAME_KINDS: [AttackKind; 4] = [
    AttackKind::SshPassword,
    AttackKind::SshInvalidUser,
    AttackKind::SshPreauth,
    AttackKind::HubSignIn,
];
const PATH_KINDS: [AttackKind; 3] = [
    AttackKind::HttpScanner,
    AttackKind::HttpErrors,
    AttackKind::GateRefused,
];

// ---------------------------------------------------------------- what the hub keeps in memory

/// What the hub keeps in memory about attacks: where each agent reads its
/// SSH attempts from, and the hub's own attempts not written yet.
#[derive(Default)]
pub struct Attacks {
    ssh: RwLock<HashMap<Uuid, SshLog>>,
    pending: Mutex<HashMap<Alike, AttackEvent>>,
}

/// What makes the hub's attempts alike: kind, address, username.
type Alike = (AttackKind, IpAddr, Option<String>);

/// One address of a report: attempts, last one, kinds, and how many addresses in all.
#[derive(sqlx::FromRow)]
struct AddressRow {
    address: String,
    count: i64,
    last_seen: Timestamp,
    kinds: Vec<String>,
    addresses: i64,
}

impl Attacks {
    /// The agent of `server_id` told where it reads SSH attempts from.
    pub fn set_ssh(&self, server_id: Uuid, log: SshLog) {
        self.ssh
            .write()
            .expect("attacks lock poisoned")
            .insert(server_id, log);
    }

    fn ssh(&self, server_id: Uuid) -> Option<SshLog> {
        self.ssh
            .read()
            .expect("attacks lock poisoned")
            .get(&server_id)
            .cloned()
    }

    /// An attempt on the hub itself, written with the next batch; alike ones
    /// (kind, address, username) are counted as one.
    pub fn record(&self, kind: AttackKind, address: IpAddr, username: Option<&str>) {
        let address = canonical(address);
        let username = username
            .map(|u| truncate(u.trim(), MAX_ATTACK_USERNAME))
            .filter(|u| !u.is_empty());
        let mut pending = self.pending.lock().expect("attacks lock poisoned");
        let full = pending.len() >= MOST_PENDING;
        match pending.entry((kind, address, username.clone())) {
            std::collections::hash_map::Entry::Occupied(mut alike) => {
                let event = alike.get_mut();
                event.count = event.count.saturating_add(1);
            }
            std::collections::hash_map::Entry::Vacant(_) if full => {}
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(AttackEvent {
                    at: Timestamp::now(),
                    kind,
                    address: address.to_string(),
                    username,
                    path: None,
                    host: None,
                    count: 1,
                });
            }
        }
    }

    pub(crate) fn take(&self) -> Vec<AttackEvent> {
        let pending = std::mem::take(&mut *self.pending.lock().expect("attacks lock poisoned"));
        let mut events: Vec<AttackEvent> = pending.into_values().collect();
        events.sort_by_key(|e| e.at);
        events
    }
}

/// Writes the hub's own attempts every `FLUSH_EVERY`.
pub async fn run(state: AppState) {
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        flush(&state.db, &state.attacks).await;
    }
}

/// Writes the hub's attempts recorded since the last write,
/// `MAX_ATTACK_EVENTS` at a time: `store` keeps no more at once.
async fn flush(db: &PgPool, attacks: &Attacks) {
    let events = attacks.take();
    for chunk in events.chunks(MAX_ATTACK_EVENTS) {
        if let Err(err) = store(db, None, chunk, Timestamp::now()).await {
            tracing::warn!(%err, count = chunk.len(), "cannot store the hub's attacks");
        }
    }
}

/// An IPv4 address mapped into IPv6 is the IPv4 address.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

// ---------------------------------------------------------------- storing

/// One attempt as stored: checked, its address written one way only.
struct Stored {
    at: Timestamp,
    kind: AttackKind,
    address: String,
    username: Option<String>,
    path: Option<String>,
    host: Option<String>,
    count: i32,
}

/// What `server_id`'s agent (none: the hub) told, checked: an attempt of a
/// kind its source cannot see, without a valid address or count, is
/// dropped; past `MAX_ATTACK_EVENTS`, the rest too.
fn checked(server_id: Option<Uuid>, events: &[AttackEvent], now: Timestamp) -> Vec<Stored> {
    let text = |value: &Option<String>, most: usize| {
        value
            .as_deref()
            .map(|v| truncate(v.trim(), most))
            .filter(|v| !v.is_empty())
    };
    events
        .iter()
        .take(MAX_ATTACK_EVENTS)
        .filter(|e| (e.kind.source() == AttackSource::Hub) == server_id.is_none())
        .filter_map(|e| {
            let address = canonical(e.address.trim().parse().ok()?).to_string();
            Some(Stored {
                // Ahead of the hub's clock: dated now, in the last bar.
                at: e.at.min(now),
                kind: e.kind,
                address,
                username: text(&e.username, MAX_ATTACK_USERNAME),
                path: text(&e.path, MAX_ATTACK_PATH),
                host: text(&e.host, MAX_ATTACK_HOST).map(|h| h.to_ascii_lowercase()),
                count: i32::try_from(e.count).ok().filter(|c| *c > 0)?,
            })
        })
        .collect()
}

/// Keeps the attempts `server_id`'s agent told (none: the hub's own), and
/// counts them in the hourly tables.
pub async fn store(
    db: &PgPool,
    server_id: Option<Uuid>,
    events: &[AttackEvent],
    now: Timestamp,
) -> sqlx::Result<()> {
    let stored = checked(server_id, events, now);
    if stored.is_empty() {
        return Ok(());
    }
    let at: Vec<Timestamp> = stored.iter().map(|s| s.at).collect();
    let kind: Vec<&str> = stored.iter().map(|s| s.kind.as_str()).collect();
    let address: Vec<&str> = stored.iter().map(|s| s.address.as_str()).collect();
    let username: Vec<Option<&str>> = stored.iter().map(|s| s.username.as_deref()).collect();
    let path: Vec<Option<&str>> = stored.iter().map(|s| s.path.as_deref()).collect();
    let host: Vec<Option<&str>> = stored.iter().map(|s| s.host.as_deref()).collect();
    let count: Vec<i32> = stored.iter().map(|s| s.count).collect();
    // A username or a path, as the kind says.
    let target: Vec<Option<&str>> = stored
        .iter()
        .map(|s| {
            if USERNAME_KINDS.contains(&s.kind) {
                s.username.as_deref()
            } else if PATH_KINDS.contains(&s.kind) {
                s.path.as_deref()
            } else {
                None
            }
        })
        .collect();

    let mut tx = db.begin().await?;
    sqlx::query(
        "INSERT INTO attack_events (server_id, at, kind, address, username, path, host, count) \
         SELECT $1, * FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::text[], \
                                  $6::text[], $7::text[], $8::int4[])",
    )
    .bind(server_id)
    .bind(&at)
    .bind(&kind)
    .bind(&address)
    .bind(&username)
    .bind(&path)
    .bind(&host)
    .bind(&count)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO attack_hourly (hour, server_id, kind, address, count, last_seen) \
         SELECT date_bin('1 hour', at, TIMESTAMPTZ '2000-01-01 00:00:00+00'), $1, kind, address, \
                sum(count), max(at) \
         FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::int4[]) \
              AS e (at, kind, address, count) \
         GROUP BY 1, 3, 4 \
         ON CONFLICT (hour, server_id, kind, address) DO UPDATE \
         SET count = attack_hourly.count + EXCLUDED.count, \
             last_seen = GREATEST(attack_hourly.last_seen, EXCLUDED.last_seen)",
    )
    .bind(server_id)
    .bind(&at)
    .bind(&kind)
    .bind(&address)
    .bind(&count)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO attack_targets_hourly (hour, server_id, kind, target, count) \
         SELECT date_bin('1 hour', at, TIMESTAMPTZ '2000-01-01 00:00:00+00'), $1, kind, target, \
                sum(count) \
         FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::int4[]) \
              AS e (at, kind, target, count) \
         WHERE target IS NOT NULL \
         GROUP BY 1, 3, 4 \
         ON CONFLICT (hour, server_id, kind, target) DO UPDATE \
         SET count = attack_targets_hourly.count + EXCLUDED.count",
    )
    .bind(server_id)
    .bind(&at)
    .bind(&kind)
    .bind(&target)
    .bind(&count)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Deletes the attempts as told from before `raw_before`, and the hourly
/// counts from before `counted_before`.
pub async fn prune(
    db: &PgPool,
    raw_before: Timestamp,
    counted_before: Timestamp,
) -> sqlx::Result<u64> {
    let mut deleted = 0;
    deleted += sqlx::query("DELETE FROM attack_events WHERE at < $1")
        .bind(raw_before)
        .execute(db)
        .await?
        .rows_affected();
    for query in [
        "DELETE FROM attack_hourly WHERE hour < $1",
        "DELETE FROM attack_targets_hourly WHERE hour < $1",
    ] {
        deleted += sqlx::query(query)
            .bind(counted_before)
            .execute(db)
            .await?
            .rows_affected();
    }
    Ok(deleted)
}

// ---------------------------------------------------------------- the report

#[derive(Deserialize)]
struct ReportQuery {
    range: Option<AttackRange>,
    /// One server; none: every server and the hub.
    server: Option<Uuid>,
}

async fn report(
    State(state): State<AppState>,
    Query(query): Query<ReportQuery>,
) -> Result<Json<AttackReport>, ApiError> {
    let range = query.range.unwrap_or(AttackRange::Day);
    let servers = servers(&state, query.server).await?;
    if query.server.is_some() && servers.is_empty() {
        return Err(ApiError::not_found());
    }
    let mut report = build(
        &state.db,
        &state.geoip,
        range,
        query.server,
        Timestamp::now(),
    )
    .await?;
    report.servers = servers;
    Ok(Json(report))
}

/// What is collected on `server` (none: on every server).
async fn servers(state: &AppState, server: Option<Uuid>) -> sqlx::Result<Vec<AttackServer>> {
    let rows: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, proxy_enabled AND proxy_access_log FROM servers \
         WHERE $1::uuid IS NULL OR id = $1 ORDER BY lower(name), id",
    )
    .bind(server)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(server_id, access_log)| AttackServer {
            server_id,
            ssh: state
                .is_online(server_id)
                .then(|| state.attacks.ssh(server_id))
                .flatten(),
            access_log,
        })
        .collect())
}

/// The first hour of the timeline of `range` drawn at `now`, and its bars' length.
fn period(range: AttackRange, now: Timestamp) -> (Timestamp, i64) {
    let bucket = range.bucket_hours() * 3600;
    let bars = range.hours() / range.bucket_hours();
    // The bars are aligned on the Unix epoch, as `date_bin` from 2000-01-01.
    let last = now.unix_seconds().div_euclid(bucket) * bucket;
    let first = Timestamp::from_unix_seconds(last - (bars - 1) * bucket).unwrap_or(now);
    (first, bars)
}

/// The report of `range` drawn at `now`, on `server` (none: everywhere),
/// without its servers.
async fn build(
    db: &PgPool,
    geoip: &GeoIp,
    range: AttackRange,
    server: Option<Uuid>,
    now: Timestamp,
) -> sqlx::Result<AttackReport> {
    let (since, bars) = period(range, now);
    let bucket_hours = i32::try_from(range.bucket_hours()).unwrap_or(1);

    // The timeline and the kinds.
    let rows: Vec<(Timestamp, String, i64)> = sqlx::query_as(
        "SELECT date_bin(make_interval(hours => $3), hour, TIMESTAMPTZ '2000-01-01 00:00:00+00'), \
                kind, sum(count)::int8 \
         FROM attack_hourly WHERE hour >= $1 AND ($2::uuid IS NULL OR server_id = $2) \
         GROUP BY 1, 2",
    )
    .bind(since)
    .bind(server)
    .bind(bucket_hours)
    .fetch_all(db)
    .await?;
    let step = time::Duration::hours(range.bucket_hours());
    let mut timeline: Vec<AttackBucket> = (0..bars)
        .map(|i| AttackBucket {
            ts: since + step * i32::try_from(i).unwrap_or(0),
            ssh: 0,
            http: 0,
            hub: 0,
        })
        .collect();
    let mut kinds: BTreeMap<AttackKind, u64> = BTreeMap::new();
    for (ts, kind, count) in rows {
        let (Some(kind), Ok(count)) = (AttackKind::parse(&kind), u64::try_from(count)) else {
            continue;
        };
        *kinds.entry(kind).or_default() += count;
        let index = (ts - since).whole_hours() / range.bucket_hours();
        let Some(bar) = usize::try_from(index)
            .ok()
            .and_then(|i| timeline.get_mut(i))
        else {
            continue;
        };
        match kind.source() {
            AttackSource::Ssh => bar.ssh += count,
            AttackSource::Http => bar.http += count,
            AttackSource::Hub => bar.hub += count,
        }
    }
    let total = kinds.values().sum();
    let mut kinds: Vec<AttackKindCount> = kinds
        .into_iter()
        .map(|(kind, count)| AttackKindCount { kind, count })
        .collect();
    kinds.sort_by_key(|k| std::cmp::Reverse(k.count));

    // The addresses, the most active first.
    let rows: Vec<AddressRow> = sqlx::query_as(
        "SELECT address, sum(count)::int8 AS count, max(last_seen) AS last_seen, \
                array_agg(DISTINCT kind ORDER BY kind) AS kinds, count(*) OVER () AS addresses \
         FROM attack_hourly WHERE hour >= $1 AND ($2::uuid IS NULL OR server_id = $2) \
         GROUP BY address ORDER BY 2 DESC, address LIMIT $3",
    )
    .bind(since)
    .bind(server)
    .bind(MOST_PLACED)
    .fetch_all(db)
    .await?;
    let addresses = rows
        .first()
        .map_or(0, |r| u32::try_from(r.addresses).unwrap_or(u32::MAX));
    let status = geoip.status();
    let mut places = Places::default();
    let mut top_addresses = Vec::new();
    for row in rows {
        let count = u64::try_from(row.count).unwrap_or(0);
        let place = row
            .address
            .parse()
            .ok()
            .and_then(|ip| geoip.locate(ip))
            .map(|p| places.add(p, count));
        if top_addresses.len() < TOP {
            let mut kinds: Vec<AttackKind> = row
                .kinds
                .iter()
                .filter_map(|k| AttackKind::parse(k))
                .collect();
            kinds.sort_unstable();
            top_addresses.push(AttackAddress {
                address: row.address,
                count,
                last_seen: row.last_seen,
                kinds,
                place,
            });
        }
    }

    Ok(AttackReport {
        range,
        total,
        addresses,
        kinds,
        timeline,
        countries: places.countries(),
        top_networks: places.networks(),
        hosting_percent: status.networks.then(|| places.hosting_percent()).flatten(),
        top_addresses,
        top_usernames: targets(db, since, server, &USERNAME_KINDS).await?,
        top_paths: targets(db, since, server, &PATH_KINDS).await?,
        geoip: status,
        servers: Vec::new(),
    })
}

/// The usernames or the paths most tried since `since`.
async fn targets(
    db: &PgPool,
    since: Timestamp,
    server: Option<Uuid>,
    kinds: &[AttackKind],
) -> sqlx::Result<Vec<AttackTarget>> {
    let kinds: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT target, sum(count)::int8 FROM attack_targets_hourly \
         WHERE hour >= $1 AND ($2::uuid IS NULL OR server_id = $2) AND kind = ANY($3) \
         GROUP BY target ORDER BY 2 DESC, target LIMIT $4",
    )
    .bind(since)
    .bind(server)
    .bind(&kinds)
    .bind(TOP as i64)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(value, count)| AttackTarget {
            value,
            count: u64::try_from(count).unwrap_or(0),
        })
        .collect())
}

/// The attempts of the addresses placed, by country and by network.
#[derive(Default)]
struct Places {
    countries: HashMap<String, Country>,
    networks: HashMap<u32, AttackNetwork>,
    /// Attempts from an address whose network is known, and from a hosting one.
    known: u64,
    hosting: u64,
}

#[derive(Default)]
struct Country {
    count: u64,
    addresses: u32,
    /// Sums of the positions weighted by the attempts, and of the weights.
    latitude: f64,
    longitude: f64,
    weight: f64,
}

impl Places {
    /// Counts `count` attempts from an address at `place`, and tells the place.
    fn add(&mut self, place: geoip::Place, count: u64) -> AttackPlace {
        let hosting = place
            .asn
            .is_some_and(|asn| geoip::is_hosting(asn, place.network.as_deref()));
        if let Some(code) = &place.country {
            let country = self.countries.entry(code.clone()).or_default();
            country.count += count;
            country.addresses += 1;
            if let (Some(latitude), Some(longitude)) = (place.latitude, place.longitude) {
                let weight = count as f64;
                country.latitude += latitude * weight;
                country.longitude += longitude * weight;
                country.weight += weight;
            }
        }
        if let Some(asn) = place.asn {
            let network = self.networks.entry(asn).or_insert_with(|| AttackNetwork {
                asn,
                name: place.network.clone(),
                count: 0,
                addresses: 0,
                hosting,
            });
            network.count += count;
            network.addresses += 1;
            self.known += count;
            if hosting {
                self.hosting += count;
            }
        }
        AttackPlace {
            country: place.country,
            city: place.city,
            asn: place.asn,
            network: place.network,
            hosting,
        }
    }

    fn countries(&self) -> Vec<AttackCountry> {
        let mut countries: Vec<AttackCountry> = self
            .countries
            .iter()
            .map(|(code, c)| {
                let mean = |sum: f64| (c.weight > 0.0).then(|| (sum / c.weight) as f32);
                AttackCountry {
                    code: code.clone(),
                    count: c.count,
                    addresses: c.addresses,
                    latitude: mean(c.latitude),
                    longitude: mean(c.longitude),
                }
            })
            .collect();
        countries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.code.cmp(&b.code)));
        countries
    }

    fn networks(&self) -> Vec<AttackNetwork> {
        let mut networks: Vec<AttackNetwork> = self.networks.values().cloned().collect();
        networks.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.asn.cmp(&b.asn)));
        networks.truncate(TOP);
        networks
    }

    fn hosting_percent(&self) -> Option<f32> {
        (self.known > 0).then(|| (self.hosting as f64 * 100.0 / self.known as f64) as f32)
    }
}

// ---------------------------------------------------------------- the alert

/// Servers getting far more attempts in the last hour than usual (`count`:
/// those of the last hour; `usual`: the hourly average of the 7 days before).
/// An open alert stays as it is while the server is offline, and until it has
/// reported over a whole hour again: the attempts it didn't tell are unknown.
///
/// The hour is the last one on the server's own clock, which dates its samples
/// (`sampled`) and its attempts (`attacked`). An attempt ahead of the hub's
/// clock is stored at the hub's time: a clock ahead moves only `sampled`.
pub async fn spikes(state: &AppState, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    let (known, behind) = state.clocks_behind();
    // The usual stops at the first hour the last one touches (`until`).
    let rows: Vec<(Uuid, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT s.id, s.name, \
                COALESCE((SELECT sum(count) FROM attack_events \
                          WHERE server_id = s.id AND at > since.attacked), 0)::int8, \
                COALESCE((SELECT sum(count) FROM attack_hourly \
                          WHERE server_id = s.id AND hour < usual.until \
                                AND hour >= usual.until - make_interval(secs => $2)), 0)::int8, \
                (SELECT count(*) FROM metrics WHERE server_id = s.id AND ts > since.sampled) \
         FROM servers s \
         LEFT JOIN UNNEST($3::uuid[], $4::float8[]) AS clock (id, behind) ON clock.id = s.id \
         CROSS JOIN LATERAL ( \
             SELECT $1::timestamptz - make_interval(secs => COALESCE(behind, 0)) AS sampled, \
                    $1::timestamptz - make_interval(secs => GREATEST(behind, 0)) AS attacked \
         ) AS since \
         CROSS JOIN LATERAL ( \
             SELECT date_bin('1 hour', attacked, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS until \
         ) AS usual",
    )
    .bind(now - time::Duration::HOUR)
    .bind(SPIKE_USUAL.as_seconds_f64())
    .bind(known)
    .bind(behind)
    .fetch_all(&state.db)
    .await?;
    let hours = SPIKE_USUAL.whole_hours() as f64;
    Ok(rows
        .into_iter()
        .filter_map(|(id, name, count, usual, samples)| {
            let told = samples >= SPIKE_SAMPLES && state.is_online(id);
            spike(id, name, count, usual as f64 / hours, told)
        })
        .collect())
}

/// `told`: the server reported over the whole hour. Otherwise `count` is only
/// the least it got, enough to open an alert but not to resolve one.
fn spike(server_id: Uuid, name: String, count: i64, usual: f64, told: bool) -> Option<Condition> {
    let opens = (SPIKE_FACTOR * usual).max(SPIKE_FLOOR as f64);
    let count = count as f64;
    if told && count < opens / 2.0 {
        return None;
    }
    let mut details = BTreeMap::new();
    details.insert("count".to_owned(), format!("{count:.0}"));
    details.insert("usual".to_owned(), format!("{:.0}", usual.round()));
    let condition = Condition {
        kind: AlertKind::AttackSpike,
        subject_id: server_id,
        server: Some((server_id, name)),
        project: None,
        domain: None,
        details,
        opens: count >= opens,
    };
    Some(if told || condition.opens {
        condition
    } else {
        condition.unknown()
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    use super::*;

    fn event(at: Timestamp, kind: AttackKind, address: &str) -> AttackEvent {
        AttackEvent {
            at,
            kind,
            address: address.into(),
            username: None,
            path: None,
            host: None,
            count: 1,
        }
    }

    fn with(mut event: AttackEvent, change: impl FnOnce(&mut AttackEvent)) -> AttackEvent {
        change(&mut event);
        event
    }

    #[test]
    fn keeps_only_what_each_source_can_see() {
        let now = Timestamp::now();
        let server = Some(Uuid::new_v4());
        let events = vec![
            event(now, AttackKind::SshPassword, " ::ffff:203.0.113.7 "),
            event(now, AttackKind::HubSignIn, "203.0.113.7"),
            event(now, AttackKind::SshPreauth, "not an address"),
            with(event(now, AttackKind::SshPreauth, "2001:db8::1"), |e| {
                e.count = 0
            }),
            with(
                event(
                    now + time::Duration::days(1),
                    AttackKind::HttpScanner,
                    "2001:DB8::2",
                ),
                |e| {
                    e.path = Some(format!("/{}", "a".repeat(400)));
                    e.host = Some("Shop.Example.com".into());
                },
            ),
        ];
        let stored = checked(server, &events, now);
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].address, "203.0.113.7");
        assert_eq!(stored[1].address, "2001:db8::2");
        assert_eq!(stored[1].at, now);
        assert_eq!(
            stored[1].path.as_ref().unwrap().chars().count(),
            MAX_ATTACK_PATH
        );
        assert_eq!(stored[1].host.as_deref(), Some("shop.example.com"));
        // The hub tells only its own kinds.
        let stored = checked(None, &events, now);
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].kind, AttackKind::HubSignIn);
    }

    #[test]
    fn counts_the_hubs_alike_attempts_as_one() {
        let attacks = Attacks::default();
        let address: IpAddr = "::ffff:198.51.100.4".parse().unwrap();
        for _ in 0..3 {
            attacks.record(AttackKind::HubSignIn, address, Some(" admin "));
        }
        attacks.record(AttackKind::HubSignIn, address, Some("root"));
        attacks.record(AttackKind::TunnelClosed, address, None);
        let mut events = attacks.take();
        events.sort_by_key(|e| (e.kind, e.username.clone()));
        let summary: Vec<(AttackKind, Option<&str>, u32)> = events
            .iter()
            .map(|e| (e.kind, e.username.as_deref(), e.count))
            .collect();
        assert_eq!(
            summary,
            [
                (AttackKind::HubSignIn, Some("admin"), 3),
                (AttackKind::HubSignIn, Some("root"), 1),
                (AttackKind::TunnelClosed, None, 1),
            ]
        );
        assert!(events.iter().all(|e| e.address == "198.51.100.4"));
        assert!(attacks.take().is_empty());
    }

    #[test]
    fn draws_whole_bars_up_to_now() {
        let at = |text: &str| text.parse::<Timestamp>().unwrap();
        let now = at("2026-12-14T10:42:00Z");
        assert_eq!(
            period(AttackRange::Day, now),
            (at("2026-12-13T11:00:00Z"), 24)
        );
        assert_eq!(
            period(AttackRange::Week, now),
            (at("2026-12-07T12:00:00Z"), 28)
        );
        assert_eq!(
            period(AttackRange::Month, now),
            (at("2026-11-15T00:00:00Z"), 30)
        );
    }

    #[test]
    fn opens_on_a_spike_and_holds_above_half() {
        let id = Uuid::new_v4();
        let told = |count, usual| spike(id, "web".into(), count, usual, true);
        // Quiet servers: the floor.
        assert!(told(99, 0.0).is_none());
        let holding = told(150, 0.0).unwrap();
        assert!(!holding.opens);
        assert_eq!(holding.details["count"], "150");
        let open = told(200, 10.4).unwrap();
        assert!(open.opens);
        assert_eq!(open.details["count"], "200");
        assert_eq!(open.details["usual"], "10");
        // Busy servers: five times the usual.
        assert!(!told(400, 100.0).unwrap().opens);
        assert!(told(500, 100.0).unwrap().opens);
        assert!(told(240, 100.0).is_none());
    }

    #[test]
    fn a_server_that_did_not_report_all_along_resolves_no_spike() {
        let id = Uuid::new_v4();
        let untold = |count| spike(id, "web".into(), count, 0.0, false).unwrap();
        // It got at least that many: an alert opens, and an open one stays
        // with what it last said.
        assert!(untold(200).opens);
        assert_eq!(untold(200).details["count"], "200");
        for count in [0, 99, 150] {
            let kept = untold(count);
            assert_eq!((kept.kind, kept.subject_id), (AlertKind::AttackSpike, id));
            assert!(!kept.opens && kept.details.is_empty());
        }
    }

    async fn server(db: &PgPool) -> Uuid {
        crate::projects::tests::server(db).await
    }

    fn geoip_fixture(name: &str) -> (GeoIp, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("hinoko-attacks-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::protection::geoip::fixture::write(&dir, 1_793_577_600);
        let geoip = GeoIp::new(Some(dir.clone()), None);
        geoip.load();
        (geoip, dir)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn counts_ranks_and_places_the_attempts(db: PgPool) {
        let web = server(&db).await;
        let now = Timestamp::now();
        let ago = |minutes| now - time::Duration::minutes(minutes);
        let paris = "203.0.113.7";
        let amsterdam = "198.51.100.4";
        let agent = vec![
            with(event(ago(5), AttackKind::SshInvalidUser, paris), |e| {
                e.username = Some("admin".into());
                e.count = 3;
            }),
            with(event(ago(4), AttackKind::SshPassword, paris), |e| {
                e.username = Some("root".into());
            }),
            with(event(ago(90), AttackKind::SshInvalidUser, amsterdam), |e| {
                e.username = Some("admin".into());
                e.count = 4;
            }),
            with(event(ago(3), AttackKind::HttpScanner, amsterdam), |e| {
                e.path = Some("/.env".into());
                e.host = Some("shop.example.com".into());
                e.count = 2;
            }),
            // Closed before any password: the username, when the log names one.
            with(event(ago(2), AttackKind::SshPreauth, "192.0.2.1"), |e| {
                e.username = Some("root".into());
            }),
            // Older than the day: in the week only.
            event(
                now - time::Duration::days(2),
                AttackKind::SshPreauth,
                "192.0.2.9",
            ),
        ];
        store(&db, Some(web), &agent, now).await.unwrap();
        // Told again later: the hours add up.
        let again = vec![with(event(ago(1), AttackKind::SshPassword, paris), |e| {
            e.username = Some("root".into());
        })];
        store(&db, Some(web), &again, now).await.unwrap();
        let hub = vec![with(event(ago(1), AttackKind::HubSignIn, amsterdam), |e| {
            e.username = Some("admin".into());
        })];
        store(&db, None, &hub, now).await.unwrap();

        let (geoip, dir) = geoip_fixture("report");
        let report = build(&db, &geoip, AttackRange::Day, None, now)
            .await
            .unwrap();
        assert_eq!(report.total, 13);
        assert_eq!(report.addresses, 3);
        assert_eq!(report.timeline.len(), 24);
        let sum = |b: &AttackBucket| b.ssh + b.http + b.hub;
        assert_eq!(report.timeline.iter().map(sum).sum::<u64>(), 13);
        assert_eq!(report.timeline.iter().map(|b| b.hub).sum::<u64>(), 1);
        assert_eq!(
            report.kinds[0],
            AttackKindCount {
                kind: AttackKind::SshInvalidUser,
                count: 7
            }
        );
        let top = &report.top_addresses[0];
        assert_eq!((top.address.as_str(), top.count), (amsterdam, 7));
        assert_eq!(
            top.kinds,
            [
                AttackKind::SshInvalidUser,
                AttackKind::HttpScanner,
                AttackKind::HubSignIn
            ]
        );
        let place = top.place.as_ref().unwrap();
        assert_eq!(place.city.as_deref(), Some("Amsterdam"));
        assert!(place.hosting);
        assert_eq!(
            report
                .top_usernames
                .iter()
                .map(|t| (t.value.as_str(), t.count))
                .collect::<Vec<_>>(),
            [("admin", 8), ("root", 3)]
        );
        assert_eq!(report.top_paths[0].value, "/.env");
        let countries: Vec<(&str, u64)> = report
            .countries
            .iter()
            .map(|c| (c.code.as_str(), c.count))
            .collect();
        assert_eq!(countries, [("NL", 7), ("FR", 5)]);
        let latitude = report.countries[1].latitude.unwrap();
        assert!((latitude - 48.85).abs() < 1e-4, "{latitude}");
        assert_eq!(report.top_networks[0].asn, 14061);
        // 7 from DigitalOcean of the 12 whose network is known.
        let hosting = report.hosting_percent.unwrap();
        assert!((hosting - 58.33).abs() < 0.01, "{hosting}");

        // One server: the hub's own left out.
        let one = build(&db, &geoip, AttackRange::Week, Some(web), now)
            .await
            .unwrap();
        assert_eq!(one.total, 13);
        assert_eq!(one.addresses, 4);
        assert_eq!(one.timeline.len(), 28);
        assert_eq!(one.timeline.iter().map(|b| b.hub).sum::<u64>(), 0);

        // Without the databases: nothing placed.
        let blind = build(&db, &GeoIp::none(), AttackRange::Day, None, now)
            .await
            .unwrap();
        assert!(blind.countries.is_empty() && blind.top_networks.is_empty());
        assert_eq!(blind.hosting_percent, None);
        assert_eq!(blind.top_addresses[0].place, None);
        drop(geoip);
        std::fs::remove_dir_all(&dir).unwrap();

        // Pruned: the raw ones after a few days, the counts with the metrics.
        let deleted = prune(
            &db,
            now - time::Duration::days(1),
            now - time::Duration::days(30),
        )
        .await
        .unwrap();
        assert_eq!(deleted, 1);
        let deleted = prune(&db, now, now + time::Duration::hours(1))
            .await
            .unwrap();
        assert!(deleted > 0);
        let report = build(&db, &GeoIp::none(), AttackRange::Month, None, now)
            .await
            .unwrap();
        assert_eq!(report.total, 0);
        assert!(report.top_addresses.is_empty() && report.top_usernames.is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn writes_every_attempt_of_the_hub_past_a_batch(db: PgPool) {
        // A scan from more addresses than one batch, within one write.
        let attacks = Attacks::default();
        let many = MAX_ATTACK_EVENTS + 500;
        for i in 0..many {
            let [high, low] = u16::try_from(i).unwrap().to_be_bytes();
            let address = IpAddr::from([198, 18, high, low]);
            attacks.record(AttackKind::TunnelClosed, address, None);
        }
        flush(&db, &attacks).await;
        let (rows, attempts): (i64, i64) = sqlx::query_as(
            "SELECT count(*), sum(count)::int8 FROM attack_events WHERE server_id IS NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!((rows, attempts), (many as i64, many as i64));
        assert!(attacks.take().is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn opens_an_alert_when_a_server_is_flooded(db: PgPool) {
        let (state, web, now) = flooded(&db, time::Duration::ZERO).await;
        let found = spikes(&state, now).await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].opens);
        assert_eq!(found[0].details["count"], "250");
        assert_eq!(found[0].details["usual"], "0");
        // An hour later, over.
        let later = now + time::Duration::minutes(55);
        report_samples(&db, web, now, later).await;
        assert!(spikes(&state, later).await.unwrap().is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_spike_is_not_over_while_the_server_is_away(db: PgPool) {
        let (state, web, now) = flooded(&db, time::Duration::ZERO).await;
        let after = |minutes| now + time::Duration::minutes(minutes);
        let kept = async |minutes| {
            let found = spikes(&state, after(minutes)).await.unwrap();
            assert_eq!(found.len(), 1, "{minutes} minutes later");
            assert_eq!(found[0].subject_id, web);
            assert!(!found[0].opens && found[0].details.is_empty());
        };
        // Its agent stops: no attempt comes in, whatever happens there.
        state.set_online(web, false);
        kept(55).await;
        kept(180).await;
        // Back: only half of the last hour is known, then all of it.
        state.set_online(web, true);
        report_samples(&db, web, after(180), after(210)).await;
        kept(210).await;
        report_samples(&db, web, after(210), after(240)).await;
        assert!(spikes(&state, after(240)).await.unwrap().is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_spike_ends_an_hour_later_whatever_the_clock_of_the_server(db: PgPool) {
        // Behind the hub's clock, then ahead.
        for behind in [30, -30].map(time::Duration::minutes) {
            let (state, web, now) = flooded(&db, behind).await;
            let after = |minutes| now + time::Duration::minutes(minutes);
            let clock = |minutes| after(minutes) - behind;
            let found = spikes(&state, now).await.unwrap();
            assert_eq!(found[0].details["count"], "250", "{behind}");
            // Connected for 40 minutes of the last hour, then all along.
            report_samples(&db, web, clock(0), clock(35)).await;
            let found = spikes(&state, after(55)).await.unwrap();
            assert_eq!(found.len(), 1, "{behind}");
            assert!(!found[0].opens && found[0].details.is_empty());
            report_samples(&db, web, clock(35), clock(55)).await;
            assert!(spikes(&state, after(55)).await.unwrap().is_empty());
            sqlx::query("DELETE FROM servers")
                .execute(&db)
                .await
                .unwrap();
        }
    }

    /// A server whose clock is `behind` the hub's, connected for more than an
    /// hour, which got 250 attempts ten minutes ago; and now.
    async fn flooded(db: &PgPool, behind: time::Duration) -> (AppState, Uuid, Timestamp) {
        let state = AppState::new(db.clone(), false);
        let web = server(db).await;
        state.set_online(web, true);
        let now = Timestamp::now();
        let clock = now - behind;
        state.set_clock(web, clock, now);
        report_samples(db, web, clock - time::Duration::minutes(70), clock).await;
        let ago = time::Duration::minutes(10);
        let flood = vec![with(
            event(clock - ago, AttackKind::SshPreauth, "192.0.2.1"),
            |e| e.count = 250,
        )];
        store(db, Some(web), &flood, now - ago).await.unwrap();
        (state, web, now)
    }

    /// What the server's agent sends while connected between two times.
    async fn report_samples(db: &PgPool, server: Uuid, from: Timestamp, to: Timestamp) {
        sqlx::query(
            "INSERT INTO metrics (server_id, ts, cpu, mem_used, disk_used, net_rx, net_tx, uptime_secs) \
             SELECT $1, ts, 0, 0, 0, 0, 0, 0 \
             FROM generate_series($2::timestamptz, $3, make_interval(secs => $4)) AS ts \
             ON CONFLICT DO NOTHING",
        )
        .bind(server)
        .bind(from)
        .bind(to)
        .bind(SAMPLE_INTERVAL_SECS as f64)
        .execute(db)
        .await
        .unwrap();
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn serves_the_report_to_administrators(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let web = server(&db).await;
        state.attacks.set_ssh(web, SshLog::Journal);
        let call = |uri: String| {
            let app = router().with_state(state.clone());
            async move {
                let res = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = res.status();
                let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
                )
            }
        };
        let (status, body) = call("/attacks".into()).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body["range"], "24h");
        assert_eq!(body["total"], 0);
        assert_eq!(body["geoip"]["cities"], false);
        // Offline: where it reads from is not told.
        assert_eq!(body["servers"][0]["ssh"], serde_json::Value::Null);
        assert_eq!(body["servers"][0]["access_log"], false);
        state.set_online(web, true);
        let (_, body) = call(format!("/attacks?range=7d&server={web}")).await;
        assert_eq!(body["range"], "7d");
        assert_eq!(body["servers"][0]["ssh"]["kind"], "journal");
        let (status, _) = call(format!("/attacks?server={}", Uuid::new_v4())).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        let (status, _) = call("/attacks?range=1y".into()).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    }
}
