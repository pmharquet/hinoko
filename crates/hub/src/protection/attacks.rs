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
/// SSH attempts from, the hub's own attempts not written yet, and those of the
/// agents whose clock is not known yet.
#[derive(Default)]
pub struct Attacks {
    ssh: RwLock<HashMap<Uuid, SshLog>>,
    pending: Mutex<HashMap<Alike, AttackEvent>>,
    undated: Mutex<HashMap<Uuid, Vec<Stored>>>,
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

    /// Holds the attempts an agent just connected told before its first
    /// sample, 5 seconds later, for `clock_told`: it first tells those it kept
    /// while the hub was away, and nothing says when they were made until its
    /// clock is known. The last clock the hub knew may have been set since.
    /// Past `MOST_PENDING`, they are dropped.
    pub fn hold(&self, server_id: Uuid, events: &[AttackEvent]) {
        let mut undated = self.undated.lock().expect("attacks lock poisoned");
        let held = undated.entry(server_id).or_default();
        held.extend(checked(Some(server_id), events));
        if held.len() > MOST_PENDING {
            tracing::warn!(%server_id, "too many attempts before the first sample: some are dropped");
            held.truncate(MOST_PENDING);
        }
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
fn checked(server_id: Option<Uuid>, events: &[AttackEvent]) -> Vec<Stored> {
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
                at: e.at,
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

/// Puts on the hub's clock, at `now`, attempts dated by a clock ahead of it;
/// `behind` is how far it is behind, negative when ahead. One dated by a clock
/// behind keeps its date, which is read on that clock (`AppState::dates_behind`).
///
/// They all move back by the same time, so they keep their spacing, on which
/// the automatic bans rest: by how far the clock is ahead, or further when that
/// leaves some ahead of the server's clock. Those were dated before the clock
/// was set back, nobody knows how long ago: the last one is then dated `now`,
/// or what the server's clock says at `now` when it is behind, as the rule
/// reads it on that clock. The others may have been dated by the same clock, so
/// moving only those ahead would land them on the others. The attempts made
/// since the clock was set look older.
///
/// None moves further back than 1970, as Postgres holds no date before 4713 BC.
/// A later limit, such as how long attempts are kept, would bring together
/// those older than it; `prune` deletes them anyway.
fn on_hub_clock(stored: &mut [Stored], behind: time::Duration, now: Timestamp) {
    let Some(newest) = stored.iter().map(|a| a.at).max() else {
        return;
    };
    let late = behind.max(time::Duration::ZERO);
    let back = (newest - now + late).max(-behind);
    if back <= time::Duration::ZERO {
        return;
    }
    for Stored { at, .. } in stored {
        let oldest = Timestamp::UNIX_EPOCH.min(*at);
        *at = at.checked_add(-back).map_or(oldest, |at| at.max(oldest));
    }
}

/// Keeps the attempts the agent of `server_id` told at `now`, its clock known.
pub async fn told(state: &AppState, server_id: Uuid, events: &[AttackEvent], now: Timestamp) {
    keep(state, server_id, checked(Some(server_id), events), now).await;
}

/// Keeps the attempts held until the server's clock was known (`Attacks::hold`).
pub async fn clock_told(state: &AppState, server_id: Uuid, now: Timestamp) {
    let held = {
        let mut undated = state.attacks.undated.lock().expect("attacks lock poisoned");
        undated.remove(&server_id).unwrap_or_default()
    };
    keep(state, server_id, held, now).await;
}

/// Writes what an agent told; what the database refuses is lost, and logged.
async fn keep(state: &AppState, server_id: Uuid, mut stored: Vec<Stored>, now: Timestamp) {
    let behind = state.clock_behind(server_id).unwrap_or_default();
    on_hub_clock(&mut stored, behind, now);
    let mut lost = stored.len();
    for chunk in stored.chunks(MAX_ATTACK_EVENTS) {
        if let Err(err) = write(&state.db, Some(server_id), chunk, now).await {
            tracing::warn!(%err, %server_id, lost, "cannot store the attacks");
            return;
        }
        lost -= chunk.len();
    }
}

/// Keeps the attempts `server_id`'s agent told (none: the hub's own) at `now`,
/// dated by a clock that is not ahead.
pub async fn store(
    db: &PgPool,
    server_id: Option<Uuid>,
    events: &[AttackEvent],
    now: Timestamp,
) -> sqlx::Result<()> {
    let mut stored = checked(server_id, events);
    on_hub_clock(&mut stored, time::Duration::ZERO, now);
    write(db, server_id, &stored, now).await
}

/// Writes the attempts told at `now`, and counts them in the hourly tables.
async fn write(
    db: &PgPool,
    server_id: Option<Uuid>,
    stored: &[Stored],
    now: Timestamp,
) -> sqlx::Result<()> {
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
        "INSERT INTO attack_events (server_id, told_at, at, kind, address, username, path, host, \
                                    count) \
         SELECT $1, $9, * FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::text[], \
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
    .bind(now)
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
    let now = Timestamp::now();
    // One server is read on its own clock; several, each moved to the hub's.
    let (now, clocks) = match query.server {
        Some(id) => (state.attempt_date(id, now), Clocks::default()),
        None => (now, state.clocks_behind()),
    };
    let mut report = build(&state.db, &state.geoip, range, query.server, now, &clocks).await?;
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

/// The servers whose clock is known, and how many seconds each one is behind
/// the clock a report is drawn on (`AppState::clocks_behind`).
type Clocks = (Vec<Uuid>, Vec<f64>);

/// What a report counts in an hourly table: from `$1` to `$5`, on the server
/// `$2` (none: everywhere), the hours of each server of `$3` moved by the `$4`
/// seconds it is behind (`gap.behind`). The counts are by the hour, so they
/// move by whole hours. A server ahead has its attempts at the hub's time.
///
/// What a server dated past its own present, before its clock was set back, is
/// left out: nobody knows how long ago that was.
macro_rules! counted {
    ($table:literal) => {
        concat!(
            " FROM ",
            $table,
            " a LEFT JOIN UNNEST($3::uuid[], $4::float8[]) AS clock (id, behind) \
                ON clock.id = a.server_id \
              CROSS JOIN LATERAL ( \
                  SELECT make_interval(hours => round(GREATEST(clock.behind, 0) / 3600)::int) \
                         AS behind \
              ) AS gap \
              WHERE a.hour + gap.behind >= $1 AND ($2::uuid IS NULL OR a.server_id = $2) \
                AND a.hour <= $5 - make_interval(secs => GREATEST(clock.behind, 0)) \
                AND a.hour >= $1 - (SELECT make_interval( \
                        hours => round(GREATEST(max(behind), 0) / 3600)::int \
                    ) FROM UNNEST($4::float8[]) AS clock (behind))"
        )
    };
}

/// The report of `range` drawn at `now`, on `server` (none: everywhere),
/// without its servers.
async fn build(
    db: &PgPool,
    geoip: &GeoIp,
    range: AttackRange,
    server: Option<Uuid>,
    now: Timestamp,
    clocks: &Clocks,
) -> sqlx::Result<AttackReport> {
    let (since, bars) = period(range, now);
    let bucket_hours = i32::try_from(range.bucket_hours()).unwrap_or(1);

    // The timeline and the kinds. An hour moved up to the next one may start
    // after `now`: it belongs to the last bar.
    let rows: Vec<(Timestamp, String, i64)> = sqlx::query_as(concat!(
        "SELECT date_bin(make_interval(hours => $6), LEAST(a.hour + gap.behind, $5), \
                         TIMESTAMPTZ '2000-01-01 00:00:00+00'), \
                kind, sum(count)::int8",
        counted!("attack_hourly"),
        " GROUP BY 1, 2",
    ))
    .bind(since)
    .bind(server)
    .bind(&clocks.0)
    .bind(&clocks.1)
    .bind(now)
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
    let rows: Vec<AddressRow> = sqlx::query_as(concat!(
        "SELECT address, sum(count)::int8 AS count, max(last_seen) AS last_seen, \
                array_agg(DISTINCT kind ORDER BY kind) AS kinds, count(*) OVER () AS addresses",
        counted!("attack_hourly"),
        " GROUP BY address ORDER BY 2 DESC, address LIMIT $6",
    ))
    .bind(since)
    .bind(server)
    .bind(&clocks.0)
    .bind(&clocks.1)
    .bind(now)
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
        top_usernames: targets(db, (since, now), server, clocks, &USERNAME_KINDS).await?,
        top_paths: targets(db, (since, now), server, clocks, &PATH_KINDS).await?,
        geoip: status,
        servers: Vec::new(),
    })
}

/// The usernames or the paths most tried between `since` and `now`.
async fn targets(
    db: &PgPool,
    (since, now): (Timestamp, Timestamp),
    server: Option<Uuid>,
    clocks: &Clocks,
    kinds: &[AttackKind],
) -> sqlx::Result<Vec<AttackTarget>> {
    let kinds: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
    let rows: Vec<(String, i64)> = sqlx::query_as(concat!(
        "SELECT target, sum(count)::int8",
        counted!("attack_targets_hourly"),
        " AND kind = ANY($6) GROUP BY target ORDER BY 2 DESC, target LIMIT $7",
    ))
    .bind(since)
    .bind(server)
    .bind(&clocks.0)
    .bind(&clocks.1)
    .bind(now)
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
/// and its attempts, or on the hub's for a server ahead
/// (`AppState::dates_behind`). Until the server's first sample tells that
/// clock, neither is read.
pub async fn spikes(state: &AppState, now: Timestamp) -> sqlx::Result<Vec<Condition>> {
    let (known, behind) = state.dates_behind();
    // The usual stops at the first hour the last one touches (`until`).
    let rows: Vec<(Uuid, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT s.id, s.name, \
                COALESCE((SELECT sum(count) FROM attack_events \
                          WHERE server_id = s.id AND at > last_hour.since), 0)::int8, \
                COALESCE((SELECT sum(count) FROM attack_hourly \
                          WHERE server_id = s.id AND hour < usual.until \
                                AND hour >= usual.until - make_interval(secs => $2)), 0)::int8, \
                (SELECT count(*) FROM metrics \
                 WHERE server_id = s.id AND ts > last_hour.since AND ts <= $5) \
         FROM servers s \
         LEFT JOIN UNNEST($3::uuid[], $4::float8[]) AS clock (id, behind) ON clock.id = s.id \
         CROSS JOIN LATERAL ( \
             SELECT $1::timestamptz - make_interval(secs => behind) AS since \
         ) AS last_hour \
         CROSS JOIN LATERAL ( \
             SELECT date_bin('1 hour', since, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS until \
         ) AS usual",
    )
    .bind(now - time::Duration::HOUR)
    .bind(SPIKE_USUAL.as_seconds_f64())
    .bind(known)
    .bind(behind)
    .bind(now)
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
mod tests;
