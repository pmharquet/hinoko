//! The history of each domain: what hinoko's reverse proxy served for it,
//! minute by minute, as the agent of its server counted it from Caddy's
//! metrics (`AgentMessage::ProxyTraffic`); and every check of it (see
//! `domains`), for its uptime and response time. Both are kept as long as
//! the metrics, and deleted with them.
//!
//! The most asked paths and clients are read from the access log on demand,
//! by the agent (`AgentRequest::ProxyTop`): nothing of them is kept.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use hinoko_protocol::{
    AgentReply, AgentRequest, CheckPoint, DomainHistory, DomainStatus, DomainTop, MetricRange,
    ProxyPublication, RouteTraffic, Timestamp, TrafficCounting, TrafficPoint, Uptime,
};
use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{agents, domains, http::error::ApiError, state::AppState};

/// Slots of a period by default, and at most.
const DEFAULT_BUCKETS: u32 = 72;
const MAX_BUCKETS: u32 = 500;
/// Time between two checks of a domain: the checks of a period are never
/// split into shorter slots.
const CHECK_STEP_SECS: i64 = 10 * 60;
/// Longest wait for the agent to read the access log.
const TOP_TIMEOUT: Duration = Duration::from_secs(30);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/domains/{id}/history", get(history))
        .route("/domains/{id}/top", get(top))
}

#[derive(Deserialize)]
struct HistoryQuery {
    range: Option<MetricRange>,
    buckets: Option<u32>,
}

/// The domain's traffic and checks over the period, in `buckets` slots (the
/// checks in at most one slot per `CHECK_STEP_SECS`), and its uptime.
async fn history(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<DomainHistory>, ApiError> {
    let domain = domains::get_domain(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let server_id = server_of(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let range = q.range.unwrap_or(MetricRange::Day);
    let buckets = q.buckets.unwrap_or(DEFAULT_BUCKETS).clamp(1, MAX_BUCKETS);
    let now = Timestamp::now();
    let published = domain.proxy == Some(ProxyPublication::Published);
    let outdated =
        state.agent(server_id).is_some() && !state.proxies.capabilities(server_id).traffic;
    let stopped_since = state.proxies.traffic_stopped(server_id);
    let counting = counting(published, outdated, stopped_since.is_some());
    // The agent dates the traffic, the hub the checks.
    let traffic_until = state.server_date(server_id, now);
    Ok(Json(DomainHistory {
        counting,
        stopped_since: stopped_since.filter(|_| counting == TrafficCounting::Stopped),
        traffic_until,
        traffic: traffic_points(&state.db, id, range, buckets, traffic_until).await?,
        checks: check_points(&state.db, id, range, check_buckets(range, buckets), now).await?,
        uptime: uptime(&state.db, id, now).await?,
    }))
}

/// Whether the traffic of a domain is counted: by the proxy that serves it,
/// through an agent that can (or none connected yet), while that agent reads
/// the proxy's counters.
fn counting(published: bool, agent_outdated: bool, stopped: bool) -> TrafficCounting {
    if !published {
        TrafficCounting::NotProxied
    } else if agent_outdated {
        TrafficCounting::AgentOutdated
    } else if stopped {
        TrafficCounting::Stopped
    } else {
        TrafficCounting::Counting
    }
}

/// The slots of the checks of a period: `buckets`, but none shorter than the
/// time between two checks.
pub fn check_buckets(range: MetricRange, buckets: u32) -> u32 {
    let most = u32::try_from(range.seconds() / CHECK_STEP_SECS).unwrap_or(u32::MAX);
    buckets.min(most).max(1)
}

/// The paths and clients that asked for the domain most often, from the last
/// lines of its server's access log; nothing while the log is off.
async fn top(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainTop>, ApiError> {
    let row: Option<(String, Uuid, bool)> = sqlx::query_as(
        "SELECT d.hostname, p.server_id, s.proxy_enabled AND s.proxy_access_log \
         FROM domains d JOIN projects p ON p.id = d.project_id JOIN servers s ON s.id = p.server_id \
         WHERE d.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let (hostname, server_id, access_log) = row.ok_or_else(ApiError::not_found)?;
    if !access_log {
        return Ok(Json(DomainTop {
            access_log: false,
            top: None,
        }));
    }
    let link = agents::reply::connected(&state, server_id)?;
    if !state.proxies.capabilities(server_id).traffic {
        return Err(ApiError::code(StatusCode::CONFLICT, "agent_outdated"));
    }
    let request = AgentRequest::ProxyTop { hostname };
    match agents::reply::answer(link.request(request, TOP_TIMEOUT).await)? {
        AgentReply::ProxyTop { top } => Ok(Json(DomainTop {
            access_log: true,
            top: Some(top),
        })),
        other => Err(agents::reply::unexpected(other)),
    }
}

async fn server_of(db: &PgPool, domain_id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT p.server_id FROM domains d JOIN projects p ON p.id = d.project_id WHERE d.id = $1",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await
}

// ---------------------------------------------------------------- traffic

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

/// Keeps what the proxy of `server_id` served for each of its routes during
/// the minute: the routes are the names of the domains of that server's
/// projects. A minute told again adds up.
pub async fn store_traffic(
    db: &PgPool,
    server_id: Uuid,
    minute: Timestamp,
    routes: &[RouteTraffic],
) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    for route in routes {
        sqlx::query(
            r"
            INSERT INTO domain_traffic AS t (domain_id, minute, requests, status_2xx, status_3xx,
                status_4xx, status_5xx, latency_p50_ms, latency_p95_ms, bytes_in, bytes_out)
            SELECT d.id, date_trunc('minute', $3), $4, $5, $6, $7, $8, $9, $10, $11, $12
            FROM domains d JOIN projects p ON p.id = d.project_id
            WHERE d.hostname = $2 AND p.server_id = $1
            ON CONFLICT (domain_id, minute) DO UPDATE SET
                latency_p50_ms = (coalesce(t.latency_p50_ms * t.requests, 0)
                    + coalesce(EXCLUDED.latency_p50_ms * EXCLUDED.requests, 0))
                    / nullif((CASE WHEN t.latency_p50_ms IS NULL THEN 0 ELSE t.requests END)
                    + (CASE WHEN EXCLUDED.latency_p50_ms IS NULL THEN 0 ELSE EXCLUDED.requests END), 0),
                latency_p95_ms = (coalesce(t.latency_p95_ms * t.requests, 0)
                    + coalesce(EXCLUDED.latency_p95_ms * EXCLUDED.requests, 0))
                    / nullif((CASE WHEN t.latency_p95_ms IS NULL THEN 0 ELSE t.requests END)
                    + (CASE WHEN EXCLUDED.latency_p95_ms IS NULL THEN 0 ELSE EXCLUDED.requests END), 0),
                requests = t.requests + EXCLUDED.requests,
                status_2xx = t.status_2xx + EXCLUDED.status_2xx,
                status_3xx = t.status_3xx + EXCLUDED.status_3xx,
                status_4xx = t.status_4xx + EXCLUDED.status_4xx,
                status_5xx = t.status_5xx + EXCLUDED.status_5xx,
                bytes_in = t.bytes_in + EXCLUDED.bytes_in,
                bytes_out = t.bytes_out + EXCLUDED.bytes_out
            ",
        )
        .bind(server_id)
        .bind(&route.hostname)
        .bind(minute)
        .bind(to_i64(route.requests))
        .bind(to_i64(route.status_2xx))
        .bind(to_i64(route.status_3xx))
        .bind(to_i64(route.status_4xx))
        .bind(to_i64(route.status_5xx))
        .bind(route.latency_p50_ms.filter(|v| v.is_finite()))
        .bind(route.latency_p95_ms.filter(|v| v.is_finite()))
        .bind(to_i64(route.bytes_in))
        .bind(to_i64(route.bytes_out))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

#[derive(FromRow)]
struct TrafficRow {
    bucket: Timestamp,
    requests: i64,
    status_2xx: i64,
    status_3xx: i64,
    status_4xx: i64,
    status_5xx: i64,
    latency_p50_ms: Option<f64>,
    latency_p95_ms: Option<f64>,
    bytes_in: i64,
    bytes_out: i64,
}

/// The start of the period ending at `now`, and the length of its slots in seconds.
fn period(range: MetricRange, buckets: u32, now: Timestamp) -> (Timestamp, f64) {
    let span = range.seconds();
    #[allow(clippy::cast_precision_loss)]
    let step = (span as f64 / f64::from(buckets.max(1))).max(1.0);
    (now - time::Duration::seconds(span), step)
}

/// Adds up the minutes of the period, which ends at `now` on the server's
/// clock (`AppState::server_date`), into slots; the percentiles of a slot
/// are those of its minutes, weighted by their requests.
async fn traffic_points(
    db: &PgPool,
    domain_id: Uuid,
    range: MetricRange,
    buckets: u32,
    now: Timestamp,
) -> sqlx::Result<Vec<TrafficPoint>> {
    let (since, step) = period(range, buckets, now);
    let rows: Vec<TrafficRow> = sqlx::query_as(
        r"
        SELECT date_bin(make_interval(secs => $2), minute, $3) AS bucket,
               sum(requests)::int8 AS requests,
               sum(status_2xx)::int8 AS status_2xx, sum(status_3xx)::int8 AS status_3xx,
               sum(status_4xx)::int8 AS status_4xx, sum(status_5xx)::int8 AS status_5xx,
               (sum(latency_p50_ms * requests) / nullif(sum(requests) FILTER (WHERE latency_p50_ms IS NOT NULL), 0))::float8
                   AS latency_p50_ms,
               (sum(latency_p95_ms * requests) / nullif(sum(requests) FILTER (WHERE latency_p95_ms IS NOT NULL), 0))::float8
                   AS latency_p95_ms,
               sum(bytes_in)::int8 AS bytes_in, sum(bytes_out)::int8 AS bytes_out
        FROM domain_traffic
        WHERE domain_id = $1 AND minute >= $3 AND minute <= $4
        GROUP BY bucket
        ORDER BY bucket
        ",
    )
    .bind(domain_id)
    .bind(step)
    .bind(since)
    .bind(now)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| TrafficPoint {
            ts: r.bucket,
            requests: to_u64(r.requests),
            status_2xx: to_u64(r.status_2xx),
            status_3xx: to_u64(r.status_3xx),
            status_4xx: to_u64(r.status_4xx),
            status_5xx: to_u64(r.status_5xx),
            latency_p50_ms: r.latency_p50_ms,
            latency_p95_ms: r.latency_p95_ms,
            bytes_in: to_u64(r.bytes_in),
            bytes_out: to_u64(r.bytes_out),
        })
        .collect())
}

/// The requests and server errors (5xx) of each domain since `since`, read on
/// its server's own clock, which dates the minutes. A domain whose server's
/// clock is unknown is left out.
pub async fn errors_since(
    state: &AppState,
    since: Timestamp,
) -> sqlx::Result<Vec<(Uuid, u64, u64)>> {
    let (known, behind) = state.clocks_behind();
    let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
        "SELECT d.id, t.requests, t.errors \
         FROM domains d JOIN projects p ON p.id = d.project_id \
         JOIN UNNEST($2::uuid[], $3::float8[]) AS clock (id, behind) ON clock.id = p.server_id \
         CROSS JOIN LATERAL ( \
             SELECT COALESCE(sum(requests), 0)::int8 AS requests, \
                    COALESCE(sum(status_5xx), 0)::int8 AS errors \
             FROM domain_traffic WHERE domain_id = d.id \
                 AND minute >= $1::timestamptz - make_interval(secs => clock.behind) \
         ) t",
    )
    .bind(since)
    .bind(known)
    .bind(behind)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, requests, errors)| (id, to_u64(requests), to_u64(errors)))
        .collect())
}

// ---------------------------------------------------------------- checks

/// Keeps a check of the domain: what it found, and how long its HTTPS answer took.
pub async fn record_check(
    db: &PgPool,
    domain_id: Uuid,
    checked_at: Timestamp,
    status: DomainStatus,
    latency_ms: Option<u32>,
) -> sqlx::Result<()> {
    let status = match status {
        DomainStatus::Pending => return Ok(()),
        DomainStatus::Ok => "ok",
        DomainStatus::Attention => "attention",
        DomainStatus::Down => "down",
    };
    sqlx::query(
        "INSERT INTO domain_checks (domain_id, checked_at, status, latency_ms) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(domain_id)
    .bind(checked_at)
    .bind(status)
    .bind(latency_ms.map(|ms| i32::try_from(ms).unwrap_or(i32::MAX)))
    .execute(db)
    .await?;
    Ok(())
}

async fn check_points(
    db: &PgPool,
    domain_id: Uuid,
    range: MetricRange,
    buckets: u32,
    now: Timestamp,
) -> sqlx::Result<Vec<CheckPoint>> {
    let (since, step) = period(range, buckets, now);
    let rows: Vec<(Timestamp, i64, i64, Option<f64>)> = sqlx::query_as(
        r"
        SELECT date_bin(make_interval(secs => $2), checked_at, $3) AS bucket,
               count(*)::int8, (count(*) FILTER (WHERE status = 'down'))::int8,
               avg(latency_ms)::float8
        FROM domain_checks
        WHERE domain_id = $1 AND checked_at >= $3
        GROUP BY bucket
        ORDER BY bucket
        ",
    )
    .bind(domain_id)
    .bind(step)
    .bind(since)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(ts, checks, down, latency_ms)| CheckPoint {
            ts,
            checks: u32::try_from(checks).unwrap_or(u32::MAX),
            down: u32::try_from(down).unwrap_or(u32::MAX),
            latency_ms,
        })
        .collect())
}

/// The share of `checks` that did not find the domain down, in percent;
/// none without a check.
pub fn up_percent(checks: i64, down: i64) -> Option<f64> {
    #[allow(clippy::cast_precision_loss)]
    (checks > 0).then(|| (checks - down.min(checks)) as f64 * 100.0 / checks as f64)
}

/// The domain's uptime over the last day, week and 30 days, from its checks:
/// time without checks does not count.
async fn uptime(db: &PgPool, domain_id: Uuid, now: Timestamp) -> sqlx::Result<Uptime> {
    let day = now - time::Duration::days(1);
    let week = now - time::Duration::days(7);
    let month = now - time::Duration::days(30);
    let row: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        r"
        SELECT count(*) FILTER (WHERE checked_at >= $2),
               count(*) FILTER (WHERE checked_at >= $2 AND status = 'down'),
               count(*) FILTER (WHERE checked_at >= $3),
               count(*) FILTER (WHERE checked_at >= $3 AND status = 'down'),
               count(*),
               count(*) FILTER (WHERE status = 'down')
        FROM domain_checks
        WHERE domain_id = $1 AND checked_at >= $4
        ",
    )
    .bind(domain_id)
    .bind(day)
    .bind(week)
    .bind(month)
    .fetch_one(db)
    .await?;
    Ok(Uptime {
        day: up_percent(row.0, row.1),
        week: up_percent(row.2, row.3),
        month: up_percent(row.4, row.5),
    })
}

/// Deletes the traffic and checks older than `before`.
pub async fn prune(db: &PgPool, before: Timestamp) -> sqlx::Result<u64> {
    let traffic = sqlx::query("DELETE FROM domain_traffic WHERE minute < $1")
        .bind(before)
        .execute(db)
        .await?;
    let checks = sqlx::query("DELETE FROM domain_checks WHERE checked_at < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(traffic.rows_affected() + checks.rows_affected())
}

#[cfg(test)]
pub(crate) mod tests;
