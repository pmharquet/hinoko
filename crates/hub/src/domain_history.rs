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
use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentReply, AgentRequest, CheckPoint, DomainHistory, DomainStatus, DomainTop, MetricRange,
    ProxyPublication, RouteTraffic, TrafficCounting, TrafficPoint, Uptime,
};
use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{api::ApiError, domains, projects, state::AppState};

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
    let now = Utc::now();
    let published = domain.proxy == Some(ProxyPublication::Published);
    let outdated =
        state.agent(server_id).is_some() && !state.proxies.capabilities(server_id).traffic;
    let stopped_since = state.proxies.traffic_stopped(server_id);
    let counting = counting(published, outdated, stopped_since.is_some());
    Ok(Json(DomainHistory {
        counting,
        stopped_since: stopped_since.filter(|_| counting == TrafficCounting::Stopped),
        traffic: traffic_points(&state.db, id, range, buckets, now).await?,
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
    let link = projects::connected(&state, server_id)?;
    if !state.proxies.capabilities(server_id).traffic {
        return Err(ApiError::code(StatusCode::CONFLICT, "agent_outdated"));
    }
    let request = AgentRequest::ProxyTop { hostname };
    match projects::answer(link.request(request, TOP_TIMEOUT).await)? {
        AgentReply::ProxyTop { top } => Ok(Json(DomainTop {
            access_log: true,
            top: Some(top),
        })),
        other => Err(projects::unexpected(other)),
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
    minute: DateTime<Utc>,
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
    bucket: DateTime<Utc>,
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
fn period(range: MetricRange, buckets: u32, now: DateTime<Utc>) -> (DateTime<Utc>, f64) {
    let span = range.seconds();
    #[allow(clippy::cast_precision_loss)]
    let step = (span as f64 / f64::from(buckets.max(1))).max(1.0);
    (now - chrono::Duration::seconds(span), step)
}

/// Adds up the minutes of the period into slots; the percentiles of a slot
/// are those of its minutes, weighted by their requests.
async fn traffic_points(
    db: &PgPool,
    domain_id: Uuid,
    range: MetricRange,
    buckets: u32,
    now: DateTime<Utc>,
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
        WHERE domain_id = $1 AND minute >= $3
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

/// The requests and server errors (5xx) of each domain that served any
/// since `since`.
pub async fn errors_since(
    db: &PgPool,
    since: DateTime<Utc>,
) -> sqlx::Result<Vec<(Uuid, u64, u64)>> {
    let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
        "SELECT domain_id, sum(requests)::int8, sum(status_5xx)::int8 FROM domain_traffic \
         WHERE minute >= $1 GROUP BY domain_id",
    )
    .bind(since)
    .fetch_all(db)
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
    checked_at: DateTime<Utc>,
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
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<CheckPoint>> {
    let (since, step) = period(range, buckets, now);
    let rows: Vec<(DateTime<Utc>, i64, i64, Option<f64>)> = sqlx::query_as(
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
async fn uptime(db: &PgPool, domain_id: Uuid, now: DateTime<Utc>) -> sqlx::Result<Uptime> {
    let day = now - chrono::Duration::days(1);
    let week = now - chrono::Duration::days(7);
    let month = now - chrono::Duration::days(30);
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
pub async fn prune(db: &PgPool, before: DateTime<Utc>) -> sqlx::Result<u64> {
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
mod tests {
    use std::sync::Arc;

    use axum::{body::Body, http::Request};
    use chrono::Duration as Span;
    use tower::ServiceExt;

    use super::*;
    use crate::proxy;

    #[test]
    fn uptime_is_the_share_of_checks_not_down() {
        assert_eq!(up_percent(0, 0), None);
        assert_eq!(up_percent(4, 0), Some(100.0));
        assert_eq!(up_percent(4, 1), Some(75.0));
        assert_eq!(up_percent(3, 3), Some(0.0));
        assert_eq!(up_percent(2, 5), Some(0.0));
    }

    #[test]
    fn checks_are_never_split_below_their_interval() {
        assert_eq!(check_buckets(MetricRange::Hour, 60), 6);
        assert_eq!(check_buckets(MetricRange::SixHours, 72), 36);
        assert_eq!(check_buckets(MetricRange::Day, 72), 72);
        assert_eq!(check_buckets(MetricRange::Week, 72), 72);
        assert_eq!(check_buckets(MetricRange::Hour, 0), 1);
    }

    #[test]
    fn tells_why_traffic_is_not_counted() {
        assert_eq!(counting(true, false, false), TrafficCounting::Counting);
        assert_eq!(counting(true, false, true), TrafficCounting::Stopped);
        assert_eq!(counting(true, true, false), TrafficCounting::AgentOutdated);
        assert_eq!(counting(false, true, false), TrafficCounting::NotProxied);
        assert_eq!(counting(false, false, true), TrafficCounting::NotProxied);
    }

    /// A domain of project `shop` on server `web`.
    pub(crate) async fn domain(db: &PgPool, hostname: &str) -> (Uuid, Uuid) {
        let server_id = match sqlx::query_scalar("SELECT id FROM servers WHERE name = 'web'")
            .fetch_optional(db)
            .await
            .unwrap()
        {
            Some(id) => id,
            None => crate::projects::tests::server(db).await,
        };
        let project_id: Uuid =
            match sqlx::query_scalar("SELECT id FROM projects WHERE name = 'shop'")
                .fetch_optional(db)
                .await
                .unwrap()
            {
                Some(id) => id,
                None => {
                    let id = Uuid::new_v4();
                    sqlx::query(
                        "INSERT INTO projects (id, server_id, name, path, state, found) \
                     VALUES ($1, $2, 'shop', '/srv/shop', 'ready', true)",
                    )
                    .bind(id)
                    .bind(server_id)
                    .execute(db)
                    .await
                    .unwrap();
                    id
                }
            };
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO domains (id, project_id, hostname) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(project_id)
            .bind(hostname)
            .execute(db)
            .await
            .unwrap();
        (id, server_id)
    }

    pub(crate) fn served(hostname: &str, requests: u64, errors: u64, p95: f64) -> RouteTraffic {
        RouteTraffic {
            hostname: hostname.into(),
            requests,
            status_2xx: requests - errors,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: errors,
            latency_p50_ms: Some(p95 / 2.0),
            latency_p95_ms: Some(p95),
            bytes_in: requests * 100,
            bytes_out: requests * 1000,
        }
    }

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_traffic_of_the_servers_own_domains_by_minute(db: PgPool) {
        let (shop, server_id) = domain(&db, "shop.example.com").await;
        let (wild, _) = domain(&db, "*.example.org").await;
        let minute = at("2026-12-14T10:00:00Z");
        store_traffic(
            &db,
            server_id,
            minute,
            &[
                served("shop.example.com", 10, 1, 40.0),
                served("*.example.org", 2, 0, 10.0),
                // Not a domain of this server: left out.
                served("elsewhere.example.net", 5, 0, 10.0),
            ],
        )
        .await
        .unwrap();
        // The same minute again adds up, the percentiles weighted.
        store_traffic(
            &db,
            server_id,
            at("2026-12-14T10:00:30Z"),
            &[served("shop.example.com", 30, 3, 80.0)],
        )
        .await
        .unwrap();
        // Another server's agent cannot write this one's domains.
        store_traffic(
            &db,
            Uuid::new_v4(),
            minute,
            &[served("shop.example.com", 99, 0, 1.0)],
        )
        .await
        .unwrap();

        let rows: Vec<(Uuid, i64, i64, Option<f64>, i64)> = sqlx::query_as(
            "SELECT domain_id, requests, status_5xx, latency_p95_ms, bytes_out \
             FROM domain_traffic ORDER BY requests",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], (wild, 2, 0, Some(10.0), 2000));
        assert_eq!(rows[1], (shop, 40, 4, Some(70.0), 40_000));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn adds_up_the_minutes_into_slots(db: PgPool) {
        let (shop, server_id) = domain(&db, "shop.example.com").await;
        let now = Utc::now();
        for (minutes_ago, requests, p95) in [(3, 10, 100.0), (2, 30, 20.0), (90, 5, 1.0)] {
            store_traffic(
                &db,
                server_id,
                now - Span::minutes(minutes_ago),
                &[served("shop.example.com", requests, 1, p95)],
            )
            .await
            .unwrap();
        }
        // One slot for the whole hour: the minute 90 ago is out.
        let points = traffic_points(&db, shop, MetricRange::Hour, 1, now)
            .await
            .unwrap();
        assert_eq!(points.len(), 1);
        let p = &points[0];
        assert_eq!((p.requests, p.status_2xx, p.status_5xx), (40, 38, 2));
        assert_eq!((p.bytes_in, p.bytes_out), (4000, 40_000));
        // (100 × 10 + 20 × 30) / 40
        assert!((p.latency_p95_ms.unwrap() - 40.0).abs() < 1e-9);
        assert!((p.latency_p50_ms.unwrap() - 20.0).abs() < 1e-9);

        let errors = errors_since(&db, now - Span::minutes(5)).await.unwrap();
        assert_eq!(errors, [(shop, 40, 2)]);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn uptime_counts_the_checks_of_each_period(db: PgPool) {
        let (shop, _) = domain(&db, "shop.example.com").await;
        let now = Utc::now();
        let checks = [
            (Span::minutes(10), DomainStatus::Ok, Some(120)),
            (Span::minutes(20), DomainStatus::Down, None),
            (Span::minutes(30), DomainStatus::Attention, Some(80)),
            (Span::days(3), DomainStatus::Down, None),
            (Span::days(20), DomainStatus::Ok, Some(50)),
            // Older than 30 days: in no period.
            (Span::days(40), DomainStatus::Down, None),
            // Not a check result.
            (Span::minutes(5), DomainStatus::Pending, None),
        ];
        for (ago, status, latency) in checks {
            record_check(&db, shop, now - ago, status, latency)
                .await
                .unwrap();
        }
        let uptime = uptime(&db, shop, now).await.unwrap();
        assert!((uptime.day.unwrap() - 200.0 / 3.0).abs() < 1e-9);
        assert_eq!(uptime.week, Some(50.0));
        assert_eq!(uptime.month, Some(60.0));

        let (quiet, _) = domain(&db, "quiet.example.com").await;
        let none = super::uptime(&db, quiet, now).await.unwrap();
        assert_eq!((none.day, none.week, none.month), (None, None, None));

        let points = check_points(&db, shop, MetricRange::Hour, 1, now)
            .await
            .unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!((points[0].checks, points[0].down), (3, 1));
        assert_eq!(points[0].latency_ms, Some(100.0));
    }

    async fn get(state: &AppState, uri: &str) -> (StatusCode, serde_json::Value) {
        let res = router()
            .with_state(state.clone())
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn answers_the_history_and_why_traffic_is_not_counted(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let (shop, server_id) = domain(&db, "shop.example.com").await;
        let now = Utc::now();
        store_traffic(
            &db,
            server_id,
            now - Span::minutes(2),
            &[served("shop.example.com", 8, 2, 30.0)],
        )
        .await
        .unwrap();
        record_check(
            &db,
            shop,
            now - Span::minutes(3),
            DomainStatus::Ok,
            Some(42),
        )
        .await
        .unwrap();

        let uri = format!("/domains/{shop}/history?range=1h&buckets=60");
        let (status, body) = get(&state, &uri).await;
        assert_eq!(status, StatusCode::OK);
        // The server does not run hinoko's proxy.
        assert_eq!(body["counting"], "not_proxied");
        assert_eq!(body["traffic"].as_array().unwrap().len(), 1);
        assert_eq!(body["traffic"][0]["requests"], 8);
        assert_eq!(body["traffic"][0]["status_5xx"], 2);
        assert_eq!(body["checks"][0]["latency_ms"], 42.0);
        assert_eq!(body["uptime"]["day"], 100.0);

        // Served by the proxy, through an agent too old to count.
        sqlx::query("UPDATE servers SET proxy_enabled = true")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE domains SET port = 8080")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(get(&state, &uri).await.1["counting"], "counting");
        // Its agent cannot read the proxy's counters.
        state
            .proxies
            .counting(server_id, Some("2026-12-14T10:00:02Z".parse().unwrap()));
        let body = get(&state, &uri).await.1;
        assert_eq!(body["counting"], "stopped");
        assert_eq!(body["stopped_since"], "2026-12-14T10:00:02Z");
        state.proxies.counting(server_id, None);
        let body = get(&state, &uri).await.1;
        assert_eq!(body["counting"], "counting");
        assert_eq!(body["stopped_since"], serde_json::Value::Null);
        let (tx, _agent) = tokio::sync::mpsc::unbounded_channel();
        proxy::announced(&state, server_id, proxy::Capabilities::default());
        state.attach_agent(server_id, Arc::new(crate::state::AgentLink::new(tx)));
        assert_eq!(get(&state, &uri).await.1["counting"], "agent_outdated");

        // The top paths need the access log, then an agent that reads it.
        let top = format!("/domains/{shop}/top");
        let (status, body) = get(&state, &top).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({ "access_log": false, "top": null })
        );
        sqlx::query("UPDATE servers SET proxy_access_log = true")
            .execute(&db)
            .await
            .unwrap();
        let (status, body) = get(&state, &top).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "agent_outdated");

        let missing = format!("/domains/{}/history", Uuid::new_v4());
        assert_eq!(get(&state, &missing).await.0, StatusCode::NOT_FOUND);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn forgets_what_is_older_than_the_retention(db: PgPool) {
        let (shop, server_id) = domain(&db, "shop.example.com").await;
        let now = Utc::now();
        store_traffic(
            &db,
            server_id,
            now - Span::days(40),
            &[served("shop.example.com", 1, 0, 1.0)],
        )
        .await
        .unwrap();
        store_traffic(
            &db,
            server_id,
            now,
            &[served("shop.example.com", 1, 0, 1.0)],
        )
        .await
        .unwrap();
        record_check(&db, shop, now - Span::days(40), DomainStatus::Ok, None)
            .await
            .unwrap();
        record_check(&db, shop, now, DomainStatus::Ok, None)
            .await
            .unwrap();
        assert_eq!(prune(&db, now - Span::days(30)).await.unwrap(), 2);
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM domain_traffic) + (SELECT count(*) FROM domain_checks)",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(left, 2);
    }
}
