use std::sync::Arc;

use axum::{body::Body, http::Request};
use time::Duration as Span;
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
    let project_id: Uuid = match sqlx::query_scalar("SELECT id FROM projects WHERE name = 'shop'")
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

fn at(text: &str) -> Timestamp {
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
    let state = AppState::new(db.clone(), false);
    let (shop, server_id) = domain(&db, "shop.example.com").await;
    let now = Timestamp::now();
    state.set_clock(server_id, now, now);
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

    let errors = errors_since(&state, now - Span::minutes(5)).await.unwrap();
    assert_eq!(errors, [(shop, 40, 2)]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn uptime_counts_the_checks_of_each_period(db: PgPool) {
    let (shop, _) = domain(&db, "shop.example.com").await;
    let now = Timestamp::now();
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
async fn the_traffic_is_read_whatever_the_clock_of_the_server(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let (shop, server_id) = domain(&db, "shop.example.com").await;
    let mut seen = Vec::new();
    // On time, behind the hub's clock, then ahead.
    for behind in [0, 90, -90] {
        let now = Timestamp::now();
        let clock = now - Span::minutes(behind);
        state.set_clock(server_id, clock, now);
        let mut minutes: Vec<_> = (1..=30).map(|ago| clock - Span::minutes(ago)).collect();
        // Out of the last hour on that clock: too old, or ahead of it.
        minutes.push(clock - Span::minutes(62));
        minutes.push(clock + Span::minutes(2));
        for minute in minutes {
            let routes = [served("shop.example.com", 1, 0, 1.0)];
            store_traffic(&db, server_id, minute, &routes)
                .await
                .unwrap();
        }
        // The hub dates the checks.
        record_check(&db, shop, now, DomainStatus::Ok, None)
            .await
            .unwrap();
        let uri = format!("/domains/{shop}/history?range=1h&buckets=60");
        let (_, body) = get(&state, &uri).await;
        let until = at(body["traffic_until"].as_str().unwrap());
        let ends = (until - clock).abs() < Span::minutes(1);
        let count = |part: &str| body[part].as_array().unwrap().len();
        seen.push((behind, count("traffic"), ends, count("checks")));
        for table in ["DELETE FROM domain_traffic", "DELETE FROM domain_checks"] {
            sqlx::query(table).execute(&db).await.unwrap();
        }
    }
    assert_eq!(
        seen,
        [0, 90, -90].map(|behind| (behind, 30, true, 1)),
        "(minutes behind, slots of traffic, ends on its clock, slots of checks)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn answers_the_history_and_why_traffic_is_not_counted(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let (shop, server_id) = domain(&db, "shop.example.com").await;
    let now = Timestamp::now();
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
    state.attach_agent(server_id, Arc::new(crate::agents::link::AgentLink::new(tx)));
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
    let now = Timestamp::now();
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
