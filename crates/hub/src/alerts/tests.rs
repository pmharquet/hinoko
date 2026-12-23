use hinoko_protocol::{CertificateInfo, DomainCheck, MetricSample, OriginCheck};
use serde_json::json;
use time::Duration as Span;

use super::*;
use crate::{
    alerts::notify::tests::{Mock, alert as some_alert},
    domains::history::{
        store_traffic,
        tests::{domain as routed, served},
    },
    secrets::{self, Column},
};

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn inputs(now: &str) -> Inputs {
    Inputs {
        now: at(now),
        started_at: at("2026-12-01T00:00:00Z"),
        thresholds: AlertThresholds {
            offline_minutes: 5,
            disk_percent: 90,
            error_percent: 5,
            scan_overdue_days: Some(30),
        },
    }
}

fn server(name: &str, online: bool, last_seen: &str, disk_used: Option<u64>) -> ServerSummary {
    ServerSummary {
        id: Uuid::new_v4(),
        name: name.into(),
        hostname: name.into(),
        os: "Linux".into(),
        ip: None,
        cpu_cores: 2,
        memory_total: 1,
        disk_total: 1000,
        agent_version: "0.3.0".into(),
        online,
        last_seen: at(last_seen),
        latest: disk_used.map(|disk_used| MetricSample {
            ts: at(last_seen),
            cpu: 1.0,
            mem_used: 1,
            disk_used,
            net_rx: 0,
            net_tx: 0,
            uptime_secs: 1,
            ..MetricSample::default()
        }),
        tunnel_up: None,
        terminal: true,
        workspaces: false,
    }
}

#[test]
fn a_server_is_offline_past_the_threshold_once_the_hub_saw_it() {
    let servers = [
        server("up", true, "2026-12-14T09:00:00Z", None),
        server("brief", false, "2026-12-14T09:57:00Z", None),
        server("gone", false, "2026-12-14T09:50:00Z", None),
    ];
    let found = servers_offline(&servers, &inputs("2026-12-14T10:00:00Z"));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, servers[2].id);
    assert_eq!(found[0].server.as_ref().unwrap().1, "gone");
    assert_eq!(found[0].details["last_seen"], "2026-12-14T09:50:00Z");

    assert!(found[0].opens);

    // The hub just started: it has not seen the server offline for long,
    // so the condition only keeps an alert opened before.
    let mut restarted = inputs("2026-12-14T10:00:00Z");
    restarted.started_at = at("2026-12-14T09:58:00Z");
    let found = servers_offline(&servers, &restarted);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, servers[2].id);
    assert!(!found[0].opens);
}

#[test]
fn a_disk_is_full_above_the_threshold_until_it_falls_below_the_margin() {
    let servers = [
        server("ok", true, "2026-12-14T10:00:00Z", Some(880)),
        server("full", true, "2026-12-14T10:00:00Z", Some(937)),
        server("unknown", true, "2026-12-14T10:00:00Z", None),
        server("hovering", true, "2026-12-14T10:00:00Z", Some(900)),
    ];
    let found = disks_full(&servers, &inputs("2026-12-14T10:00:00Z"));
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].subject_id, servers[1].id);
    assert_eq!(found[0].details["percent"], "93");
    assert!(found[0].opens);
    // No sample to tell from: keeps an open alert as it is.
    assert_eq!(found[1].subject_id, servers[2].id);
    assert!(!found[1].opens && found[1].details.is_empty());
    // At the threshold, within the margin: keeps an open alert only.
    assert_eq!(found[2].subject_id, servers[3].id);
    assert!(!found[2].opens);
}

fn certificate(not_after: &str) -> CertificateInfo {
    CertificateInfo {
        issuer: "Let's Encrypt".into(),
        not_before: at("2026-10-01T00:00:00Z"),
        not_after: at(not_after),
        valid: true,
        error: None,
    }
}

fn domain(project_id: Uuid, status: DomainStatus, problems: Vec<DomainProblem>) -> DomainSummary {
    DomainSummary {
        id: Uuid::new_v4(),
        project_id,
        hostname: "shop.example.com".into(),
        primary: true,
        port: None,
        container: None,
        created_at: at("2026-12-01T00:00:00Z"),
        status,
        problems,
        check: Some(DomainCheck {
            checked_at: at("2026-12-14T10:00:00Z"),
            probe: None,
            addresses: vec![],
            points_to_server: Some(true),
            dns_error: None,
            https: None,
            certificate: Some(certificate("2026-12-20T00:00:00Z")),
            port: None,
            cdn: None,
            origin: Some(OriginCheck {
                addresses: vec![],
                https: hinoko_protocol::HttpsCheck {
                    status: Some(200),
                    error: None,
                    latency_ms: None,
                },
                certificate: Some(certificate("2026-12-18T00:00:00Z")),
            }),
        }),
        overlaps: vec![],
        proxy: None,
        protected: false,
        headers: vec![],
        limits: Default::default(),
        sticky: false,
        redirect: None,
    }
}

#[test]
fn domains_down_or_expiring_keep_their_project() {
    let project = ProjectNames {
        id: Uuid::new_v4(),
        name: "shop".into(),
        server_id: Uuid::new_v4(),
        server: "web".into(),
    };
    let projects = HashMap::from([(project.id, project.clone())]);
    let domains = [
        domain(project.id, DomainStatus::Ok, vec![]),
        domain(
            project.id,
            DomainStatus::Down,
            vec![DomainProblem::ConnectFailed],
        ),
        domain(
            project.id,
            DomainStatus::Attention,
            vec![DomainProblem::CertExpiring],
        ),
        domain(
            project.id,
            DomainStatus::Attention,
            vec![
                DomainProblem::CertExpiring,
                DomainProblem::OriginCertExpiring,
            ],
        ),
    ];
    let down = domains_down(&domains, &projects);
    assert_eq!(down.len(), 1);
    assert_eq!(down[0].subject_id, domains[1].id);
    assert_eq!(down[0].project.as_ref().unwrap().1, "shop");
    assert_eq!(down[0].server.as_ref().unwrap().1, "web");
    assert_eq!(down[0].domain.as_ref().unwrap().1, "shop.example.com");

    let expiring = certificates_expiring(&domains, &projects);
    assert_eq!(expiring.len(), 2);
    assert_eq!(expiring[0].details["expires_at"], "2026-12-20T00:00:00Z");
    assert_eq!(
        expiring[1].details["expires_at"], "2026-12-18T00:00:00Z",
        "the first of the two to expire"
    );
}

#[test]
fn a_check_without_a_certificate_keeps_an_expiring_one_s_alert() {
    let mut unread = domain(
        Uuid::new_v4(),
        DomainStatus::Down,
        vec![DomainProblem::ConnectTimeout],
    );
    unread.check.as_mut().unwrap().certificate = None;
    let renewed = domain(unread.project_id, DomainStatus::Ok, vec![]);
    let found = certificates_expiring(&[unread.clone(), renewed], &HashMap::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, unread.id);
    assert!(!found[0].opens && found[0].details.is_empty());
}

#[test]
fn an_origin_without_a_certificate_keeps_its_alert_unless_the_cdn_serves() {
    let project = Uuid::new_v4();
    let unread = |status, problems| {
        let mut domain = domain(project, status, problems);
        let check = domain.check.as_mut().unwrap();
        check.origin.as_mut().unwrap().certificate = None;
        domain
    };
    let domains = [
        // The server is down: the CDN shows its own certificate, and a 52x.
        unread(
            DomainStatus::Down,
            vec![DomainProblem::ServerError, DomainProblem::OriginUnreachable],
        ),
        // A firewall that lets only the CDN in: no later check tells more.
        unread(DomainStatus::Attention, vec![DomainProblem::OriginBlocked]),
        // Its certificate was read and is fine, then the request failed.
        domain(
            project,
            DomainStatus::Down,
            vec![DomainProblem::OriginUnreachable],
        ),
    ];
    let found = certificates_expiring(&domains, &HashMap::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, domains[0].id);
    assert!(!found[0].opens && found[0].details.is_empty());
}

fn shop() -> ProjectNames {
    ProjectNames {
        id: Uuid::new_v4(),
        name: "shop".into(),
        server_id: Uuid::new_v4(),
        server: "web".into(),
    }
}

#[test]
fn a_domain_its_proxy_did_not_count_keeps_an_open_alert() {
    let project = shop();
    let projects = HashMap::from([(project.id, project.clone())]);
    let published = |proxy| DomainSummary {
        proxy,
        ..domain(project.id, DomainStatus::Ok, vec![])
    };
    let domains = [
        published(Some(ProxyPublication::Published)),
        published(Some(ProxyPublication::Published)),
        published(Some(ProxyPublication::Published)),
        // The proxy was turned off, or serves it no more: nothing to wait for.
        published(None),
        published(Some(ProxyPublication::NoPort)),
    ];
    let errors = [
        (domains[0].id, 0, 0),
        // The last requests before the agent went away: too few to tell.
        (domains[1].id, 3, 0),
        // Enough to tell it is fine.
        (domains[2].id, 20, 0),
        (domains[3].id, 0, 0),
        (domains[4].id, 0, 0),
    ];
    let now = inputs("2026-12-14T10:00:00Z");
    let away = domains_erroring(&domains, &projects, &errors, |_| false, &now);
    let kept: Vec<_> = away.iter().map(|c| c.subject_id).collect();
    assert_eq!(kept, [domains[0].id, domains[1].id]);
    assert!(away.iter().all(|c| !c.opens && c.details.is_empty()));

    let counted = |server_id| server_id == project.server_id;
    assert!(domains_erroring(&domains, &projects, &errors, counted, &now).is_empty());
}

#[test]
fn a_domain_answering_server_errors_above_the_threshold_opens_an_alert() {
    let project = shop();
    let projects = HashMap::from([(project.id, project.clone())]);
    let domains: Vec<DomainSummary> = (0..5)
        .map(|_| domain(project.id, DomainStatus::Ok, vec![]))
        .collect();
    let errors = [
        // 10 % of 100: above 5 %.
        (domains[0].id, 100, 10),
        // Exactly 5 %: not above.
        (domains[1].id, 100, 5),
        // Above, but too few requests to tell: only keeps an open alert.
        (domains[2].id, 10, 5),
        // No error.
        (domains[3].id, 500, 0),
        // No request.
        (domains[4].id, 0, 0),
    ];
    let found = domains_erroring(
        &domains,
        &projects,
        &errors,
        |_| true,
        &inputs("2026-12-14T10:00:00Z"),
    );
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].kind, AlertKind::DomainErrors);
    assert_eq!(found[0].subject_id, domains[0].id);
    assert!(found[0].opens);
    assert_eq!(found[0].details["percent"], "10.0");
    assert_eq!(found[0].project.as_ref().unwrap().1, "shop");
    assert_eq!(found[1].subject_id, domains[2].id);
    assert!(!found[1].opens);
    assert_eq!(found[1].details["percent"], "50.0");
}

#[test]
fn rounds_a_share_of_errors_up_to_a_tenth() {
    // 5.4 % reads above a 5 % threshold, and so does 5.01 %.
    assert_eq!(percent_up(54, 1000), "5.4");
    assert_eq!(percent_up(501, 10_000), "5.1");
    assert_eq!(percent_up(1, 3), "33.4");
    assert_eq!(percent_up(20, 20), "100.0");
}

fn condition(kind: AlertKind, subject_id: Uuid) -> Condition {
    Condition {
        kind,
        subject_id,
        server: Some((subject_id, "web".into())),
        project: None,
        domain: None,
        details: BTreeMap::new(),
        opens: true,
    }
}

async fn rows(db: &PgPool) -> Vec<(String, bool, serde_json::Value)> {
    sqlx::query_as("SELECT kind, resolved_at IS NULL, details FROM alerts ORDER BY opened_at, id")
        .fetch_all(db)
        .await
        .unwrap()
}

/// The kinds of the journal's entries, oldest first.
async fn journal(db: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap()
}

async fn deliveries(db: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT event FROM notification_deliveries ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn opens_and_resolves_one_alert_per_condition_and_subject(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();
    let mock = Mock::start().await;
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, min_severity, url) \
             VALUES ($1, 'ops', 'webhook', 'warning', $2)",
    )
    .bind(Uuid::new_v4())
    .bind(secrets::seal_text(
        Column::ChannelUrl,
        &format!("{}/hook", mock.base),
    ))
    .execute(&db)
    .await
    .unwrap();
    let web = Uuid::new_v4();
    let mut full = condition(AlertKind::DiskFull, web);
    full.details.insert("percent".into(), "93".into());

    // It starts: one alert, told once.
    for _ in 0..2 {
        reconcile(
            &state,
            vec![(AlertKind::DiskFull, Some(vec![full.clone(), full.clone()]))],
        )
        .await
        .unwrap();
    }
    assert_eq!(
        rows(&db).await,
        [("disk_full".into(), true, json!({"percent": "93"}))]
    );
    assert_eq!(journal(&db).await, ["alert_opened"]);
    assert_eq!(deliveries(&db).await, ["opened"]);
    let alert = std::iter::from_fn(|| live.try_recv().ok())
        .find_map(|message| match &message.event {
            LiveEvent::AlertUpdated { alert } => Some(alert.clone()),
            _ => None,
        })
        .expect("a live event");
    assert_eq!(alert.severity, AlertSeverity::Warning);
    assert_eq!(alert.server.as_deref(), Some("web"));
    assert_eq!(
        open_alerts(&db).await.unwrap(),
        std::slice::from_ref(&alert)
    );

    // It changes: the same alert, nothing told.
    full.details.insert("percent".into(), "95".into());
    reconcile(
        &state,
        vec![(AlertKind::DiskFull, Some(vec![full.clone()]))],
    )
    .await
    .unwrap();
    assert_eq!(
        rows(&db).await,
        [("disk_full".into(), true, json!({"percent": "95"}))]
    );
    assert_eq!(deliveries(&db).await, ["opened"]);

    // A rule that could not tell leaves it open.
    reconcile(&state, vec![(AlertKind::DiskFull, None)])
        .await
        .unwrap();
    assert!(rows(&db).await[0].1);

    // It ends: resolved, told once.
    for _ in 0..2 {
        reconcile(&state, vec![(AlertKind::DiskFull, Some(vec![]))])
            .await
            .unwrap();
    }
    assert_eq!(
        rows(&db).await,
        [("disk_full".into(), false, json!({"percent": "95"}))]
    );
    assert_eq!(journal(&db).await, ["alert_opened", "alert_resolved"]);
    assert_eq!(deliveries(&db).await, ["opened", "resolved"]);
    assert!(open_alerts(&db).await.unwrap().is_empty());

    // It starts again: a new alert.
    reconcile(&state, vec![(AlertKind::DiskFull, Some(vec![full]))])
        .await
        .unwrap();
    assert_eq!(rows(&db).await.len(), 2);
    assert_eq!(deliveries(&db).await, ["opened", "resolved", "opened"]);

    // The journal says what it was about.
    let (server, details): (Option<String>, serde_json::Value) =
        sqlx::query_as("SELECT server_name, details FROM activity ORDER BY id DESC LIMIT 1")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(server.as_deref(), Some("web"));
    assert_eq!(
        details,
        json!({"alert": "disk_full", "severity": "warning", "percent": "95"})
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_condition_that_cannot_open_keeps_an_open_alert(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let (gone, still) = (Uuid::new_v4(), Uuid::new_v4());
    let offline = |subject, opens| Condition {
        opens,
        ..condition(AlertKind::ServerOffline, subject)
    };
    reconcile(
        &state,
        vec![(AlertKind::ServerOffline, Some(vec![offline(gone, true)]))],
    )
    .await
    .unwrap();

    // The hub restarted: the alert opened before stays, no other opens.
    reconcile(
        &state,
        vec![(
            AlertKind::ServerOffline,
            Some(vec![offline(gone, false), offline(still, false)]),
        )],
    )
    .await
    .unwrap();
    assert_eq!(
        rows(&db).await,
        [("server_offline".into(), true, json!({}))]
    );
    assert_eq!(journal(&db).await, ["alert_opened"]);

    // Nothing to tell from: it stays, with what it last said.
    let stolen = condition(AlertKind::CpuSteal, still).detail("percent", 23);
    for steal in [stolen.clone(), stolen.unknown()] {
        reconcile(&state, vec![(AlertKind::CpuSteal, Some(vec![steal]))])
            .await
            .unwrap();
    }
    assert_eq!(
        rows(&db).await[1],
        ("cpu_steal".into(), true, json!({"percent": "23"}))
    );
    reconcile(&state, vec![(AlertKind::CpuSteal, Some(vec![]))])
        .await
        .unwrap();
    assert!(!rows(&db).await[1].1);

    // The server is back: resolved.
    reconcile(&state, vec![(AlertKind::ServerOffline, Some(vec![]))])
        .await
        .unwrap();
    assert_eq!(
        journal(&db).await,
        [
            "alert_opened",
            "alert_opened",
            "alert_resolved",
            "alert_resolved"
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_channel_gets_only_the_severities_it_asked_for(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, min_severity, url) \
             VALUES ($1, 'pager', 'webhook', 'critical', $2)",
    )
    .bind(Uuid::new_v4())
    .bind(secrets::seal_text(
        Column::ChannelUrl,
        "http://127.0.0.1:9/",
    ))
    .execute(&db)
    .await
    .unwrap();
    let web = Uuid::new_v4();
    reconcile(
        &state,
        vec![
            (
                AlertKind::DiskFull,
                Some(vec![condition(AlertKind::DiskFull, web)]),
            ),
            (
                AlertKind::ServerOffline,
                Some(vec![condition(AlertKind::ServerOffline, web)]),
            ),
        ],
    )
    .await
    .unwrap();
    assert_eq!(rows(&db).await.len(), 2);
    assert_eq!(deliveries(&db).await, ["opened"]);
    let open = open_alerts(&db).await.unwrap();
    assert_eq!(
        open[0].kind,
        AlertKind::ServerOffline,
        "the most severe first"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_unique_index_keeps_one_open_alert(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let web = Uuid::new_v4();
    let first = open_alert(&state, &condition(AlertKind::ServerOffline, web))
        .await
        .unwrap();
    let second = open_alert(&state, &condition(AlertKind::ServerOffline, web))
        .await
        .unwrap();
    assert!(first.is_some());
    assert!(second.is_none());
    let id = first.unwrap().id;
    assert!(resolve_alert(&state, id).await.unwrap().is_some());
    assert!(resolve_alert(&state, id).await.unwrap().is_none());
    assert_eq!(journal(&db).await.len(), 2);
}

/// Applies what a rule found; the subjects of the alerts of its kind open then.
pub(crate) async fn open_after(
    state: &AppState,
    kind: AlertKind,
    found: Vec<Condition>,
) -> Vec<Uuid> {
    reconcile(state, vec![(kind, Some(found))]).await.unwrap();
    let open = open_rows(&state.db).await.unwrap().into_iter();
    open.filter(|row| row.kind == kind.as_str())
        .map(|row| row.subject_id)
        .collect()
}

/// What the server errors rule finds at `now`.
async fn erroring(state: &AppState, now: Timestamp) -> Vec<Condition> {
    let inputs = Inputs {
        now,
        ..inputs("2026-12-14T10:00:00Z")
    };
    let found = evaluate(state, &inputs).await;
    let of_kind = found
        .into_iter()
        .find(|(k, _)| *k == AlertKind::DomainErrors);
    of_kind.unwrap().1.unwrap()
}

/// A domain of a server whose clock is `behind` the hub's, which answered an
/// error to 10 requests of 40 a minute ago; and now.
async fn failing(db: &PgPool, behind: Span) -> (AppState, Uuid, Uuid, Timestamp) {
    let state = AppState::new(db.clone(), false);
    let (shop, web) = routed(db, "shop.example.com").await;
    let now = Timestamp::now();
    let clock = now - behind;
    state.set_clock(web, clock, now);
    let routes = [served("shop.example.com", 40, 10, 1.0)];
    store_traffic(db, web, clock - Span::MINUTE, &routes)
        .await
        .unwrap();
    (state, web, shop, now)
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn server_errors_are_read_whatever_the_clock_of_the_server(db: PgPool) {
    let mut seen = Vec::new();
    // On time, behind the hub's clock, then ahead.
    for behind in [0, 6, -6] {
        let (state, _, _, now) = failing(&db, Span::minutes(behind)).await;
        let opens = async |minutes| {
            let found = erroring(&state, now + Span::minutes(minutes)).await;
            found.iter().any(|c| c.opens)
        };
        seen.push((behind, opens(0).await, opens(2).await, opens(5).await));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
    // It opens, holds, and is over once the errors are 5 minutes old.
    assert_eq!(
        seen,
        [0, 6, -6].map(|behind| (behind, true, true, false)),
        "(behind, now, 2 minutes later, 5 minutes later)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn server_errors_are_unknown_until_the_server_tells_its_clock(db: PgPool) {
    let mut seen = Vec::new();
    for behind in [6, -6] {
        let (_, web, shop, now) = failing(&db, Span::minutes(behind)).await;
        // The hub restarted with an alert open: the agent is back, without a
        // sample yet.
        let state = AppState::new(db.clone(), false);
        let open = vec![condition(AlertKind::DomainErrors, shop)];
        open_after(&state, AlertKind::DomainErrors, open).await;
        let found = erroring(&state, now).await;
        let opens = found.iter().any(|c| c.opens);
        let kept = open_after(&state, AlertKind::DomainErrors, found).await == [shop];
        // Its first sample, once the errors are over.
        let later = now + Span::minutes(5);
        state.set_clock(web, later - Span::minutes(behind), later);
        seen.push((behind, opens, kept, erroring(&state, later).await.len()));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM alerts")
            .execute(&db)
            .await
            .unwrap();
    }
    assert_eq!(
        seen,
        [6, -6].map(|behind| (behind, false, true, 0)),
        "(behind, opens an alert, keeps the open one, found once told)"
    );
}

/// A project of server `web`, named `shop`.
async fn project(db: &PgPool) -> Uuid {
    let server_id = crate::projects::tests::server(db).await;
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

async fn deployment(db: &PgPool, project_id: Uuid, status: &str, minutes_ago: i32) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, project_id, status, error, started_at) \
             VALUES ($1, $2, $3, CASE WHEN $3 = 'failed' THEN 'command_failed' END, \
                     now() - make_interval(mins => $4))",
    )
    .bind(id)
    .bind(project_id)
    .bind(status)
    .bind(minutes_ago)
    .execute(db)
    .await
    .unwrap();
    id
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_failed_deployment_holds_until_one_succeeds(db: PgPool) {
    let project_id = project(&db).await;
    assert!(deployments_failed(&db).await.unwrap().is_empty());
    deployment(&db, project_id, "succeeded", 30).await;
    let failed = deployment(&db, project_id, "failed", 20).await;
    let found = deployments_failed(&db).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, project_id);
    assert_eq!(found[0].project.as_ref().unwrap().1, "shop");
    assert_eq!(found[0].server.as_ref().unwrap().1, "web");
    assert_eq!(found[0].details["deployment_id"], failed.to_string());
    assert_eq!(found[0].details["error"], "command_failed");
    // A running one changes nothing; a success ends it.
    deployment(&db, project_id, "running", 1).await;
    assert_eq!(deployments_failed(&db).await.unwrap().len(), 1);
    deployment(&db, project_id, "succeeded", 10).await;
    assert!(deployments_failed(&db).await.unwrap().is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_backup_schedule_is_late_after_two_intervals_without_success(db: PgPool) {
    let project_id = project(&db).await;
    let now = Timestamp::now();
    sqlx::query(
        "INSERT INTO backup_schedules (project_id, frequency, at_minute, keep, on_since) \
             VALUES ($1, 'daily', 180, 7, $2)",
    )
    .bind(project_id)
    .bind(now - Span::hours(47))
    .execute(&db)
    .await
    .unwrap();
    assert!(
        backups_late(&db, now).await.unwrap().is_empty(),
        "on for 47 h"
    );
    let found = backups_late(&db, now + Span::hours(2)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, project_id);
    assert_eq!(found[0].details["frequency"], "daily");
    assert!(!found[0].details.contains_key("last_success"));

    // A success counts from its end; a failure does not.
    for (status, hours_ago) in [("succeeded", 30), ("failed", 1)] {
        sqlx::query(
            "INSERT INTO backups (id, project_id, status, trigger, finished_at) \
                 VALUES ($1, $2, $3, 'scheduled', $4)",
        )
        .bind(Uuid::new_v4())
        .bind(project_id)
        .bind(status)
        .bind(now - Span::hours(hours_ago))
        .execute(&db)
        .await
        .unwrap();
    }
    assert!(
        backups_late(&db, now + Span::hours(2))
            .await
            .unwrap()
            .is_empty()
    );
    let found = backups_late(&db, now + Span::hours(19)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].details.contains_key("last_success"));

    // Turned off: never late.
    sqlx::query("UPDATE backup_schedules SET frequency = 'off'")
        .execute(&db)
        .await
        .unwrap();
    assert!(
        backups_late(&db, now + Span::days(30))
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn evaluates_every_rule_against_the_database(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let project_id = project(&db).await;
    deployment(&db, project_id, "failed", 5).await;
    sqlx::query("UPDATE servers SET last_seen = now() - interval '1 hour'")
        .execute(&db)
        .await
        .unwrap();
    let now = Timestamp::now();
    let found = evaluate(
        &state,
        &Inputs {
            now,
            started_at: now - Span::days(1),
            thresholds: AlertThresholds {
                offline_minutes: 5,
                disk_percent: 90,
                error_percent: 5,
                scan_overdue_days: Some(30),
            },
        },
    )
    .await;
    let kinds: Vec<_> = found.iter().map(|(k, _)| *k).collect();
    assert_eq!(kinds, AlertKind::ALL, "every kind has its rule");
    let holding: Vec<_> = found
        .into_iter()
        .flat_map(|(_, c)| c.expect("every rule could tell"))
        .filter(|c| c.opens)
        .map(|c| c.kind)
        .collect();
    assert_eq!(
        holding,
        [AlertKind::ServerOffline, AlertKind::DeploymentFailed]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn prunes_alerts_resolved_long_ago(db: PgPool) {
    let alert = some_alert(AlertKind::ServerOffline);
    crate::alerts::notify::tests::insert_alert(&db, &alert).await;
    sqlx::query("UPDATE alerts SET resolved_at = now() - interval '100 days'")
        .execute(&db)
        .await
        .unwrap();
    let open = some_alert(AlertKind::DiskFull);
    crate::alerts::notify::tests::insert_alert(&db, &open).await;
    assert_eq!(
        prune(&db, Timestamp::now() - Span::days(90)).await.unwrap(),
        1
    );
    assert_eq!(rows(&db).await.len(), 1);
}

#[test]
fn journal_entries_carry_the_alert() {
    let mut alert = some_alert(AlertKind::CertExpiring);
    alert.domain = Some("shop.example.com".into());
    alert
        .details
        .insert("expires_at".into(), "2026-12-20T00:00:00Z".into());
    let entry = journal_entry(&alert, ActivityKind::AlertOpened);
    assert_eq!(entry.details["alert"], "cert_expiring");
    assert_eq!(entry.details["severity"], "warning");
    assert_eq!(entry.details["domain"], "shop.example.com");
    assert_eq!(entry.details["expires_at"], "2026-12-20T00:00:00Z");
    assert_eq!(entry.server.unwrap().name.as_deref(), Some("web"));
}
