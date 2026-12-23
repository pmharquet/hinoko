use axum::{body::Body, http::Request};
use tower::ServiceExt;

use super::*;
use crate::{
    alerts::reconcile,
    projects::tests::{server, user},
    proxy,
};

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

#[test]
fn scans_every_night_and_catches_up() {
    // Never scanned: now.
    assert!(due(None, at("2026-12-14T15:00:00Z")));
    // Scanned after last night's hour: not before the next one.
    let last = Some(at("2026-12-14T03:05:00Z"));
    assert!(!due(last, at("2026-12-14T15:00:00Z")));
    assert!(!due(last, at("2026-12-15T02:59:00Z")));
    assert!(due(last, at("2026-12-15T03:00:00Z")));
    // Offline at night: as soon as it comes back.
    assert!(due(
        Some(at("2026-12-12T20:00:00Z")),
        at("2026-12-14T15:00:00Z")
    ));
    // Before the hour, the night that counts is yesterday's.
    assert!(!due(
        Some(at("2026-12-14T03:30:00Z")),
        at("2026-12-15T01:00:00Z")
    ));
    assert!(due(
        Some(at("2026-12-14T02:30:00Z")),
        at("2026-12-15T01:00:00Z")
    ));
}

const IDLE: ScannerStatus = ScannerStatus {
    available: true,
    scanning: false,
};
const SCANNING: ScannerStatus = ScannerStatus {
    available: true,
    scanning: true,
};

#[test]
fn forgets_a_scan_lost_to_a_disconnection_but_not_forever() {
    let scanners = Scanners::default();
    let id = Uuid::new_v4();
    let asked = at("2026-12-14T03:00:00Z");
    let ask = || {
        scanners.requested(id, asked);
        scanners.set(id, Some(SCANNING));
    };
    for _ in 1..MAX_LOST {
        ask();
        assert!(scanners.gone(id));
        assert_eq!(scanners.status(id), None);
        assert_eq!(scanners.requested_at(id), None);
        // Its agent is back, scanning still or not: nothing more is lost.
        scanners.set(id, Some(SCANNING));
        assert!(scanners.gone(id));
    }
    // One too many: this one counts, so the next waits for the night.
    ask();
    scanners.gone(id);
    assert_eq!(scanners.requested_at(id), Some(asked));

    // A scan that comes through ends the row.
    scanners.answered(id);
    ask();
    scanners.gone(id);
    assert_eq!(scanners.requested_at(id), None);

    // A scan that ended keeps its request.
    ask();
    scanners.set(id, Some(IDLE));
    scanners.gone(id);
    assert_eq!(scanners.requested_at(id), Some(asked));
    assert!(!scanners.gone(id), "nothing was known");
}

fn cycle(cycle: &str, ends_on: Option<&str>, ended: bool) -> Cycle {
    Cycle {
        cycle: cycle.into(),
        ends_on: ends_on.map(|d| {
            Date::parse(d, time::macros::format_description!("[year]-[month]-[day]")).unwrap()
        }),
        ended,
    }
}

fn software(product: &str, version: &str) -> InstalledSoftware {
    InstalledSoftware {
        product: product.into(),
        version: version.into(),
    }
}

#[test]
fn flags_software_past_its_end_of_life() {
    let cycles = HashMap::from([
        (
            "php".to_owned(),
            vec![
                cycle("8.1", Some("2025-12-31"), false),
                cycle("8.4", Some("2028-12-31"), false),
                cycle("7", None, true),
                cycle("7.4", Some("2022-11-28"), false),
            ],
        ),
        (
            "debian".to_owned(),
            vec![cycle("12", Some("2028-06-10"), false)],
        ),
    ]);
    let today = time::macros::date!(2026 - 12 - 14);
    let found = past_end_of_life(
        &[
            software("php", "7.4.33"),
            software("php", "8.4.1"),
            software("php", "8.1"),
            software("php", "8.10.1"),
            software("debian", "12.5"),
            software("nodejs", "16"),
        ],
        false,
        &cycles,
        today,
    );
    assert_eq!(
        found,
        vec![
            // The longest cycle counts: 7.4, not 7.
            EndOfLife {
                product: "php".into(),
                version: "7.4.33".into(),
                cycle: Some("7.4".into()),
                ended_on: Some(time::macros::date!(2022 - 11 - 28)),
            },
            EndOfLife {
                product: "php".into(),
                version: "8.1".into(),
                cycle: Some("8.1".into()),
                ended_on: Some(time::macros::date!(2025 - 12 - 31)),
            },
        ]
    );
    // The scanner's word counts for a system the feed does not know yet.
    let found = past_end_of_life(
        &[software("debian", "9.13"), software("php", "8.4.1")],
        true,
        &cycles,
        today,
    );
    assert_eq!(
        found,
        vec![EndOfLife {
            product: "debian".into(),
            version: "9.13".into(),
            cycle: None,
            ended_on: None,
        }]
    );
}

#[test]
fn a_location_keeps_its_subject() {
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    assert_eq!(subject(a, "host"), subject(a, "host"));
    assert_ne!(subject(a, "host"), subject(b, "host"));
    assert_ne!(subject(a, "host"), subject(a, "image:nginx:1.25"));
}

fn alert(kind: AlertKind, details: &[(&str, &str)]) -> hinoko_protocol::Alert {
    hinoko_protocol::Alert {
        id: Uuid::nil(),
        kind,
        severity: kind.severity(),
        server_id: None,
        server: Some("web".into()),
        project_id: None,
        project: Some("shop".into()),
        domain_id: None,
        domain: None,
        details: details
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        opened_at: Timestamp::now(),
        resolved_at: None,
    }
}

#[test]
fn notifications_say_what_and_where() {
    assert_eq!(
        summary(&alert(
            AlertKind::VulnerabilityExploited,
            &[
                ("location", "host"),
                ("count", "1"),
                ("vulnerabilities", "CVE-2024-3094")
            ]
        )),
        "Exploited vulnerability CVE-2024-3094 in the system packages on web"
    );
    assert_eq!(
        summary(&alert(
            AlertKind::VulnerabilityCritical,
            &[
                ("location", "image"),
                ("image", "nginx:1.25"),
                ("count", "4"),
                ("vulnerabilities", "CVE-1, CVE-2, CVE-3")
            ]
        )),
        "4 critical vulnerabilities with a fix in image nginx:1.25 on web"
    );
    assert_eq!(
        summary(&alert(
            AlertKind::VulnerabilityCritical,
            &[
                ("location", "project"),
                ("count", "1"),
                ("vulnerabilities", "CVE-1")
            ]
        )),
        "Critical vulnerability CVE-1 with a fix in project shop on web"
    );
}

fn finding(id: &str, severity: VulnSeverity, fixed: Option<&str>) -> hinoko_protocol::VulnFinding {
    hinoko_protocol::VulnFinding {
        id: id.into(),
        package: "pkg".into(),
        installed: "1.0".into(),
        fixed: fixed.map(Into::into),
        severity,
        title: None,
        file: None,
    }
}

fn located(location: VulnLocation, findings: Vec<hinoko_protocol::VulnFinding>) -> ScannedLocation {
    ScannedLocation {
        location,
        error: None,
        os: Some("debian 12.5".into()),
        os_end_of_life: false,
        packages: 120,
        files: Vec::new(),
        containers: vec!["web-1".into()],
        software: vec![software("php", "7.4.33")],
        findings,
        left_out: 12,
    }
}

async fn project(db: &PgPool, server_id: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state) \
             VALUES ($1, $2, 'shop', '/srv/shop', 'ready')",
    )
    .bind(id)
    .bind(server_id)
    .execute(db)
    .await
    .unwrap();
    id
}

async fn call(state: &AppState) -> (StatusCode, serde_json::Value) {
    let app = router()
        .with_state(state.clone())
        .layer(axum::Extension(user()));
    let res = app
        .oneshot(
            Request::builder()
                .uri("/vulnerabilities")
                .body(Body::empty())
                .unwrap(),
        )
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
async fn keeps_the_last_scan_rated_and_alerts_on_it(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();
    let id = server(&db).await;
    let shop = project(&db, id).await;
    let (status, body) = call(&state).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["servers"][0]["scanned_at"], serde_json::Value::Null);
    assert_eq!(body["servers"][0]["supported"], false);
    assert_eq!(body["feeds"].as_array().unwrap().len(), 3);

    let sources = vuln_feeds::tests::fixture_sources().await;
    for feed in hinoko_protocol::VulnFeed::ALL {
        let _ = vuln_feeds::refresh(&db, &sources, feed).await;
    }
    let scan = VulnerabilityScan {
        scanned_at: at("2026-12-14T03:00:00Z"),
        scanner_version: Some("0.77.0".into()),
        images_error: None,
        locations: vec![
            located(
                VulnLocation::Host,
                vec![
                    finding("CVE-2023-0001", VulnSeverity::Low, None),
                    finding("CVE-2021-23337", VulnSeverity::High, Some("4.17.21")),
                    finding("CVE-2024-3094", VulnSeverity::Critical, Some("5.6.2")),
                ],
            ),
            located(
                VulnLocation::Image {
                    image: "nginx:1.25".into(),
                },
                vec![finding(
                    "CVE-2023-0002",
                    VulnSeverity::Critical,
                    Some("1.2"),
                )],
            ),
            located(
                VulnLocation::Project { project_id: shop },
                vec![finding("CVE-2023-0003", VulnSeverity::Critical, None)],
            ),
            // Removed since: left out.
            located(
                VulnLocation::Project {
                    project_id: Uuid::new_v4(),
                },
                vec![],
            ),
        ],
    };
    scanned(&state, id, scan.clone()).await;
    assert!(matches!(
        live.recv().await.unwrap().event,
        LiveEvent::VulnerabilitiesChanged
    ));

    let today = time::macros::date!(2026 - 12 - 14);
    let overview = read_overview(&state, today).await.unwrap();
    let server = &overview.servers[0];
    assert_eq!(server.scanned_at, Some(scan.scanned_at));
    assert_eq!(server.scanner_version.as_deref(), Some("0.77.0"));
    assert_eq!(server.locations.len(), 3);
    let host = &server.locations[0];
    assert_eq!(host.location, VulnLocation::Host);
    assert_eq!(host.packages, 120);
    assert_eq!(host.left_out, 12);
    assert_eq!(host.containers, vec!["web-1".to_owned()]);
    // Exploited first, then by severity.
    let ids: Vec<&str> = host.vulnerabilities.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, ["CVE-2024-3094", "CVE-2021-23337", "CVE-2023-0001"]);
    assert_eq!(
        host.vulnerabilities[0].exploited_since,
        Some(time::macros::date!(2024 - 04 - 01))
    );
    assert_eq!(host.vulnerabilities[0].epss, Some(0.84));
    assert_eq!(host.vulnerabilities[1].exploited_since, None);
    assert_eq!(host.vulnerabilities[2].epss, None);
    assert_eq!(
        host.end_of_life,
        vec![EndOfLife {
            product: "php".into(),
            version: "7.4.33".into(),
            cycle: Some("7.4".into()),
            ended_on: Some(time::macros::date!(2022 - 11 - 28)),
        }]
    );
    assert_eq!(
        server.locations[2].location,
        VulnLocation::Project { project_id: shop }
    );

    // An older scan, sent again after a reconnection, changes nothing.
    let mut older = scan.clone();
    older.scanned_at = at("2026-12-13T03:00:00Z");
    older.locations.truncate(1);
    assert!(!store(&db, id, older).await.unwrap());
    assert_eq!(
        read_overview(&state, today).await.unwrap().servers[0]
            .locations
            .len(),
        3
    );

    // The exploited one alerts on the system; the critical one with a
    // fix on the image; the project's has no fix.
    let (exploited, critical) = alerts(&db).await.unwrap();
    assert_eq!(exploited.len(), 1);
    assert_eq!(exploited[0].details["location"], "host");
    assert_eq!(exploited[0].details["vulnerabilities"], "CVE-2024-3094");
    assert_eq!(critical.len(), 1);
    assert_eq!(critical[0].details["image"], "nginx:1.25");
    assert_eq!(critical[0].details["count"], "1");
    reconcile(
        &state,
        vec![
            (AlertKind::VulnerabilityExploited, Some(exploited)),
            (AlertKind::VulnerabilityCritical, Some(critical)),
        ],
    )
    .await
    .unwrap();
    let open: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, severity FROM alerts WHERE resolved_at IS NULL ORDER BY kind")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(
        open,
        [
            ("vulnerability_critical".to_owned(), "warning".to_owned()),
            ("vulnerability_exploited".to_owned(), "critical".to_owned())
        ]
    );

    // Fixed at the next scan: the alerts resolve.
    let mut fixed = scan;
    fixed.scanned_at = at("2026-12-15T03:00:00Z");
    fixed.locations.iter_mut().for_each(|l| l.findings.clear());
    assert!(store(&db, id, fixed).await.unwrap());
    let (exploited, critical) = alerts(&db).await.unwrap();
    assert!(exploited.is_empty() && critical.is_empty());
    reconcile(
        &state,
        vec![
            (AlertKind::VulnerabilityExploited, Some(exploited)),
            (AlertKind::VulnerabilityCritical, Some(critical)),
        ],
    )
    .await
    .unwrap();
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts WHERE resolved_at IS NULL")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(open, 0);

    // Removing the server forgets its scan.
    sqlx::query("DELETE FROM servers WHERE id = $1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_locations")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// Opens and resolves the vulnerability alerts, as the alerts loop does.
async fn evaluate(state: &AppState) {
    let (exploited, critical) = alerts(&state.db).await.unwrap();
    reconcile(
        state,
        vec![
            (AlertKind::VulnerabilityExploited, Some(exploited)),
            (AlertKind::VulnerabilityCritical, Some(critical)),
        ],
    )
    .await
    .unwrap();
}

async fn alert_ids(db: &PgPool, resolved: bool) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM alerts WHERE (resolved_at IS NOT NULL) = $1 ORDER BY id")
        .bind(resolved)
        .fetch_all(db)
        .await
        .unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_failed_scan_keeps_what_the_last_one_found(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = server(&db).await;
    let sources = vuln_feeds::tests::fixture_sources().await;
    for feed in hinoko_protocol::VulnFeed::ALL {
        let _ = vuln_feeds::refresh(&db, &sources, feed).await;
    }
    let nginx = VulnLocation::Image {
        image: "nginx:1.25".into(),
    };
    let scan = VulnerabilityScan {
        scanned_at: at("2026-12-14T03:00:00Z"),
        scanner_version: Some("0.77.0".into()),
        images_error: None,
        locations: vec![
            located(
                VulnLocation::Host,
                vec![finding(
                    "CVE-2024-3094",
                    VulnSeverity::Critical,
                    Some("5.6.2"),
                )],
            ),
            located(
                nginx.clone(),
                vec![finding(
                    "CVE-2023-0002",
                    VulnSeverity::Critical,
                    Some("1.2"),
                )],
            ),
        ],
    };
    assert!(store(&db, id, scan).await.unwrap());
    evaluate(&state).await;
    let opened = alert_ids(&db, false).await;
    assert_eq!(opened.len(), 2);

    // The next night, Trivy cannot download its database and the images
    // in use cannot be listed.
    let failing = VulnerabilityScan {
        scanned_at: at("2026-12-15T03:00:00Z"),
        scanner_version: None,
        images_error: Some("Docker is not available".into()),
        locations: vec![failed(VulnLocation::Host, "cannot download the database")],
    };
    assert!(store(&db, id, failing.clone()).await.unwrap());
    let today = time::macros::date!(2026 - 12 - 15);
    let check = |overview: VulnerabilityOverview| {
        let locations = &overview.servers[0].locations;
        assert_eq!(locations.len(), 2);
        let host = &locations[0];
        assert_eq!(host.location, VulnLocation::Host);
        assert_eq!(host.error.as_deref(), Some("cannot download the database"));
        assert_eq!(host.os.as_deref(), Some("debian 12.5"));
        assert_eq!(host.packages, 120);
        assert_eq!(host.left_out, 12);
        let ids: Vec<&str> = host.vulnerabilities.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2024-3094"]);
        let image = &locations[1];
        assert_eq!(image.location, nginx);
        assert_eq!(image.error.as_deref(), Some("Docker is not available"));
        assert_eq!(image.containers, vec!["web-1".to_owned()]);
        let ids: Vec<&str> = image
            .vulnerabilities
            .iter()
            .map(|v| v.id.as_str())
            .collect();
        assert_eq!(ids, ["CVE-2023-0002"]);
    };
    check(read_overview(&state, today).await.unwrap());
    // Their alerts stay open: none resolves, so none opens again.
    evaluate(&state).await;
    assert_eq!(alert_ids(&db, false).await, opened);
    assert!(alert_ids(&db, true).await.is_empty());

    // Failing again keeps them again.
    let mut again = failing;
    again.scanned_at = at("2026-12-16T03:00:00Z");
    assert!(store(&db, id, again).await.unwrap());
    check(read_overview(&state, today).await.unwrap());

    // A scan that works replaces them: the image is no longer in use.
    let working = VulnerabilityScan {
        scanned_at: at("2026-12-17T03:00:00Z"),
        scanner_version: Some("0.77.0".into()),
        images_error: None,
        locations: vec![located(VulnLocation::Host, Vec::new())],
    };
    assert!(store(&db, id, working).await.unwrap());
    let overview = read_overview(&state, today).await.unwrap();
    let locations = &overview.servers[0].locations;
    assert_eq!(locations.len(), 1);
    assert_eq!(locations[0].error, None);
    assert!(locations[0].vulnerabilities.is_empty());
    evaluate(&state).await;
    assert!(alert_ids(&db, false).await.is_empty());
    let findings: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_findings")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(findings, 0);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn scans_on_demand_only_where_a_scanner_can_run(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = server(&db).await;
    let app = router()
        .with_state(state.clone())
        .layer(axum::Extension(user()));
    let post = |server_id: Uuid| {
        Request::builder()
            .method("POST")
            .uri("/vulnerabilities/scan")
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"server_id":"{server_id}"}}"#)))
            .unwrap()
    };
    let res = app.clone().oneshot(post(Uuid::new_v4())).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    // Offline.
    let res = app.clone().oneshot(post(id)).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // An agent that cannot scan.
    let (tx, mut sent) = tokio::sync::mpsc::unbounded_channel();
    let link = std::sync::Arc::new(crate::agents::link::AgentLink::new(tx));
    state.attach_agent(id, link.clone());
    proxy::announced(&state, id, proxy::Capabilities::default());
    let res = app.clone().oneshot(post(id)).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("scanner_unsupported"));

    // One that can: it is asked, with the server's projects.
    proxy::announced(
        &state,
        id,
        proxy::Capabilities {
            vulnerabilities: true,
            ..proxy::Capabilities::default()
        },
    );
    let shop = project(&db, id).await;

    // Its agent finds no scanner: a scan stays due.
    let refusing = {
        let link = link.clone();
        tokio::spawn(async move {
            let Some(hinoko_protocol::HubMessage::Request { id, .. }) = sent.recv().await else {
                panic!("no request");
            };
            link.resolve(
                id,
                AgentReply::Error {
                    code: AgentError::NotFound,
                    message: "no scanner".into(),
                },
            );
            sent
        })
    };
    let res = app.clone().oneshot(post(id)).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("scanner_missing"));
    sent = refusing.await.unwrap();
    assert_eq!(state.scanners.requested_at(id), None);

    let answering = {
        let link = link.clone();
        tokio::spawn(async move {
            let Some(hinoko_protocol::HubMessage::Request { id, request }) = sent.recv().await
            else {
                panic!("no request");
            };
            let AgentRequest::ScanVulnerabilities {
                projects,
                one_off,
                exploited,
            } = request
            else {
                panic!("not a scan: {request:?}");
            };
            assert!(!one_off);
            assert!(exploited.is_empty(), "no catalog yet");
            link.resolve(id, AgentReply::ScanStarted);
            (projects, sent)
        })
    };
    let res = app.clone().oneshot(post(id)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (projects, mut sent) = answering.await.unwrap();
    assert_eq!(
        projects,
        vec![ScanProject {
            id: shop,
            path: "/srv/shop".into()
        }]
    );
    assert_eq!(
        state.scanners.status(id),
        Some(ScannerStatus {
            available: true,
            scanning: true
        })
    );
    assert!(state.scanners.requested_at(id).is_some());

    // No scanner, and an agent that scans in a temporary one: a one-off
    // scan runs, without the scanner. The catalog came meanwhile: the
    // agent is told what is exploited.
    sqlx::query(
        "INSERT INTO kev_vulnerabilities (cve, name, added_on) \
             VALUES ('CVE-2021-0001', 'old', '2021-11-03'), ('CVE-2024-3094', 'xz', '2024-04-01')",
    )
    .execute(&db)
    .await
    .unwrap();
    state.scanners.set(id, Some(ScannerStatus::default()));
    proxy::announced(
        &state,
        id,
        proxy::Capabilities {
            vulnerabilities: true,
            one_off_scans: true,
            ..proxy::Capabilities::default()
        },
    );
    let (status, body) = call(&state).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["servers"][0]["one_off"], true);
    let answering = {
        let link = link.clone();
        tokio::spawn(async move {
            let Some(hinoko_protocol::HubMessage::Request { id, request }) = sent.recv().await
            else {
                panic!("no request");
            };
            let AgentRequest::ScanVulnerabilities {
                one_off, exploited, ..
            } = request
            else {
                panic!("not a scan: {request:?}");
            };
            assert_eq!(exploited, ["CVE-2024-3094", "CVE-2021-0001"]);
            link.resolve(id, AgentReply::ScanStarted);
            one_off
        })
    };
    let one_off = Request::builder()
        .method("POST")
        .uri("/vulnerabilities/scan")
        .header("content-type", "application/json")
        .body(Body::from(format!(
            r#"{{"server_id":"{id}","one_off":true}}"#
        )))
        .unwrap();
    let res = app.clone().oneshot(one_off).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(answering.await.unwrap());
    assert_eq!(
        state.scanners.status(id),
        Some(ScannerStatus {
            available: false,
            scanning: true
        })
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_scan_lost_to_a_disconnection_is_asked_again(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = server(&db).await;
    let found = |scanned_at| VulnerabilityScan {
        scanned_at,
        scanner_version: None,
        locations: vec![located(VulnLocation::Host, Vec::new())],
        images_error: None,
    };
    let earlier = Timestamp::now() - time::Duration::days(2);
    scanned(&state, id, found(earlier)).await;
    sqlx::query("UPDATE vulnerability_scans SET received_at = received_at - INTERVAL '2 days'")
        .execute(&db)
        .await
        .unwrap();
    let last = async || -> (Timestamp, Timestamp) {
        sqlx::query_as("SELECT scanned_at, received_at FROM vulnerability_scans")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let before = last().await;

    // An agent that starts every scan asked.
    let (tx, mut sent) = tokio::sync::mpsc::unbounded_channel();
    let link = std::sync::Arc::new(crate::agents::link::AgentLink::new(tx));
    state.attach_agent(id, link.clone());
    proxy::announced(
        &state,
        id,
        proxy::Capabilities {
            vulnerabilities: true,
            ..proxy::Capabilities::default()
        },
    );
    tokio::spawn(async move {
        while let Some(message) = sent.recv().await {
            if let hinoko_protocol::HubMessage::Request { id, .. } = message {
                link.resolve(id, AgentReply::ScanStarted);
            }
        }
    });
    // Whether the agent is asked to scan once it says its scanner is idle.
    let asked = async || {
        state.scanners.set(id, Some(IDLE));
        scan_if_due(&state, id).await;
        state.scanners.status(id) == Some(SCANNING)
    };
    for _ in 0..MAX_LOST {
        assert!(asked().await);
        assert!(!asked().await, "one at a time");
        state.scanners.set(id, Some(SCANNING));
        disconnected(&state, id);
    }
    assert!(!asked().await, "left for the next night");
    assert_eq!(last().await, before, "the last scan keeps its dates");

    // A scan that comes through is not asked again, disconnected or not.
    scanned(&state, id, found(Timestamp::now())).await;
    state.scanners.set(id, Some(SCANNING));
    disconnected(&state, id);
    assert!(!asked().await);
}

fn overdue_inputs(scan_overdue_days: Option<u32>) -> Inputs {
    let now = Timestamp::now();
    Inputs {
        now,
        started_at: now - time::Duration::days(1),
        thresholds: hinoko_protocol::AlertThresholds {
            offline_minutes: 5,
            disk_percent: 90,
            error_percent: 5,
            scan_overdue_days,
        },
    }
}

/// Opens and resolves **Scan overdue**, as the alerts loop does.
async fn evaluate_overdue(state: &AppState, scan_overdue_days: Option<u32>) -> Vec<Condition> {
    let found = overdue(&state.db, &overdue_inputs(scan_overdue_days))
        .await
        .unwrap();
    reconcile(state, vec![(AlertKind::ScanOverdue, Some(found.clone()))])
        .await
        .unwrap();
    found
}

async fn set_reminder_of(state: &AppState, server_id: Uuid, enabled: bool) -> serde_json::Value {
    let app = router()
        .with_state(state.clone())
        .layer(axum::Extension(user()));
    let res = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/vulnerabilities/reminder")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"server_id":"{server_id}","enabled":{enabled}}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_scan_is_overdue_until_one_succeeds(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = server(&db).await;

    // Watched from when it was added: not overdue yet, even with an old
    // successful scan from before this alert shipped.
    let old = VulnerabilityScan {
        scanned_at: at("2026-01-01T03:00:00Z"),
        scanner_version: None,
        images_error: None,
        locations: vec![located(VulnLocation::Host, Vec::new())],
    };
    assert!(store(&db, id, old).await.unwrap());
    sqlx::query("UPDATE vulnerability_scans SET succeeded_at = now() - interval '300 days'")
        .execute(&db)
        .await
        .unwrap();
    assert!(evaluate_overdue(&state, Some(30)).await.is_empty());

    // 40 days on: overdue, with the last success.
    sqlx::query("UPDATE servers SET scan_reminder_since = now() - interval '40 days'")
        .execute(&db)
        .await
        .unwrap();
    let found = evaluate_overdue(&state, Some(30)).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, id);
    assert_eq!(found[0].details["days"], "30");
    assert!(found[0].details.contains_key("last_success"));
    let opened = alert_ids(&db, false).await;
    assert_eq!(opened.len(), 1);
    // Not before the threshold.
    assert!(evaluate_overdue(&state, Some(60)).await.is_empty());
    assert_eq!(alert_ids(&db, true).await, opened);
    assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);
    let opened = alert_ids(&db, false).await;

    // A failed scan does not resolve it.
    let failing = VulnerabilityScan {
        scanned_at: at("2026-12-15T03:00:00Z"),
        scanner_version: None,
        images_error: Some("cannot start the scanner".into()),
        locations: vec![failed(VulnLocation::Host, "cannot start the scanner")],
    };
    assert!(store(&db, id, failing).await.unwrap());
    assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);
    assert_eq!(alert_ids(&db, false).await, opened);

    // A successful one does.
    let working = VulnerabilityScan {
        scanned_at: at("2026-12-16T03:00:00Z"),
        scanner_version: Some("0.77.0".into()),
        images_error: None,
        locations: vec![located(VulnLocation::Host, Vec::new())],
    };
    assert!(store(&db, id, working).await.unwrap());
    assert!(evaluate_overdue(&state, Some(30)).await.is_empty());
    assert!(alert_ids(&db, false).await.is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_overdue_reminder_turns_off_for_a_server_or_the_workspace(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = server(&db).await;
    let never: Uuid = sqlx::query_scalar(
        "INSERT INTO servers (id, name, hostname, os, cpu_cores, memory_total, disk_total, \
                 agent_version, last_seen) \
             VALUES ($1, 'test', 'test', 'Linux', 1, 1, 1, '0.1.0', now()) RETURNING id",
    )
    .bind(Uuid::new_v4())
    .fetch_one(&db)
    .await
    .unwrap();
    sqlx::query("UPDATE servers SET scan_reminder_since = now() - interval '40 days'")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 2);

    // Off for one server: its alert resolves.
    let answer = set_reminder_of(&state, never, false).await;
    assert_eq!(answer["server_id"], never.to_string());
    assert_eq!(answer["reminder"], false);
    let found = evaluate_overdue(&state, Some(30)).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject_id, id);
    let open: Vec<Uuid> =
        sqlx::query_scalar("SELECT subject_id FROM alerts WHERE resolved_at IS NULL")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(open, [id]);
    // Back on: counted from now.
    assert_eq!(set_reminder_of(&state, never, true).await["reminder"], true);
    assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);
    // On again while on: it keeps counting from before.
    set_reminder_of(&state, id, true).await;
    assert_eq!(evaluate_overdue(&state, Some(30)).await.len(), 1);

    // Off for the workspace: every one resolves.
    assert!(evaluate_overdue(&state, None).await.is_empty());
    assert!(alert_ids(&db, false).await.is_empty());
}

async fn send(
    state: &AppState,
    user: &CurrentUser,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> StatusCode {
    let app = router()
        .with_state(state.clone())
        .layer(axum::Extension(user.clone()));
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    app.oneshot(request).await.unwrap().status()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn dismissed_findings_stay_marked_and_open_no_alert(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let ada = user();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(ada.id)
    .execute(&db)
    .await
    .unwrap();
    let id = server(&db).await;
    let nginx = VulnLocation::Image {
        image: "nginx:1.25".into(),
    };
    let scan = VulnerabilityScan {
        scanned_at: at("2026-12-14T03:00:00Z"),
        scanner_version: None,
        images_error: None,
        locations: vec![
            located(
                VulnLocation::Host,
                vec![
                    finding("CVE-2023-0001", VulnSeverity::Critical, Some("1.1")),
                    finding("CVE-2023-0002", VulnSeverity::Critical, Some("1.1")),
                ],
            ),
            located(
                nginx.clone(),
                vec![finding(
                    "CVE-2023-0001",
                    VulnSeverity::Critical,
                    Some("1.1"),
                )],
            ),
        ],
    };
    assert!(store(&db, id, scan.clone()).await.unwrap());
    let critical_ids = |critical: &[Condition]| -> Vec<String> {
        critical
            .iter()
            .map(|c| c.details["vulnerabilities"].clone())
            .collect()
    };

    // A false positive on the system only.
    let dismissal = serde_json::json!({
        "vulnerability": "CVE-2023-0001",
        "package": "pkg",
        "place": {"server_id": id, "location": {"kind": "host"}},
        "reason": "false_positive",
        "note": "  backported by Debian  ",
    });
    let post = |body| {
        send(
            &state,
            &ada,
            "POST",
            "/vulnerabilities/dismissals",
            Some(body),
        )
    };
    assert_eq!(post(dismissal.clone()).await, StatusCode::NO_CONTENT);
    let (_, critical) = alerts(&db).await.unwrap();
    assert_eq!(critical_ids(&critical), ["CVE-2023-0002", "CVE-2023-0001"]);
    let today = time::macros::date!(2026 - 12 - 14);
    let overview = read_overview(&state, today).await.unwrap();
    let host = &overview.servers[0].locations[0];
    // Dismissed ones last.
    assert_eq!(host.vulnerabilities[0].id, "CVE-2023-0002");
    assert_eq!(host.vulnerabilities[0].dismissal, None);
    let mark = host.vulnerabilities[1].dismissal.clone().unwrap();
    assert_eq!(mark.reason, DismissalReason::FalsePositive);
    assert_eq!(mark.note.as_deref(), Some("backported by Debian"));
    assert_eq!(mark.by.as_deref(), Some("ada"));
    assert!(!mark.everywhere);
    assert_eq!(
        overview.servers[0].locations[1].vulnerabilities[0].dismissal,
        None
    );

    // Marked again: replaced, not added.
    let mut again = dismissal.clone();
    again["reason"] = "accepted_risk".into();
    again["note"] = serde_json::Value::Null;
    assert_eq!(post(again).await, StatusCode::NO_CONTENT);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_dismissals")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // Everywhere: the image's opens no alert either, and the mark
    // outlives the next scan.
    let everywhere = serde_json::json!({
        "vulnerability": "CVE-2023-0001",
        "package": "pkg",
        "place": null,
        "reason": "not_affected",
    });
    assert_eq!(post(everywhere).await, StatusCode::NO_CONTENT);
    let mut next = scan;
    next.scanned_at = at("2026-12-15T03:00:00Z");
    assert!(store(&db, id, next).await.unwrap());
    let (_, critical) = alerts(&db).await.unwrap();
    assert_eq!(critical_ids(&critical), ["CVE-2023-0002"]);
    let overview = read_overview(&state, today).await.unwrap();
    let locations = &overview.servers[0].locations;
    // The location's own mark comes before the one of every location.
    let host_mark = locations[0].vulnerabilities[1].dismissal.clone().unwrap();
    assert_eq!(host_mark.reason, DismissalReason::AcceptedRisk);
    let image_mark = locations[1].vulnerabilities[0].dismissal.clone().unwrap();
    assert!(image_mark.everywhere);

    // Reopened: the image alerts again, and the journal tells both.
    let uri = format!("/vulnerabilities/dismissals/{}", image_mark.id);
    assert_eq!(
        send(&state, &ada, "DELETE", &uri, None).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&state, &ada, "DELETE", &uri, None).await,
        StatusCode::NOT_FOUND
    );
    let (_, critical) = alerts(&db).await.unwrap();
    assert_eq!(critical_ids(&critical), ["CVE-2023-0002", "CVE-2023-0001"]);
    let journal: Vec<(String, Option<Uuid>, serde_json::Value)> =
        sqlx::query_as("SELECT kind, server_id, details FROM activity ORDER BY id")
            .fetch_all(&db)
            .await
            .unwrap();
    let kinds: Vec<&str> = journal.iter().map(|j| j.0.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "vulnerability_dismissed",
            "vulnerability_dismissed",
            "vulnerability_dismissed",
            "vulnerability_reopened"
        ]
    );
    assert_eq!(journal[0].1, Some(id));
    assert_eq!(journal[0].2["location"], "host");
    assert_eq!(journal[0].2["note"], "backported by Debian");
    assert_eq!(journal[3].1, None);
    assert_eq!(journal[3].2["everywhere"], "true");

    // Refused: no package, a server that is not there.
    let mut invalid = dismissal.clone();
    invalid["package"] = " ".into();
    assert_eq!(post(invalid).await, StatusCode::BAD_REQUEST);
    let mut elsewhere = dismissal;
    elsewhere["place"]["server_id"] = Uuid::new_v4().to_string().into();
    assert_eq!(post(elsewhere).await, StatusCode::NOT_FOUND);

    // Removing the server forgets its marks.
    sqlx::query("DELETE FROM servers WHERE id = $1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM vulnerability_dismissals")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
