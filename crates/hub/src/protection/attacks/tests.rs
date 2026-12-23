use std::path::PathBuf;

use axum::{body::Body, http::Request};
use tower::ServiceExt;

use super::*;
use crate::alerts::tests::open_after;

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
        with(event(now, AttackKind::HttpScanner, "2001:DB8::2"), |e| {
            e.path = Some(format!("/{}", "a".repeat(400)));
            e.host = Some("Shop.Example.com".into());
        }),
    ];
    let stored = checked(server, &events);
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].address, "203.0.113.7");
    assert_eq!(stored[1].address, "2001:db8::2");
    assert_eq!(
        stored[1].path.as_ref().unwrap().chars().count(),
        MAX_ATTACK_PATH
    );
    assert_eq!(stored[1].host.as_deref(), Some("shop.example.com"));
    // The hub tells only its own kinds.
    let stored = checked(None, &events);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].kind, AttackKind::HubSignIn);
}

const fn minutes(count: i64) -> time::Duration {
    time::Duration::minutes(count)
}

/// How long before `now` attempts dated `dates` are kept, once the hub knows
/// their clock is `behind` its own.
fn ago(behind: time::Duration, now: Timestamp, dates: &[Timestamp]) -> Vec<time::Duration> {
    let events: Vec<_> = dates
        .iter()
        .map(|at| event(*at, AttackKind::SshPassword, "203.0.113.7"))
        .collect();
    let mut stored = checked(Some(Uuid::nil()), &events);
    on_hub_clock(&mut stored, behind, now);
    stored.iter().map(|a| now - a.at).collect()
}

const YEAR: time::Duration = time::Duration::days(365);

fn last_date() -> Timestamp {
    "9999-12-31T23:59:59Z".parse().unwrap()
}

#[test]
fn attempts_keep_their_spacing_on_the_hubs_clock() {
    let now = Timestamp::now();
    let spaced = [minutes(50), minutes(5), minutes(0)];
    // On time, and ahead by minutes, a year, or as far as a date goes.
    for gap in [minutes(0), minutes(20), YEAR, last_date() - now] {
        let dates = spaced.map(|ago| now + gap - ago);
        assert_eq!(ago(-gap, now, &dates), spaced, "{gap} ahead");
    }
    // Behind: read on that clock, so left as they are.
    let dates = spaced.map(|ago| now - minutes(15) - ago);
    assert_eq!(
        ago(minutes(15), now, &dates),
        spaced.map(|ago| ago + minutes(15))
    );
}

/// The clock was set back before the agent was back: some of the attempts it
/// dated are ahead of the hub, the others are not, and none lands on another.
#[test]
fn attempts_dated_before_a_clock_was_set_back_keep_their_spacing() {
    let now = Timestamp::now();
    for (gap, away) in [(minutes(30), 60), (minutes(60), 120)] {
        let made: Vec<_> = (0..=away / 2).map(|n| minutes(2 * n)).collect();
        let dates: Vec<_> = made.iter().map(|ago| now + gap - *ago).collect();
        // Set right, still a minute ahead, or behind: the last attempt is then
        // at the server's own time, as its dates are read on its clock.
        for behind in [-1, 0, 1, 15].map(minutes) {
            let late = behind.max(minutes(0));
            let wanted: Vec<_> = made.iter().map(|ago| *ago + late).collect();
            assert_eq!(
                ago(behind, now, &dates),
                wanted,
                "{gap} ahead, then {behind} behind"
            );
        }
    }
}

#[test]
fn attempts_days_old_are_never_brought_together() {
    let now = Timestamp::now();
    let days = [4, 5, 6].map(time::Duration::days);
    let gaps = [time::Duration::milliseconds(20), minutes(60), YEAR];
    let seen = gaps.map(|gap| ago(-gap, now, &days.map(|ago| now + gap - ago)));
    assert_eq!(seen, gaps.map(|_| days.to_vec()));
}

/// Dated before the clock went ahead as far as a date goes: moved as far back
/// as 1970, never to a later date than their own.
#[test]
fn attempts_move_back_to_a_date_postgres_holds() {
    let now = Timestamp::now();
    let first: Timestamp = "0000-01-01T00:00:00Z".parse().unwrap();
    for behind in [minutes(0), now - last_date()] {
        assert_eq!(
            ago(behind, now, &[first, now, last_date()]),
            [now - first, now - Timestamp::UNIX_EPOCH, minutes(0)]
        );
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn stores_attempts_of_any_date(db: PgPool) {
    let web = server(&db).await;
    let now = Timestamp::now();
    let first = "0000-01-01T00:00:00Z".parse().unwrap();
    let events = [first, now, last_date()].map(|at| event(at, AttackKind::SshPassword, "::1"));
    store(&db, Some(web), &events, now).await.unwrap();
    let kept: Vec<Timestamp> = sqlx::query_scalar("SELECT at FROM attack_events ORDER BY at")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(kept[..2], [first, Timestamp::UNIX_EPOCH]);
    assert!((now - kept[2]).abs() < time::Duration::SECOND);
}

#[test]
fn holds_the_attempts_of_a_server_until_its_clock_is_told() {
    let attacks = Attacks::default();
    let (web, db) = (Uuid::new_v4(), Uuid::new_v4());
    let batch = vec![event(Timestamp::now(), AttackKind::SshPassword, "203.0.113.7"); 3];
    attacks.hold(web, &batch);
    attacks.hold(web, &batch);
    attacks.hold(db, &batch);
    let held = |server| attacks.undated.lock().unwrap().get(&server).map(Vec::len);
    assert_eq!((held(web), held(db)), (Some(6), Some(3)));
    // An agent that never samples fills no more than this.
    let batch = vec![batch[0].clone(); MAX_ATTACK_EVENTS];
    for _ in 0..=MOST_PENDING / MAX_ATTACK_EVENTS {
        attacks.hold(web, &batch);
    }
    assert_eq!(held(web), Some(MOST_PENDING));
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

/// A server of that name.
async fn named(db: &PgPool, name: &str) -> Uuid {
    let id = server(db).await;
    sqlx::query("UPDATE servers SET name = $2 WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(db)
        .await
        .unwrap();
    id
}

fn geoip_fixture(name: &str) -> (GeoIp, PathBuf) {
    let dir = std::env::temp_dir().join(format!("hinoko-attacks-{name}-{}", std::process::id()));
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
    let report = build(&db, &geoip, AttackRange::Day, None, now, &Clocks::default())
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
    let one = build(
        &db,
        &geoip,
        AttackRange::Week,
        Some(web),
        now,
        &Clocks::default(),
    )
    .await
    .unwrap();
    assert_eq!(one.total, 13);
    assert_eq!(one.addresses, 4);
    assert_eq!(one.timeline.len(), 28);
    assert_eq!(one.timeline.iter().map(|b| b.hub).sum::<u64>(), 0);

    // Without the databases: nothing placed.
    let blind = build(
        &db,
        &GeoIp::none(),
        AttackRange::Day,
        None,
        now,
        &Clocks::default(),
    )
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
    let report = build(
        &db,
        &GeoIp::none(),
        AttackRange::Month,
        None,
        now,
        &Clocks::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.total, 0);
    assert!(report.top_addresses.is_empty() && report.top_usernames.is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_report_reads_each_server_on_its_own_clock(db: PgPool) {
    let minutes = time::Duration::minutes;
    let attempts = |at: &[Timestamp]| -> Vec<AttackEvent> {
        at.iter()
            .map(|at| event(*at, AttackKind::SshPreauth, "192.0.2.1"))
            .collect()
    };
    let bars = |report: &AttackReport| -> Vec<u64> {
        let sum = |b: &AttackBucket| b.ssh + b.http + b.hub;
        report.timeline.iter().map(sum).collect()
    };
    let geoip = GeoIp::none();
    let now: Timestamp = "2026-12-14T10:42:00Z".parse().unwrap();
    // Just now, an hour ago, and in the first bar of the day.
    let ago = [0, 60, 23 * 60].map(minutes);
    let mut clocks = Clocks::default();
    for behind in [0, 40, 5 * 60, 24 * 60, -5 * 60].map(minutes) {
        let id = named(&db, &behind.to_string()).await;
        // The attempts of a server ahead are kept at the hub's time.
        let clock = now - behind.max(time::Duration::ZERO);
        store(&db, Some(id), &attempts(&ago.map(|ago| clock - ago)), now)
            .await
            .unwrap();
        // Alone, it has the bars of a server on time, at the times it told.
        let day = AttackRange::Day;
        let one = build(&db, &geoip, day, Some(id), clock, &Clocks::default())
            .await
            .unwrap();
        assert_eq!(one.total, 3, "{behind}");
        assert_eq!(one.timeline[0].ts, period(day, clock).0);
        let drawn = bars(&one);
        assert_eq!((drawn[0], drawn[22], drawn[23]), (1, 1, 1), "{behind}");
        clocks.0.push(id);
        clocks.1.push(behind.as_seconds_f64());
    }
    // The hub's own.
    let mut hub = attempts(&[now]);
    hub[0].kind = AttackKind::HubSignIn;
    store(&db, None, &hub, now).await.unwrap();

    // Together, on the hub's clock. The hours of the server 40 minutes behind
    // move by one, but not past the last bar.
    let all = build(&db, &geoip, AttackRange::Day, None, now, &clocks)
        .await
        .unwrap();
    assert_eq!((all.total, all.top_addresses[0].count), (16, 16));
    assert_eq!(all.timeline[23].ts, "2026-12-14T10:00:00Z".parse().unwrap());
    let drawn = bars(&all);
    assert_eq!(
        (drawn[0], drawn[1], drawn[22], drawn[23]),
        (4, 1, 4, 7),
        "{drawn:?}"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_days_of_a_server_behind_stay_apart(db: PgPool) {
    // Half an hour into the day, a server an hour behind is still in the last one.
    let now: Timestamp = "2026-12-14T00:30:00Z".parse().unwrap();
    let web = server(&db).await;
    let told = ["2026-12-13T23:20:00Z", "2026-12-13T12:00:00Z"]
        .map(|at| event(at.parse().unwrap(), AttackKind::SshPreauth, "192.0.2.1"));
    store(&db, Some(web), &told, now).await.unwrap();
    let clocks = (vec![web], vec![3600.0]);
    let month = AttackRange::Month;
    let report = build(&db, &GeoIp::none(), month, None, now, &clocks)
        .await
        .unwrap();
    let days: Vec<u64> = report.timeline[27..].iter().map(|b| b.ssh).collect();
    assert_eq!(days, [0, 1, 1]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_attacks_page_holds_the_whole_day_of_a_server_behind(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let web = server(&db).await;
    let now = Timestamp::now();
    let clock = now - time::Duration::hours(5);
    state.set_clock(web, clock, now);
    let told = [10, 22 * 60 + 30].map(|ago| {
        let at = clock - time::Duration::minutes(ago);
        with(event(at, AttackKind::SshPassword, "192.0.2.1"), |e| {
            e.username = Some("root".into());
        })
    });
    store(&db, Some(web), &told, now).await.unwrap();
    for server in [None, Some(web)] {
        let query = Query(ReportQuery {
            range: None,
            server,
        });
        let report = report(State(state.clone()), query).await.unwrap().0;
        let drawn: u64 = report.timeline.iter().map(|b| b.ssh).sum();
        assert_eq!((report.total, drawn), (2, 2), "{server:?}");
        assert_eq!(report.top_usernames[0].count, 2, "{server:?}");
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_report_leaves_out_what_a_server_dated_past_its_present(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let web = server(&db).await;
    let now: Timestamp = "2026-12-14T10:42:00Z".parse().unwrap();
    // On time for 40 hours, an attempt an hour, each from its own address.
    let told: Vec<_> = (0..40)
        .map(|ago| {
            let at = now - time::Duration::hours(ago);
            let address = format!("192.0.2.{}", ago + 1);
            with(event(at, AttackKind::SshPassword, &address), |e| {
                e.username = Some("root".into());
            })
        })
        .collect();
    store(&db, Some(web), &told, now).await.unwrap();
    // Then its clock is set back, by as much as a year.
    for (hours, bar) in [(0, 1), (5, 1), (365 * 24, 0)] {
        state.set_clock(web, now - time::Duration::hours(hours), now);
        for (server, now, clocks) in [
            (None, now, state.clocks_behind()),
            (Some(web), state.attempt_date(web, now), Clocks::default()),
        ] {
            let day = AttackRange::Day;
            let report = build(&db, &GeoIp::none(), day, server, now, &clocks)
                .await
                .unwrap();
            let drawn: Vec<u64> = report.timeline.iter().map(|b| b.ssh).collect();
            assert_eq!(drawn, [bar; 24], "{hours} {server:?}");
            let root = report.top_usernames.first().map_or(0, |u| u.count);
            assert_eq!(
                (report.total, u64::from(report.addresses), root),
                (24 * bar, 24 * bar, 24 * bar),
                "{hours} {server:?}"
            );
        }
    }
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
        let clock = |minutes| kept(after(minutes), behind);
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

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_spike_is_unknown_until_the_server_tells_its_clock(db: PgPool) {
    let mut seen = Vec::new();
    for behind in [30, -30].map(time::Duration::minutes) {
        let (state, web, now) = flooded(&db, behind).await;
        let after = |minutes| now + time::Duration::minutes(minutes);
        let clock = |minutes| kept(after(minutes), behind);
        let found = spikes(&state, now).await.unwrap();
        assert_eq!(
            open_after(&state, AlertKind::AttackSpike, found).await,
            [web]
        );
        report_samples(&db, web, clock(0), clock(35)).await;

        // The hub restarts: the agent is back, without a sample yet.
        let state = AppState::new(db.clone(), false);
        state.set_online(web, true);
        for minutes in [0, 55] {
            let found = spikes(&state, after(minutes)).await.unwrap();
            let opens = found.iter().any(|c| c.opens);
            let kept = open_after(&state, AlertKind::AttackSpike, found).await == [web];
            seen.push((behind.whole_minutes(), minutes, opens, kept));
        }

        state.set_clock(web, after(55) - behind, after(55));
        report_samples(&db, web, clock(35), clock(55)).await;
        assert!(spikes(&state, after(55)).await.unwrap().is_empty());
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
        [(30, 0), (30, 55), (-30, 0), (-30, 55)]
            .map(|(behind, minutes)| (behind, minutes, false, true)),
        "(behind, minutes later, opens an alert, keeps the open one)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn samples_stored_ahead_of_the_hub_end_no_spike(db: PgPool) {
    let (state, web, now) = flooded(&db, time::Duration::ZERO).await;
    assert!(spikes(&state, now).await.unwrap()[0].opens);
    // Its clock was a year ahead for two hours; since it is right, the agent
    // was connected for ten minutes.
    let ahead = now + time::Duration::days(365);
    report_samples(&db, web, ahead - time::Duration::hours(2), ahead).await;
    let after = |minutes| now + time::Duration::minutes(minutes);
    report_samples(&db, web, after(80), after(90)).await;
    let found = spikes(&state, after(90)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert!(!found[0].opens && found[0].details.is_empty());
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
    let last = kept(now, behind);
    report_samples(db, web, last - time::Duration::minutes(70), last).await;
    let ago = time::Duration::minutes(10);
    let flood = vec![with(
        event(clock - ago, AttackKind::SshPreauth, "192.0.2.1"),
        |e| e.count = 250,
    )];
    store(db, Some(web), &flood, now - ago).await.unwrap();
    (state, web, now)
}

/// The date a sample that comes in at `now` is kept with, from a server whose
/// clock is `behind` the hub's.
fn kept(now: Timestamp, behind: time::Duration) -> Timestamp {
    now - behind.max(time::Duration::ZERO)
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
