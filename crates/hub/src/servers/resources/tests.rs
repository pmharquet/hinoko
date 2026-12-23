use hinoko_protocol::MetricSample;

use super::*;
use crate::alerts::tests::open_after;

fn server(disk_used: u64, disk_total: u64) -> ServerSummary {
    ServerSummary {
        id: Uuid::new_v4(),
        name: "web-01".into(),
        hostname: "web-01".into(),
        os: "Linux".into(),
        ip: None,
        cpu_cores: 2,
        memory_total: 1,
        disk_total,
        agent_version: "0.3.0".into(),
        online: true,
        last_seen: Timestamp::now(),
        latest: Some(MetricSample {
            disk_used,
            ..MetricSample::default()
        }),
        tunnel_up: None,
        terminal: true,
        workspaces: false,
    }
}

#[test]
fn a_disk_full_within_a_week_opens_an_alert() {
    let s = server(1, 2);
    let soon = filling(&s, Duration::hours(36)).unwrap();
    assert!(soon.opens);
    assert_eq!(soon.kind, AlertKind::DiskFilling);
    assert_eq!(soon.details["days"], "2");
    assert_eq!(
        filling(&s, Duration::minutes(5)).unwrap().details["days"],
        "1"
    );
    // Between 7 and 8 days, an open alert holds; none opens.
    let between = filling(&s, Duration::hours(7 * 24 + 12)).unwrap();
    assert!(!between.opens);
    assert!(filling(&s, Duration::days(9)).is_none());
}

#[test]
fn steal_opens_when_sustained() {
    let id = Uuid::new_v4();
    let full = STEAL_SAMPLES * 2;
    let steal = |percent, samples| stolen(id, "a".into(), percent, samples);
    let high = steal(Some(23.7), full).unwrap();
    assert!(high.opens);
    assert_eq!(high.details["percent"], "23");
    // Above the level that holds an alert, below the one that opens it.
    assert!(!steal(Some(7.0), full).unwrap().opens);
    assert!(steal(Some(4.0), full).is_none());
    // Too few samples, from a server just connected or gone: an open
    // alert stays as it is, whatever they say.
    for (percent, samples) in [
        (Some(50.0), STEAL_SAMPLES - 1),
        (Some(0.0), STEAL_SAMPLES - 1),
        (None, 0),
    ] {
        let unknown = steal(percent, samples).unwrap();
        assert!(!unknown.opens && unknown.details.is_empty());
    }
}

async fn named_server(db: &PgPool) -> Uuid {
    crate::projects::tests::server(db).await
}

fn kill(at: Timestamp, process: Option<&str>, container: Option<&str>) -> OomKill {
    OomKill {
        at,
        process: process.map(Into::into),
        pid: Some(4242),
        container: container.map(Into::into),
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn kills_are_listed_and_open_an_alert_for_an_hour(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    let now = Timestamp::now();
    state.set_clock(id, now, now);
    let kills = [
        kill(now - Duration::hours(3), Some("java"), None),
        kill(now - Duration::minutes(20), None, Some("shop-web-1")),
        kill(
            now - Duration::minutes(5),
            Some("python3"),
            Some("shop-web-1"),
        ),
    ];
    oom_killed(&db, id, &kills).await.unwrap();
    oom_killed(&db, id, &[]).await.unwrap();

    let listed = kills_since(&db, id, now - KILLS_LISTED).await.unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].process.as_deref(), Some("python3"));
    assert_eq!(listed[0].pid, Some(4242));
    assert_eq!(listed[2].process.as_deref(), Some("java"));

    let found = oom_kills(&state, now).await.unwrap();
    assert_eq!(found.len(), 1);
    let condition = &found[0];
    assert_eq!(condition.subject_id, id);
    assert_eq!(condition.details["count"], "2");
    assert_eq!(condition.details["process"], "python3");
    assert_eq!(condition.details["container"], "shop-web-1");

    // An hour after the last one, the alert resolves.
    assert!(
        oom_kills(&state, now + Duration::minutes(66))
            .await
            .unwrap()
            .is_empty()
    );

    assert_eq!(prune_kills(&db, now - Duration::hours(1)).await.unwrap(), 1);
    assert_eq!(
        kills_since(&db, id, now - KILLS_LISTED)
            .await
            .unwrap()
            .len(),
        2
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn kills_are_read_whatever_the_clock_of_the_server(db: PgPool) {
    let mut seen = Vec::new();
    // On time, behind the hub's clock, then ahead.
    for behind in [0, 90, -90] {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        let now = Timestamp::now();
        let clock = now - Duration::minutes(behind);
        state.set_clock(id, clock, now);
        let kills = [kill(clock - Duration::minutes(5), None, None)];
        oom_killed(&db, id, &kills).await.unwrap();
        let opens = async |minutes| {
            let found = oom_kills(&state, now + Duration::minutes(minutes)).await;
            found.unwrap().iter().any(|c| c.opens)
        };
        seen.push((behind, opens(0).await, opens(50).await, opens(60).await));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
    assert_eq!(
        seen,
        [0, 90, -90].map(|behind| (behind, true, true, false)),
        "(behind, now, 50 minutes later, an hour later)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn kills_are_listed_for_a_week_on_the_clock_of_the_server(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let mut seen = Vec::new();
    // On time, behind the hub's clock, then ahead.
    for behind in [0, 90, -90] {
        let id = named_server(&db).await;
        let now = Timestamp::now();
        let clock = now - Duration::minutes(behind);
        state.set_clock(id, clock, now);
        let week = |minutes| clock - KILLS_LISTED + Duration::minutes(minutes);
        let kills = [
            kill(week(-30), Some("too old"), None),
            kill(week(30), Some("java"), None),
        ];
        oom_killed(&db, id, &kills).await.unwrap();
        let answer = get_one(State(state.clone()), Path(id)).await.unwrap();
        let listed = answer.0.oom_kills.into_iter().map(|k| k.process.unwrap());
        seen.push((behind, listed.collect::<Vec<_>>()));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
    assert_eq!(
        seen,
        [0, 90, -90].map(|behind| (behind, vec!["java".to_owned()])),
        "(minutes behind, kills listed)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_last_kill_stays_listed_once_the_clock_is_set_back(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    let now = Timestamp::now();
    // Dated by a clock 5 hours ahead, before it was set right.
    let kills = [kill(now + Duration::hours(5), Some("java"), None)];
    oom_killed(&db, id, &kills).await.unwrap();
    state.set_clock(id, now, now);
    let answer = get_one(State(state), Path(id)).await.unwrap();
    assert_eq!(answer.0.oom_kills.len(), 1);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn kills_are_unknown_until_the_server_tells_its_clock(db: PgPool) {
    let mut seen = Vec::new();
    for behind in [90, -90] {
        let id = named_server(&db).await;
        let now = Timestamp::now();
        let clock = now - Duration::minutes(behind);
        let kills = [kill(clock - Duration::minutes(5), None, None)];
        oom_killed(&db, id, &kills).await.unwrap();
        // The hub restarted with an alert open: the agent is back, without a
        // sample yet.
        let state = AppState::new(db.clone(), false);
        let open = vec![of_server(AlertKind::OomKill, id, "web".into())];
        open_after(&state, AlertKind::OomKill, open).await;
        let found = oom_kills(&state, now).await.unwrap();
        let opens = found.iter().any(|c| c.opens);
        let kept = open_after(&state, AlertKind::OomKill, found).await == [id];
        // Its first sample, an hour later.
        let later = now + Duration::HOUR;
        state.set_clock(id, later - Duration::minutes(behind), later);
        let found = oom_kills(&state, later).await.unwrap();
        seen.push((behind, opens, kept, found.len()));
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
        [90, -90].map(|behind| (behind, false, true, 0)),
        "(behind, opens an alert, keeps the open one, found once told)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_the_newest_disk_report(db: PgPool) {
    let id = named_server(&db).await;
    // To the microsecond, as Postgres keeps it.
    let now = Timestamp::now().truncate(Duration::MICROSECOND);
    let report = |at: Timestamp, inodes: u64| DiskReport {
        checked_at: at,
        inodes_used: Some(inodes),
        inodes_total: Some(1_000),
        docker: Some(DockerDiskUsage::default()),
    };
    assert_eq!(stored_disk(&db, id).await.unwrap(), None);
    disk_reported(&db, id, &report(now, 10)).await.unwrap();
    disk_reported(&db, id, &report(now - Duration::hours(1), 5))
        .await
        .unwrap();
    assert_eq!(stored_disk(&db, id).await.unwrap(), Some(report(now, 10)));
    let without = DiskReport {
        docker: None,
        inodes_used: None,
        ..report(now + Duration::hours(1), 0)
    };
    disk_reported(&db, id, &without).await.unwrap();
    assert_eq!(stored_disk(&db, id).await.unwrap(), Some(without));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn forecasts_from_a_week_of_samples(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    sqlx::query("UPDATE servers SET disk_total = 100000000000 WHERE id = $1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    let now = Timestamp::now();
    state.set_clock(id, now, now);
    // Every 10 minutes for 3 days, 2 GB a day up to 90 GB.
    for step in 0..=(3 * 24 * 6) {
        let at = now - Duration::minutes(10 * (3 * 24 * 6 - step));
        let used = 84_000_000_000 + step * 2_000_000_000 / (24 * 6);
        let sample = MetricSample {
            ts: at,
            disk_used: u64::try_from(used).unwrap(),
            ..MetricSample::default()
        };
        db::insert_sample(&db, id, &sample).await.unwrap();
    }
    let server = db::get_server(&db, id, true).await.unwrap().unwrap();
    let forecast = forecast_of(&state, &server, now).await.unwrap();
    let DiskForecast::Filling { full_at, per_day } = forecast else {
        panic!("filling: {forecast:?}");
    };
    // 10 GB left at 2 GB a day.
    assert!((per_day as f64 - 2e9).abs() < 2e7, "{per_day}");
    let days = (full_at - now).whole_hours() as f64 / 24.0;
    assert!((days - 5.0).abs() < 0.1, "{days}");

    let conditions = disks_filling(&state, &[server], now).await.unwrap();
    assert_eq!(conditions.len(), 1);
    assert!(conditions[0].opens);
    assert_eq!(conditions[0].details["days"], "5");

    // Gone for a week: no sample left to draw the trend from.
    let server = db::get_server(&db, id, false).await.unwrap().unwrap();
    let conditions = disks_filling(&state, &[server], now + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(conditions.len(), 1);
    assert_eq!(conditions[0].subject_id, id);
    assert!(!conditions[0].opens && conditions[0].details.is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_filling_disk_is_not_told_steady_by_samples_getting_old(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    sqlx::query("UPDATE servers SET disk_total = 100000000000 WHERE id = $1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    let now = Timestamp::now() - Duration::days(5);
    state.set_clock(id, now, now);
    // Every hour for a week, 5 days ago: 5 GB a day up to 85 GB, then flat for 2 days.
    for hour in 0..=(7 * 24) {
        let sample = MetricSample {
            ts: now - Duration::hours(7 * 24 - hour),
            disk_used: 60_000_000_000 + hour.min(5 * 24).cast_unsigned() * 5_000_000_000 / 24,
            ..MetricSample::default()
        };
        db::insert_sample(&db, id, &sample).await.unwrap();
    }
    let found = async |online, now| {
        let server = db::get_server(&db, id, online).await.unwrap().unwrap();
        disks_filling(&state, &[server], now).await.unwrap()
    };
    assert!(found(true, now).await[0].opens);

    // Gone, then back without a sample yet: the growth leaves the window
    // day after day, the last samples are flat.
    for (online, days) in [(false, 1), (false, 4), (false, 5), (true, 5)] {
        let kept = found(online, now + Duration::days(days)).await;
        assert_eq!(kept.len(), 1, "{days} days after, online: {online}");
        assert!(!kept[0].opens && kept[0].details.is_empty());
    }

    // Its first sample tells that the disk stopped filling up.
    let back = now + Duration::days(5);
    let sample = MetricSample {
        ts: back,
        disk_used: 85_000_000_000,
        ..MetricSample::default()
    };
    db::insert_sample(&db, id, &sample).await.unwrap();
    assert!(found(true, back).await.is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_disk_is_read_whatever_the_clock_of_the_server(db: PgPool) {
    let mut seen = Vec::new();
    // On time, behind the hub's clock (even by more than the trend looks
    // back), then ahead.
    let gaps = [0, 90, 8 * 24 * 60, -90, -365 * 24 * 60];
    for behind in gaps {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        let now = Timestamp::now();
        let clock = now - Duration::minutes(behind);
        state.set_clock(id, clock, now);
        // 5 days left. The samples of a server ahead are kept at the hub's time.
        report_disk(&db, id, clock.min(now), 2_000_000_000).await;
        let opens = async |minutes| {
            let server = db::get_server(&db, id, true).await.unwrap().unwrap();
            let found = disks_filling(&state, &[server], now + Duration::minutes(minutes)).await;
            found.unwrap()[0].opens
        };
        // Then no sample for more than an hour.
        seen.push((behind, opens(0).await, opens(50).await, opens(70).await));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
    assert_eq!(
        seen,
        gaps.map(|behind| (behind, true, true, false)),
        "(behind, now, 50 minutes later, 70 minutes later)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_disk_is_unknown_until_the_server_tells_its_clock(db: PgPool) {
    let mut seen = Vec::new();
    for behind in [90, -90] {
        for per_day in [0, 2_000_000_000] {
            let id = named_server(&db).await;
            let now = Timestamp::now();
            let clock = now - Duration::minutes(behind);
            report_disk(&db, id, clock.min(now), per_day).await;
            // The hub restarted with an alert open: the agent is back, without
            // a sample yet.
            let state = AppState::new(db.clone(), false);
            let open = vec![of_server(AlertKind::DiskFilling, id, "web".into())];
            open_after(&state, AlertKind::DiskFilling, open).await;
            let found = async || {
                let server = db::get_server(&db, id, true).await.unwrap().unwrap();
                disks_filling(&state, &[server], now).await.unwrap()
            };
            let unknown = found().await;
            let opens = unknown.iter().any(|c| c.opens);
            let kept = open_after(&state, AlertKind::DiskFilling, unknown).await == [id];
            state.set_clock(id, clock, now);
            seen.push((behind, per_day, opens, kept, found().await.len()));
            sqlx::query("DELETE FROM servers")
                .execute(&db)
                .await
                .unwrap();
            sqlx::query("DELETE FROM alerts")
                .execute(&db)
                .await
                .unwrap();
        }
    }
    assert_eq!(
        seen,
        [
            (90, 0, false, true, 0),
            (90, 2_000_000_000, false, true, 1),
            (-90, 0, false, true, 0),
            (-90, 2_000_000_000, false, true, 1),
        ],
        "(behind, bytes a day, opens an alert, keeps the open one, found once told)"
    );
}

/// The last second a sample can be dated: 30 seconds later, its server's clock
/// is past what a `Timestamp` holds.
const LAST_SECOND: &str = "9999-12-31T23:59:59Z";

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_clock_past_the_last_date_still_draws_the_forecast(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    let now = Timestamp::now();
    report_disk(&db, id, now, 2_000_000_000).await;
    state.set_clock(
        id,
        LAST_SECOND.parse().unwrap(),
        now - Duration::seconds(30),
    );
    let server = db::get_server(&db, id, true).await.unwrap().unwrap();
    let forecast = forecast_of(&state, &server, now).await.unwrap();
    assert!(matches!(forecast, DiskForecast::Filling { .. }));
    let found = disks_filling(&state, &[server], now).await.unwrap();
    assert!(found[0].opens);
}

/// What the server's agent sends in the 3 days that end at `to`, its disk of
/// 100 GB filling by `per_day` bytes up to 90 GB.
async fn report_disk(db: &PgPool, server_id: Uuid, to: Timestamp, per_day: u64) {
    sqlx::query("UPDATE servers SET disk_total = 100000000000 WHERE id = $1")
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
    for hour in 0..=(3 * 24) {
        let sample = MetricSample {
            ts: to - Duration::hours(hour),
            disk_used: 90_000_000_000 - hour.cast_unsigned() * per_day / 24,
            ..MetricSample::default()
        };
        db::insert_sample(db, server_id, &sample).await.unwrap();
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn steal_is_averaged_over_the_window(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    state.set_online(id, true);
    let now = Timestamp::now();
    state.set_clock(id, now, now);
    let samples = STEAL_WINDOW.whole_seconds() / SAMPLE_INTERVAL_SECS.cast_signed();
    for i in 0..samples {
        let sample = MetricSample {
            ts: now - Duration::seconds(i * SAMPLE_INTERVAL_SECS.cast_signed()),
            steal: Some(if i % 2 == 0 { 30.0 } else { 0.0 }),
            ..MetricSample::default()
        };
        db::insert_sample(&db, id, &sample).await.unwrap();
    }
    let found = cpu_stolen(&state, now).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].details["percent"], "15");

    // Its agent stopped: nothing says the CPU time is back, with half of
    // the window's samples left or none.
    state.set_online(id, false);
    for gone in [5, 10, 60] {
        let found = cpu_stolen(&state, now + Duration::minutes(gone))
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subject_id, id);
        assert!(!found[0].opens && found[0].details.is_empty());
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn steal_is_read_whatever_the_clock_of_the_server(db: PgPool) {
    // On time, behind the hub's clock, then ahead.
    for behind in [0, 10, -10, -365 * 24 * 60].map(Duration::minutes) {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        state.set_online(id, true);
        let now = Timestamp::now();
        let clock = now - behind;
        state.set_clock(id, clock, now);
        // The samples of a server ahead are kept at the hub's time.
        let last = clock.min(now);
        report_steal(&db, id, last - STEAL_WINDOW, 0.0).await;
        report_steal(&db, id, last, 15.5).await;
        let found = cpu_stolen(&state, now).await.unwrap();
        assert_eq!(found.len(), 1, "behind by {behind}");
        assert!(found[0].opens, "behind by {behind}");
        assert_eq!(found[0].details["percent"], "15", "behind by {behind}");

        // The host gives the CPU time back.
        report_steal(&db, id, last + STEAL_WINDOW, 0.0).await;
        let found = cpu_stolen(&state, now + STEAL_WINDOW).await.unwrap();
        assert!(found.is_empty(), "behind by {behind}");
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn steal_is_unknown_until_the_server_tells_its_clock(db: PgPool) {
    // The hub just restarted: the agent is back, without a sample yet.
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    state.set_online(id, true);
    let now = Timestamp::now();
    // Quarter an hour behind: on the hub's clock, its last 15 minutes hold
    // what it sent before its clock was set back, which was quiet, and would
    // resolve an open alert.
    let clock = now - STEAL_WINDOW;
    report_steal(&db, id, now, 0.0).await;
    report_steal(&db, id, clock, 60.0).await;
    let found = cpu_stolen(&state, now).await.unwrap();
    assert_eq!(found.len(), 1);
    assert!(!found[0].opens && found[0].details.is_empty());

    state.set_clock(id, clock, now);
    assert!(cpu_stolen(&state, now).await.unwrap()[0].opens);
}

/// A server whose clock was ahead, set right since: what it sent meanwhile was
/// stored as it was dated.
#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn samples_stored_ahead_of_the_hub_change_nothing(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let id = named_server(&db).await;
    state.set_online(id, true);
    let now = Timestamp::now();
    state.set_clock(id, now, now);
    // 5 days left, and a fifth of the CPU time taken.
    report_disk(&db, id, now, 2_000_000_000).await;
    let step = SAMPLE_INTERVAL_SECS.cast_signed();
    for i in 1..STEAL_WINDOW.whole_seconds() / step {
        let sample = MetricSample {
            ts: now - Duration::seconds(i * step),
            steal: Some(20.0),
            disk_used: 90_000_000_000,
            ..MetricSample::default()
        };
        db::insert_sample(&db, id, &sample).await.unwrap();
    }
    // An empty disk and a quiet CPU.
    report_steal(&db, id, now + Duration::days(365), 0.0).await;
    report_steal(&db, id, LAST_SECOND.parse().unwrap(), 0.0).await;

    let server = db::get_server(&db, id, true).await.unwrap().unwrap();
    assert_eq!(server.latest.as_ref().unwrap().disk_used, 90_000_000_000);
    let points = db::metric_points(
        &db,
        id,
        hinoko_protocol::MetricRange::Hour,
        1,
        Timestamp::now(),
    )
    .await
    .unwrap();
    assert_eq!(points.len(), 1);
    let filling = disks_filling(&state, &[server], now).await.unwrap();
    assert!(filling[0].opens);
    assert_eq!(filling[0].details["days"], "5");
    let stolen = cpu_stolen(&state, now).await.unwrap();
    assert_eq!(stolen.len(), 1);
    assert_eq!(stolen[0].details["percent"], "20");
}

/// What the server's agent sends in the `STEAL_WINDOW` that ends at `to`,
/// `percent` of its CPU time stolen.
async fn report_steal(db: &PgPool, server_id: Uuid, to: Timestamp, percent: f32) {
    let step = SAMPLE_INTERVAL_SECS.cast_signed();
    for i in 0..STEAL_WINDOW.whole_seconds() / step {
        let sample = MetricSample {
            ts: to - Duration::seconds(i * step),
            steal: Some(percent),
            ..MetricSample::default()
        };
        db::insert_sample(db, server_id, &sample).await.unwrap();
    }
}
