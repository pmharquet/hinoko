use hinoko_protocol::MetricSample;

use super::*;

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
    let now = Timestamp::now();
    // Every hour for a week: 5 GB a day up to 85 GB, then flat for 2 days.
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
    for behind in [0, 10, -10].map(Duration::minutes) {
        let state = AppState::new(db.clone(), false);
        let id = named_server(&db).await;
        state.set_online(id, true);
        let now = Timestamp::now();
        let clock = now - behind;
        state.set_clock(id, clock, now);
        report_steal(&db, id, clock - STEAL_WINDOW, 0.0).await;
        report_steal(&db, id, clock, 15.5).await;
        let found = cpu_stolen(&state, now).await.unwrap();
        assert_eq!(found.len(), 1, "behind by {behind}");
        assert!(found[0].opens, "behind by {behind}");
        assert_eq!(found[0].details["percent"], "15", "behind by {behind}");

        // The host gives the CPU time back.
        report_steal(&db, id, clock + STEAL_WINDOW, 0.0).await;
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
    // An hour ahead: on the hub's clock, the quiet hour before would count
    // in the last 15 minutes and resolve an open alert.
    let clock = now + Duration::HOUR;
    for ago in 1..=4 {
        report_steal(&db, id, clock - STEAL_WINDOW * ago, 0.0).await;
    }
    report_steal(&db, id, clock, 20.0).await;
    let found = cpu_stolen(&state, now).await.unwrap();
    assert_eq!(found.len(), 1);
    assert!(!found[0].opens && found[0].details.is_empty());

    state.set_clock(id, clock, now);
    assert!(cpu_stolen(&state, now).await.unwrap()[0].opens);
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
