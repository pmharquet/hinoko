use hinoko_protocol::{ComposeDisk, ContainerUsage, FolderSize, MetricSample, Traffic};

use super::*;

fn owners() -> (Owners, Uuid, Uuid, Uuid) {
    let (shop, blog, hinoko) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let owners = Owners::new(
        vec![
            (shop, "/srv/shop".into(), false),
            (blog, "/srv/blog/".into(), false),
            (hinoko, "/opt/hinoko".into(), true),
        ],
        Some("hinoko".into()),
    );
    (owners, shop, blog, hinoko)
}

#[test]
fn containers_belong_to_the_project_of_their_folder() {
    let (owners, shop, blog, hinoko) = owners();
    assert_eq!(owners.of(Some("/srv/shop"), Some("shop")), Some(shop));
    assert_eq!(owners.of(Some("/srv/./blog"), Some("anything")), Some(blog));
    // hinoko's own containers, started from another folder.
    assert_eq!(
        owners.of(Some("/home/ops/hinoko"), Some("hinoko")),
        Some(hinoko)
    );
    assert_eq!(owners.of(None, Some("hinoko")), Some(hinoko));
    // Neither: the other containers.
    assert_eq!(owners.of(Some("/srv/other"), Some("other")), None);
    assert_eq!(owners.of(None, None), None);
    let no_own = Owners::new(vec![(shop, "/srv/shop".into(), false)], None);
    assert_eq!(no_own.of(None, Some("hinoko")), None);
}

#[test]
fn disk_goes_to_the_projects_and_the_other_containers() {
    let (owners, shop, blog, hinoko) = owners();
    let stranger = Uuid::new_v4();
    let group = |project: Option<&str>, dir: Option<&str>, images, volumes| ComposeDisk {
        compose_project: project.map(Into::into),
        working_dir: dir.map(Into::into),
        images,
        volumes,
    };
    let report = ProjectDiskReport {
        checked_at: Timestamp::now(),
        folders: vec![
            FolderSize {
                project: shop,
                size: Some(100),
            },
            FolderSize {
                project: blog,
                size: None,
            },
            // Not this server's: left out.
            FolderSize {
                project: stranger,
                size: Some(1),
            },
        ],
        docker: Some(vec![
            group(Some("shop"), Some("/srv/shop"), 10, 20),
            group(Some("hinoko"), Some("/home/ops/hinoko"), 3, 4),
            group(Some("misc"), Some("/srv/misc"), 1, 2),
            group(None, None, 5, 0),
        ]),
    };
    let rows = disk_rows(&owners, &report);
    let row = |folder, images, volumes| DiskRow {
        folder,
        images,
        volumes,
    };
    assert_eq!(rows[&Some(shop)], row(Some(100), Some(10), Some(20)));
    assert_eq!(rows[&Some(blog)], row(None, Some(0), Some(0)));
    assert_eq!(rows[&Some(hinoko)], row(None, Some(3), Some(4)));
    assert_eq!(rows[&None], row(None, Some(6), Some(2)));
    assert!(!rows.contains_key(&Some(stranger)));

    // Docker out of reach: the folders only.
    let rows = disk_rows(
        &owners,
        &ProjectDiskReport {
            docker: None,
            ..report
        },
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[&Some(shop)], row(Some(100), None, None));
}

fn at(minute: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_800_000_000 + minute * 60).unwrap()
}

#[test]
fn the_system_is_what_the_server_counts_beyond_its_containers() {
    let (shop, blog) = (Uuid::new_v4(), Uuid::new_v4());
    let layout = Layout::new([shop, blog]);
    let slot = |bucket, project_id, cpu, memory| GroupSlot {
        bucket,
        project_id,
        cpu,
        memory,
    };
    let slots = [
        slot(at(0), Some(shop), 20.0, 1_000.0),
        slot(at(0), None, 5.0, 500.0),
        // A project removed since: the other containers.
        slot(at(0), Some(Uuid::new_v4()), 1.0, 100.0),
        // Containers using more than the server's sample: no system.
        slot(at(2), Some(blog), 50.0, 9_000.0),
        // A report without any container.
        slot(at(4), None, 0.0, 0.0),
    ];
    let totals = HashMap::from([
        (
            at(0),
            Totals {
                cpu: Some(40.0),
                memory: Some(4_000.0),
                ..Totals::default()
            },
        ),
        (
            at(2),
            Totals {
                cpu: Some(30.0),
                memory: Some(10_000.0),
                ..Totals::default()
            },
        ),
        (
            at(4),
            Totals {
                cpu: Some(3.0),
                memory: Some(2_000.0),
                ..Totals::default()
            },
        ),
    ]);
    let points = points(&layout, &slots, &totals);
    assert_eq!(points.len(), 3);
    // shop, blog, other, system: they add up to the server's total.
    assert_eq!(points[0].cpu, vec![20.0, 0.0, 6.0, 14.0]);
    assert_eq!(points[0].memory, vec![1_000.0, 0.0, 600.0, 2_400.0]);
    assert_eq!(points[0].cpu.iter().sum::<f64>(), 40.0);
    assert_eq!(points[1].cpu, vec![0.0, 50.0, 0.0, 0.0]);
    assert_eq!(points[1].memory[3], 1_000.0);
    assert_eq!(points[2].cpu, vec![0.0, 0.0, 0.0, 3.0]);
    assert_eq!(points[2].ts, at(4));

    // No sample of the server's: no system.
    let points = super::points(&layout, &slots[..1], &HashMap::new());
    assert_eq!(points[0].cpu[3], 0.0);
}

#[test]
fn the_current_use_adds_up_to_the_servers() {
    let shop = Uuid::new_v4();
    let layout = Layout::new([shop]);
    let row = |name: &str, project_id, cpu, memory, net: Option<(i64, i64)>| ContainerRow {
        container: name.into(),
        project_id,
        cpu,
        memory,
        net_rx: net.map(|n| n.0),
        net_tx: net.map(|n| n.1),
        block_read: 10,
        block_write: 20,
    };
    let containers = [
        row("shop-db-1", Some(shop), 5.0, 300, Some((100, 10))),
        row("shop-web-1", Some(shop), 10.0, 200, Some((1_000, 2_000))),
        row("monitor", None, 2.5, 100, None),
    ];
    let totals = Totals {
        cpu: Some(25.0),
        memory: Some(1_000.0),
        net_rx: Some(5_000.0),
        net_tx: Some(1_000.0),
    };
    let groups = current_use(&layout, &containers, totals);
    let (shop_use, other, system) = (&groups[0], &groups[1], &groups[2]);
    assert_eq!(shop_use.cpu, 15.0);
    assert_eq!(shop_use.memory, 500);
    assert_eq!((shop_use.net_rx, shop_use.net_tx), (1_100, 2_010));
    assert_eq!(
        (shop_use.block_read, shop_use.block_write),
        (Some(20), Some(40))
    );
    assert!(shop_use.shared_network.is_empty());
    // The host network's traffic is not the container's to count.
    assert_eq!((other.net_rx, other.net_tx), (0, 0));
    assert_eq!(other.shared_network, ["monitor"]);
    assert_eq!(system.cpu, 7.5);
    assert_eq!(system.memory, 400);
    // Sent more than the containers did: the server's is all counted.
    assert_eq!((system.net_rx, system.net_tx), (3_900, 0));
    assert_eq!((system.block_read, system.block_write), (None, None));
    assert_eq!(
        groups.iter().map(|g| g.cpu).sum::<f64>(),
        25.0,
        "the groups add up to the server's CPU"
    );
    assert_eq!(groups.iter().map(|g| g.memory).sum::<u64>(), 1_000);

    // Without the server's figures, the system is left at zero.
    let groups = current_use(&layout, &containers, Totals::default());
    assert_eq!((groups[2].cpu, groups[2].memory), (0.0, 0));
}

#[test]
fn the_system_takes_the_disk_left() {
    let (shop, blog) = (Uuid::new_v4(), Uuid::new_v4());
    let layout = Layout::new([shop, blog]);
    let stored = |project_id, folder, images, volumes| StoredDisk {
        project_id,
        checked_at: at(0),
        folder,
        images,
        volumes,
    };
    let rows = [
        stored(Some(shop), Some(100), Some(10), Some(20)),
        stored(None, None, Some(5), Some(5)),
    ];
    let disks = group_disks(&layout, &rows, Some(1_000));
    assert_eq!(disks[0].unwrap().total, 130);
    assert_eq!(disks[0].unwrap().folder, Some(100));
    // Added after the last report.
    assert_eq!(disks[1], None);
    assert_eq!(disks[2].unwrap().total, 10);
    assert_eq!(disks[2].unwrap().folder, None);
    assert_eq!(
        disks[3],
        Some(GroupDisk {
            total: 860,
            folder: None,
            images: None,
            volumes: None
        })
    );
    assert!(
        group_disks(&layout, &[], Some(1_000))
            .iter()
            .all(Option::is_none)
    );
}

#[test]
fn a_projects_use_comes_by_container() {
    let project = Uuid::new_v4();
    let slot = |bucket, container: Option<&str>, cpu, shared| ContainerSlot {
        bucket,
        container: container.map(Into::into),
        cpu,
        memory: cpu * 10.0,
        net: cpu * 100.0,
        shared,
    };
    let usage = by_container(
        project,
        at(6),
        &[
            slot(at(0), Some("web"), 1.0, Some(false)),
            slot(at(0), Some("cron"), 2.0, Some(true)),
            // Nothing of the project ran.
            slot(at(2), None, 0.0, None),
            slot(at(4), Some("web"), 3.0, Some(false)),
        ],
    );
    assert_eq!(usage.containers, ["cron", "web"]);
    assert_eq!(usage.shared_network, ["cron"]);
    assert_eq!(usage.points.len(), 3);
    assert_eq!(usage.points[0].cpu, vec![2.0, 1.0]);
    assert_eq!(usage.points[1].cpu, vec![0.0, 0.0]);
    assert_eq!(usage.points[2].memory, vec![0.0, 30.0]);
    assert_eq!(usage.points[2].net, vec![0.0, 300.0]);
}

#[test]
fn slots_hold_two_reports_at_least() {
    let now = at(0);
    let period = |range, buckets| {
        Period::new(
            &UsageQuery {
                range: Some(range),
                buckets,
            },
            now,
        )
    };
    assert_eq!(period(MetricRange::Hour, Some(60)).step, 120.0);
    assert_eq!(period(MetricRange::Hour, Some(10)).step, 360.0);
    assert_eq!(period(MetricRange::Day, None).step, 1_440.0);
    assert_eq!(period(MetricRange::Week, Some(0)).step, 604_800.0);
    assert_eq!(
        period(MetricRange::Day, None).since,
        now - Duration::days(1)
    );
}

// ------------------------------------------------------------ database

fn container(name: &str, dir: Option<&str>, cpu: f32, net: Option<Traffic>) -> ContainerUsage {
    ContainerUsage {
        name: name.into(),
        compose_project: dir.map(|_| "app".into()),
        working_dir: dir.map(Into::into),
        cpu,
        memory: 1_000,
        net,
        block_read: 1,
        block_write: 2,
    }
}

async fn sample(db: &PgPool, server_id: Uuid, ts: Timestamp, cpu: f32, mem_used: u64) {
    let sample = MetricSample {
        ts,
        cpu,
        mem_used,
        disk_used: 10_000,
        net_rx: 500,
        net_tx: 500,
        ..MetricSample::default()
    };
    db::insert_sample(db, server_id, &sample).await.unwrap();
}

async fn project(db: &PgPool, server_id: Uuid, name: &str, path: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, $3, $4, 'ready')",
    )
    .bind(id)
    .bind(server_id)
    .bind(name)
    .bind(path)
    .execute(db)
    .await
    .unwrap();
    id
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn stores_the_reports_and_answers_by_project(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    // 2 cores.
    let server_id = crate::projects::tests::server(&db).await;
    let shop = project(&db, server_id, "shop", "/srv/shop").await;
    let blog = project(&db, server_id, "blog", "/srv/blog").await;
    // Postgres keeps microseconds.
    let now = Timestamp::now().truncate(Duration::MICROSECOND);
    let report = |at, containers| UsageReport { at, containers };
    let traffic = Some(Traffic { rx: 100, tx: 50 });
    for minutes in [2, 1] {
        let at = now - Duration::minutes(minutes);
        sample(&db, server_id, at - Duration::seconds(5), 50.0, 8_000).await;
        sample(&db, server_id, at, 50.0, 8_000).await;
        reported(
            &state,
            server_id,
            report(
                at,
                vec![
                    container("shop-web-1", Some("/srv/shop"), 40.0, traffic),
                    container("shop-db-1", Some("/srv/shop/"), 20.0, None),
                    container("stray", None, 10.0, traffic),
                ],
            ),
        )
        .await
        .unwrap();
    }
    // The same report again changes nothing.
    let again = report(
        now - Duration::minutes(1),
        vec![container("shop-web-1", Some("/srv/shop"), 99.0, traffic)],
    );
    reported(&state, server_id, again).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM container_usage")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(rows, 6);

    disk_reported(
        &state,
        server_id,
        ProjectDiskReport {
            checked_at: now,
            folders: vec![FolderSize {
                project: shop,
                size: Some(1_000),
            }],
            docker: Some(vec![ComposeDisk {
                compose_project: Some("shop".into()),
                working_dir: Some("/srv/shop".into()),
                images: 500,
                volumes: 200,
            }]),
        },
    )
    .await
    .unwrap();

    let query = |range| UsageQuery {
        range: Some(range),
        buckets: Some(30),
    };
    let Json(usage) = server_usage(
        State(state.clone()),
        Path(server_id),
        Query(query(MetricRange::Hour)),
    )
    .await
    .unwrap();
    let kinds: Vec<_> = usage.groups.iter().map(|g| g.group.clone()).collect();
    assert_eq!(
        kinds,
        [
            UsageGroupKind::Project {
                id: blog,
                name: "blog".into()
            },
            UsageGroupKind::Project {
                id: shop,
                name: "shop".into()
            },
            UsageGroupKind::Other,
            UsageGroupKind::System,
        ]
    );
    assert!(!usage.points.is_empty());
    for point in &usage.points {
        // Per core: shop 30 %, other 5 %, the system the rest of 50 %.
        assert_eq!(point.cpu, vec![0.0, 30.0, 5.0, 15.0], "{point:?}");
        assert_eq!(point.memory, vec![0.0, 2_000.0, 1_000.0, 5_000.0]);
    }
    assert_eq!(usage.current_at, Some(now - Duration::minutes(1)));
    let shop_now = usage.groups[1].current.clone().unwrap();
    assert_eq!((shop_now.cpu, shop_now.memory), (30.0, 2_000));
    assert_eq!((shop_now.net_rx, shop_now.net_tx), (100, 50));
    assert_eq!(shop_now.shared_network, ["shop-db-1"]);
    assert_eq!(usage.groups[0].current.as_ref().unwrap().cpu, 0.0);
    let system = usage.groups[3].current.clone().unwrap();
    assert_eq!((system.cpu, system.memory), (15.0, 5_000));
    assert_eq!((system.net_rx, system.net_tx), (300, 400));

    assert_eq!(
        usage.disk_checked_at.map(Timestamp::unix_seconds),
        Some(now.unix_seconds())
    );
    let shop_disk = usage.groups[1].disk.unwrap();
    assert_eq!((shop_disk.total, shop_disk.folder), (1_700, Some(1_000)));
    assert_eq!(usage.groups[0].disk, None);
    assert_eq!(usage.groups[2].disk.unwrap().total, 0);
    assert_eq!(usage.groups[3].disk.unwrap().total, 10_000 - 1_700);

    let Json(project) = project_usage(
        State(state.clone()),
        Path(shop),
        Query(query(MetricRange::Day)),
    )
    .await
    .unwrap();
    assert_eq!(project.containers, ["shop-db-1", "shop-web-1"]);
    assert_eq!(project.shared_network, ["shop-db-1"]);
    let last = project.points.last().unwrap();
    assert_eq!(last.cpu, vec![10.0, 20.0]);
    assert_eq!(last.net, vec![0.0, 150.0]);

    // Removing a project leaves its containers' history to the others.
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(shop)
        .execute(&db)
        .await
        .unwrap();
    let Json(usage) = server_usage(
        State(state.clone()),
        Path(server_id),
        Query(query(MetricRange::Hour)),
    )
    .await
    .unwrap();
    assert_eq!(usage.groups.len(), 3);
    assert_eq!(usage.points[0].cpu, vec![0.0, 35.0, 15.0]);

    assert_eq!(prune(&db, now).await.unwrap(), 2 * 3 + 2);
    let missing = project_usage(State(state), Path(shop), Query(query(MetricRange::Day))).await;
    assert!(missing.is_err());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_current_use_is_read_whatever_the_clock_of_the_server(db: PgPool) {
    let mut seen = Vec::new();
    // On time, behind the hub's clock, then ahead.
    for behind in [0, 10, -10] {
        let state = AppState::new(db.clone(), false);
        let server_id = crate::projects::tests::server(&db).await;
        let now = Timestamp::now();
        let clock = now - Duration::minutes(behind);
        state.set_clock(server_id, clock, now);
        let shown = async |minutes_ago| {
            let report = UsageReport {
                // At the hub's time when the server is ahead.
                at: clock.min(now) - Duration::minutes(minutes_ago),
                containers: vec![container("stray", None, 10.0, None)],
            };
            reported(&state, server_id, report).await.unwrap();
            let query = UsageQuery {
                range: None,
                buckets: None,
            };
            let answer = server_usage(State(state.clone()), Path(server_id), Query(query)).await;
            answer.unwrap().0.current_at.is_some()
        };
        seen.push((behind, shown(5).await, shown(1).await));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
    assert_eq!(
        seen,
        [0, 10, -10].map(|behind| (behind, false, true)),
        "(behind, 5 minutes after the last report, 1 minute after)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_server_behind_has_all_its_points(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let mut seen = Vec::new();
    for behind in [0, 90] {
        let server_id = crate::projects::tests::server(&db).await;
        let shop = project(&db, server_id, "shop", "/srv/shop").await;
        let now = Timestamp::now();
        let clock = now - Duration::minutes(behind);
        state.set_clock(server_id, clock, now);
        let mut told: Vec<_> = (0..12)
            .map(|i| clock - Duration::minutes(2 + 5 * i))
            .collect();
        if behind > 0 {
            // Before the clock was set back.
            told.push(now);
        }
        for at in told {
            sample(&db, server_id, at, 50.0, 4_000).await;
            let containers = vec![container("web", Some("/srv/shop"), 10.0, None)];
            reported(&state, server_id, UsageReport { at, containers })
                .await
                .unwrap();
        }
        let query = || {
            Query(UsageQuery {
                range: Some(MetricRange::Hour),
                buckets: None,
            })
        };
        let server = server_usage(State(state.clone()), Path(server_id), query())
            .await
            .unwrap();
        // Each slot has the server's own figures too.
        let whole = server
            .points
            .iter()
            .all(|p| p.cpu.iter().sum::<f64>() > 40.0);
        let project = project_usage(State(state.clone()), Path(shop), query())
            .await
            .unwrap();
        let ends = [server.until, project.until]
            .iter()
            .all(|until| (*until - clock).abs() < Duration::minutes(1));
        let points = [server.points.len(), project.points.len()];
        seen.push((behind, points, whole, ends));
        sqlx::query("DELETE FROM servers")
            .execute(&db)
            .await
            .unwrap();
    }
    assert_eq!(
        seen,
        [0, 90].map(|behind| (behind, [12, 12], true, true)),
        "(minutes behind, points of the server and the project, whole, end on its clock)"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_report_stored_ahead_of_the_hub_is_not_the_current_use(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let server_id = crate::projects::tests::server(&db).await;
    let now = Timestamp::now();
    state.set_clock(server_id, now, now);
    let last = now - Duration::minutes(1);
    // The clock was a year ahead, before it was set right.
    for (at, cpu) in [(now + Duration::days(365), 90.0), (last, 10.0)] {
        let report = UsageReport {
            at,
            containers: vec![container("stray", None, cpu, None)],
        };
        reported(&state, server_id, report).await.unwrap();
    }
    let query = UsageQuery {
        range: None,
        buckets: None,
    };
    let answer = server_usage(State(state), Path(server_id), Query(query)).await;
    let at = answer.unwrap().0.current_at.unwrap();
    assert_eq!(at.unix_seconds(), last.unix_seconds());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_charts_leave_out_what_is_stored_ahead_of_the_hub(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    // 2 cores.
    let server_id = crate::projects::tests::server(&db).await;
    let shop = project(&db, server_id, "shop", "/srv/shop").await;
    let now = Timestamp::now();
    let ahead = now + Duration::days(365);
    // Its clock stays a year ahead: the pruning keeps what a former version
    // stored at that date.
    state.set_clock(server_id, ahead, now);
    for (at, name, cpu) in [
        (ahead, "shop-old-1", 90.0),
        (now - Duration::minutes(1), "shop-web-1", 10.0),
    ] {
        sample(&db, server_id, at, cpu, 8_000).await;
        let report = UsageReport {
            at,
            containers: vec![container(name, Some("/srv/shop"), cpu, None)],
        };
        reported(&state, server_id, report).await.unwrap();
    }
    let query = || UsageQuery {
        range: None,
        buckets: None,
    };

    let answer = server_usage(State(state.clone()), Path(server_id), Query(query())).await;
    let cpu: Vec<_> = answer
        .unwrap()
        .0
        .points
        .into_iter()
        .map(|p| p.cpu)
        .collect();
    assert_eq!(cpu, [[5.0, 0.0, 5.0]], "shop, other, system");

    let answer = project_usage(State(state), Path(shop), Query(query())).await;
    let usage = answer.unwrap().0;
    assert_eq!(usage.containers, ["shop-web-1"]);
    let cpu: Vec<_> = usage.points.into_iter().map(|p| p.cpu).collect();
    assert_eq!(cpu, [[5.0]]);

    let period = Period::new(&query(), Timestamp::now());
    let slots = server_slots(&db, server_id, &period).await.unwrap();
    let cpu: Vec<_> = slots.into_values().map(|t| t.cpu).collect();
    assert_eq!(cpu, [Some(10.0)]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_clock_past_the_last_date_still_shows_the_usage(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let server_id = crate::projects::tests::server(&db).await;
    let now = Timestamp::now();
    // Dated the last second a sample can be, 30 seconds ago.
    let ts = "9999-12-31T23:59:59Z".parse().unwrap();
    state.set_clock(server_id, ts, now - Duration::seconds(30));
    let report = UsageReport {
        at: now,
        containers: vec![container("stray", None, 10.0, None)],
    };
    reported(&state, server_id, report).await.unwrap();
    let query = UsageQuery {
        range: None,
        buckets: None,
    };
    let answer = server_usage(State(state), Path(server_id), Query(query)).await;
    assert!(answer.unwrap().0.current_at.is_some());
}
