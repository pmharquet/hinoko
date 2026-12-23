use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use hinoko_protocol::HubMessage;
use tokio::sync::mpsc;

use super::*;

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn plan(frequency: BackupFrequency, minute: u16, weekday: u8) -> Plan {
    Plan {
        frequency,
        minute,
        weekday,
    }
}

#[test]
fn plans_daily_runs() {
    let daily = plan(BackupFrequency::Daily, 3 * 60 + 30, 0);
    // 2026-12-12 is a Saturday.
    assert_eq!(
        next_run(&daily, at("2026-12-12T01:00:00Z")),
        Some(at("2026-12-12T03:30:00Z"))
    );
    assert_eq!(
        next_run(&daily, at("2026-12-12T03:30:00Z")),
        Some(at("2026-12-13T03:30:00Z"))
    );
    assert_eq!(
        next_run(&daily, at("2026-12-31T23:59:00Z")),
        Some(at("2027-01-01T03:30:00Z"))
    );
    assert_eq!(
        next_run(
            &plan(BackupFrequency::Off, 0, 0),
            at("2026-12-12T01:00:00Z")
        ),
        None
    );
}

#[test]
fn plans_weekly_runs() {
    let monday = plan(BackupFrequency::Weekly, 2 * 60, 0);
    assert_eq!(
        next_run(&monday, at("2026-12-12T10:00:00Z")),
        Some(at("2026-12-14T02:00:00Z"))
    );
    // On the day, before and after the time.
    assert_eq!(
        next_run(&monday, at("2026-12-14T01:59:00Z")),
        Some(at("2026-12-14T02:00:00Z"))
    );
    assert_eq!(
        next_run(&monday, at("2026-12-14T02:00:00Z")),
        Some(at("2026-12-21T02:00:00Z"))
    );
    let sunday = plan(BackupFrequency::Weekly, 23 * 60, 6);
    assert_eq!(
        next_run(&sunday, at("2026-12-12T10:00:00Z")),
        Some(at("2026-12-13T23:00:00Z"))
    );
}

async fn project(db: &PgPool) -> (Uuid, Uuid, Uuid) {
    let server_id = projects::tests::server(db).await;
    let project_id = Uuid::new_v4();
    sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state, found) VALUES ($1, $2, 'app', '/srv/app', 'ready', true)",
        )
        .bind(project_id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(user_id)
    .execute(db)
    .await
    .unwrap();
    (project_id, server_id, user_id)
}

fn archived(location: &str) -> Result<Archived, Failure> {
    Ok(Archived {
        location: location.into(),
        size: 42,
        volumes: vec!["app_db".into()],
        folder_only: None,
        detail: None,
    })
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn runs_one_backup_or_restore_at_a_time(db: PgPool) {
    let (project_id, _, user_id) = project(&db).await;
    let first = insert(&db, project_id, BackupTrigger::Manual, Some(user_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.status, BackupStatus::Running);
    assert_eq!(first.started_by.as_deref(), Some("ada"));
    assert!(
        insert(&db, project_id, BackupTrigger::Scheduled, None)
            .await
            .unwrap()
            .is_none()
    );
    let done = finish(&db, first.id, &archived("/var/backups/hinoko/p/a.tar.gz"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (done.status, done.size, done.volumes.as_slice()),
        (
            BackupStatus::Succeeded,
            Some(42),
            ["app_db".to_owned()].as_slice()
        )
    );

    let Marked::Done(restoring) = start_restore(&db, first.id, user_id).await.unwrap() else {
        panic!("restore refused");
    };
    assert!(busy(&restoring));
    assert!(restoring_project(&db, project_id).await);
    // Neither a backup nor another restore meanwhile.
    assert!(
        insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        start_restore(&db, first.id, user_id).await.unwrap(),
        Marked::Busy
    ));
    assert_eq!(delete_row(&db, first.id).await.unwrap(), None);

    let failure = (BackupError::AgentFailed, Some("disk full".to_owned()));
    let ended = finish_restore(&db, first.id, Some(&failure))
        .await
        .unwrap()
        .unwrap();
    let restore = ended.restore.unwrap();
    assert_eq!(
        (restore.status, restore.error, restore.detail.as_deref()),
        (
            BackupStatus::Failed,
            Some(BackupError::AgentFailed),
            Some("disk full")
        )
    );
    assert!(!restoring_project(&db, project_id).await);
    assert!(
        insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .is_some()
    );
}

async fn restoring_project(db: &PgPool, project_id: Uuid) -> bool {
    restoring(db, project_id).await.unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn restores_only_succeeded_backups(db: PgPool) {
    let (project_id, _, user_id) = project(&db).await;
    let backup = insert(&db, project_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    // Still being written.
    assert!(matches!(
        start_restore(&db, backup.id, user_id).await.unwrap(),
        Marked::Busy
    ));
    finish(&db, backup.id, &Err((BackupError::ServerOffline, None)))
        .await
        .unwrap();
    assert!(matches!(
        start_restore(&db, backup.id, user_id).await.unwrap(),
        Marked::Gone
    ));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn interrupts_what_ran_before_a_restart(db: PgPool) {
    let (project_id, _, user_id) = project(&db).await;
    let other = {
        let (id, ..) = project_on_new_server(&db).await;
        id
    };
    let backup = insert(&db, project_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    let restored = insert(&db, other, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    finish(
        &db,
        restored.id,
        &archived("/var/backups/hinoko/p/b.tar.gz"),
    )
    .await
    .unwrap();
    start_restore(&db, restored.id, user_id).await.unwrap();
    interrupt_running(&db).await.unwrap();
    let backup = get_backup(&db, backup.id).await.unwrap().unwrap();
    assert_eq!(
        (backup.status, backup.error),
        (BackupStatus::Failed, Some(BackupError::Interrupted))
    );
    let restore = get_backup(&db, restored.id)
        .await
        .unwrap()
        .unwrap()
        .restore
        .unwrap();
    assert_eq!(
        (restore.status, restore.error),
        (BackupStatus::Failed, Some(BackupError::Interrupted))
    );
}

async fn project_on_new_server(db: &PgPool) -> (Uuid, Uuid) {
    let server_id: Uuid = sqlx::query_scalar("SELECT id FROM servers LIMIT 1")
        .fetch_one(db)
        .await
        .unwrap();
    let project_id = Uuid::new_v4();
    sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state, found) VALUES ($1, $2, 'other', '/srv/other', 'ready', true)",
        )
        .bind(project_id)
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
    (project_id, server_id)
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn forgets_old_failures(db: PgPool) {
    let (project_id, ..) = project(&db).await;
    for _ in 0..FAILED_KEPT + 3 {
        let b = insert(&db, project_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .unwrap();
        finish(&db, b.id, &Err((BackupError::TimedOut, None)))
            .await
            .unwrap();
    }
    assert_eq!(delete_old_failures(&db, project_id).await.unwrap().len(), 3);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM backups")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, FAILED_KEPT);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn says_what_holds_a_restore_back(db: PgPool) {
    let (project_id, server_id, user_id) = project(&db).await;
    let backup = insert(&db, project_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    let archived = archived("/var/backups/hinoko/x/1.tar.gz");
    let backup = finish(&db, backup.id, &archived).await.unwrap().unwrap();
    let project = projects::get_project(&db, project_id)
        .await
        .unwrap()
        .unwrap();
    for (code, error) in [
        (AgentError::DeployRunning, BackupError::DeployRunning),
        (AgentError::BackupRunning, BackupError::BackupRunning),
    ] {
        let state = AppState::new(db.clone(), false);
        refusing_agent(&state, server_id, code);
        let Marked::Done(backup) = start_restore(&db, backup.id, user_id).await.unwrap() else {
            panic!("the restore did not start");
        };
        run_restore(state, project.clone(), *backup.clone(), user_id).await;
        let backup = get_backup(&db, backup.id).await.unwrap().unwrap();
        let restore = backup.restore.unwrap();
        assert_eq!(restore.status, BackupStatus::Failed);
        assert_eq!(restore.error, Some(error));
        assert_eq!(restore.detail.as_deref(), Some("still runs"));
    }
}

/// An agent that refuses with `code`, its folder taken by a task of its own;
/// counts the archives it was asked to delete.
fn refusing_agent(state: &AppState, server_id: Uuid, code: AgentError) -> Arc<AtomicUsize> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(server_id, link.clone());
    let deletions = Arc::new(AtomicUsize::new(0));
    let seen = deletions.clone();
    tokio::spawn(async move {
        while let Some(HubMessage::Request { id, request }) = rx.recv().await {
            if matches!(request, AgentRequest::DeleteBackup { .. }) {
                seen.fetch_add(1, Ordering::Relaxed);
            }
            let refused = AgentReply::Error {
                code,
                message: "still runs".into(),
            };
            link.resolve(id, refused);
        }
    });
    deletions
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_backup_refused_during_a_lost_restore_deletes_no_older_one(db: PgPool) {
    let (project_id, server_id, _) = project(&db).await;
    let state = AppState::new(db.clone(), false);
    let deletions = refusing_agent(&state, server_id, AgentError::DeployRunning);
    let daily = plan(BackupFrequency::Daily, 3 * 60, 0);
    let due = at("2026-12-12T03:00:00Z");
    save_schedule(&db, project_id, &daily, 1, Some(due))
        .await
        .unwrap();
    // More than the one kept: a scheduled backup that succeeds deletes one.
    for n in 1..=2 {
        let kept = insert(&db, project_id, BackupTrigger::Scheduled, None)
            .await
            .unwrap()
            .unwrap();
        let archived = archived(&format!("/var/backups/hinoko/p/{n}.tar.gz"));
        finish(&db, kept.id, &archived).await.unwrap();
    }

    run_due(&state, due).await.unwrap();
    wait_until_idle(&db).await;
    let manual = insert(&db, project_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    let project = projects::get_project(&db, project_id)
        .await
        .unwrap()
        .unwrap();
    run(state, project, manual.id, None).await;

    let ended: Vec<(String, String, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT trigger, status, error, detail FROM backups ORDER BY started_at")
            .fetch_all(&db)
            .await
            .unwrap();
    let row = |trigger: &str, status: &str, error: Option<&str>, detail: Option<&str>| {
        let [error, detail] = [error, detail].map(|text| text.map(str::to_owned));
        (trigger.to_owned(), status.to_owned(), error, detail)
    };
    let refused = |trigger| {
        let (error, detail) = (Some("deploy_running"), Some("still runs"));
        row(trigger, "failed", error, detail)
    };
    let kept = row("scheduled", "succeeded", None, None);
    assert_eq!(
        ended,
        [kept.clone(), kept, refused("scheduled"), refused("manual")]
    );
    assert_eq!(deletions.load(Ordering::Relaxed), 0);
    // The next one runs on schedule.
    let next: Option<Timestamp> = sqlx::query_scalar("SELECT due_at FROM backup_schedules")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(next, Some(at("2026-12-13T03:00:00Z")));
}

/// An agent that backs up and deletes on request; records what it deleted.
fn fake_agent(state: &AppState, server_id: Uuid) -> Arc<Mutex<Vec<String>>> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(server_id, link.clone());
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let seen = deleted.clone();
    tokio::spawn(async move {
        while let Some(HubMessage::Request { id, request }) = rx.recv().await {
            let reply = match request {
                AgentRequest::Backup {
                    backup, project, ..
                } => AgentReply::BackedUp {
                    archive: format!("/var/backups/hinoko/{project}/{backup}.tar.gz"),
                    size: 7,
                    volumes: Vec::new(),
                    folder_only: Some(FolderOnly::NoDocker),
                    detail: None,
                },
                AgentRequest::DeleteBackup { archive } => {
                    seen.lock().unwrap().push(archive);
                    AgentReply::Deleted
                }
                _ => AgentReply::Error {
                    code: AgentError::Other,
                    message: "unexpected".into(),
                },
            };
            link.resolve(id, reply);
        }
    });
    deleted
}

async fn wait_until_idle(db: &PgPool) {
    for _ in 0..200 {
        let running: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM backups WHERE status = 'running')")
                .fetch_one(db)
                .await
                .unwrap();
        if !running {
            // Let the pruning after it end too.
            tokio::time::sleep(Duration::from_millis(100)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the backup never ended");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn runs_due_backups_once_and_keeps_the_newest(db: PgPool) {
    let (project_id, server_id, _) = project(&db).await;
    let state = AppState::new(db.clone(), false);
    let daily = plan(BackupFrequency::Daily, 3 * 60, 0);
    // Due since yesterday: the server was offline.
    save_schedule(&db, project_id, &daily, 2, Some(at("2026-12-11T03:00:00Z")))
        .await
        .unwrap();
    let now = at("2026-12-12T10:00:00Z");
    run_due(&state, now).await.unwrap();
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM backups")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 0, "the server is offline: still due");

    let deleted = fake_agent(&state, server_id);
    // A manual backup is never pruned.
    let manual = insert(&db, project_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    finish(
        &db,
        manual.id,
        &archived("/var/backups/hinoko/p/manual.tar.gz"),
    )
    .await
    .unwrap();
    run_due(&state, now).await.unwrap();
    wait_until_idle(&db).await;
    assert_eq!(count().await, 2);
    let due: Option<Timestamp> = sqlx::query_scalar("SELECT due_at FROM backup_schedules")
        .fetch_one(&db)
        .await
        .unwrap();
    // Caught up once, then on schedule again.
    assert_eq!(due, Some(at("2026-12-13T03:00:00Z")));
    run_due(&state, now).await.unwrap();
    assert_eq!(count().await, 2);

    // Two more scheduled runs: only the newest two scheduled ones stay.
    let mut first: Option<String> = None;
    for day in ["2026-12-13T03:00:00Z", "2026-12-14T03:00:00Z"] {
        if first.is_none() {
            first = sqlx::query_scalar("SELECT location FROM backups WHERE trigger = 'scheduled'")
                .fetch_one(&db)
                .await
                .unwrap();
        }
        run_due(&state, at(day)).await.unwrap();
        wait_until_idle(&db).await;
    }
    // Pruning follows the backup, in its task: wait for the row to go.
    let mut kept: Vec<(String, String)> = Vec::new();
    for _ in 0..250 {
        kept = sqlx::query_as("SELECT trigger, status FROM backups ORDER BY started_at")
            .fetch_all(&db)
            .await
            .unwrap();
        if kept.iter().filter(|(t, _)| t == "scheduled").count() <= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        kept.iter().filter(|(t, _)| t == "scheduled").count(),
        2,
        "{kept:?}"
    );
    assert!(kept.iter().any(|(t, _)| t == "manual"));
    assert_eq!(*deleted.lock().unwrap(), vec![first.unwrap()]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn relays_progress_of_the_server_s_own_backups(db: PgPool) {
    let (project_id, server_id, _) = project(&db).await;
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();
    let backup = insert(&db, project_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    progress(&state, Uuid::new_v4(), backup.id, BackupStep::Folder, 1, 2).await;
    progress(&state, server_id, backup.id, BackupStep::Folder, 2, 4).await;
    match &live.try_recv().unwrap().event {
        LiveEvent::BackupProgress { done, total, .. } => assert_eq!((*done, *total), (2, 4)),
        other => panic!("unexpected event: {other:?}"),
    }
    assert!(live.try_recv().is_err());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_when_a_schedule_was_turned_on(db: PgPool) {
    let (project_id, _, _) = project(&db).await;
    let on_since = || async {
        sqlx::query_scalar::<_, Option<Timestamp>>(
            "SELECT on_since FROM backup_schedules WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_one(&db)
        .await
        .unwrap()
    };
    let daily = plan(BackupFrequency::Daily, 180, 0);
    save_schedule(&db, project_id, &daily, 7, None)
        .await
        .unwrap();
    let first = on_since().await.expect("on since now");
    let weekly = plan(BackupFrequency::Weekly, 180, 2);
    save_schedule(&db, project_id, &weekly, 7, None)
        .await
        .unwrap();
    assert_eq!(on_since().await, Some(first), "still on");
    let off = plan(BackupFrequency::Off, 180, 0);
    save_schedule(&db, project_id, &off, 7, None).await.unwrap();
    assert_eq!(on_since().await, None);
    save_schedule(&db, project_id, &daily, 7, None)
        .await
        .unwrap();
    assert!(on_since().await.is_some_and(|t| t >= first));
}

#[test]
fn stores_enums_by_name() {
    assert_eq!(name(&BackupTrigger::Scheduled), "scheduled");
    assert_eq!(name(&FolderOnly::ComposeFailed), "compose_failed");
    assert_eq!(
        parse::<BackupFrequency>("weekly"),
        Some(BackupFrequency::Weekly)
    );
}
