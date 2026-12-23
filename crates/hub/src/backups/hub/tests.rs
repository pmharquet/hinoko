use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use hinoko_protocol::{AgentError, HubMessage};
use tokio::sync::mpsc;

use super::*;
use crate::{agents::link::AgentLink, proxy};

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

#[test]
fn dumps_the_database_the_hub_uses() {
    let t = target("postgres://hinoko:secret@db:5432/hinoko");
    assert_eq!(
        (t.service.as_str(), t.user.as_str(), t.database.as_str()),
        ("db", "hinoko", "hinoko")
    );
    let t = target("postgres://ada@postgres");
    assert_eq!(
        (t.service.as_str(), t.user.as_str(), t.database.as_str()),
        ("postgres", "ada", "ada")
    );
}

async fn server(db: &PgPool) -> Uuid {
    crate::projects::tests::server(db).await
}

/// The hub's own agent, connected: dumps on request (or fails to, with
/// `fail`), and records what it deleted.
fn hub_agent_connected(state: &AppState, server_id: Uuid, fail: bool) -> Arc<Mutex<Vec<String>>> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(server_id, link.clone());
    state.set_own_compose(server_id, Some("hinoko".into()));
    proxy::announced(
        state,
        server_id,
        proxy::Capabilities {
            local: true,
            backup_files: true,
            ..proxy::Capabilities::default()
        },
    );
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let seen = deleted.clone();
    tokio::spawn(async move {
        while let Some(HubMessage::Request { id, request }) = rx.recv().await {
            let reply = match request {
                AgentRequest::DumpHub { backup, .. } if !fail => AgentReply::Dumped {
                    archive: format!("/var/backups/hinoko/hub/{backup}.dump"),
                    size: 42,
                },
                AgentRequest::DumpHub { .. } => AgentReply::Error {
                    code: AgentError::Other,
                    message: "pg_dump failed: exit code 1".into(),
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
        let running: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hub_backups WHERE status = 'running')",
        )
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
async fn runs_one_backup_at_a_time(db: PgPool) {
    let server_id = server(&db).await;
    let first = insert(&db, server_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.status, BackupStatus::Running);
    assert!(
        insert(&db, server_id, BackupTrigger::Scheduled, None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!delete_row(&db, first.id).await.unwrap(), "still running");
    let done = finish(
        &db,
        first.id,
        &Ok(("/var/backups/hinoko/hub/a.dump".into(), 42)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        (done.status, done.size, done.location.as_deref()),
        (
            BackupStatus::Succeeded,
            Some(42),
            Some("/var/backups/hinoko/hub/a.dump")
        )
    );
    assert!(
        insert(&db, server_id, BackupTrigger::Manual, None)
            .await
            .unwrap()
            .is_some()
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_failed_dump_keeps_no_file_and_interrupted_ones_fail(db: PgPool) {
    let server_id = server(&db).await;
    let failed = insert(&db, server_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    let failure = (BackupError::AgentFailed, Some("pg_dump failed".to_owned()));
    let failed = finish(&db, failed.id, &Err(failure))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (failed.status, failed.location, failed.error),
        (BackupStatus::Failed, None, Some(BackupError::AgentFailed))
    );
    let running = insert(&db, server_id, BackupTrigger::Scheduled, None)
        .await
        .unwrap()
        .unwrap();
    interrupt_running(&db).await.unwrap();
    let running = get_backup(&db, running.id).await.unwrap().unwrap();
    assert_eq!(
        (running.status, running.error),
        (BackupStatus::Failed, Some(BackupError::Interrupted))
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn has_no_schedule_until_one_is_saved(db: PgPool) {
    assert_eq!(load_schedule(&db).await.unwrap(), NO_SCHEDULE);
    let weekly = Plan {
        frequency: BackupFrequency::Weekly,
        minute: 90,
        weekday: 2,
    };
    let next = Some(at("2026-12-16T01:30:00Z"));
    let saved = save_schedule(&db, &weekly, 3, next).await.unwrap();
    assert_eq!(
        saved,
        HubBackupSchedule {
            frequency: BackupFrequency::Weekly,
            minute: 90,
            weekday: 2,
            keep: 3,
            next_run: next,
        }
    );
    assert_eq!(load_schedule(&db).await.unwrap(), saved);
    let off = Plan {
        frequency: BackupFrequency::Off,
        ..weekly
    };
    let saved = save_schedule(&db, &off, 3, None).await.unwrap();
    assert_eq!(
        (saved.frequency, saved.next_run),
        (BackupFrequency::Off, None)
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn runs_when_due_and_keeps_the_newest(db: PgPool) {
    let server_id = server(&db).await;
    let state = AppState::new(db.clone(), false);
    let daily = Plan {
        frequency: BackupFrequency::Daily,
        minute: 3 * 60,
        weekday: 0,
    };
    // Due since yesterday: the hub's agent was offline.
    save_schedule(&db, &daily, 2, Some(at("2026-12-11T03:00:00Z")))
        .await
        .unwrap();
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hub_backups")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let now = at("2026-12-12T10:00:00Z");
    run_due(&state, now).await.unwrap();
    assert_eq!(count().await, 0, "no agent: still due");

    let deleted = hub_agent_connected(&state, server_id, false);
    // A manual backup is never pruned.
    let manual = insert(&db, server_id, BackupTrigger::Manual, None)
        .await
        .unwrap()
        .unwrap();
    finish(
        &db,
        manual.id,
        &Ok(("/var/backups/hinoko/hub/manual.dump".into(), 1)),
    )
    .await
    .unwrap();
    run_due(&state, now).await.unwrap();
    wait_until_idle(&db).await;
    assert_eq!(count().await, 2);
    assert_eq!(
        load_schedule(&db).await.unwrap().next_run,
        Some(at("2026-12-13T03:00:00Z")),
        "caught up once, then on schedule again"
    );
    run_due(&state, now).await.unwrap();
    assert_eq!(count().await, 2);

    let first: String =
        sqlx::query_scalar("SELECT location FROM hub_backups WHERE trigger = 'scheduled'")
            .fetch_one(&db)
            .await
            .unwrap();
    for day in ["2026-12-13T03:00:00Z", "2026-12-14T03:00:00Z"] {
        run_due(&state, at(day)).await.unwrap();
        wait_until_idle(&db).await;
    }
    let scheduled = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hub_backups WHERE trigger = 'scheduled'")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    for _ in 0..250 {
        if scheduled().await <= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(scheduled().await, 2);
    assert_eq!(count().await, 3, "the manual one stays");
    assert_eq!(*deleted.lock().unwrap(), vec![first]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_failed_dump_replaces_nothing(db: PgPool) {
    let server_id = server(&db).await;
    let state = AppState::new(db.clone(), false);
    let deleted = hub_agent_connected(&state, server_id, true);
    let daily = Plan {
        frequency: BackupFrequency::Daily,
        minute: 3 * 60,
        weekday: 0,
    };
    save_schedule(&db, &daily, 1, Some(at("2026-12-11T03:00:00Z")))
        .await
        .unwrap();
    let good = insert(&db, server_id, BackupTrigger::Scheduled, None)
        .await
        .unwrap()
        .unwrap();
    finish(
        &db,
        good.id,
        &Ok(("/var/backups/hinoko/hub/good.dump".into(), 1)),
    )
    .await
    .unwrap();
    run_due(&state, at("2026-12-12T10:00:00Z")).await.unwrap();
    wait_until_idle(&db).await;
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT status, detail FROM hub_backups ORDER BY started_at")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(
        rows,
        vec![
            ("succeeded".to_owned(), None),
            (
                "failed".to_owned(),
                Some("pg_dump failed: exit code 1".to_owned())
            )
        ]
    );
    assert!(deleted.lock().unwrap().is_empty(), "the good one stays");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn backs_up_only_with_the_hub_s_own_agent(db: PgPool) {
    let server_id = server(&db).await;
    let state = AppState::new(db.clone(), false);
    assert!(hub_agent(&state).is_err());
    state.set_own_compose(server_id, Some("hinoko".into()));
    assert!(hub_agent(&state).is_err(), "too old");
    proxy::announced(
        &state,
        server_id,
        proxy::Capabilities {
            backup_files: true,
            ..proxy::Capabilities::default()
        },
    );
    assert_eq!(hub_agent(&state).unwrap(), server_id);
}
