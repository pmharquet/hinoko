use std::sync::Arc;

use hinoko_protocol::{HubMessage, ProjectState};

use super::*;
use crate::agents::link::AgentLink;

async fn project(db: &PgPool) -> (Uuid, Uuid) {
    let server_id = projects::tests::server(db).await;
    let project_id = Uuid::new_v4();
    sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', '/srv/app', $3)",
        )
        .bind(project_id)
        .bind(server_id)
        .bind(ProjectState::Ready.as_str())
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
    (project_id, user_id)
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn runs_one_deployment_at_a_time(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    let first = insert(&db, project_id, Some("v1.0.0"), user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.status, DeploymentStatus::Running);
    assert_eq!(first.started_by.as_deref(), Some("ada"));
    assert!(
        insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .is_none()
    );

    let failed = Outcome {
        error: Some(DeploymentError::CommandFailed),
        failed_command: Some(1),
        exit_code: Some(2),
    };
    let done = finish(&db, first.id, &failed).await.unwrap().unwrap();
    assert_eq!(
        (done.status, done.error, done.failed_command, done.exit_code),
        (
            DeploymentStatus::Failed,
            Some(DeploymentError::CommandFailed),
            Some(1),
            Some(2)
        )
    );
    assert!(done.finished_at.is_some());
    assert!(
        insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .is_some()
    );

    let state = AppState::new(db.clone(), false);
    let Json(all) = latest(State(state)).await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].id, first.id);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_the_latest_deployments(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    for _ in 0..KEPT + 3 {
        let d = insert(&db, project_id, None, user_id)
            .await
            .unwrap()
            .unwrap();
        finish(&db, d.id, &Outcome::success()).await.unwrap();
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM deployments")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, KEPT);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn interrupts_what_ran_before_a_restart(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    let d = insert(&db, project_id, None, user_id)
        .await
        .unwrap()
        .unwrap();
    interrupt_running(&db).await.unwrap();
    let d = get_deployment(&db, d.id).await.unwrap().unwrap();
    assert_eq!(
        (d.status, d.error),
        (DeploymentStatus::Failed, Some(DeploymentError::Interrupted))
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn appends_output_of_the_server_s_own_running_deployments(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    let server_id: Uuid = sqlx::query_scalar("SELECT server_id FROM projects")
        .fetch_one(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), false);
    let d = insert(&db, project_id, None, user_id)
        .await
        .unwrap()
        .unwrap();
    append(&state, server_id, d.id, "$ ls\n").await;
    append(&state, Uuid::new_v4(), d.id, "intruder\n").await;
    finish(&db, d.id, &Outcome::success()).await.unwrap();
    append(&state, server_id, d.id, "late\n").await;
    let log: String = sqlx::query_scalar("SELECT log FROM deployments")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(log, "$ ls\n");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn stops_the_log_at_its_cap_and_says_so_once(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    let server_id: Uuid = sqlx::query_scalar("SELECT server_id FROM projects")
        .fetch_one(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), false);
    let mut live = state.live.subscribe();
    let d = insert(&db, project_id, None, user_id)
        .await
        .unwrap()
        .unwrap();
    let start = "a".repeat(MAX_DEPLOYMENT_LOG - 10);
    append(&state, server_id, d.id, &start).await;
    append(&state, server_id, d.id, "0123456789+past the cap\n").await;
    append(&state, server_id, d.id, "more\n").await;
    append(&state, server_id, d.id, "$ next command\n").await;

    // Stored up to the cap, then the notice, once.
    let stored: String = sqlx::query_scalar("SELECT log FROM deployments")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(stored, format!("{start}0123456789{TRUNCATED}"));
    let Json(log) = super::log(State(state.clone()), Path(d.id)).await.unwrap();
    assert!(log.truncated);
    assert_eq!(log.log, format!("{start}0123456789"));
    assert_eq!(log.log.len(), MAX_DEPLOYMENT_LOG);

    // Streamed: what was kept, cut at the end, then nothing.
    let mut events = Vec::new();
    while let Ok(LiveEvent::DeploymentLog {
        text, truncated, ..
    }) = live.try_recv().map(|m| m.event.clone())
    {
        events.push((text.len(), truncated));
    }
    assert_eq!(events, [(start.len(), false), (10, true)]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn reads_a_whole_log_as_not_truncated(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    let d = insert(&db, project_id, None, user_id)
        .await
        .unwrap()
        .unwrap();
    // Full to the byte, nothing refused: not cut.
    let full = "a".repeat(MAX_DEPLOYMENT_LOG);
    sqlx::query("UPDATE deployments SET log = $1")
        .bind(&full)
        .execute(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), false);
    let Json(log) = super::log(State(state), Path(d.id)).await.unwrap();
    assert!(!log.truncated);
    assert_eq!(log.log, full);
}

#[test]
fn keeps_whole_characters_that_fit() {
    let fits = Kept {
        text: "abc",
        truncated: false,
    };
    assert_eq!(keep(MAX_DEPLOYMENT_LOG - 3, "abc"), Some(fits));
    // "é" is two bytes: it does not fit in the last one.
    assert_eq!(
        keep(MAX_DEPLOYMENT_LOG - 2, "aé"),
        Some(Kept {
            text: "a",
            truncated: true
        })
    );
    assert_eq!(
        keep(MAX_DEPLOYMENT_LOG, "a"),
        Some(Kept {
            text: "",
            truncated: true
        })
    );
    // Past the cap, the notice is there already: nothing more.
    assert_eq!(keep(MAX_DEPLOYMENT_LOG + TRUNCATED.len(), "a"), None);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn plain_folders_deploy_their_commands_only(db: PgPool) {
    let (project_id, _) = project(&db).await;
    sqlx::query(
        r#"UPDATE projects SET folder = '{"stack":null}', deploy_commands = '{ls}' WHERE id = $1"#,
    )
    .bind(project_id)
    .execute(&db)
    .await
    .unwrap();
    let state = AppState::new(db.clone(), false);
    let deploy = |target| {
        start(
            State(state.clone()),
            Extension(projects::tests::user()),
            Path(project_id),
            Json(StartDeployment { target }),
        )
    };
    let tag = CheckoutTarget::Tag { name: "v1".into() };
    let refused = deploy(Some(tag)).await.unwrap_err();
    assert_eq!(projects::tests::code(refused).await, "not_a_repository");
    // Its commands alone get as far as its server, offline here.
    let offline = deploy(None).await.unwrap_err();
    assert_eq!(projects::tests::code(offline).await, "server_offline");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn says_when_an_earlier_deployment_still_runs(db: PgPool) {
    let (project_id, user_id) = project(&db).await;
    sqlx::query("UPDATE projects SET deploy_commands = '{ls}' WHERE id = $1")
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();
    let project = projects::get_project(&db, project_id)
        .await
        .unwrap()
        .unwrap();
    let state = AppState::new(db.clone(), false);
    // An agent whose folder is taken: it refuses to switch and to deploy.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(project.server_id, link.clone());
    tokio::spawn(async move {
        while let Some(HubMessage::Request { id, .. }) = rx.recv().await {
            let refused = AgentReply::Error {
                code: AgentError::DeployRunning,
                message: "still runs".into(),
            };
            link.resolve(id, refused);
        }
    });
    let deployment = insert(&db, project_id, None, user_id)
        .await
        .unwrap()
        .unwrap();
    for target in [Some(CheckoutTarget::Tag { name: "v1".into() }), None] {
        let outcome = steps(&state, &project, target, deployment.id).await;
        assert_eq!(outcome.error, Some(DeploymentError::DeployRunning));
    }
    let log: String = sqlx::query_scalar("SELECT log FROM deployments WHERE id = $1")
        .bind(deployment.id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(log, "$ git checkout v1\nstill runs\nstill runs\n");
}

#[test]
fn stores_enums_by_name() {
    assert_eq!(name(&DeploymentStatus::Succeeded), "succeeded");
    assert_eq!(name(&DeploymentError::CommandFailed), "command_failed");
    assert_eq!(
        parse::<DeploymentError>("server_offline"),
        Some(DeploymentError::ServerOffline)
    );
    assert_eq!(parse::<DeploymentStatus>("bogus"), None);
}
