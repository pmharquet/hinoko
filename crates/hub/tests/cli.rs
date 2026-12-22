//! The hub's command line, run as the binary next to a live hub.

use std::process::Command;

use sqlx::{ConnectOptions, PgPool};
use uuid::Uuid;

/// Any key: 32 zero bytes, in base64.
const SECRET_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_command_leaves_the_deployments_of_the_live_hub_running(db: PgPool) {
    let [server, project, deployment] = std::array::from_fn(|_| Uuid::new_v4());
    sqlx::query(
        "INSERT INTO servers (id, name, hostname, os, cpu_cores, memory_total, disk_total, \
                              agent_version, last_seen) \
         VALUES ($1, 'web', 'web', 'Linux', 1, 1, 1, '0.5.0', now())",
    )
    .bind(server)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, found) \
         VALUES ($1, $2, 'shop', '/srv/shop', 'ready', true)",
    )
    .bind(project)
    .bind(server)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO deployments (id, project_id, status) VALUES ($1, $2, 'running')")
        .bind(deployment)
        .bind(project)
        .execute(&db)
        .await
        .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_hinoko-hub"))
        .args(["token", "list"])
        .env("DATABASE_URL", db.connect_options().to_url_lossy().as_str())
        .env("HINOKO_SECRET_KEY", SECRET_KEY)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    let status: String = sqlx::query_scalar("SELECT status FROM deployments WHERE id = $1")
        .bind(deployment)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(status, "running");
}
