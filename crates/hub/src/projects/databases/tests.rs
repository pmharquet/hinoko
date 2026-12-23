use super::*;
use axum::response::IntoResponse;
use hinoko_protocol::MAX_LOGGED_QUERY;
use hinoko_protocol::{
    ContainerInfo, ContainerState, DatabaseSource, DatabaseStatus, QueryResult, Timestamp,
};

fn status(err: ApiError) -> StatusCode {
    err.into_response().status()
}

#[test]
fn checks_what_is_asked_before_the_agent_sees_it() {
    assert!(valid_ask(&DatabaseAsk::Tables).is_ok());
    let query = |sql: String| valid_ask(&DatabaseAsk::Query { sql });
    assert!(query("SELECT 1".into()).is_ok());
    assert!(query("  ".into()).is_err());
    assert!(query("x".repeat(MAX_SQL + 1)).is_err());
    assert!(query("SELECT '\0'".into()).is_err());
    let table = |table: &str| {
        valid_ask(&DatabaseAsk::Table {
            schema: None,
            table: table.into(),
        })
    };
    assert!(table("users").is_ok());
    assert!(table("").is_err());
    assert!(table(&"t".repeat(MAX_NAME + 1)).is_err());
}

#[test]
fn tells_each_failure_with_the_engine_s_message() {
    let err = failed(DatabaseFailure::Refused, "cannot execute INSERT".into());
    let shown = format!("{err:?}");
    assert!(shown.contains("query_failed") && shown.contains("cannot execute INSERT"));
    assert_eq!(status(err), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        status(failed(DatabaseFailure::NotFound, String::new())),
        StatusCode::NOT_FOUND
    );
    let reader = format!("{:?}", failed(DatabaseFailure::Reader, String::new()));
    assert!(reader.contains("database_reader_failed"), "{reader}");
    let required = failed(DatabaseFailure::ReaderRequired, String::new());
    assert!(format!("{required:?}").contains("database_reader_required"));
    assert_eq!(status(required), StatusCode::CONFLICT);
}

#[test]
fn logs_the_start_of_a_long_query() {
    assert_eq!(logged(" SELECT 1 "), "SELECT 1");
    let long = "é".repeat(MAX_LOGGED_QUERY + 10);
    let shown = logged(&long);
    assert_eq!(shown.chars().count(), MAX_LOGGED_QUERY + 1);
    assert!(shown.ends_with('…'));
}

#[test]
fn masks_a_token_the_clip_crosses_before_logging_the_query() {
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let sql = format!(
        "SELECT '{}{token}' FROM t",
        " ".repeat(MAX_LOGGED_QUERY - 15)
    );
    // The clip keeps only the first characters of the token.
    assert!(sql.find(&token).unwrap() < MAX_LOGGED_QUERY - 5);
    assert!(sql.find(&token).unwrap() + token.len() > MAX_LOGGED_QUERY);
    let shown = logged(&sql);
    assert!(!shown.contains("ghp_"), "the token leaks in part: {shown}");
}

fn container(name: &str, image: &str) -> ContainerInfo {
    ContainerInfo {
        id: format!("{name}-id"),
        name: name.into(),
        image: image.into(),
        state: ContainerState::Running,
        health: None,
        exit_code: None,
        ports: Vec::new(),
        compose_project: Some("app".into()),
        compose_service: None,
        working_dir: Some("/srv/app".into()),
        restart_count: 0,
        created_at: Timestamp::now(),
        started_at: None,
        finished_at: None,
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn reads_only_the_project_s_databases_and_logs_queries(db: PgPool) {
    let server_id = crate::projects::tests::server(&db).await;
    let (state, mut seen) =
        crate::containers::tests::with_agent(db.clone(), server_id, |request| match request {
            AgentRequest::Containers => AgentReply::Containers {
                containers: vec![
                    container("app-db-1", "postgres:17"),
                    container("app-web-1", "nginx"),
                ],
                live: true,
            },
            AgentRequest::Databases { containers, .. } => AgentReply::Databases {
                sources: containers
                    .iter()
                    .map(|c| DatabaseSource {
                        location: DatabaseLocation::Container {
                            container: c.container.clone(),
                        },
                        engine: DatabaseEngine::Postgres,
                        version: None,
                        size: None,
                        databases: Vec::new(),
                        database: None,
                        status: DatabaseStatus::Ready,
                        error: None,
                        user: c.login.as_ref().map(|l| l.user.clone()),
                        saved_login: c.login.is_some(),
                        reader_failed: false,
                    })
                    .collect(),
                truncated: false,
            },
            AgentRequest::Database { ask, .. } => AgentReply::Database {
                answer: match ask {
                    DatabaseAsk::Query { sql } if sql.contains("INSERT") => DatabaseAnswer::failed(
                        DatabaseFailure::Refused,
                        "cannot execute INSERT in a read-only transaction".into(),
                    ),
                    _ => DatabaseAnswer::Rows {
                        result: QueryResult::default(),
                    },
                },
            },
            _ => AgentReply::Following,
        });
    let project = Uuid::new_v4();
    sqlx::query(
            "INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', '/srv/app', 'ready')",
        )
        .bind(project)
        .bind(server_id)
        .execute(&db)
        .await
        .unwrap();
    let ada = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(ada)
    .execute(&db)
    .await
    .unwrap();
    let user = || {
        Extension(CurrentUser {
            id: ada,
            username: "ada".into(),
            role: hinoko_protocol::AccountRole::Admin,
            preferences: hinoko_protocol::Preferences::default(),
            session_id: Uuid::new_v4(),
        })
    };

    // An agent that doesn't tell, or turns them off, is not asked.
    let refused = list(State(state.clone()), Path(project)).await.unwrap_err();
    assert!(format!("{refused:?}").contains("agent_outdated"));
    let off = crate::proxy::Capabilities {
        databases: Some(false),
        ..Default::default()
    };
    crate::proxy::announced(&state, server_id, off);
    let refused = list(State(state.clone()), Path(project)).await.unwrap_err();
    assert!(format!("{refused:?}").contains("databases_off"));
    let on = crate::proxy::Capabilities {
        databases: Some(true),
        ..Default::default()
    };
    crate::proxy::announced(&state, server_id, on);

    // A sign-in entered in hinoko: sealed, then sent with the container.
    let input = DatabaseLoginInput {
        container: "app-db-1".into(),
        user: " admin ".into(),
        password: "s3cret".into(),
    };
    set_login(State(state.clone()), Path(project), Json(input))
        .await
        .unwrap();
    let stored: String =
        sqlx::query_scalar("SELECT password FROM database_logins WHERE project_id = $1")
            .bind(project)
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(!stored.contains("s3cret"));
    let Json(found) = list(State(state.clone()), Path(project)).await.unwrap();
    assert_eq!(found.sources.len(), 1);
    assert_eq!(found.sources[0].user.as_deref(), Some("admin"));
    let mut sent = None;
    while let Ok(request) = seen.try_recv() {
        if let AgentRequest::Databases { containers, .. } = request {
            sent = Some(containers);
        }
    }
    let sent = sent.unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].login.as_ref().unwrap().password, "s3cret");

    // Only the project's database containers and files.
    let request = |location: DatabaseLocation, sql: &str| DatabaseRequest {
        location,
        database: Some("appdb".into()),
        ask: DatabaseAsk::Query { sql: sql.into() },
    };
    let in_container = |name: &str| DatabaseLocation::Container {
        container: name.into(),
    };
    let file = |path: &str| DatabaseLocation::File { path: path.into() };
    for location in [
        in_container("app-web-1"),
        in_container("other-db-1"),
        file("/srv/other/app.db"),
        file("/srv/app"),
        file("/srv/app/../other/app.db"),
        file("/srv/application.db"),
    ] {
        let refused = read(
            State(state.clone()),
            user(),
            Path(project),
            Json(request(location.clone(), "SELECT 1")),
        )
        .await
        .unwrap_err();
        assert_eq!(status(refused), StatusCode::NOT_FOUND, "{location:?}");
    }
    let _ = read(
        State(state.clone()),
        user(),
        Path(project),
        Json(request(in_container("app-db-1"), "SELECT 1")),
    )
    .await
    .unwrap();
    let _ = read(
        State(state.clone()),
        user(),
        Path(project),
        Json(request(file("/srv/app/data/app.db"), "SELECT 2")),
    )
    .await
    .unwrap();
    let refused = read(
        State(state.clone()),
        user(),
        Path(project),
        Json(request(
            in_container("app-db-1"),
            "INSERT INTO t VALUES (1)",
        )),
    )
    .await
    .unwrap_err();
    assert_eq!(status(refused), StatusCode::UNPROCESSABLE_ENTITY);
    let browse = DatabaseRequest {
        location: in_container("app-db-1"),
        database: None,
        ask: DatabaseAsk::Tables,
    };
    let _ = read(State(state.clone()), user(), Path(project), Json(browse))
        .await
        .unwrap();

    // Each query run, by whom, where; browsing is not.
    type Logged = (String, Option<Uuid>, Option<String>, Option<String>, String);
    let entries: Vec<Logged> = sqlx::query_as(
        "SELECT kind, project_id, details->>'container', details->>'file', details->>'query' \
                 FROM activity ORDER BY id",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        entries,
        [
            (
                "database_queried".to_owned(),
                Some(project),
                Some("app-db-1".to_owned()),
                None,
                "SELECT 1".to_owned()
            ),
            (
                "database_queried".to_owned(),
                Some(project),
                None,
                Some("/srv/app/data/app.db".to_owned()),
                "SELECT 2".to_owned()
            ),
            (
                "database_queried".to_owned(),
                Some(project),
                Some("app-db-1".to_owned()),
                None,
                "INSERT INTO t VALUES (1)".to_owned()
            ),
        ]
    );

    remove_login(
        State(state.clone()),
        Path(project),
        Query(LoginQuery {
            container: "app-db-1".into(),
        }),
    )
    .await
    .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM database_logins")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
