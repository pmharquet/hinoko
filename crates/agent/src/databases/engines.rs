//! Tests against real PostgreSQL, MySQL and MariaDB servers, each in a
//! container the test starts with the agent's own Docker client, then
//! removes. They run when `HINOKO_TEST_DATABASES` is set (the CI sets it),
//! with Docker on its default socket; without it they pass at once.

use std::time::{Duration, Instant};

use hinoko_protocol::{
    ContainerAction, DatabaseAnswer, DatabaseAsk, DatabaseContainer, DatabaseEngine,
    DatabaseFailure, DatabaseLocation, DatabaseLogin, DatabaseStatus, MAX_QUERY_ROWS, ResultCut,
    TABLE_PAGE,
};

use super::server;
use crate::{docker::Docker, files::HostFs};

/// How long a server may take to accept its first sign-in.
const READY_WITHIN: Duration = Duration::from_secs(180);

/// A container the test started; removed when dropped.
struct Started {
    docker: Docker,
    name: String,
}

impl Drop for Started {
    fn drop(&mut self) {
        let (docker, name) = (self.docker.clone(), self.name.clone());
        // Dropped in a test's runtime: removed from a thread of its own.
        let _ = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async { docker.remove_with_volumes(&name).await })
        })
        .join();
    }
}

/// Starts `image` with `env`, then waits until its server answers.
async fn start(engine: &str, image: &str, env: &[&str]) -> Option<Started> {
    if std::env::var_os("HINOKO_TEST_DATABASES").is_none() {
        eprintln!("HINOKO_TEST_DATABASES is not set: skipped");
        return None;
    }
    let docker = Docker::new(HostFs::new("/".into()));
    if !docker.has_image(image).await.unwrap() {
        docker
            .pull(image, Duration::from_secs(600))
            .await
            .unwrap_or_else(|failure| {
                panic!(
                    "the registry refused the pull of {image}, not a failure of the test \
                     (a 429 means Docker Hub limits this address): {}",
                    failure.message
                )
            });
    }
    let name = format!("hinoko-test-{engine}-{}", std::process::id());
    let _ = docker.remove_with_volumes(&name).await;
    let config = serde_json::json!({ "Image": image, "Env": env });
    docker.create(&name, &config).await.unwrap();
    let started = Started {
        docker: docker.clone(),
        name: name.clone(),
    };
    docker.start(&name).await.unwrap();
    let deadline = Instant::now() + READY_WITHIN;
    loop {
        let source = server::source(&docker, container(&name, None)).await;
        if source.as_ref().is_some_and(|s| {
            s.status == DatabaseStatus::Ready && s.databases.iter().any(|d| d.name == "appdb")
        }) {
            // MySQL's entrypoint restarts its server once set up: let it.
            tokio::time::sleep(Duration::from_secs(3)).await;
            if server::source(&docker, container(&name, None))
                .await
                .is_some_and(|s| s.status == DatabaseStatus::Ready)
            {
                return Some(started);
            }
        }
        assert!(Instant::now() < deadline, "{name} not ready: {source:?}");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn container(name: &str, login: Option<DatabaseLogin>) -> DatabaseContainer {
    DatabaseContainer {
        container: name.into(),
        login,
    }
}

/// Runs `script` with the engine's own client, as its administrator.
async fn seed(started: &Started, engine: DatabaseEngine, script: &str) {
    let (cmd, env): (Vec<&str>, Vec<String>) = match engine {
        DatabaseEngine::Postgres => (
            vec![
                "psql",
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "app",
                "-d",
                "appdb",
            ],
            vec!["PGPASSWORD=secret".into()],
        ),
        _ => (
            vec![
                "sh",
                "-c",
                r#"exec "$(command -v mariadb || command -v mysql)" -uroot appdb"#,
            ],
            vec!["MYSQL_PWD=rootpw".into()],
        ),
    };
    // MySQL's entrypoint may still restart its server: try again a while.
    for attempt in 0.. {
        let piped = started
            .docker
            .exec_piped_with(
                &started.name,
                serde_json::json!({ "Cmd": cmd, "Env": env }),
                Some(script.as_bytes()),
                &mut tokio::io::sink(),
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        if piped.exit_code == Some(0) {
            return;
        }
        assert!(attempt < 10, "{}", piped.stderr);
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn read(started: &Started, ask: DatabaseAsk) -> Result<DatabaseAnswer, super::Refusal> {
    server::read(&started.docker, &started.name, None, Some("appdb"), ask).await
}

async fn rows(
    started: &Started,
    sql: &str,
) -> Result<hinoko_protocol::QueryResult, super::Refusal> {
    match read(started, DatabaseAsk::Query { sql: sql.into() }).await? {
        DatabaseAnswer::Rows { result } => Ok(result),
        other => panic!("{other:?}"),
    }
}

/// What every engine must do, on a database seeded with `users` and `posts`.
async fn browse(started: &Started, engine: DatabaseEngine, schema: Option<&str>) {
    let schema = schema.map(String::from);
    let source = server::source(&started.docker, container(&started.name, None))
        .await
        .unwrap();
    assert_eq!(source.engine, engine);
    assert_eq!(source.status, DatabaseStatus::Ready, "{source:?}");
    assert!(source.version.is_some());
    assert!(
        source.databases.iter().any(|d| d.name == "appdb"),
        "{source:?}"
    );
    assert_eq!(source.database.as_deref(), Some("appdb"));
    assert!(source.user.is_some() && !source.saved_login);

    let Ok(DatabaseAnswer::Tables { tables, truncated }) = read(started, DatabaseAsk::Tables).await
    else {
        panic!("tables");
    };
    assert!(!truncated);
    let posts = tables.iter().find(|t| t.name == "posts").expect("posts");
    assert_eq!(posts.schema, schema);
    assert!(!posts.view);
    assert!(
        tables.iter().any(|t| t.name == "names" && t.view),
        "{tables:?}"
    );

    let Ok(DatabaseAnswer::Table { columns, indexes }) = read(
        started,
        DatabaseAsk::Table {
            schema: schema.clone(),
            table: "posts".into(),
        },
    )
    .await
    else {
        panic!("table");
    };
    let names: Vec<_> = columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["id", "user_id", "title"]);
    assert!(columns[0].primary_key && !columns[0].nullable);
    assert!(columns[2].nullable);
    assert!(
        columns[1]
            .references
            .as_deref()
            .is_some_and(|r| r.contains("users(id)")),
        "{columns:?}"
    );
    assert!(indexes.iter().any(|i| i.primary), "{indexes:?}");
    assert!(
        indexes
            .iter()
            .any(|i| i.unique && !i.primary && i.columns.contains("title")),
        "{indexes:?}"
    );
    assert!(matches!(
        read(
            started,
            DatabaseAsk::Table {
                schema: schema.clone(),
                table: "missing".into(),
            },
        )
        .await,
        Err((DatabaseFailure::NotFound, _))
    ));

    let page = |offset, descending| DatabaseAsk::Rows {
        schema: schema.clone(),
        table: "posts".into(),
        sort: Some("id".into()),
        descending,
        offset,
    };
    let Ok(DatabaseAnswer::Rows { result }) = read(started, page(0, true)).await else {
        panic!("rows");
    };
    assert_eq!(result.columns, ["id", "user_id", "title"]);
    assert_eq!(result.rows.len(), TABLE_PAGE as usize);
    assert_eq!(result.rows[0][0].as_deref(), Some("250"));
    assert_eq!(result.cut, Some(ResultCut::Rows));
    let Ok(DatabaseAnswer::Rows { result }) = read(started, page(200, false)).await else {
        panic!("rows");
    };
    assert_eq!(result.rows.len(), 50);
    assert_eq!(result.rows[0][0].as_deref(), Some("201"));
    assert_eq!(result.cut, None);

    // NULL apart from empty text, and from the text NULL; quotes and line ends.
    let result = rows(started, "SELECT name, note FROM users ORDER BY id;")
        .await
        .unwrap();
    assert_eq!(
        result.rows,
        [
            vec![Some("ada".into()), None],
            vec![Some("bob".into()), Some(String::new())],
            vec![Some("say \"hi\", <b>".into()), Some("NULL".into())],
            vec![Some("multi\nline".into()), Some("\\N".into())],
        ]
    );

    // Writes fail with the engine's error, and change nothing.
    for sql in [
        "INSERT INTO users (name) VALUES ('eve')",
        "UPDATE users SET name = 'x'",
        "DELETE FROM posts",
        "DROP TABLE posts",
        "CREATE TABLE t (a int)",
        "SELECT 1; DELETE FROM posts",
        "COMMIT; DELETE FROM posts",
        "SELECT 1'); DELETE FROM posts; --",
    ] {
        let failed = rows(started, sql).await;
        assert!(
            matches!(&failed, Err((DatabaseFailure::Refused, message)) if !message.is_empty()),
            "{sql}: {failed:?}"
        );
    }
    let count = rows(started, "SELECT COUNT(*) FROM posts").await.unwrap();
    assert_eq!(count.rows, [vec![Some("250".into())]]);
    let count = rows(started, "SELECT COUNT(*) FROM users").await.unwrap();
    assert_eq!(count.rows, [vec![Some("4".into())]]);

    // More rows than a query returns.
    let many = rows(started, "SELECT a.id, b.id FROM posts a, posts b")
        .await
        .unwrap();
    assert_eq!(many.rows.len(), MAX_QUERY_ROWS as usize);
    assert_eq!(many.cut, Some(ResultCut::Rows));

    // Past the statement timeout: stopped, and said so.
    let slow = match engine {
        DatabaseEngine::Postgres => "SELECT pg_sleep(60)",
        _ => "SELECT SUM(a.id + b.id + c.id + d.id) FROM posts a, posts b, posts c, posts d",
    };
    let started_at = Instant::now();
    let failed = rows(started, slow).await;
    assert!(
        matches!(failed, Err((DatabaseFailure::TimedOut, _))),
        "{failed:?}"
    );
    assert!(started_at.elapsed() < Duration::from_secs(40));

    // A login entered in hinoko that the engine does not know is refused.
    let wrong = DatabaseLogin {
        user: "nobody".into(),
        password: "wrong".into(),
    };
    let refused = server::source(&started.docker, container(&started.name, Some(wrong)))
        .await
        .unwrap();
    assert_eq!(refused.status, DatabaseStatus::LoginRefused, "{refused:?}");
    assert!(refused.saved_login);

    // A stopped container is told as such.
    started
        .docker
        .act(&started.name, ContainerAction::Stop)
        .await
        .unwrap();
    let stopped = server::source(&started.docker, container(&started.name, None))
        .await
        .unwrap();
    assert_eq!(stopped.status, DatabaseStatus::Stopped);
    let failed = read(started, DatabaseAsk::Tables).await;
    assert!(
        matches!(failed, Err((DatabaseFailure::Stopped, _))),
        "{failed:?}"
    );
    assert_eq!(
        server::source(&started.docker, container("hinoko-surely-missing", None)).await,
        None
    );
    let location = DatabaseLocation::Container {
        container: started.name.clone(),
    };
    assert_eq!(stopped.location, location);
}

const POSTGRES_SEED: &str = "
CREATE TABLE users (id serial PRIMARY KEY, name text NOT NULL, note text);
CREATE TABLE posts (id serial PRIMARY KEY, user_id int REFERENCES users(id), title text UNIQUE);
CREATE VIEW names AS SELECT name FROM users;
INSERT INTO users (name, note) VALUES ('ada', NULL), ('bob', ''), ('say \"hi\", <b>', 'NULL'), (E'multi\\nline', '\\N');
INSERT INTO posts (user_id, title) SELECT 1, 'post ' || i FROM generate_series(1, 250) i;
ANALYZE;
";

const MYSQL_SEED: &str = "
CREATE TABLE users (id int AUTO_INCREMENT PRIMARY KEY, name text NOT NULL, note text);
CREATE TABLE posts (id int AUTO_INCREMENT PRIMARY KEY, user_id int, title varchar(100) UNIQUE, FOREIGN KEY (user_id) REFERENCES users(id));
CREATE VIEW names AS SELECT name FROM users;
INSERT INTO users (name, note) VALUES ('ada', NULL), ('bob', ''), ('say \"hi\", <b>', 'NULL'), ('multi\\nline', '\\\\N');
CREATE TABLE digits (d int);
INSERT INTO digits VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9);
INSERT INTO posts (user_id, title) SELECT 1, CONCAT('post ', a.d * 100 + b.d * 10 + c.d + 1)
  FROM digits a, digits b, digits c WHERE a.d * 100 + b.d * 10 + c.d < 250 ORDER BY a.d, b.d, c.d;
DROP TABLE digits;
";

#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_DATABASES"]
async fn browses_postgres() {
    let Some(started) = start(
        "postgres",
        "postgres:17-alpine",
        &[
            "POSTGRES_USER=app",
            "POSTGRES_PASSWORD=secret",
            "POSTGRES_DB=appdb",
        ],
    )
    .await
    else {
        return;
    };
    seed(&started, DatabaseEngine::Postgres, POSTGRES_SEED).await;
    browse(&started, DatabaseEngine::Postgres, Some("public")).await;
}

#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_DATABASES"]
async fn browses_mysql() {
    let Some(started) = start(
        "mysql",
        "mysql:8.4",
        &["MYSQL_ROOT_PASSWORD=rootpw", "MYSQL_DATABASE=appdb"],
    )
    .await
    else {
        return;
    };
    seed(&started, DatabaseEngine::Mysql, MYSQL_SEED).await;
    browse(&started, DatabaseEngine::Mysql, None).await;
}

#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_DATABASES"]
async fn browses_mariadb() {
    let Some(started) = start(
        "mariadb",
        "mariadb:11",
        &["MARIADB_ROOT_PASSWORD=rootpw", "MARIADB_DATABASE=appdb"],
    )
    .await
    else {
        return;
    };
    seed(&started, DatabaseEngine::Mariadb, MYSQL_SEED).await;
    browse(&started, DatabaseEngine::Mariadb, None).await;
}
