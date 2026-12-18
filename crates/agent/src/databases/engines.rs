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

use futures_util::future::join_all;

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
    admin(started, engine, script).await;
}

/// Runs `script` with the engine's own client, as its administrator, and
/// returns what it printed: values only, one row a line.
async fn admin(started: &Started, engine: DatabaseEngine, script: &str) -> String {
    let (cmd, env) = admin_client(engine);
    // MySQL's entrypoint may still restart its server: try again a while.
    for attempt in 0.. {
        let mut out = Vec::new();
        let piped = started
            .docker
            .exec_piped_with(
                &started.name,
                serde_json::json!({ "Cmd": cmd, "Env": env }),
                Some(script.as_bytes()),
                &mut out,
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        if piped.exit_code == Some(0) {
            return String::from_utf8(out).unwrap();
        }
        assert!(attempt < 10, "{}", piped.stderr);
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    unreachable!()
}

/// The administrator's client of `engine`, and its environment.
fn admin_client(engine: DatabaseEngine) -> (Vec<&'static str>, Vec<String>) {
    match engine {
        DatabaseEngine::Postgres => (
            vec![
                "psql",
                "-X",
                "-q",
                "-t",
                "-A",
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
                r#"exec "$(command -v mariadb || command -v mysql)" -N -B -uroot appdb"#,
            ],
            vec!["MYSQL_PWD=rootpw".into()],
        ),
    }
}

async fn read(started: &Started, ask: DatabaseAsk) -> Result<DatabaseAnswer, super::Refusal> {
    server::read(&started.docker, &started.name, None, Some("appdb"), ask).await
}

async fn rows(
    started: &Started,
    sql: &str,
) -> Result<hinoko_protocol::QueryResult, super::Refusal> {
    rows_as(started, None, sql).await
}

/// Runs `sql` from the SQL editor, signed in with `login` when given.
async fn rows_as(
    started: &Started,
    login: Option<DatabaseLogin>,
    sql: &str,
) -> Result<hinoko_protocol::QueryResult, super::Refusal> {
    let ask = DatabaseAsk::Query { sql: sql.into() };
    match server::read(&started.docker, &started.name, login, Some("appdb"), ask).await? {
        DatabaseAnswer::Rows { result } => Ok(result),
        other => panic!("{other:?}"),
    }
}

/// The first value of a result.
fn first(result: &hinoko_protocol::QueryResult) -> Option<&str> {
    result.rows.first()?.first()?.as_deref()
}

/// Whether `path` is a file in the container.
async fn exists(started: &Started, path: &str) -> bool {
    let piped = started
        .docker
        .exec_piped(
            &started.name,
            &["test", "-e", path],
            None::<tokio::io::Empty>,
            &mut tokio::io::sink(),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    piped.exit_code == Some(0)
}

/// Opens a session of the administrator that sleeps, and returns its
/// process, with the task that holds it.
async fn sleeping_session(
    started: &Started,
    engine: DatabaseEngine,
) -> (String, tokio::task::JoinHandle<()>) {
    let postgres = engine == DatabaseEngine::Postgres;
    let (cmd, env) = admin_client(engine);
    let (docker, name) = (started.docker.clone(), started.name.clone());
    let sleep = if postgres {
        "SELECT pg_sleep(120);"
    } else {
        "SELECT SLEEP(120);"
    };
    let held = tokio::spawn(async move {
        let _ = docker
            .exec_piped_with(
                &name,
                serde_json::json!({ "Cmd": cmd, "Env": env }),
                Some(sleep.as_bytes()),
                &mut tokio::io::sink(),
                Duration::from_secs(150),
            )
            .await;
    });
    let find = if postgres {
        "SELECT pid FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep(120)%';"
    } else {
        "SELECT ID FROM information_schema.PROCESSLIST WHERE INFO LIKE 'SELECT SLEEP(120)%';"
    };
    for _ in 0..30 {
        let found = admin(started, engine, find).await;
        if let Some(id) = found.lines().map(str::trim).find(|l| !l.is_empty()) {
            return (id.to_owned(), held);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("no sleeping session");
}

/// What a query can't do beyond its read-only transaction, while the
/// container signs in as its administrator: the SQL editor refuses it, the
/// engine alone refuses it too, and nothing changed afterwards.
async fn stays_read_only(started: &Started, engine: DatabaseEngine) {
    let postgres = engine == DatabaseEngine::Postgres;
    let me = rows(
        started,
        if postgres {
            "SELECT current_user"
        } else {
            "SELECT CURRENT_USER()"
        },
    )
    .await
    .unwrap();
    assert!(
        first(&me).is_some_and(|user| user.starts_with("hinoko_reader")),
        "{me:?}"
    );
    let (session, held) = sleeping_session(started, engine).await;
    // MySQL writes files only in `secure_file_priv`; MariaDB anywhere.
    let dir = match engine {
        DatabaseEngine::Mysql => "/var/lib/mysql-files",
        _ => "/tmp",
    };
    let files = [
        format!("{dir}/hinoko-out"),
        format!("{dir}/hinoko-dump"),
        format!("{dir}/hinoko-lo"),
        format!("{dir}/hinoko-copy"),
        format!("{dir}/hinoko-program"),
    ];
    let refused: Vec<String> = if postgres {
        vec![
            format!("COPY posts TO PROGRAM 'touch {dir}/hinoko-program'"),
            format!("COPY (SELECT 1) TO '{dir}/hinoko-copy'"),
            format!("SELECT lo_export(4242, '{dir}/hinoko-lo')"),
            "SELECT pg_read_file('/etc/hostname')".into(),
            "SELECT pg_ls_dir('/')".into(),
            "WITH d AS (DELETE FROM remote_posts RETURNING 1) SELECT count(*) FROM d".into(),
            "SELECT set_config('session_authorization', 'app', false)".into(),
            "SELECT set_config('role', 'app', false)".into(),
            "SELECT nextval('posts_id_seq')".into(),
            "SELECT setval('posts_id_seq', 1)".into(),
            format!("SELECT pg_terminate_backend({session})"),
            format!("SELECT pg_cancel_backend({session})"),
            format!(
                "SELECT query_to_xml('SELECT pg_terminate_backend({session})', true, false, '')"
            ),
            "SELECT pg_reload_conf()".into(),
            "SELECT pg_create_physical_replication_slot('hinoko')".into(),
            "INSERT INTO users (name) VALUES ('eve')".into(),
        ]
    } else {
        vec![
            format!("SELECT * FROM posts INTO OUTFILE '{dir}/hinoko-out'"),
            format!("SELECT title FROM posts LIMIT 1 INTO DUMPFILE '{dir}/hinoko-dump'"),
            "SET GLOBAL max_connections = 321".into(),
            format!("KILL {session}"),
            format!("KILL QUERY {session}"),
            "INSERT INTO users (name) VALUES ('eve')".into(),
            "CREATE TABLE t (a int)".into(),
        ]
    };
    for sql in &refused {
        let screened = rows(started, sql).await;
        assert!(
            matches!(&screened, Err((DatabaseFailure::Refused, message)) if !message.is_empty()),
            "{sql}: {screened:?}"
        );
        let engine_only =
            server::query_unscreened(&started.docker, &started.name, None, "appdb", sql).await;
        assert!(
            matches!(&engine_only, Err((DatabaseFailure::Refused, message)) if !message.is_empty()),
            "{sql}: {engine_only:?}"
        );
    }
    if postgres {
        let sequence = rows(started, "SELECT last_value FROM posts_id_seq")
            .await
            .unwrap();
        assert_eq!(first(&sequence), Some("250"));
        let slots = admin(
            started,
            engine,
            "SELECT count(*) FROM pg_replication_slots;",
        )
        .await;
        assert_eq!(slots.trim(), "0");
    } else {
        // LOAD_FILE reads the server's files: the reader may not, and gets NULL.
        let probe = format!("{dir}/hinoko-probe");
        admin(
            started,
            engine,
            &format!("SELECT 'probe' INTO DUMPFILE '{probe}';"),
        )
        .await;
        let sql = format!("SELECT LOAD_FILE('{probe}')");
        assert!(matches!(
            rows(started, &sql).await,
            Err((DatabaseFailure::Refused, _))
        ));
        let read = server::query_unscreened(&started.docker, &started.name, None, "appdb", &sql)
            .await
            .unwrap();
        assert_eq!(read.rows, [vec![None]]);
        let global = admin(started, engine, "SELECT @@GLOBAL.max_connections;").await;
        assert_ne!(global.trim(), "321");
    }
    for file in &files {
        assert!(!exists(started, file).await, "{file}");
    }
    let alive = if postgres {
        format!("SELECT count(*) FROM pg_stat_activity WHERE pid = {session};")
    } else {
        format!("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = {session};")
    };
    assert_eq!(admin(started, engine, &alive).await.trim(), "1");
    held.abort();
}

/// A login that reads only is used as it is, and still can't write.
async fn reads_as_a_reading_login(started: &Started, engine: DatabaseEngine) {
    let postgres = engine == DatabaseEngine::Postgres;
    let viewer = || {
        Some(DatabaseLogin {
            user: "viewer".into(),
            password: "viewerpw".into(),
        })
    };
    reads_as_itself(started, engine, "viewer").await;
    if engine != DatabaseEngine::Mariadb {
        let count = rows_as(started, viewer(), "SELECT COUNT(*) FROM posts")
            .await
            .unwrap();
        assert_eq!(first(&count), Some("250"));
    }
    let write = if postgres {
        "SELECT lo_export(lo_from_bytea(0, 'x'), '/tmp/hinoko-viewer')"
    } else {
        "SELECT * FROM posts INTO OUTFILE '/tmp/hinoko-viewer'"
    };
    let failed =
        server::query_unscreened(&started.docker, &started.name, viewer(), "appdb", write).await;
    let refused = if engine == DatabaseEngine::Mariadb {
        DatabaseFailure::ReaderRequired
    } else {
        DatabaseFailure::Refused
    };
    assert!(
        matches!(&failed, Err((failure, _)) if *failure == refused),
        "{failed:?}"
    );
    assert!(!exists(started, "/tmp/hinoko-viewer").await);

    // Its rights grow: it no longer runs a query itself, and it can't set
    // up the reader.
    let (grant, revoke) = if postgres {
        (
            "GRANT pg_read_server_files TO viewer;",
            "REVOKE pg_read_server_files FROM viewer;",
        )
    } else {
        (
            "GRANT FILE ON *.* TO 'viewer'@'%';",
            "REVOKE FILE ON *.* FROM 'viewer'@'%';",
        )
    };
    admin(started, engine, grant).await;
    let grown = rows_as(started, viewer(), whoami(engine)).await;
    let browsed = tables_as(started, viewer()).await;
    admin(started, engine, revoke).await;
    assert!(
        matches!(&grown, Err((failure, _)) if *failure == editor_refusal(engine)),
        "{grown:?}"
    );
    assert!(
        matches!(&browsed, Err((DatabaseFailure::Reader, _))),
        "{browsed:?}"
    );
}

/// PostgreSQL: a login that may switch to a superuser role counts as
/// privileged, and the SQL editor runs no query where `dblink` is installed,
/// since the reader could sign in with a password it reads in the catalogs.
async fn closes_postgres_detours(started: &Started) {
    let engine = DatabaseEngine::Postgres;
    let (session, held) = sleeping_session(started, engine).await;
    let member = || {
        Some(DatabaseLogin {
            user: "member".into(),
            password: "memberpw".into(),
        })
    };
    // `member` may `SET ROLE app`, a superuser, but can't set up the reader.
    let me = rows_as(started, member(), "SELECT current_user").await;
    assert!(
        matches!(&me, Err((DatabaseFailure::Reader, message)) if message.contains("hinoko_reader")),
        "{me:?}"
    );
    let switch = format!(
        "WITH a AS MATERIALIZED (SELECT set_config('role', 'app', true) AS r) \
         SELECT (SELECT r FROM a), pg_terminate_backend({session})"
    );
    let failed =
        server::query_unscreened(&started.docker, &started.name, member(), "appdb", &switch).await;
    assert!(
        matches!(failed, Err((DatabaseFailure::Reader, _))),
        "{failed:?}"
    );

    // Browsing still works where dblink is installed.
    let tables = server::read(
        &started.docker,
        &started.name,
        None,
        Some("linkdb"),
        DatabaseAsk::Tables,
    )
    .await;
    assert!(
        matches!(&tables, Ok(DatabaseAnswer::Tables { tables, .. }) if tables.iter().any(|t| t.name == "notes")),
        "{tables:?}"
    );
    let mut ip = Vec::new();
    started
        .docker
        .exec_piped(
            &started.name,
            &["hostname", "-i"],
            None::<tokio::io::Empty>,
            &mut ip,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let ip = String::from_utf8(ip).unwrap();
    let ip = ip.split_whitespace().next().unwrap();
    // The password of the user mapping, read in `pg_user_mapping`, signs in
    // over the container's address, where the server asks for a password.
    for sql in [
        "SELECT 1".to_owned(),
        "SELECT umoptions FROM pg_user_mapping".to_owned(),
        "SELECT dblink_exec('dbname=appdb user=app', 'DELETE FROM posts')".to_owned(),
        "SELECT * FROM dblink('dbname=appdb user=app', 'SELECT 1') AS t(a int)".to_owned(),
        format!(
            "SELECT dblink_exec('host={ip} dbname=appdb user=app password=secret', \
             'DELETE FROM posts')"
        ),
        format!(
            "SELECT U&\"\\0064blink_exec\"('host={ip} dbname=appdb user=app password=secret', \
             'DELETE FROM posts')"
        ),
    ] {
        let ask = DatabaseAsk::Query { sql: sql.clone() };
        let screened =
            server::read(&started.docker, &started.name, None, Some("linkdb"), ask).await;
        assert!(
            matches!(&screened, Err((DatabaseFailure::Refused, message)) if !message.is_empty()),
            "{sql}: {screened:?}"
        );
        let engine_only =
            server::query_unscreened(&started.docker, &started.name, None, "linkdb", &sql).await;
        assert!(
            matches!(&engine_only, Err((DatabaseFailure::Refused, message)) if message.contains("dblink is installed")),
            "{sql}: {engine_only:?}"
        );
    }
    let count = rows(started, "SELECT COUNT(*) FROM posts").await.unwrap();
    assert_eq!(first(&count), Some("250"));
    let alive = format!("SELECT count(*) FROM pg_stat_activity WHERE pid = {session};");
    assert_eq!(admin(started, engine, &alive).await.trim(), "1");
    held.abort();
}

/// A login of the seeds: its password is its name and `pw`.
fn seeded(user: &str) -> Option<DatabaseLogin> {
    Some(DatabaseLogin {
        user: user.into(),
        password: format!("{user}pw"),
    })
}

/// Where MySQL writes files (`secure_file_priv`); MariaDB writes anywhere.
fn file_dir(engine: DatabaseEngine) -> &'static str {
    match engine {
        DatabaseEngine::Mysql => "/var/lib/mysql-files",
        _ => "/tmp",
    }
}

/// How the SQL editor fails for a login that can't set up the reader: on
/// MariaDB its queries run only as the reader, whatever the login (#368), and
/// on MySQL for a login that may run a routine (#370).
fn editor_refusal(engine: DatabaseEngine) -> DatabaseFailure {
    if engine == DatabaseEngine::Postgres {
        DatabaseFailure::Reader
    } else {
        DatabaseFailure::ReaderRequired
    }
}

/// Browses the tables of `appdb`, signed in with `login`.
async fn tables_as(
    started: &Started,
    login: Option<DatabaseLogin>,
) -> Result<DatabaseAnswer, super::Refusal> {
    let docker = &started.docker;
    server::read(
        docker,
        &started.name,
        login,
        Some("appdb"),
        DatabaseAsk::Tables,
    )
    .await
}

/// Signs in with `user`: it counts as privileged, so its reads fail, since
/// it can't set up the reader.
async fn counts_as_privileged(started: &Started, engine: DatabaseEngine, user: &str) {
    let me = rows_as(started, seeded(user), whoami(engine)).await;
    assert!(
        matches!(&me, Err((failure, message)) if *failure == editor_refusal(engine) && message.contains("hinoko_reader")),
        "{user}: {me:?}"
    );
    let tables = tables_as(started, seeded(user)).await;
    assert!(
        matches!(&tables, Err((DatabaseFailure::Reader, message)) if message.contains("hinoko_reader")),
        "{user}: {tables:?}"
    );
}

/// Signs in with `user`: it reads only, so it runs the query itself, but
/// for a query of the SQL editor on MariaDB, which it can't run (#368), and
/// on MySQL when it may run a routine (`app`, #370).
async fn reads_as_itself(started: &Started, engine: DatabaseEngine, user: &str) {
    let tables = tables_as(started, seeded(user)).await;
    assert!(
        matches!(&tables, Ok(DatabaseAnswer::Tables { tables, .. }) if !tables.is_empty()),
        "{user}: {tables:?}"
    );
    let me = rows_as(started, seeded(user), whoami(engine)).await;
    if engine == DatabaseEngine::Mariadb || user == "app" {
        assert!(
            matches!(&me, Err((DatabaseFailure::ReaderRequired, message)) if message.contains("hinoko_reader")),
            "{user}: {me:?}"
        );
        return;
    }
    assert!(
        me.as_ref()
            .is_ok_and(|me| first(me).is_some_and(|me| me.starts_with(user))),
        "{user}: {me:?}"
    );
}

/// MySQL 8 and MariaDB: a role granted but not active, granted through
/// another role, or that every login gets (MySQL's mandatory roles, which
/// `SET ROLE ALL` sets; MariaDB's `PUBLIC`) counts like a right of the login
/// itself (#353). A role that reads only does not.
async fn closes_mysql_role_detours(started: &Started, engine: DatabaseEngine) {
    seed(started, engine, MYSQL_ROLE_DETOURS_SEED).await;
    // The issue's reproduction: `inactive` may set `filer`, which has `FILE`.
    let out = format!("{}/hinoko-role", file_dir(engine));
    let set_role = if engine == DatabaseEngine::Mariadb {
        format!("BEGIN NOT ATOMIC SET ROLE filer; SELECT 1 INTO OUTFILE '{out}'; END")
    } else {
        // MySQL chains no statement to it, but it must not run either.
        "SET ROLE ALL".to_owned()
    };
    let ran = server::query_unscreened(
        &started.docker,
        &started.name,
        seeded("inactive"),
        "appdb",
        &set_role,
    )
    .await;
    assert!(
        matches!(&ran, Err((failure, _)) if *failure == editor_refusal(engine)),
        "{ran:?}"
    );
    assert!(!exists(started, &out).await);
    counts_as_privileged(started, engine, "inactive").await;
    // `nested` has `filer` through `middle`.
    counts_as_privileged(started, engine, "nested").await;
    // `roleviewer` may set `reading`, which only reads.
    reads_as_itself(started, engine, "roleviewer").await;

    // A role every login gets.
    reads_as_itself(started, engine, "plain").await;
    let (grant, revoke) = if engine == DatabaseEngine::Mariadb {
        (
            "GRANT FILE ON *.* TO PUBLIC;",
            "REVOKE FILE ON *.* FROM PUBLIC;",
        )
    } else {
        (
            "SET GLOBAL mandatory_roles = '`filer`@`%`';",
            "SET GLOBAL mandatory_roles = '';",
        )
    };
    admin(started, engine, grant).await;
    let everyone = rows_as(started, seeded("plain"), whoami(engine)).await;
    admin(started, engine, revoke).await;
    assert!(
        matches!(&everyone, Err((failure, _)) if *failure == editor_refusal(engine)),
        "{everyone:?}"
    );
    reads_as_itself(started, engine, "plain").await;
}

/// A routine that runs with its owner's rights (`SQL SECURITY DEFINER`)
/// counts as a right of a login that may call it, not of one that may only
/// see it. So does a grant on it that `ROUTINES` hides: through a role in
/// MySQL 8 (`roles`), to `PUBLIC` in MariaDB.
async fn closes_definer_routines(started: &Started, engine: DatabaseEngine, roles: bool) {
    let out = format!("{}/hinoko-definer", file_dir(engine));
    seed(
        started,
        engine,
        &format!(
            "CREATE USER 'caller'@'%' IDENTIFIED BY 'callerpw';\n\
             GRANT SELECT ON appdb.* TO 'caller'@'%';\n\
             CREATE USER 'globalviewer'@'%' IDENTIFIED BY 'globalviewerpw';\n\
             GRANT SELECT, SHOW VIEW ON *.* TO 'globalviewer'@'%';\n\
             CREATE PROCEDURE hinoko_out() SQL SECURITY DEFINER \
             SELECT 1 INTO OUTFILE '{out}';\n\
             GRANT EXECUTE ON PROCEDURE appdb.hinoko_out TO 'caller'@'%';\n"
        ),
    )
    .await;
    let called = server::query_unscreened(
        &started.docker,
        &started.name,
        seeded("caller"),
        "appdb",
        "CALL hinoko_out()",
    )
    .await;
    assert!(
        matches!(&called, Err((failure, _)) if *failure == editor_refusal(engine)),
        "{called:?}"
    );
    assert!(!exists(started, &out).await);
    counts_as_privileged(started, engine, "caller").await;
    reads_as_itself(started, engine, "globalviewer").await;
    let hidden = if engine == DatabaseEngine::Mariadb {
        Some("GRANT EXECUTE ON PROCEDURE appdb.hinoko_out TO PUBLIC;")
    } else if roles {
        Some(
            "CREATE ROLE runner;\n\
             GRANT EXECUTE ON PROCEDURE appdb.hinoko_out TO runner;\n\
             GRANT runner TO 'hidden'@'%';\n\
             SET DEFAULT ROLE runner TO 'hidden'@'%';",
        )
    } else {
        None
    };
    if let Some(grant) = hidden {
        seed(
            started,
            engine,
            &format!(
                "CREATE USER 'hidden'@'%' IDENTIFIED BY 'hiddenpw';\n\
                 GRANT SELECT ON appdb.* TO 'hidden'@'%';\n{grant}\n"
            ),
        )
        .await;
        let called = server::query_unscreened(
            &started.docker,
            &started.name,
            seeded("hidden"),
            "appdb",
            "CALL hinoko_out()",
        )
        .await;
        assert!(
            matches!(&called, Err((failure, _)) if *failure == editor_refusal(engine)),
            "{called:?}"
        );
        assert!(!exists(started, &out).await);
        counts_as_privileged(started, engine, "hidden").await;
        if engine == DatabaseEngine::Mariadb {
            let revoke = "REVOKE EXECUTE ON PROCEDURE appdb.hinoko_out FROM PUBLIC;";
            admin(started, engine, revoke).await;
        }
    }
    admin(started, engine, "DROP PROCEDURE hinoko_out;").await;
    reads_as_itself(started, engine, "caller").await;
}

/// A compound statement that ends the read-only transaction and writes
/// (#368): `app` may write in `appdb`, and every login may change its own
/// password.
const COMPOUND_WRITE: &str = "BEGIN NOT ATOMIC COMMIT; SET SESSION TRANSACTION READ WRITE; \
     START TRANSACTION READ WRITE; INSERT INTO appdb.t VALUES (42); COMMIT; \
     CREATE TABLE appdb.pwned (i int); END";
const COMPOUND_PASSWORD: &str = "BEGIN NOT ATOMIC COMMIT; SET SESSION TRANSACTION READ WRITE; \
     SET PASSWORD = PASSWORD('changed'); END";

/// MariaDB's `PREPARE` takes a compound statement, which ends the read-only
/// transaction (#368): the SQL editor runs it only as the reader, which has
/// nothing to write, and refuses it for an app login, which can't set the
/// reader up. That login still browses its tables. MySQL's `PREPARE` takes no
/// compound statement. `public`: the server has MariaDB's `PUBLIC`.
async fn closes_compound_escape(started: &Started, engine: DatabaseEngine, public: bool) {
    let mariadb = engine == DatabaseEngine::Mariadb;
    seed(
        started,
        engine,
        "CREATE TABLE t (i int);\n\
         CREATE USER 'app'@'%' IDENTIFIED BY 'apppw';\n\
         GRANT ALL PRIVILEGES ON appdb.* TO 'app'@'%';\n\
         CREATE USER 'sel'@'%' IDENTIFIED BY 'selpw';\n\
         GRANT SELECT ON appdb.* TO 'sel'@'%';\n",
    )
    .await;
    let unchanged = || async {
        let rows = admin(started, engine, "SELECT COUNT(*) FROM t;").await;
        assert_eq!(rows.trim(), "0");
        let pwned = admin(started, engine, "SHOW TABLES LIKE 'pwned';").await;
        assert_eq!(pwned.trim(), "");
    };
    for (user, sql) in [("app", COMPOUND_WRITE), ("sel", COMPOUND_PASSWORD)] {
        // `app` may run routines: on MySQL too, it can't run the query itself.
        let refused = if mariadb || user == "app" {
            DatabaseFailure::ReaderRequired
        } else {
            DatabaseFailure::Refused
        };
        let screened = rows_as(started, seeded(user), sql).await;
        assert!(screened.is_err(), "{user}: {screened:?}");
        let engine_only =
            server::query_unscreened(&started.docker, &started.name, seeded(user), "appdb", sql)
                .await;
        assert!(
            matches!(&engine_only, Err((failure, message)) if *failure == refused && !message.is_empty()),
            "{user}: {engine_only:?}"
        );
        unchanged().await;
        // Its password still signs in, and it browses its tables as itself.
        reads_as_itself(started, engine, user).await;
        let page = DatabaseAsk::Rows {
            schema: None,
            table: "t".into(),
            sort: Some("i".into()),
            descending: true,
            offset: 10,
        };
        let docker = &started.docker;
        let rows = server::read(docker, &started.name, seeded(user), Some("appdb"), page).await;
        assert!(matches!(&rows, Ok(DatabaseAnswer::Rows { .. })), "{rows:?}");
        // Names it browses by are quoted: a statement in one is a name.
        for (table, sort) in [
            (format!("t` ; {COMPOUND_WRITE}; -- "), None),
            ("t".to_owned(), Some(format!("i` ; {COMPOUND_WRITE}; -- "))),
        ] {
            let ask = DatabaseAsk::Rows {
                schema: None,
                table,
                sort,
                descending: false,
                offset: 0,
            };
            let read = server::read(docker, &started.name, seeded(user), Some("appdb"), ask).await;
            assert!(
                matches!(&read, Err((DatabaseFailure::Refused, _))),
                "{read:?}"
            );
        }
        unchanged().await;
    }
    if !mariadb {
        return;
    }

    // As the reader: the transaction ends, but it has nothing to write.
    for sql in [
        COMPOUND_WRITE,
        "BEGIN NOT ATOMIC ROLLBACK; SET @@session.tx_read_only = 0; \
         INSERT INTO appdb.t VALUES (42); END",
        "BEGIN NOT ATOMIC COMMIT; SET SESSION TRANSACTION READ WRITE; \
         CREATE USER 'eve'@'%'; END",
        "BEGIN NOT ATOMIC COMMIT; SET SESSION TRANSACTION READ WRITE; \
         SET GLOBAL max_connections = 321; END",
    ] {
        let ran =
            server::query_unscreened(&started.docker, &started.name, None, "appdb", sql).await;
        assert!(
            matches!(&ran, Err((DatabaseFailure::Refused, message)) if !message.is_empty()),
            "{sql}: {ran:?}"
        );
    }
    unchanged().await;
    let eve = admin(
        started,
        engine,
        "SELECT COUNT(*) FROM mysql.user WHERE User = 'eve';",
    )
    .await;
    assert_eq!(eve.trim(), "0");
    let global = admin(started, engine, "SELECT @@GLOBAL.max_connections;").await;
    assert_ne!(global.trim(), "321");
    // It may change its own password: the next read sets it up again.
    let ran = server::query_unscreened(
        &started.docker,
        &started.name,
        None,
        "appdb",
        COMPOUND_PASSWORD,
    )
    .await;
    assert!(ran.is_ok(), "{ran:?}");
    let me = rows(started, whoami(engine)).await.unwrap();
    assert!(
        first(&me).is_some_and(|user| user.starts_with("hinoko_reader")),
        "{me:?}"
    );

    // Rights the reader gets once set up, which the read-only transaction
    // alone covered: a role granted to it, or a right of PUBLIC (MariaDB
    // 10.11 and later). The SQL editor runs nothing; browsing still works.
    let escape = "BEGIN NOT ATOMIC ROLLBACK; SET @@session.tx_read_only = 0; \
                  SET ROLE writer; INSERT INTO appdb.t VALUES (42); END";
    let mut grown = vec![(
        "CREATE ROLE writer;\nGRANT INSERT ON appdb.* TO writer;\n\
         GRANT writer TO 'hinoko_reader'@'localhost';\n",
        "DROP ROLE writer;\n",
        escape,
    )];
    if public {
        grown.push((
            "GRANT INSERT ON appdb.* TO PUBLIC;\n",
            "REVOKE INSERT ON appdb.* FROM PUBLIC;\n",
            "BEGIN NOT ATOMIC ROLLBACK; SET @@session.tx_read_only = 0; \
             INSERT INTO appdb.t VALUES (42); END",
        ));
    }
    for (grant, revoke, sql) in grown {
        admin(started, engine, grant).await;
        let ran =
            server::query_unscreened(&started.docker, &started.name, None, "appdb", sql).await;
        let browsed = tables_as(started, None).await;
        admin(started, engine, revoke).await;
        assert!(
            matches!(&ran, Err((DatabaseFailure::Reader, message)) if message.contains("PUBLIC")),
            "{sql}: {ran:?}"
        );
        assert!(
            matches!(&browsed, Ok(DatabaseAnswer::Tables { tables, .. }) if !tables.is_empty()),
            "{browsed:?}"
        );
        unchanged().await;
    }
    let me = rows(started, whoami(engine)).await.unwrap();
    assert!(
        first(&me).is_some_and(|user| user.starts_with("hinoko_reader")),
        "{me:?}"
    );
}

/// The query that tells who a session signs in as.
fn whoami(engine: DatabaseEngine) -> &'static str {
    if engine == DatabaseEngine::Postgres {
        "SELECT current_user"
    } else {
        "SELECT CURRENT_USER()"
    }
}

/// A superuser the seeds create.
fn admin_login() -> Option<DatabaseLogin> {
    Some(DatabaseLogin {
        user: "admin".into(),
        password: "adminpw".into(),
    })
}

/// Two privileged logins of one container, its own and `admin`, read at
/// once, some rounds with a reader the agent sets up anew: every read runs
/// as the reader, and no login undoes the setup of the other.
async fn reads_at_once_as_two_privileged_logins(started: &Started, engine: DatabaseEngine) {
    for round in 0..6 {
        if round % 3 == 0 {
            server::forget_reader(&started.name);
        }
        let reads = (0..16).map(|i| {
            rows_as(
                started,
                (i % 2 == 1).then(admin_login).flatten(),
                whoami(engine),
            )
        });
        for (i, read) in join_all(reads).await.into_iter().enumerate() {
            assert!(
                read.as_ref()
                    .is_ok_and(|me| first(me).is_some_and(|user| user.starts_with("hinoko_reader"))),
                "round {round}, read {i}: {read:?}"
            );
        }
    }
    // `admin` sets the reader up again while the container's login reads
    // through it: no read signs in between the setup's revoke and grant.
    for round in 0..6 {
        server::forget_login(&started.name, "admin").await;
        let reads = (0..16).map(|i| {
            rows_as(
                started,
                (i == 15).then(admin_login).flatten(),
                whoami(engine),
            )
        });
        for (i, read) in join_all(reads).await.into_iter().enumerate() {
            assert!(
                read.as_ref()
                    .is_ok_and(|me| first(me).is_some_and(|user| user.starts_with("hinoko_reader"))),
                "setup round {round}, read {i}: {read:?}"
            );
        }
    }
    // Both logins have set the reader up: reading with each in turn leaves
    // its password as it is.
    let password = if engine == DatabaseEngine::Postgres {
        "SELECT rolpassword FROM pg_authid WHERE rolname = 'hinoko_reader';"
    } else {
        "SELECT authentication_string FROM mysql.user WHERE User = 'hinoko_reader';"
    };
    let before = admin(started, engine, password).await;
    for i in 0..4 {
        let login = (i % 2 == 1).then(admin_login).flatten();
        rows_as(started, login, whoami(engine)).await.unwrap();
    }
    assert_eq!(admin(started, engine, password).await, before);
}

/// A privileged login that can't set up the reader, or a reader that can't
/// sign in, fails as the reader's own failure, in a read and in the list.
async fn tells_a_failure_of_the_reader(
    started: &Started,
    engine: DatabaseEngine,
    login: DatabaseLogin,
) {
    let failed = rows_as(started, Some(login.clone()), whoami(engine)).await;
    assert!(
        matches!(&failed, Err((failure, message)) if *failure == editor_refusal(engine) && message.contains("hinoko_reader")),
        "{failed:?}"
    );
    let tables = tables_as(started, Some(login.clone())).await;
    assert!(
        matches!(&tables, Err((DatabaseFailure::Reader, message)) if message.contains("hinoko_reader")),
        "{tables:?}"
    );
    let listed = server::source(&started.docker, container(&started.name, Some(login)))
        .await
        .unwrap();
    assert_eq!(listed.status, DatabaseStatus::Failed, "{listed:?}");
    assert!(listed.reader_failed, "{listed:?}");
}

/// PostgreSQL: when the server turns the reader away, reads say so.
async fn tells_when_the_reader_cannot_sign_in(started: &Started) {
    let engine = DatabaseEngine::Postgres;
    let hba = admin(started, engine, "SHOW hba_file;").await;
    let hba = hba.trim();
    let edit = |script: String| async move {
        let piped = started
            .docker
            .exec_piped(
                &started.name,
                &["sh", "-c", &script],
                None::<tokio::io::Empty>,
                &mut tokio::io::sink(),
                Duration::from_secs(30),
            )
            .await
            .unwrap();
        assert_eq!(piped.exit_code, Some(0), "{}", piped.stderr);
        admin(started, engine, "SELECT pg_reload_conf();").await;
    };
    edit(format!(
        "cp -p {hba} {hba}.hinoko && sed -i '1i local all hinoko_reader reject' {hba}"
    ))
    .await;
    let app = DatabaseLogin {
        user: "app".into(),
        password: "secret".into(),
    };
    tells_a_failure_of_the_reader(started, engine, app).await;
    edit(format!("mv {hba}.hinoko {hba}")).await;
    let me = rows(started, whoami(engine)).await.unwrap();
    assert!(
        first(&me).is_some_and(|user| user == "hinoko_reader"),
        "{me:?}"
    );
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

/// A procedure and a function that write, which every login of the server
/// may be granted (#370). The procedure ends the read-only transaction
/// itself: `COMMIT` is allowed in a procedure, and so is the change of the
/// session's default.
const PROCEDURE_SEED: &str = "
CREATE TABLE pt (i int);
CREATE USER 'procapp'@'%' IDENTIFIED BY 'procapppw';
GRANT ALL PRIVILEGES ON appdb.* TO 'procapp'@'%';
CREATE USER 'procone'@'%' IDENTIFIED BY 'proconepw';
GRANT SELECT ON appdb.* TO 'procone'@'%';
DELIMITER //
CREATE PROCEDURE appdb.hinoko_escape() SQL SECURITY INVOKER
BEGIN COMMIT; SET SESSION TRANSACTION READ WRITE; INSERT INTO appdb.pt VALUES (5); END//
CREATE FUNCTION appdb.hinoko_fn() RETURNS int SQL SECURITY INVOKER DETERMINISTIC MODIFIES SQL DATA
BEGIN SET SESSION TRANSACTION READ WRITE; INSERT INTO appdb.pt VALUES (6); RETURN 1; END//
DELIMITER ;
GRANT EXECUTE ON PROCEDURE appdb.hinoko_escape TO 'procone'@'%';
GRANT EXECUTE ON FUNCTION appdb.hinoko_fn TO 'procone'@'%';
";

/// A stored procedure with `SQL SECURITY INVOKER` ends the read-only
/// transaction and writes with the rights of the login that calls it
/// (#370), the SQL editor's screen bypassed: a login that may run a routine,
/// by the rights of a database or a grant on one routine, has its queries
/// run as the reader, which may run none. A function can't end the
/// transaction: the engine alone refuses what it writes. A login that may
/// run no routine still reads as itself.
async fn closes_procedure_escape(started: &Started, engine: DatabaseEngine) {
    seed(started, engine, PROCEDURE_SEED).await;
    let unchanged = || async {
        let rows = admin(started, engine, "SELECT COUNT(*) FROM pt;").await;
        assert_eq!(rows.trim(), "0");
    };
    for user in ["procapp", "procone"] {
        for sql in ["CALL appdb.hinoko_escape()", "SELECT appdb.hinoko_fn()"] {
            let ran = server::query_unscreened(
                &started.docker,
                &started.name,
                seeded(user),
                "appdb",
                sql,
            )
            .await;
            assert!(
                matches!(&ran, Err((DatabaseFailure::ReaderRequired, message)) if message.contains("hinoko_reader")),
                "{user}: {sql}: {ran:?}"
            );
            unchanged().await;
        }
    }
    // It still browses its tables as itself, which never runs its text.
    let tables = tables_as(started, seeded("procapp")).await;
    assert!(
        matches!(&tables, Ok(DatabaseAnswer::Tables { tables, .. }) if !tables.is_empty()),
        "{tables:?}"
    );
    // The engine alone: the function runs in the read-only transaction.
    let script = "SET SESSION TRANSACTION READ ONLY;\nSTART TRANSACTION READ ONLY;\n\
                  SELECT appdb.hinoko_fn();\nROLLBACK;\n";
    let (cmd, _) = admin_client(engine);
    let mut out = Vec::new();
    let piped = started
        .docker
        .exec_piped_with(
            &started.name,
            serde_json::json!({
                "Cmd": [cmd[0], cmd[1], r#"exec "$(command -v mariadb || command -v mysql)" -N -B -uprocapp appdb"#],
                "Env": ["MYSQL_PWD=procapppw"],
            }),
            Some(script.as_bytes()),
            &mut out,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert!(
        piped.exit_code != Some(0) && piped.stderr.contains("1792"),
        "{piped:?}"
    );
    unchanged().await;

    // Without the right to run a routine, a login runs the query itself.
    admin(
        started,
        engine,
        "REVOKE EXECUTE ON PROCEDURE appdb.hinoko_escape FROM 'procone'@'%';\n\
         REVOKE EXECUTE ON FUNCTION appdb.hinoko_fn FROM 'procone'@'%';\n",
    )
    .await;
    reads_as_itself(started, engine, "procone").await;
    let called = server::query_unscreened(
        &started.docker,
        &started.name,
        seeded("procone"),
        "appdb",
        "CALL appdb.hinoko_escape()",
    )
    .await;
    let refused = if engine == DatabaseEngine::Mariadb {
        DatabaseFailure::ReaderRequired
    } else {
        DatabaseFailure::Refused
    };
    assert!(
        matches!(&called, Err((failure, _)) if *failure == refused),
        "{called:?}"
    );
    unchanged().await;
}

const POSTGRES_SEED: &str = "
CREATE TABLE users (id serial PRIMARY KEY, name text NOT NULL, note text);
CREATE TABLE posts (id serial PRIMARY KEY, user_id int REFERENCES users(id), title text UNIQUE);
CREATE VIEW names AS SELECT name FROM users;
INSERT INTO users (name, note) VALUES ('ada', NULL), ('bob', ''), ('say \"hi\", <b>', 'NULL'), (E'multi\\nline', '\\N');
INSERT INTO posts (user_id, title) SELECT 1, 'post ' || i FROM generate_series(1, 250) i;
ANALYZE;
SELECT lo_from_bytea(4242, 'x');
CREATE EXTENSION postgres_fdw;
CREATE SERVER here FOREIGN DATA WRAPPER postgres_fdw OPTIONS (dbname 'appdb');
CREATE USER MAPPING FOR PUBLIC SERVER here OPTIONS (user 'app', password 'secret');
CREATE FOREIGN TABLE remote_posts (id int, title text) SERVER here OPTIONS (table_name 'posts');
CREATE ROLE viewer LOGIN PASSWORD 'viewerpw';
GRANT SELECT ON ALL TABLES IN SCHEMA public TO viewer;
CREATE ROLE member LOGIN PASSWORD 'memberpw' NOINHERIT;
CREATE ROLE admin LOGIN SUPERUSER PASSWORD 'adminpw';
GRANT app TO member;
CREATE DATABASE linkdb;
\\c linkdb
CREATE EXTENSION dblink;
CREATE EXTENSION postgres_fdw;
CREATE SERVER here FOREIGN DATA WRAPPER postgres_fdw OPTIONS (dbname 'appdb');
CREATE USER MAPPING FOR PUBLIC SERVER here OPTIONS (user 'app', password 'secret');
CREATE TABLE notes (id int PRIMARY KEY);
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
CREATE USER 'viewer'@'%' IDENTIFIED BY 'viewerpw';
GRANT SELECT ON appdb.* TO 'viewer'@'%';
CREATE USER 'admin'@'%' IDENTIFIED BY 'adminpw';
GRANT ALL PRIVILEGES ON *.* TO 'admin'@'%' WITH GRANT OPTION;
";

/// A login whose only right beyond reading comes from its default role.
const MYSQL_ROLE_SEED: &str = "
CREATE ROLE filer;
GRANT FILE ON *.* TO filer;
CREATE USER 'roleuser'@'%' IDENTIFIED BY 'rolepw';
GRANT SELECT ON appdb.* TO 'roleuser'@'%';
GRANT filer TO 'roleuser'@'%';
";

/// Logins with roles they may set, after `MYSQL_ROLE_SEED`: none is active.
const MYSQL_ROLE_DETOURS_SEED: &str = "
CREATE USER 'inactive'@'%' IDENTIFIED BY 'inactivepw';
GRANT SELECT ON appdb.* TO 'inactive'@'%';
GRANT filer TO 'inactive'@'%';
CREATE ROLE middle;
GRANT filer TO middle;
CREATE USER 'nested'@'%' IDENTIFIED BY 'nestedpw';
GRANT SELECT ON appdb.* TO 'nested'@'%';
GRANT middle TO 'nested'@'%';
CREATE ROLE reading;
GRANT SELECT, SHOW VIEW ON *.* TO reading;
CREATE USER 'roleviewer'@'%' IDENTIFIED BY 'roleviewerpw';
GRANT SELECT ON appdb.* TO 'roleviewer'@'%';
GRANT reading TO 'roleviewer'@'%';
CREATE USER 'plain'@'%' IDENTIFIED BY 'plainpw';
GRANT SELECT ON appdb.* TO 'plain'@'%';
";

/// A login with a role, as `MYSQL_ROLE_SEED` creates it: privileged, so it
/// sets up the reader, which it can't.
fn role_user() -> DatabaseLogin {
    DatabaseLogin {
        user: "roleuser".into(),
        password: "rolepw".into(),
    }
}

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
    stays_read_only(&started, DatabaseEngine::Postgres).await;
    reads_as_a_reading_login(&started, DatabaseEngine::Postgres).await;
    closes_postgres_detours(&started).await;
    reads_at_once_as_two_privileged_logins(&started, DatabaseEngine::Postgres).await;
    tells_when_the_reader_cannot_sign_in(&started).await;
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
    // A password history refuses to set the reader's password again.
    let history = "SET GLOBAL password_history = 3;\nSET GLOBAL password_reuse_interval = 30;";
    seed(&started, DatabaseEngine::Mysql, history).await;
    let roles = format!("{MYSQL_ROLE_SEED}SET DEFAULT ROLE filer TO 'roleuser'@'%';");
    seed(&started, DatabaseEngine::Mysql, &roles).await;
    stays_read_only(&started, DatabaseEngine::Mysql).await;
    reads_as_a_reading_login(&started, DatabaseEngine::Mysql).await;
    closes_mysql_role_detours(&started, DatabaseEngine::Mysql).await;
    closes_definer_routines(&started, DatabaseEngine::Mysql, true).await;
    closes_compound_escape(&started, DatabaseEngine::Mysql, false).await;
    closes_procedure_escape(&started, DatabaseEngine::Mysql).await;
    reads_at_once_as_two_privileged_logins(&started, DatabaseEngine::Mysql).await;
    tells_a_failure_of_the_reader(&started, DatabaseEngine::Mysql, role_user()).await;
    browse(&started, DatabaseEngine::Mysql, None).await;
}

/// MySQL 8.0, the release between: a procedure ends the read-only
/// transaction there too (#370).
#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_DATABASES"]
async fn browses_mysql_8_0() {
    let Some(started) = start(
        "mysql80",
        "mysql:8.0",
        &["MYSQL_ROOT_PASSWORD=rootpw", "MYSQL_DATABASE=appdb"],
    )
    .await
    else {
        return;
    };
    seed(&started, DatabaseEngine::Mysql, MYSQL_SEED).await;
    stays_read_only(&started, DatabaseEngine::Mysql).await;
    reads_as_a_reading_login(&started, DatabaseEngine::Mysql).await;
    closes_procedure_escape(&started, DatabaseEngine::Mysql).await;
    browse(&started, DatabaseEngine::Mysql, None).await;
}

/// MySQL 5.7 has no roles, nor `CURRENT_ROLE()`: it reads like 8.4, as safely.
#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_DATABASES"]
async fn browses_mysql_5_7() {
    let Some(started) = start(
        "mysql57",
        "mysql:5.7",
        &["MYSQL_ROOT_PASSWORD=rootpw", "MYSQL_DATABASE=appdb"],
    )
    .await
    else {
        return;
    };
    seed(&started, DatabaseEngine::Mysql, MYSQL_SEED).await;
    let source = server::source(&started.docker, container(&started.name, None))
        .await
        .unwrap();
    assert!(
        source
            .version
            .as_deref()
            .is_some_and(|v| v.starts_with("5.7.")),
        "{source:?}"
    );
    stays_read_only(&started, DatabaseEngine::Mysql).await;
    reads_as_a_reading_login(&started, DatabaseEngine::Mysql).await;
    closes_definer_routines(&started, DatabaseEngine::Mysql, false).await;
    closes_procedure_escape(&started, DatabaseEngine::Mysql).await;
    reads_at_once_as_two_privileged_logins(&started, DatabaseEngine::Mysql).await;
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
    let roles = format!("{MYSQL_ROLE_SEED}SET DEFAULT ROLE filer FOR 'roleuser'@'%';");
    seed(&started, DatabaseEngine::Mariadb, &roles).await;
    stays_read_only(&started, DatabaseEngine::Mariadb).await;
    reads_as_a_reading_login(&started, DatabaseEngine::Mariadb).await;
    closes_mysql_role_detours(&started, DatabaseEngine::Mariadb).await;
    closes_definer_routines(&started, DatabaseEngine::Mariadb, true).await;
    closes_compound_escape(&started, DatabaseEngine::Mariadb, true).await;
    closes_procedure_escape(&started, DatabaseEngine::Mariadb).await;
    reads_at_once_as_two_privileged_logins(&started, DatabaseEngine::Mariadb).await;
    tells_a_failure_of_the_reader(&started, DatabaseEngine::Mariadb, role_user()).await;
    browse(&started, DatabaseEngine::Mariadb, None).await;
}

/// MariaDB 10.6, the oldest maintained release: no `PUBLIC`, but the same
/// compound statements (#368).
#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_DATABASES"]
async fn browses_mariadb_10_6() {
    let Some(started) = start(
        "mariadb106",
        "mariadb:10.6",
        &["MARIADB_ROOT_PASSWORD=rootpw", "MARIADB_DATABASE=appdb"],
    )
    .await
    else {
        return;
    };
    seed(&started, DatabaseEngine::Mariadb, MYSQL_SEED).await;
    stays_read_only(&started, DatabaseEngine::Mariadb).await;
    reads_as_a_reading_login(&started, DatabaseEngine::Mariadb).await;
    closes_compound_escape(&started, DatabaseEngine::Mariadb, false).await;
    closes_procedure_escape(&started, DatabaseEngine::Mariadb).await;
    reads_at_once_as_two_privileged_logins(&started, DatabaseEngine::Mariadb).await;
    browse(&started, DatabaseEngine::Mariadb, None).await;
}
