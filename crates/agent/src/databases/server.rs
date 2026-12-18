//! The database server of a container, reached with its own client through
//! `docker exec`: `psql` for PostgreSQL, `mariadb` or `mysql` for MySQL and
//! MariaDB. No port is published and the agent joins no network.
//!
//! A statement goes to the engine as one value, never spliced into the
//! script: PostgreSQL gets it in a setting a `DO` block opens a cursor on
//! (`OPEN … FOR EXECUTE` takes one query and nothing else), MySQL in a
//! variable it prepares (`PREPARE` takes one statement, or on MariaDB one
//! compound statement, see below). Both run in a read-only transaction,
//! with a statement timeout, then roll back.
//!
//! A read-only transaction only covers the data of its session: a
//! superuser can still write files, reach other connections or change the
//! server. So when the login can do more than read (a superuser, an account
//! that creates roles or users, or one with rights on the server's files,
//! processes or settings, also through a role it may switch to, active or
//! not, or, in MySQL and MariaDB, a routine it may call that runs with
//! another account's rights), the agent signs in as `hinoko_reader`
//! instead. It
//! creates that account with the login, gives it the right to read every
//! table and nothing more, and gives it a random password made once per
//! container and agent start, kept in memory only: every privileged login
//! of the container sets that same password, so two of them reading at once
//! don't undo each other. No read runs as the reader while a login sets it
//! up. A login that already reads only is used as it is, and checked again
//! at every read, since its rights may grow. A privileged login never runs a
//! query itself: when the reader can't be set up, the read fails.
//! PostgreSQL checks it again in the session that runs the query. On
//! MariaDB, `PREPARE` also takes a compound statement, which can end the
//! read-only transaction: the SQL editor's queries run only as the reader
//! there. A stored procedure can end it too, on MySQL as well (`COMMIT;
//! SET SESSION TRANSACTION READ WRITE`), and write with the rights of the
//! login that calls it: on MySQL the SQL editor's queries run as the reader
//! for a login with `EXECUTE` anywhere, which the reader has not. They fail
//! when the login can't set it up, or when the reader may do more than read
//! on anything (`PUBLIC`, a role, `EXECUTE`). Browsing runs only statements
//! the agent writes, with quoted names. The SQL editor's queries are also
//! screened (`screen`).
//!
//! The reader reads every table of PostgreSQL, the catalogs that hold the
//! passwords of foreign servers and subscriptions included, and `dblink`
//! signs in to any account with a password. So the SQL editor runs no query
//! in a database that has `dblink`.
//!
//! `psql` prints the rows as CSV, `NULL` as `\x01`; `mysql --xml` marks
//! `NULL` with `xsi:nil`.

use std::{
    collections::{HashMap, HashSet},
    io,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use hinoko_protocol::{
    ContainerState, DatabaseAnswer, DatabaseAsk, DatabaseContainer, DatabaseEngine,
    DatabaseFailure, DatabaseInfo, DatabaseLocation, DatabaseLogin, DatabaseSource, DatabaseStatus,
    DatabaseTable, MAX_QUERY_ROWS, MAX_SQL, MAX_TABLES, QUERY_TIMEOUT_SECS, QueryResult,
    TABLE_PAGE, TableColumn, TableIndex,
};
use tokio::io::AsyncWrite;

use super::{MAX_OUTPUT, Refusal, Shaper, boolean, number, screen, text};
use crate::docker::Docker;

/// Longest a client may run: the statement timeout, plus its connection.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(QUERY_TIMEOUT_SECS + 15);
/// Longest a password file of the container's environment may be.
const MAX_SECRET_FILE: usize = 4 << 10;
/// How long reading such a file may take.
const SECRET_FILE_TIMEOUT: Duration = Duration::from_secs(10);
/// What `psql` prints for `NULL`: no value it prints is that alone, but a
/// text holding just this control character.
const PG_NULL: &str = "\u{1}";
/// Runs MariaDB's client when the image has it, else MySQL's.
const MYSQL_CLIENT: &str =
    r#"if command -v mariadb >/dev/null 2>&1; then exec mariadb "$@"; fi; exec mysql "$@""#;
/// Longest name of a database, schema, table or column accepted.
const MAX_NAME: usize = 256;
/// The account the reads of a privileged login run as.
const READER: &str = "hinoko_reader";
/// Most containers whose reader is remembered; past it, they are set up
/// again.
const MAX_READERS: usize = 256;
/// Most privileged logins of a container remembered; past it, they set the
/// reader up again.
const MAX_LOGINS: usize = 16;
/// Whether the PostgreSQL session's user can do more than read: it is, or
/// is a member of, even without inheriting its rights (`SET ROLE` reaches
/// them), a superuser, an account that creates roles or replicates, or a
/// role that reaches the server's files, programs or processes.
const PG_PRIVILEGED: &str = "(NOT EXISTS (SELECT FROM pg_catalog.pg_roles \
     WHERE rolname = session_user) OR EXISTS (SELECT FROM pg_catalog.pg_roles r \
     WHERE pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER') \
     AND (r.rolsuper OR r.rolcreaterole OR r.rolreplication \
     OR r.rolname IN ('pg_write_server_files', 'pg_execute_server_program', \
     'pg_read_server_files', 'pg_signal_backend'))))";
/// Whether the PostgreSQL database has `dblink`, which signs in to any
/// account with a password: the reader reads every table, the catalogs
/// that hold passwords included (`pg_user_mapping`, `pg_subscription`).
const PG_DBLINK: &str = "EXISTS (SELECT FROM pg_catalog.pg_proc WHERE probin LIKE '%dblink%')";
/// The global rights of a MySQL or MariaDB account that only read.
const MYSQL_READ_RIGHTS: [&str; 4] = ["USAGE", "SELECT", "SHOW VIEW", "SHOW DATABASES"];
/// Sets `@hinoko_grantee` to the MySQL or MariaDB account as
/// `USER_PRIVILEGES` writes it, `'user'@'host'`.
const MYSQL_GRANTEE: &str = "SET @hinoko_grantee = CONCAT('''', LEFT(CURRENT_USER(), \
     LENGTH(CURRENT_USER()) - LENGTH(SUBSTRING_INDEX(CURRENT_USER(), '@', -1)) - 1), '''@''', \
     SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''');\n";
/// Most roles of a MariaDB login the check sets in turn; past it, the login
/// counts as privileged.
const MAX_ROLES: usize = 64;
/// Most lines of `SHOW GRANTS` read; past it, the login counts as privileged.
const MAX_GRANTS: u32 = 10_000;

/// The reader of a container. Each read through the reader holds it shared,
/// and a login that sets the reader up holds it alone: the setup revokes the
/// reader's rights before it grants them again, which would fail a read
/// signing in meanwhile.
type Reader = Arc<tokio::sync::RwLock<ReaderState>>;

/// What the agent knows of a container's reader.
struct ReaderState {
    /// The reader's password: made once, set by every privileged login.
    password: String,
    /// The users of the privileged logins that have set the reader up.
    set_up: HashSet<String>,
}

/// The readers of the containers read since the agent started.
static READERS: LazyLock<Mutex<HashMap<String, Reader>>> = LazyLock::new(Default::default);

/// How to sign in to a server.
struct Login {
    user: String,
    password: Option<String>,
}

/// A server in a running container, and how to sign in.
struct Server {
    container: String,
    engine: DatabaseEngine,
    /// None when nothing says who to sign in as.
    login: Option<Login>,
    /// The login was entered in hinoko.
    saved: bool,
    /// The database its environment names.
    database: Option<String>,
}

/// The server of `container`; `NotFound` when it is none.
async fn connect(
    docker: &Docker,
    container: &str,
    saved: Option<DatabaseLogin>,
) -> Result<Server, (Option<DatabaseEngine>, DatabaseFailure, String)> {
    let found = docker
        .environment(container)
        .await
        .map_err(|failure| (None, DatabaseFailure::Unavailable, failure.message))?;
    let Some(found) = found else {
        return Err((
            None,
            DatabaseFailure::NotFound,
            format!("no such container: {container}"),
        ));
    };
    let Some(engine) = DatabaseEngine::of_image(&found.image) else {
        return Err((
            None,
            DatabaseFailure::NotFound,
            format!("{container} runs no database hinoko knows"),
        ));
    };
    if found.state != ContainerState::Running {
        return Err((
            Some(engine),
            DatabaseFailure::Stopped,
            format!("{container} is not running"),
        ));
    }
    let env: HashMap<&str, &str> = found
        .env
        .iter()
        .filter_map(|pair| pair.split_once('='))
        .collect();
    let read = |name: &'static str| read_secret(docker, container, &env, name);
    let (login, database) = match engine {
        DatabaseEngine::Postgres => postgres_login(&env, read).await,
        DatabaseEngine::Mysql | DatabaseEngine::Mariadb => mysql_login(&env, read).await,
        DatabaseEngine::Sqlite => (None, None),
    };
    let is_saved = saved.is_some();
    let login = match saved {
        Some(saved) => Some(Login {
            user: saved.user,
            password: Some(saved.password),
        }),
        None => login,
    };
    Ok(Server {
        container: container.to_owned(),
        engine,
        login,
        saved: is_saved,
        database,
    })
}

/// The value of `name` in the environment, or of the file `<name>_FILE`
/// names, read in the container.
async fn read_secret(
    docker: &Docker,
    container: &str,
    env: &HashMap<&str, &str>,
    name: &str,
) -> Option<String> {
    if let Some(value) = env.get(name) {
        return Some((*value).to_owned());
    }
    let file = env.get(format!("{name}_FILE").as_str())?;
    let mut out = Capped::new(MAX_SECRET_FILE);
    let piped = docker
        .exec_piped(
            container,
            &["cat", "--", file],
            None::<tokio::io::Empty>,
            &mut out,
            SECRET_FILE_TIMEOUT,
        )
        .await
        .ok()?;
    if piped.exit_code != Some(0) || out.full {
        return None;
    }
    let value = String::from_utf8(out.data).ok()?;
    Some(value.trim_end_matches(['\r', '\n']).to_owned())
}

/// Who the official image (`POSTGRES_*`) or Bitnami's (`POSTGRESQL_*`)
/// signs in as, and its database.
async fn postgres_login<F, Fut>(
    env: &HashMap<&str, &str>,
    read: F,
) -> (Option<Login>, Option<String>)
where
    F: Fn(&'static str) -> Fut,
    Fut: Future<Output = Option<String>>,
{
    let get = |name: &str| {
        env.get(name)
            .map(|v| (*v).to_owned())
            .filter(|v| !v.is_empty())
    };
    if env.keys().any(|k| k.starts_with("POSTGRESQL_")) {
        let database = get("POSTGRESQL_DATABASE");
        if let Some(password) = read("POSTGRESQL_POSTGRES_PASSWORD").await {
            let login = Login {
                user: "postgres".into(),
                password: Some(password),
            };
            return (Some(login), database);
        }
        let user = get("POSTGRESQL_USERNAME").unwrap_or_else(|| "postgres".into());
        let password = read("POSTGRESQL_PASSWORD").await;
        let database = database.or_else(|| Some(user.clone()));
        return (Some(Login { user, password }), database);
    }
    let user = get("POSTGRES_USER").unwrap_or_else(|| "postgres".into());
    let password = read("POSTGRES_PASSWORD").await;
    let database = get("POSTGRES_DB").unwrap_or_else(|| user.clone());
    (Some(Login { user, password }), Some(database))
}

/// Who the MySQL and MariaDB images (official and Bitnami's) sign in as:
/// root when its password is there, else the user they create. None when
/// neither is.
async fn mysql_login<F, Fut>(env: &HashMap<&str, &str>, read: F) -> (Option<Login>, Option<String>)
where
    F: Fn(&'static str) -> Fut,
    Fut: Future<Output = Option<String>>,
{
    let get = |name: &str| {
        env.get(name)
            .map(|v| (*v).to_owned())
            .filter(|v| !v.is_empty())
    };
    let database = get("MARIADB_DATABASE").or_else(|| get("MYSQL_DATABASE"));
    let root = get("MARIADB_ROOT_USER")
        .or_else(|| get("MYSQL_ROOT_USER"))
        .unwrap_or_else(|| "root".into());
    for name in ["MARIADB_ROOT_PASSWORD", "MYSQL_ROOT_PASSWORD"] {
        if let Some(password) = read(name).await.filter(|p| !p.is_empty()) {
            let login = Login {
                user: root,
                password: Some(password),
            };
            return (Some(login), database);
        }
    }
    let yes = |name: &str| {
        get(name).is_some_and(|v| !matches!(v.to_ascii_lowercase().as_str(), "no" | "false" | "0"))
    };
    if [
        "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD",
        "MYSQL_ALLOW_EMPTY_PASSWORD",
        "ALLOW_EMPTY_PASSWORD",
    ]
    .into_iter()
    .any(yes)
    {
        let login = Login {
            user: root,
            password: None,
        };
        return (Some(login), database);
    }
    let user = get("MARIADB_USER").or_else(|| get("MYSQL_USER"));
    let mut password = None;
    for name in ["MARIADB_PASSWORD", "MYSQL_PASSWORD"] {
        if let Some(found) = read(name).await {
            password = Some(found);
            break;
        }
    }
    (user.map(|user| Login { user, password }), database)
}

/// What the list of a project's databases shows of a container: none when
/// it runs no database.
pub async fn source(docker: &Docker, container: DatabaseContainer) -> Option<DatabaseSource> {
    let saved_login = container.login.is_some();
    let location = DatabaseLocation::Container {
        container: container.container.clone(),
    };
    let blank = |engine, status, error| DatabaseSource {
        location: location.clone(),
        engine,
        version: None,
        size: None,
        databases: Vec::new(),
        database: None,
        status,
        error,
        user: None,
        saved_login,
        reader_failed: false,
    };
    let server = match connect(docker, &container.container, container.login).await {
        Ok(server) => server,
        Err((Some(engine), failure, mut message)) => {
            super::cut(&mut message, super::MAX_MESSAGE);
            return Some(blank(engine, status_of(failure), Some(message)));
        }
        Err(_) => return None,
    };
    let mut source = blank(server.engine, DatabaseStatus::Ready, None);
    source.user = server.login.as_ref().map(|l| l.user.clone());
    source.database.clone_from(&server.database);
    if server.login.is_none() {
        source.status = DatabaseStatus::LoginMissing;
        return Some(source);
    }
    let catalog = match server.engine {
        DatabaseEngine::Postgres => {
            "SELECT d.datname, CASE WHEN has_database_privilege(d.datname, 'CONNECT') \
             THEN pg_database_size(d.datname) END, current_setting('server_version') \
             FROM pg_database d WHERE d.datallowconn AND NOT d.datistemplate \
             UNION ALL SELECT NULL, NULL, current_setting('server_version') ORDER BY 1"
        }
        _ => {
            "SELECT s.SCHEMA_NAME, (SELECT SUM(t.DATA_LENGTH + t.INDEX_LENGTH) \
             FROM information_schema.TABLES t WHERE t.TABLE_SCHEMA = s.SCHEMA_NAME), VERSION() \
             FROM information_schema.SCHEMATA s WHERE s.SCHEMA_NAME NOT IN \
             ('information_schema', 'performance_schema', 'mysql', 'sys') \
             UNION ALL SELECT NULL, NULL, VERSION() ORDER BY 1"
        }
    };
    // PostgreSQL connects to a database: its environment's, else the
    // server's own when that one is gone.
    let postgres = server.engine == DatabaseEngine::Postgres;
    let database = server.database.as_deref().filter(|_| postgres);
    let mut listed = run(docker, &server, database, catalog, MAX_TABLES as u32, false).await;
    if postgres && matches!(listed, Err((DatabaseFailure::NotFound, _))) {
        listed = run(
            docker,
            &server,
            Some("postgres"),
            catalog,
            MAX_TABLES as u32,
            false,
        )
        .await;
    }
    match listed {
        Ok(result) => {
            for row in result.rows {
                if source.version.is_none() {
                    source.version = text(row.get(2)).map(|v| short_version(&v));
                }
                if let Some(name) = text(row.first()) {
                    source.databases.push(DatabaseInfo {
                        name,
                        size: number(row.get(1)),
                    });
                }
            }
            let sizes: Option<Vec<u64>> = source.databases.iter().map(|d| d.size).collect();
            source.size = sizes.map(|s| s.iter().sum());
            if source
                .database
                .as_ref()
                .is_none_or(|db| !source.databases.iter().any(|d| &d.name == db))
            {
                source.database = source.databases.first().map(|d| d.name.clone());
            }
        }
        Err((failure, mut message)) => {
            super::cut(&mut message, super::MAX_MESSAGE);
            source.status = status_of(failure);
            source.reader_failed = failure == DatabaseFailure::Reader;
            source.error = Some(message);
        }
    }
    Some(source)
}

/// The leading `X.Y.Z` of a version as the engine tells it.
fn short_version(version: &str) -> String {
    let end = version
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(version.len());
    if end == 0 {
        version
            .split_whitespace()
            .next()
            .unwrap_or(version)
            .to_owned()
    } else {
        version[..end].to_owned()
    }
}

/// How a failure shows in the list.
fn status_of(failure: DatabaseFailure) -> DatabaseStatus {
    match failure {
        DatabaseFailure::Stopped => DatabaseStatus::Stopped,
        DatabaseFailure::LoginMissing => DatabaseStatus::LoginMissing,
        DatabaseFailure::LoginRefused => DatabaseStatus::LoginRefused,
        _ => DatabaseStatus::Failed,
    }
}

/// Reads the server of `container`.
pub async fn read(
    docker: &Docker,
    container: &str,
    login: Option<DatabaseLogin>,
    database: Option<&str>,
    ask: DatabaseAsk,
) -> Result<DatabaseAnswer, Refusal> {
    let server = connect(docker, container, login)
        .await
        .map_err(|(_, failure, message)| (failure, message))?;
    if server.login.is_none() {
        return Err((
            DatabaseFailure::LoginMissing,
            format!("the environment of {container} names no user to sign in with"),
        ));
    }
    if let Some(name) = database {
        valid_name(name)?;
    }
    let database = database.or(server.database.as_deref());
    let postgres = server.engine == DatabaseEngine::Postgres;
    match ask {
        DatabaseAsk::Tables => {
            let sql = if postgres {
                "SELECT n.nspname, c.relname, c.relkind IN ('v', 'm'), \
                 CASE WHEN c.reltuples >= 0 THEN c.reltuples::bigint END, \
                 pg_total_relation_size(c.oid) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
                 AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
                 AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp%' \
                 ORDER BY n.nspname <> 'public', 1, 2"
            } else {
                "SELECT NULL, TABLE_NAME, TABLE_TYPE = 'VIEW', TABLE_ROWS, \
                 DATA_LENGTH + INDEX_LENGTH FROM information_schema.TABLES \
                 WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME"
            };
            let result = run(docker, &server, database, sql, MAX_TABLES as u32, false).await?;
            let truncated = result.cut.is_some();
            let tables = result
                .rows
                .iter()
                .filter_map(|row| {
                    Some(DatabaseTable {
                        schema: text(row.first()),
                        name: text(row.get(1))?,
                        view: boolean(row.get(2)),
                        rows: number(row.get(3)),
                        size: number(row.get(4)),
                    })
                })
                .collect();
            Ok(DatabaseAnswer::Tables { tables, truncated })
        }
        DatabaseAsk::Table { schema, table } => {
            valid_name(&table)?;
            let (columns, indexes) = if postgres {
                let schema = schema.as_deref().unwrap_or("public");
                valid_name(schema)?;
                let oid = format!(
                    "(SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE n.nspname = {} AND c.relname = {})",
                    pg_literal(schema),
                    pg_literal(&table)
                );
                (
                    format!(
                        "SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, \
                         pg_get_expr(d.adbin, d.adrelid), EXISTS (SELECT 1 FROM pg_index i \
                         WHERE i.indrelid = a.attrelid AND i.indisprimary AND a.attnum = ANY (i.indkey)), \
                         (SELECT string_agg(format('%I.%I(%I)', fn.nspname, fc.relname, fa.attname), ', ') \
                         FROM pg_constraint k JOIN pg_class fc ON fc.oid = k.confrelid \
                         JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
                         JOIN LATERAL unnest(k.conkey, k.confkey) AS u(src, dst) ON u.src = a.attnum \
                         JOIN pg_attribute fa ON fa.attrelid = k.confrelid AND fa.attnum = u.dst \
                         WHERE k.conrelid = a.attrelid AND k.contype = 'f') \
                         FROM pg_attribute a LEFT JOIN pg_attrdef d \
                         ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
                         WHERE a.attrelid = {oid} AND a.attnum > 0 AND NOT a.attisdropped \
                         ORDER BY a.attnum"
                    ),
                    format!(
                        "SELECT ic.relname, (SELECT string_agg(pg_get_indexdef(i.indexrelid, k + 1, true), ', ' \
                         ORDER BY k) FROM generate_subscripts(i.indkey, 1) k), i.indisunique, i.indisprimary \
                         FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid \
                         WHERE i.indrelid = {oid} ORDER BY NOT i.indisprimary, 1"
                    ),
                )
            } else {
                let table = mysql_literal(&table);
                (
                    format!(
                        "SELECT c.COLUMN_NAME, c.COLUMN_TYPE, c.IS_NULLABLE = 'YES', c.COLUMN_DEFAULT, \
                         c.COLUMN_KEY = 'PRI', (SELECT GROUP_CONCAT(CONCAT(k.REFERENCED_TABLE_SCHEMA, '.', \
                         k.REFERENCED_TABLE_NAME, '(', k.REFERENCED_COLUMN_NAME, ')') SEPARATOR ', ') \
                         FROM information_schema.KEY_COLUMN_USAGE k WHERE k.TABLE_SCHEMA = c.TABLE_SCHEMA \
                         AND k.TABLE_NAME = c.TABLE_NAME AND k.COLUMN_NAME = c.COLUMN_NAME \
                         AND k.REFERENCED_TABLE_NAME IS NOT NULL) \
                         FROM information_schema.COLUMNS c WHERE c.TABLE_SCHEMA = DATABASE() \
                         AND c.TABLE_NAME = {table} ORDER BY c.ORDINAL_POSITION"
                    ),
                    format!(
                        "SELECT INDEX_NAME, GROUP_CONCAT(COALESCE(COLUMN_NAME, '?') ORDER BY SEQ_IN_INDEX \
                         SEPARATOR ', '), MIN(NON_UNIQUE) = 0, INDEX_NAME = 'PRIMARY' \
                         FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() \
                         AND TABLE_NAME = {table} GROUP BY INDEX_NAME ORDER BY INDEX_NAME <> 'PRIMARY', 1"
                    ),
                )
            };
            let columns = run(
                docker,
                &server,
                database,
                &columns,
                MAX_TABLES as u32,
                false,
            )
            .await?;
            if columns.rows.is_empty() {
                return Err((DatabaseFailure::NotFound, format!("no such table: {table}")));
            }
            let indexes = run(
                docker,
                &server,
                database,
                &indexes,
                MAX_TABLES as u32,
                false,
            )
            .await?;
            Ok(DatabaseAnswer::Table {
                columns: columns
                    .rows
                    .iter()
                    .map(|row| TableColumn {
                        name: text(row.first()).unwrap_or_default(),
                        data_type: text(row.get(1)).unwrap_or_default(),
                        nullable: boolean(row.get(2)),
                        default: text(row.get(3)),
                        primary_key: boolean(row.get(4)),
                        references: text(row.get(5)),
                    })
                    .collect(),
                indexes: indexes
                    .rows
                    .iter()
                    .map(|row| TableIndex {
                        name: text(row.first()).unwrap_or_default(),
                        columns: text(row.get(1)).unwrap_or_default(),
                        unique: boolean(row.get(2)),
                        primary: boolean(row.get(3)),
                    })
                    .collect(),
            })
        }
        DatabaseAsk::Rows {
            schema,
            table,
            sort,
            descending,
            offset,
        } => {
            valid_name(&table)?;
            let quote = if postgres { pg_ident } else { mysql_ident };
            let from = if postgres {
                let schema = schema.as_deref().unwrap_or("public");
                valid_name(schema)?;
                format!("{}.{}", quote(schema), quote(&table))
            } else {
                quote(&table)
            };
            let order = match &sort {
                Some(column) => {
                    valid_name(column)?;
                    let direction = if descending { "DESC" } else { "ASC" };
                    format!(" ORDER BY {} {direction}", quote(column))
                }
                None => String::new(),
            };
            let sql = format!(
                "SELECT * FROM {from}{order} LIMIT {} OFFSET {offset}",
                TABLE_PAGE + 1
            );
            let result = run(docker, &server, database, &sql, TABLE_PAGE, false).await?;
            Ok(DatabaseAnswer::Rows { result })
        }
        DatabaseAsk::Query { sql } => {
            let sql = query_text(&sql)?;
            screen::check(server.engine, sql)?;
            let result = run(docker, &server, database, sql, MAX_QUERY_ROWS, true).await?;
            Ok(DatabaseAnswer::Rows { result })
        }
    }
}

/// Runs `sql` in `database` of the server of `container` like the SQL
/// editor, but without its screening: what the engine alone refuses.
#[cfg(all(test, unix))]
pub(super) async fn query_unscreened(
    docker: &Docker,
    container: &str,
    login: Option<DatabaseLogin>,
    database: &str,
    sql: &str,
) -> Result<QueryResult, Refusal> {
    let server = connect(docker, container, login)
        .await
        .map_err(|(_, failure, message)| (failure, message))?;
    run(docker, &server, Some(database), sql, MAX_QUERY_ROWS, true).await
}

/// The query to run: without the semicolons and blanks that end it.
pub(super) fn query_text(sql: &str) -> Result<&str, Refusal> {
    let sql = sql
        .trim_end_matches(|c: char| c == ';' || c.is_whitespace())
        .trim_start();
    if sql.is_empty() {
        return Err((DatabaseFailure::Refused, "the query is empty".into()));
    }
    if sql.len() > MAX_SQL || sql.contains('\0') {
        return Err((
            DatabaseFailure::Refused,
            format!("a query is at most {MAX_SQL} bytes, without NUL characters"),
        ));
    }
    Ok(sql)
}

/// A name the agent puts in its own statements.
fn valid_name(name: &str) -> Result<(), Refusal> {
    if name.is_empty() || name.len() > MAX_NAME || name.contains('\0') {
        Err((DatabaseFailure::NotFound, format!("no such name: {name}")))
    } else {
        Ok(())
    }
}

/// `value` as a PostgreSQL string literal, whatever
/// `standard_conforming_strings` says.
fn pg_literal(value: &str) -> String {
    let mut literal = String::with_capacity(value.len() + 3);
    literal.push_str("E'");
    for c in value.chars().filter(|&c| c != '\0') {
        match c {
            '\\' => literal.push_str("\\\\"),
            '\'' => literal.push_str("''"),
            c => literal.push(c),
        }
    }
    literal.push('\'');
    literal
}

fn pg_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `value` as a MySQL string, whatever its SQL mode: hexadecimal bytes.
fn mysql_literal(value: &str) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(value.len() * 2);
    for byte in value.bytes() {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("CONVERT(X'{hex}' USING utf8mb4)")
}

fn mysql_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// The script `psql` runs for `sql`: at most `limit` + 1 rows, refused
/// when the session's user can do more than read, and for a query of the
/// SQL editor (`editor`), in a database that has `dblink`.
fn pg_script(sql: &str, limit: u32, editor: bool) -> String {
    let dblink = if editor {
        format!(
            "DO $hinoko$ BEGIN IF {PG_DBLINK} THEN \
             RAISE EXCEPTION 'hinoko: the SQL editor runs no query where dblink is installed'; \
             END IF; END $hinoko$;\n"
        )
    } else {
        String::new()
    };
    format!(
        "\\set ON_ERROR_STOP 1\n\
         \\set VERBOSITY verbose\n\
         \\set SHOW_CONTEXT never\n\
         \\pset null '\\001'\n\
         BEGIN TRANSACTION READ ONLY;\n\
         SET LOCAL statement_timeout = '{QUERY_TIMEOUT_SECS}s';\n\
         DO $hinoko$ BEGIN IF {PG_PRIVILEGED} THEN \
         RAISE EXCEPTION 'hinoko: % can do more than read', session_user; END IF; END $hinoko$;\n\
         {dblink}\
         SELECT set_config('hinoko.query', {}, true) \\g /dev/null\n\
         DO $hinoko$ DECLARE c refcursor := 'hinoko'; BEGIN \
         OPEN c NO SCROLL FOR EXECUTE current_setting('hinoko.query'); END $hinoko$;\n\
         FETCH {} FROM hinoko;\n\
         ROLLBACK;\n",
        pg_literal(sql),
        u64::from(limit) + 1,
    )
}

/// The script `mysql` runs for `sql`: at most `limit` + 1 rows.
fn mysql_script(engine: DatabaseEngine, sql: &str, limit: u32) -> String {
    let timeout = if engine == DatabaseEngine::Mariadb {
        format!("SET SESSION max_statement_time = {QUERY_TIMEOUT_SECS};")
    } else {
        format!(
            "SET SESSION max_execution_time = {};",
            QUERY_TIMEOUT_SECS * 1000
        )
    };
    format!(
        "SET SESSION TRANSACTION READ ONLY;\n\
         {timeout}\n\
         SET SESSION sql_select_limit = {};\n\
         SET @hinoko_query = {};\n\
         START TRANSACTION READ ONLY;\n\
         PREPARE hinoko FROM @hinoko_query;\n\
         EXECUTE hinoko;\n\
         ROLLBACK;\n",
        u64::from(limit) + 1,
        mysql_literal(sql),
    )
}

/// The script `psql` runs with a login to tell whether it can do more than
/// read (`t` or `f`), and when it can, to set up the reader: created if
/// missing, signing in with the password of the session's
/// `hinoko.reader_password`, with no right but `pg_read_all_data`
/// (PostgreSQL 14 and later) and read-only transactions by default.
fn pg_setup_script() -> String {
    format!(
        "\\set ON_ERROR_STOP 1\n\
         \\set VERBOSITY verbose\n\
         \\set SHOW_CONTEXT never\n\
         SET statement_timeout = '{QUERY_TIMEOUT_SECS}s';\n\
         DO $hinoko$ DECLARE granted record; BEGIN \
         IF NOT {PG_PRIVILEGED} THEN RETURN; END IF; \
         IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{READER}') THEN \
         CREATE ROLE {READER}; END IF; \
         EXECUTE format('ALTER ROLE {READER} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
         INHERIT NOREPLICATION BYPASSRLS CONNECTION LIMIT -1 VALID UNTIL ''infinity'' \
         PASSWORD %L', current_setting('hinoko.reader_password')); \
         FOR granted IN SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid \
         JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = '{READER}' \
         AND g.rolname <> 'pg_read_all_data' LOOP \
         EXECUTE format('REVOKE %I FROM {READER}', granted.rolname); END LOOP; \
         IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'pg_read_all_data') THEN \
         GRANT pg_read_all_data TO {READER}; END IF; \
         ALTER ROLE {READER} SET default_transaction_read_only = on; \
         END $hinoko$;\n\
         SELECT {PG_PRIVILEGED};\n"
    )
}

/// The script `mysql` runs to set up the reader: created if missing, with
/// `password`, and no right but reading every table and view. Every
/// privileged login sets the same password, which a password history would
/// refuse: MySQL 8.0.3 and later keep none for the reader.
fn mysql_setup_script(password: &str) -> String {
    let account = format!("'{READER}'@'localhost'");
    let no_history = "/*!80003 PASSWORD HISTORY 0 PASSWORD REUSE INTERVAL 0 DAY */";
    format!(
        "CREATE USER IF NOT EXISTS {account} IDENTIFIED BY '{password}' {no_history};\n\
         ALTER USER {account} IDENTIFIED BY '{password}' {no_history};\n\
         REVOKE ALL PRIVILEGES, GRANT OPTION FROM {account};\n\
         GRANT SELECT, SHOW VIEW ON *.* TO {account};\n"
    )
}

/// A new password for the reader: random, and of every kind of character a
/// password policy may ask for.
fn new_password() -> String {
    format!(
        "Hk1-{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// The reader of `container`.
fn reader_of(container: &str) -> Reader {
    let mut readers = READERS.lock().unwrap_or_else(PoisonError::into_inner);
    if readers.len() >= MAX_READERS && !readers.contains_key(container) {
        readers.clear();
    }
    readers
        .entry(container.to_owned())
        .or_insert_with(|| {
            Arc::new(tokio::sync::RwLock::new(ReaderState {
                password: new_password(),
                set_up: HashSet::new(),
            }))
        })
        .clone()
}

/// Forgets the reader of `container`, as if the agent had just started.
#[cfg(all(test, unix))]
pub(super) fn forget_reader(container: &str) {
    READERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(container);
}

/// Forgets that `user` set up the reader of `container`: its next read sets
/// it up again.
#[cfg(all(test, unix))]
pub(super) async fn forget_login(container: &str, user: &str) {
    let reader = READERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(container)
        .cloned();
    if let Some(reader) = reader {
        reader.write().await.set_up.remove(user);
    }
}

/// Runs `sql` on the server, in `database` (its default one when none): at
/// most `limit` rows. A login that can do more than read runs it as the
/// reader. A query of the SQL editor (`editor`) has more checks: on MariaDB
/// it runs as the reader whatever the login, since a compound statement
/// (`BEGIN NOT ATOMIC COMMIT; SET SESSION TRANSACTION READ WRITE; …`) ends
/// the read-only transaction and writes with the rights of whoever signed
/// in. On MySQL it does for a login that may run a routine (`EXECUTE`),
/// since a procedure does the same (#370). The reader is checked to have
/// nothing to write.
async fn run(
    docker: &Docker,
    server: &Server,
    database: Option<&str>,
    sql: &str,
    limit: u32,
    editor: bool,
) -> Result<QueryResult, Refusal> {
    let Some(login) = &server.login else {
        return Err((
            DatabaseFailure::LoginMissing,
            "no user to sign in with".into(),
        ));
    };
    let script = if server.engine == DatabaseEngine::Postgres {
        pg_script(sql, limit, editor)
    } else {
        mysql_script(server.engine, sql, limit)
    };
    let reader_only = editor && server.engine == DatabaseEngine::Mariadb;
    // MySQL and MariaDB: a query of the SQL editor that runs as the reader
    // has a reader that must read only.
    let editor_reader = editor && server.engine != DatabaseEngine::Postgres;
    let reader = reader_of(&server.container);
    let mut again = false;
    loop {
        let known = reader.read().await;
        let held = if known.set_up.contains(&login.user) {
            known
        } else {
            drop(known);
            // A login that reads only runs the query itself. It is checked
            // at every read, since its rights may grow.
            if !reader_only && !can_do_more(docker, server, login, database, editor).await? {
                return exec(docker, server, login, database, &script, None, limit).await;
            }
            let mut held = reader.write().await;
            if !held.set_up.contains(&login.user) {
                let ready = set_up(docker, server, login, database, &held.password)
                    .await
                    .map_err(|failure| match failure {
                        (DatabaseFailure::Reader, message) if editor_reader => (
                            DatabaseFailure::ReaderRequired,
                            format!(
                                "the SQL editor runs this login's queries as {READER}: {message}"
                            ),
                        ),
                        failure => failure,
                    })?;
                // Only PostgreSQL finds a login that reads only after all.
                if !ready {
                    drop(held);
                    return exec(docker, server, login, database, &script, None, limit).await;
                }
                if held.set_up.len() >= MAX_LOGINS {
                    held.set_up.clear();
                }
                held.set_up.insert(login.user.clone());
            }
            held.downgrade()
        };
        let as_reader = Login {
            user: READER.into(),
            password: Some(held.password.clone()),
        };
        let done = async {
            if editor_reader {
                reader_reads_only(docker, server, &as_reader, database).await?;
            }
            exec(docker, server, &as_reader, database, &script, None, limit).await
        }
        .await;
        drop(held);
        match done {
            // The server was set up anew, or another client changed the
            // reader: every privileged login sets it up again.
            Err((DatabaseFailure::LoginRefused | DatabaseFailure::LoginMissing, message)) => {
                if again {
                    return Err((
                        DatabaseFailure::Reader,
                        format!("{READER} cannot sign in: {message}"),
                    ));
                }
                reader.write().await.set_up.clear();
                again = true;
            }
            done => return done,
        }
    }
}

/// Signs in with `login` and tells whether it can do more than read, or,
/// for a query of the SQL editor (`editor`) on MySQL, may run a routine.
async fn can_do_more(
    docker: &Docker,
    server: &Server,
    login: &Login,
    database: Option<&str>,
    editor: bool,
) -> Result<bool, Refusal> {
    if server.engine == DatabaseEngine::Postgres {
        let check = format!("SELECT {PG_PRIVILEGED};");
        let told = exec(docker, server, login, database, &check, None, 1).await?;
        return privileged(&told);
    }
    let script = mysql_check_script();
    let (out, _) = exec_output(docker, server, login, database, &script, None).await?;
    let rights = mysql_rights(&out.data, out.full);
    if rights.runs_beyond_reading(editor) || rights.roles.is_empty() {
        return Ok(rights.runs_beyond_reading(editor));
    }
    // MariaDB sets one role at a time: each of the login's in turn.
    let script = mysql_roles_script(&rights.roles);
    match exec_output(docker, server, login, database, &script, None).await {
        Ok((out, _)) => Ok(mysql_rights(&out.data, out.full).runs_beyond_reading(editor)),
        // A role it can't set, or rights it can't read, count as privileged.
        Err((DatabaseFailure::Refused, _)) => Ok(true),
        Err(failure) => Err(failure),
    }
}

/// Signs in as the reader of MySQL or MariaDB and fails unless it may only
/// read, on anything, with no role. A compound statement or a procedure
/// ends its read-only transaction, so a right on one database would write:
/// one granted to `PUBLIC`, a role granted since the reader was set up, or
/// the right to run a routine (#368, #370). Checked at every query of the
/// SQL editor that runs as the reader, since those rights may grow.
async fn reader_reads_only(
    docker: &Docker,
    server: &Server,
    as_reader: &Login,
    database: Option<&str>,
) -> Result<(), Refusal> {
    let script = mysql_check_script();
    let (out, _) = exec_output(docker, server, as_reader, database, &script, None).await?;
    if mysql_rights(&out.data, out.full).reads_only_everywhere() {
        Ok(())
    } else {
        Err((
            DatabaseFailure::Reader,
            format!(
                "{READER} can do more than read, through a right granted to it or to PUBLIC, \
                 or a role: the SQL editor runs no query"
            ),
        ))
    }
}

/// What a MySQL or MariaDB login sees of its rights, in one row, then the
/// lines of `SHOW GRANTS`, which also show the rights of its active roles
/// and those MariaDB grants everyone (`PUBLIC`): `privileged`, a global
/// right other than reading or no rights found; `definers`, a routine
/// visible to it that runs with another account's rights
/// (`SQL SECURITY DEFINER`); `roles` and `role_count`, in MariaDB, the
/// roles granted to the login itself, in hexadecimal (`/*M!`, which MySQL
/// skips).
fn mysql_check_select() -> String {
    let read = MYSQL_READ_RIGHTS
        .map(|right| format!("'{right}'"))
        .join(", ");
    format!(
        "SELECT NOT EXISTS (SELECT 1 FROM information_schema.USER_PRIVILEGES p \
         WHERE p.GRANTEE = @hinoko_grantee) OR EXISTS (SELECT 1 \
         FROM information_schema.USER_PRIVILEGES p WHERE p.GRANTEE = @hinoko_grantee \
         AND p.PRIVILEGE_TYPE NOT IN ({read})) AS privileged, \
         EXISTS (SELECT 1 FROM information_schema.ROUTINES r \
         WHERE r.SECURITY_TYPE = 'DEFINER' AND r.DEFINER <> CURRENT_USER()) AS definers, \
         CONCAT('' /*M! , IFNULL((SELECT GROUP_CONCAT(HEX(a.ROLE_NAME)) \
         FROM information_schema.APPLICABLE_ROLES a WHERE a.GRANTEE = CURRENT_USER()), '') */) \
         AS roles, (0 /*M! + (SELECT COUNT(*) FROM information_schema.APPLICABLE_ROLES a \
         WHERE a.GRANTEE = CURRENT_USER()) */) AS role_count;\n\
         SHOW GRANTS;\n"
    )
}

/// The script `mysql` runs to tell whether a login can do more than read
/// (`mysql_rights`). A role granted but not active still counts, since a
/// query may set it (`SET ROLE`): MySQL 8.0 and later first activate every
/// role the login may set, mandatory ones included (`SET ROLE ALL`, which
/// only `/*!80000` names, since MySQL 5.7 has no roles and MariaDB skips
/// it). MariaDB sets one role at a time: `mysql_roles_script` sets the
/// roles this script lists.
fn mysql_check_script() -> String {
    format!(
        "SET SESSION group_concat_max_len = 1048576;\n\
         {MYSQL_GRANTEE}\
         SET @hinoko_roles = 'DO 0' /*!80000 , @hinoko_roles = 'SET ROLE ALL' */;\n\
         PREPARE hinoko_roles FROM @hinoko_roles;\n\
         EXECUTE hinoko_roles;\n\
         DEALLOCATE PREPARE hinoko_roles;\n\
         {}",
        mysql_check_select()
    )
}

/// The script that sets each of a MariaDB login's `roles` in turn, with
/// the roles granted to it, and checks the login again with each.
fn mysql_roles_script(roles: &[String]) -> String {
    use std::fmt::Write as _;
    let check = mysql_check_select();
    let mut script = MYSQL_GRANTEE.to_owned();
    for role in roles {
        let _ = write!(script, "SET ROLE {};\n{check}", mysql_ident(role));
    }
    script
}

/// What a MySQL or MariaDB login's check told.
#[derive(Debug, Default, PartialEq)]
struct Rights {
    /// A right beyond reading, or rights the check could not read.
    beyond_reading: bool,
    /// It sees a routine that runs with another account's rights, or may
    /// run one routine it may not see.
    definer_routines: bool,
    /// It may run routines somewhere (`EXECUTE`).
    execute: bool,
    /// MariaDB: the roles granted to the login itself.
    roles: Vec<String>,
    /// A right beyond reading on a database, table, column or routine, or a
    /// role granted, which a line of `SHOW GRANTS` gives.
    beyond_reading_below: bool,
}

impl Rights {
    /// Whether the login can do more than read: a right beyond reading, or
    /// a routine it may call that runs with another account's rights.
    fn can_do_more(&self) -> bool {
        self.beyond_reading || (self.definer_routines && self.execute)
    }

    /// Whether the login, for a query of the SQL editor (`editor`), may do
    /// more than read: also when it may run a routine, since a procedure
    /// ends the read-only transaction and writes with the rights of its
    /// caller (#370).
    fn runs_beyond_reading(&self, editor: bool) -> bool {
        self.can_do_more() || (editor && self.execute)
    }

    /// Whether the account may only read, on anything, with no role: what
    /// the reader must be for the SQL editor, since a compound statement or
    /// a procedure ends its read-only transaction (#368, #370).
    fn reads_only_everywhere(&self) -> bool {
        !self.can_do_more() && !self.execute && !self.beyond_reading_below && self.roles.is_empty()
    }
}

/// What the output of `mysql_check_script` or `mysql_roles_script` tells,
/// `cut` when it was cut off. Whatever it can't read counts as a right
/// beyond reading, never as reading only.
fn mysql_rights(output: &[u8], cut: bool) -> Rights {
    let mut rights = Rights {
        beyond_reading: cut,
        ..Rights::default()
    };
    let Some(results) = read_xml_results(output) else {
        rights.beyond_reading = true;
        return rights;
    };
    let (mut checked, mut granted) = (false, false);
    for result in results {
        rights.beyond_reading |= result.cut.is_some() || result.cells_cut;
        let Some(column) = result.columns.first() else {
            continue;
        };
        if column == "privileged" {
            for row in &result.rows {
                checked = true;
                let cell = |at: usize| row.get(at).cloned().flatten();
                rights.beyond_reading |= cell(0).as_deref() != Some("0");
                rights.definer_routines |= cell(1).as_deref() != Some("0");
                match mariadb_roles(cell(2).as_deref(), cell(3).as_deref()) {
                    Some(roles) => rights.roles = roles,
                    None => rights.beyond_reading = true,
                }
            }
        } else if column.starts_with("Grants for ") {
            for row in &result.rows {
                granted = true;
                let line = row.first().cloned().flatten().unwrap_or_default();
                rights.beyond_reading_below |= !grants_reading_only(&line);
                let grant = grant(&line);
                rights.beyond_reading |= grant.beyond_reading;
                rights.execute |= grant.execute;
                rights.definer_routines |= grant.routine;
            }
        } else {
            rights.beyond_reading = true;
        }
    }
    rights.beyond_reading |= !checked || !granted;
    rights
}

/// The roles of a MariaDB login, from their names in hexadecimal and their
/// number: None when they don't match, or are too many to set in turn.
fn mariadb_roles(names: Option<&str>, count: Option<&str>) -> Option<Vec<String>> {
    let count: usize = count?.trim().parse().ok()?;
    let names = names?;
    let roles = if names.is_empty() {
        Vec::new()
    } else {
        names
            .split(',')
            .map(|hex| String::from_utf8(unhex(hex)?).ok())
            .collect::<Option<Vec<_>>>()?
    };
    (roles.len() == count && count <= MAX_ROLES).then_some(roles)
}

/// The bytes `hex` writes, two digits each.
fn unhex(hex: &str) -> Option<Vec<u8>> {
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
        .collect()
}

/// What a line of `SHOW GRANTS` gives.
#[derive(Debug, Default, PartialEq)]
struct Grant {
    /// A global right other than reading, or a line that can't be read.
    beyond_reading: bool,
    /// A right to run routines (`EXECUTE`), at any level.
    execute: bool,
    /// A right to run one routine: it counts as one that may run with
    /// another account's rights, since `information_schema.ROUTINES` may not
    /// show it (MySQL's grants through a role, MariaDB's to `PUBLIC`).
    routine: bool,
}

/// What a line of `SHOW GRANTS` gives: a right other than reading on
/// `*.*`, and whether it lets the account run routines, or one routine. A
/// role granted
/// gives nothing here, since the check sets it and its rights show on lines
/// of their own. Rights on a database, table or routine only reach its
/// data, which the read-only transaction covers. A line it can't read
/// counts as a right beyond reading.
fn grant(line: &str) -> Grant {
    match grant_line(line) {
        GrantLine::Unknown => Grant {
            beyond_reading: true,
            execute: true,
            routine: true,
        },
        GrantLine::Nothing | GrantLine::Role => Grant::default(),
        GrantLine::Rights {
            rights,
            global,
            routine,
        } => {
            let execute = rights
                .iter()
                .any(|r| matches!(r.as_str(), "EXECUTE" | "ALL" | "ALL PRIVILEGES"));
            Grant {
                beyond_reading: global
                    && rights
                        .iter()
                        .any(|r| !MYSQL_READ_RIGHTS.contains(&r.as_str())),
                execute,
                routine: execute && routine,
            }
        }
    }
}

/// Whether a line of `SHOW GRANTS` gives reading only, on whatever it
/// names: what every line of MariaDB's reader must give, since a compound
/// statement ends its read-only transaction (#368). A role granted, or a
/// line it can't read, gives more.
fn grants_reading_only(line: &str) -> bool {
    match grant_line(line) {
        GrantLine::Nothing => true,
        GrantLine::Rights { rights, .. } => rights
            .iter()
            .all(|r| MYSQL_READ_RIGHTS.contains(&r.as_str())),
        GrantLine::Unknown | GrantLine::Role => false,
    }
}

/// A line of `SHOW GRANTS`, read.
enum GrantLine {
    /// Not a line it can read.
    Unknown,
    /// A partial revoke, or MariaDB's default role: no right.
    Nothing,
    /// `GRANT role TO account`.
    Role,
    /// Rights, upper case and without their columns, on `*.*` (`global`)
    /// or on one routine (`routine`).
    Rights {
        rights: Vec<String>,
        global: bool,
        routine: bool,
    },
}

fn grant_line(line: &str) -> GrantLine {
    let Some(words) = split_unquoted(line, char::is_whitespace) else {
        return GrantLine::Unknown;
    };
    let words: Vec<&str> = words.into_iter().filter(|w| !w.is_empty()).collect();
    let is = |at: usize, word: &str| words.get(at).is_some_and(|w| w.eq_ignore_ascii_case(word));
    // Partial revokes take rights away; MariaDB tells the default role.
    if is(0, "REVOKE") || (is(0, "SET") && is(1, "DEFAULT") && is(2, "ROLE")) {
        return GrantLine::Nothing;
    }
    let find = |word: &str| words.iter().position(|w| w.eq_ignore_ascii_case(word));
    let (true, Some(to)) = (is(0, "GRANT"), find("TO")) else {
        return GrantLine::Unknown;
    };
    // `GRANT role TO account`: no `ON`.
    let Some(on) = find("ON").filter(|&on| on < to) else {
        return GrantLine::Role;
    };
    let rights = words[1..on].join(" ");
    let Some(rights) = split_unquoted(&rights, |c| c == ',') else {
        return GrantLine::Unknown;
    };
    // `SELECT (a, b)` names columns.
    let rights: Vec<String> = rights
        .iter()
        .map(|right| {
            let right = right.split('(').next().unwrap_or_default();
            right
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_uppercase()
        })
        .collect();
    GrantLine::Rights {
        rights,
        global: words[on + 1..to] == ["*.*"],
        routine: ["FUNCTION", "PROCEDURE", "PACKAGE"]
            .iter()
            .any(|kind| is(on + 1, kind)),
    }
}

/// `text` split at each character `split` matches outside quotes (`` ` ``,
/// `'`, `"`) and parentheses; None when one is left open.
fn split_unquoted(text: &str, split: impl Fn(char) -> bool) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut quote = None;
    let mut depth = 0usize;
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if let Some(open) = quote {
            if c == '\\' && open == '\'' {
                chars.next();
            } else if c == open {
                // A quote doubled stands for itself.
                if chars.next_if(|&(_, next)| next == open).is_none() {
                    quote = None;
                }
            }
            continue;
        }
        match c {
            '`' | '\'' | '"' => quote = Some(c),
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            c if depth == 0 && split(c) => {
                parts.push(&text[start..at]);
                start = at + c.len_utf8();
            }
            _ => {}
        }
    }
    (quote.is_none() && depth == 0).then(|| {
        parts.push(&text[start..]);
        parts
    })
}

/// Every result `mysql --xml` printed, each of at most `MAX_GRANTS` rows;
/// None when one is not closed.
fn read_xml_results(output: &[u8]) -> Option<Vec<QueryResult>> {
    const END: &str = "</resultset>";
    let text = String::from_utf8_lossy(output);
    let mut results = Vec::new();
    let mut rest = &*text;
    while let Some(start) = rest.find("<resultset") {
        rest = &rest[start..];
        let end = rest.find(END)? + END.len();
        let mut shaper = Shaper::new(MAX_GRANTS);
        let complete = read_xml(&rest.as_bytes()[..end], &mut shaper);
        results.push(shaper.finish(!complete));
        rest = &rest[end..];
    }
    Some(results)
}

/// Signs in with `login`, found privileged, and sets up the reader with
/// `password`: false when the login reads only after all.
async fn set_up(
    docker: &Docker,
    server: &Server,
    login: &Login,
    database: Option<&str>,
    password: &str,
) -> Result<bool, Refusal> {
    if server.engine == DatabaseEngine::Postgres {
        // The password goes in a setting of the session, not in a statement
        // the server may log.
        let options = format!("-c hinoko.reader_password={password}");
        let told = exec(
            docker,
            server,
            login,
            database,
            &pg_setup_script(),
            Some(&options),
            1,
        )
        .await
        .map_err(setup_failed)?;
        privileged(&told)
    } else {
        let script = mysql_setup_script(password);
        exec(docker, server, login, database, &script, None, 1)
            .await
            .map_err(setup_failed)?;
        Ok(true)
    }
}

/// What the check of a login told; a failure when it told nothing clear, so
/// that a privileged login never runs a query as itself.
fn privileged(told: &QueryResult) -> Result<bool, Refusal> {
    match told
        .rows
        .first()
        .and_then(|row| row.first())
        .cloned()
        .flatten()
        .as_deref()
    {
        Some("t" | "1") => Ok(true),
        Some("f" | "0") => Ok(false),
        other => Err((
            DatabaseFailure::Unavailable,
            format!("cannot tell what the login may do: {other:?}"),
        )),
    }
}

/// A failure to set up the reader, said as such.
fn setup_failed((failure, message): Refusal) -> Refusal {
    match failure {
        DatabaseFailure::Refused => (
            DatabaseFailure::Reader,
            format!("cannot set up the read-only account {READER}: {message}"),
        ),
        _ => (failure, message),
    }
}

/// Runs `script` with the server's client, signed in with `login`, in
/// `database` (its default one when none), PostgreSQL's session with
/// `options`: at most `limit` rows of its first result.
async fn exec(
    docker: &Docker,
    server: &Server,
    login: &Login,
    database: Option<&str>,
    script: &str,
    options: Option<&str>,
    limit: u32,
) -> Result<QueryResult, Refusal> {
    let (out, elapsed) = exec_output(docker, server, login, database, script, options).await?;
    let mut shaper = Shaper::new(limit);
    let complete = if server.engine == DatabaseEngine::Postgres {
        read_csv(&out.data, out.full, &mut shaper)
    } else {
        read_xml(&out.data, &mut shaper)
    };
    let mut result = shaper.finish(out.full || !complete);
    result.elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    Ok(result)
}

/// Runs `script` like `exec`, and returns what the client printed, `full`
/// when it went past its bound, and how long it took.
async fn exec_output(
    docker: &Docker,
    server: &Server,
    login: &Login,
    database: Option<&str>,
    script: &str,
    options: Option<&str>,
) -> Result<(Capped, Duration), Refusal> {
    let postgres = server.engine == DatabaseEngine::Postgres;
    let mut env = Vec::new();
    let mut cmd: Vec<String>;
    if postgres {
        cmd = ["psql", "-X", "-q", "-w", "--csv"]
            .map(String::from)
            .to_vec();
        env.push(format!("PGUSER={}", login.user));
        if let Some(password) = &login.password {
            env.push(format!("PGPASSWORD={password}"));
        }
        if let Some(database) = database {
            env.push(format!("PGDATABASE={database}"));
        }
        if let Some(options) = options {
            env.push(format!("PGOPTIONS={options}"));
        }
        env.extend(
            [
                "PGAPPNAME=hinoko",
                "PGCONNECT_TIMEOUT=10",
                "PGCLIENTENCODING=UTF8",
            ]
            .map(String::from),
        );
    } else {
        cmd = [
            "sh",
            "-c",
            MYSQL_CLIENT,
            "sh",
            "--xml",
            "--batch",
            "--quick",
        ]
        .map(String::from)
        .to_vec();
        cmd.extend(
            [
                "--no-auto-rehash",
                "--default-character-set=utf8mb4",
                "--connect-timeout=10",
            ]
            .map(String::from),
        );
        cmd.push(format!("--user={}", login.user));
        if let Some(database) = database {
            cmd.push(format!("--database={database}"));
        }
        if let Some(password) = &login.password {
            env.push(format!("MYSQL_PWD={password}"));
        }
    }
    let cmd: Vec<&str> = cmd.iter().map(String::as_str).collect();
    let mut out = Capped::new(MAX_OUTPUT);
    let started = Instant::now();
    let piped = docker
        .exec_piped_with(
            &server.container,
            serde_json::json!({ "Cmd": cmd, "Env": env }),
            Some(script.as_bytes()),
            &mut out,
            CLIENT_TIMEOUT,
        )
        .await;
    let elapsed = started.elapsed();
    match piped {
        // The output went past its bound: the client was cut off.
        Err(_) if out.full => Ok((out, elapsed)),
        Err(failure) if failure.message.contains("took too long") => Err((
            DatabaseFailure::TimedOut,
            format!("no answer within {} seconds", CLIENT_TIMEOUT.as_secs()),
        )),
        Err(failure) => Err((DatabaseFailure::Unavailable, failure.message)),
        Ok(piped) if piped.exit_code == Some(0) => Ok((out, elapsed)),
        Ok(piped) => {
            let said = if piped.stderr.is_empty() {
                String::from_utf8_lossy(&out.data).trim().to_owned()
            } else {
                piped.stderr
            };
            let has_password = login.password.is_some() || server.saved;
            Err(if postgres {
                pg_failure(piped.exit_code, &said, has_password)
            } else {
                mysql_failure(piped.exit_code, &said, has_password)
            })
        }
    }
}

/// Why `psql` failed, from its exit code and what it printed.
fn pg_failure(exit: Option<i32>, said: &str, has_password: bool) -> Refusal {
    let message: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim_start().starts_with("LOCATION:"))
        .collect();
    let message = message.join("\n").trim().to_owned();
    let lower = message.to_lowercase();
    // 2: the connection failed.
    let failure = if exit == Some(2) || lower.starts_with("psql: error: connection") {
        if lower.contains("password authentication failed")
            || lower.contains("no password supplied")
            || lower.contains("authentication failed")
            || lower.contains("pg_hba.conf")
            || (lower.contains("role \"") && lower.contains("does not exist"))
        {
            if has_password {
                DatabaseFailure::LoginRefused
            } else {
                DatabaseFailure::LoginMissing
            }
        } else if lower.contains("database \"") && lower.contains("does not exist") {
            DatabaseFailure::NotFound
        } else {
            DatabaseFailure::Unavailable
        }
    } else if message.contains("57014") {
        DatabaseFailure::TimedOut
    // 3: a statement of the script failed.
    } else if exit == Some(3) {
        DatabaseFailure::Refused
    } else {
        DatabaseFailure::Unavailable
    };
    (failure, message)
}

/// Why `mysql` failed, from what it printed: its last `ERROR <code>` line.
fn mysql_failure(exit: Option<i32>, said: &str, has_password: bool) -> Refusal {
    let line = said
        .lines()
        .rev()
        .find(|line| line.starts_with("ERROR "))
        .unwrap_or(said)
        .trim();
    // `ERROR 1792 (25006) at line 7: Cannot…` without where in the script.
    let message = match (line.find(" at line "), line.find(": ")) {
        (Some(at), Some(colon)) if at < colon => format!("{}{}", &line[..at], &line[colon..]),
        _ => line.to_owned(),
    };
    let code = line
        .strip_prefix("ERROR ")
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse::<u32>().ok());
    // A statement of the script failed (`at line`): MySQL 5.7 says 1045
    // for a right missing, `INTO OUTFILE` without `FILE`, once signed in.
    let signed_in = line.contains(" at line ");
    let failure = match code {
        Some(1045) if signed_in => DatabaseFailure::Refused,
        Some(1045) if has_password => DatabaseFailure::LoginRefused,
        Some(1045) => DatabaseFailure::LoginMissing,
        Some(1049) => DatabaseFailure::NotFound,
        Some(3024 | 1969) => DatabaseFailure::TimedOut,
        Some(2002 | 2003 | 2005 | 2006 | 2013) => DatabaseFailure::Unavailable,
        Some(_) => DatabaseFailure::Refused,
        None if exit == Some(1) && message.is_empty() => DatabaseFailure::Refused,
        None => DatabaseFailure::Unavailable,
    };
    (failure, message)
}

/// Reads the CSV `psql` printed: a header, then rows. False when it ends in
/// the middle of a row (`cut` says the output was cut off); that row is
/// left out.
fn read_csv(output: &[u8], cut: bool, shaper: &mut Shaper) -> bool {
    let text = String::from_utf8_lossy(output);
    let mut records = Csv {
        chars: text.chars().peekable(),
    };
    let Some(Some(header)) = records.next_record() else {
        return true;
    };
    shaper.columns(header.into_iter().map(|(field, _)| field).collect());
    loop {
        match records.next_record() {
            None => return true,
            // An unfinished record is only the last of an output cut off.
            Some(None) => return !cut,
            Some(Some(record)) => {
                let row = record
                    .into_iter()
                    .map(|(field, quoted)| (quoted || field != PG_NULL).then_some(field))
                    .collect();
                if !shaper.push(row) {
                    return true;
                }
            }
        }
    }
}

/// A CSV reader: fields, and whether each was quoted.
struct Csv<I: Iterator<Item = char>> {
    chars: std::iter::Peekable<I>,
}

impl<I: Iterator<Item = char>> Csv<I> {
    /// The next record; `Some(None)` for one the input ends in, `None` at
    /// the end.
    fn next_record(&mut self) -> Option<Option<Vec<(String, bool)>>> {
        self.chars.peek()?;
        let mut record = Vec::new();
        let mut field = String::new();
        let mut quoted = false;
        loop {
            match self.chars.next() {
                None => {
                    record.push((field, quoted));
                    // The last record ends with a line end.
                    return Some(None);
                }
                Some('"') if field.is_empty() && !quoted => {
                    quoted = true;
                    loop {
                        match self.chars.next() {
                            None => return Some(None),
                            Some('"') if self.chars.peek() == Some(&'"') => {
                                self.chars.next();
                                field.push('"');
                            }
                            Some('"') => break,
                            Some(c) => field.push(c),
                        }
                    }
                }
                Some(',') => record.push((std::mem::take(&mut field), std::mem::take(&mut quoted))),
                Some('\r') if self.chars.peek() == Some(&'\n') => {}
                Some('\n') => {
                    record.push((field, quoted));
                    return Some(Some(record));
                }
                Some(c) => field.push(c),
            }
        }
    }
}

/// Reads the rows `mysql --xml` printed for the first result. False when
/// the output ends in the middle of it.
fn read_xml(output: &[u8], shaper: &mut Shaper) -> bool {
    let text = String::from_utf8_lossy(output);
    let Some(start) = text.find("<resultset") else {
        return true;
    };
    let text = &text[start..];
    let end = text.find("</resultset>");
    let body = &text[..end.unwrap_or(text.len())];
    let mut columns_known = false;
    let mut rest = body;
    while let Some(at) = rest.find("<row>") {
        rest = &rest[at + "<row>".len()..];
        let Some(close) = rest.find("</row>") else {
            return false;
        };
        let row_text = &rest[..close];
        rest = &rest[close..];
        let mut names = Vec::new();
        let mut row = Vec::new();
        let mut fields = row_text;
        while let Some(at) = fields.find("<field") {
            fields = &fields[at + "<field".len()..];
            let Some(tag_end) = fields.find('>') else {
                return false;
            };
            let tag = &fields[..tag_end];
            let name = attribute(tag, "name").unwrap_or_default();
            if tag.ends_with('/') {
                fields = &fields[tag_end + 1..];
                names.push(name);
                row.push(if tag.contains("xsi:nil=\"true\"") {
                    None
                } else {
                    Some(String::new())
                });
                continue;
            }
            fields = &fields[tag_end + 1..];
            let Some(value_end) = fields.find("</field>") else {
                return false;
            };
            names.push(name);
            row.push(Some(unescape(&fields[..value_end])));
            fields = &fields[value_end + "</field>".len()..];
        }
        if !columns_known {
            shaper.columns(names);
            columns_known = true;
        }
        if !shaper.push(row) {
            return true;
        }
    }
    end.is_some()
}

/// The value of attribute `name` in an XML tag's text.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let needle = format!(" {name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(unescape(&tag[start..start + end]))
}

/// XML text with its entities decoded.
fn unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';').filter(|&end| end <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .map(|hex| u32::from_str_radix(hex, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse::<u32>))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// What a process prints, kept up to a bound: past it, a write fails and
/// `full` tells why.
pub(super) struct Capped {
    pub data: Vec<u8>,
    cap: usize,
    pub full: bool,
}

impl Capped {
    pub fn new(cap: usize) -> Self {
        Self {
            data: Vec::new(),
            cap,
            full: false,
        }
    }
}

impl AsyncWrite for Capped {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let room = this.cap - this.data.len();
        if room == 0 && !buf.is_empty() {
            this.full = true;
            return Poll::Ready(Err(io::Error::other("the output is past its bound")));
        }
        let n = buf.len().min(room);
        this.data.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hinoko_protocol::ResultCut;

    fn csv(output: &str, cut: bool) -> (QueryResult, bool) {
        let mut shaper = Shaper::new(10);
        let complete = read_csv(output.as_bytes(), cut, &mut shaper);
        (shaper.finish(cut || !complete), complete)
    }

    #[test]
    fn reads_psql_csv_with_nulls_quotes_and_line_ends() {
        let (result, complete) = csv(
            "id,name,\"a,b\"\n1,\"x,y\",\u{1}\n2,,\"say \"\"hi\"\"\"\n3,\"multi\nline\",\"\"\n",
            false,
        );
        assert!(complete);
        assert_eq!(result.columns, ["id", "name", "a,b"]);
        assert_eq!(
            result.rows,
            [
                vec![Some("1".into()), Some("x,y".into()), None],
                vec![
                    Some("2".into()),
                    Some(String::new()),
                    Some("say \"hi\"".into())
                ],
                vec![
                    Some("3".into()),
                    Some("multi\nline".into()),
                    Some(String::new())
                ],
            ]
        );
        assert_eq!(result.cut, None);

        // Cut off in the middle of a row: the rows before it stay.
        let (result, complete) = csv("id\n1\n2\n\"unfinished", true);
        assert!(!complete);
        assert_eq!(result.rows.len(), 2);
        assert_eq!(result.cut, Some(ResultCut::Bytes));

        let (result, _) = csv("", false);
        assert!(result.columns.is_empty() && result.rows.is_empty());
    }

    #[test]
    fn reads_mysql_xml_with_nulls_and_entities() {
        let output = r#"<?xml version="1.0"?>

<resultset statement="EXECUTE hinoko" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <row>
	<field name="id">1</field>
	<field name="a &amp; b">x &lt;y&gt; &#233;&#x263A;</field>
	<field name="note" xsi:nil="true" />
  </row>

  <row>
	<field name="id">2</field>
	<field name="a &amp; b"></field>
	<field name="note">NULL</field>
  </row>
</resultset>
"#;
        let mut shaper = Shaper::new(10);
        assert!(read_xml(output.as_bytes(), &mut shaper));
        let result = shaper.finish(false);
        assert_eq!(result.columns, ["id", "a & b", "note"]);
        assert_eq!(
            result.rows,
            [
                vec![Some("1".into()), Some("x <y> é☺".into()), None],
                vec![Some("2".into()), Some(String::new()), Some("NULL".into())],
            ]
        );
        let empty = r#"<resultset statement="EXECUTE hinoko" xmlns:xsi="x"></resultset>"#;
        let mut shaper = Shaper::new(10);
        assert!(read_xml(empty.as_bytes(), &mut shaper));
        assert!(shaper.finish(false).rows.is_empty());
        let mut shaper = Shaper::new(10);
        assert!(!read_xml(
            &output.as_bytes()[..output.len() - 40],
            &mut shaper
        ));
        assert_eq!(shaper.finish(true).rows.len(), 1);
    }

    #[test]
    fn quotes_values_and_names_for_each_engine() {
        assert_eq!(pg_literal(r"it's a \ path"), r"E'it''s a \\ path'");
        assert_eq!(pg_ident(r#"my "table""#), r#""my ""table""""#);
        assert_eq!(mysql_literal("a'b"), "CONVERT(X'612762' USING utf8mb4)");
        assert_eq!(mysql_ident("we`ird"), "`we``ird`");
    }

    #[test]
    fn runs_the_query_as_one_value_in_a_read_only_transaction() {
        let pg = pg_script("SELECT 1'); DROP TABLE t; --", 5, true);
        assert!(pg.contains("BEGIN TRANSACTION READ ONLY;"));
        assert!(pg.contains("E'SELECT 1''); DROP TABLE t; --'"), "{pg}");
        assert!(pg.contains("FETCH 6 FROM hinoko;"));
        assert!(pg.contains("dblink is installed"));
        assert!(!pg_script("SELECT 1", 5, false).contains("dblink"));
        let my = mysql_script(DatabaseEngine::Mysql, "SELECT 1; DROP TABLE t", 5);
        assert!(my.contains("START TRANSACTION READ ONLY;"));
        assert!(!my.contains("DROP"), "{my}");
        assert!(my.contains("max_execution_time = 15000"));
        let maria = mysql_script(DatabaseEngine::Mariadb, "SELECT 1", 5);
        assert!(maria.contains("max_statement_time = 15;"));
        assert!(maria.contains("sql_select_limit = 6;"));
    }

    #[test]
    fn trims_the_end_of_a_query_and_refuses_an_empty_one() {
        assert_eq!(query_text("  SELECT 1 ;\n; ").unwrap(), "SELECT 1");
        assert_eq!(query_text(" ;; ").unwrap_err().0, DatabaseFailure::Refused);
        assert_eq!(
            query_text(&"x".repeat(MAX_SQL + 1)).unwrap_err().0,
            DatabaseFailure::Refused
        );
    }

    #[test]
    fn tells_why_a_client_failed() {
        let refused = "psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  password authentication failed for user \"app\"";
        assert_eq!(
            pg_failure(Some(2), refused, true).0,
            DatabaseFailure::LoginRefused
        );
        assert_eq!(
            pg_failure(Some(2), refused, false).0,
            DatabaseFailure::LoginMissing
        );
        let rejected = "psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  pg_hba.conf rejects connection for host \"[local]\", user \"hinoko_reader\", database \"appdb\", no encryption";
        assert_eq!(
            pg_failure(Some(2), rejected, true).0,
            DatabaseFailure::LoginRefused
        );
        let timeout = "ERROR:  57014: canceling statement due to statement timeout\nLOCATION:  ProcessInterrupts, postgres.c:3388";
        assert_eq!(
            pg_failure(Some(3), timeout, true),
            (
                DatabaseFailure::TimedOut,
                "ERROR:  57014: canceling statement due to statement timeout".into()
            )
        );
        assert_eq!(
            pg_failure(
                Some(3),
                "ERROR:  25006: cannot execute INSERT in a read-only transaction",
                true
            )
            .0,
            DatabaseFailure::Refused
        );
        assert_eq!(
            mysql_failure(
                Some(1),
                "--------------\nEXECUTE hinoko\n--------------\n\nERROR 1792 (25006) at line 7: Cannot execute statement in a READ ONLY transaction.",
                true
            ),
            (
                DatabaseFailure::Refused,
                "ERROR 1792 (25006): Cannot execute statement in a READ ONLY transaction.".into()
            )
        );
        for (said, failure) in [
            (
                "ERROR 1045 (28000): Access denied for user 'root'@'localhost'",
                DatabaseFailure::LoginRefused,
            ),
            (
                "ERROR 1045 (28000) at line 7: Access denied for user 'hinoko_reader'@'localhost' (using password: YES)",
                DatabaseFailure::Refused,
            ),
            (
                "ERROR 3024 (HY000) at line 5: Query execution was interrupted",
                DatabaseFailure::TimedOut,
            ),
            (
                "ERROR 1969 (70100) at line 7: Query execution was interrupted",
                DatabaseFailure::TimedOut,
            ),
            (
                "ERROR 1049 (42000): Unknown database 'x'",
                DatabaseFailure::NotFound,
            ),
            (
                "ERROR 2002 (HY000): Can't connect",
                DatabaseFailure::Unavailable,
            ),
            ("sh: exec: mysql: not found", DatabaseFailure::Unavailable),
        ] {
            assert_eq!(mysql_failure(Some(1), said, true).0, failure, "{said}");
        }
    }

    #[test]
    fn reads_the_global_rights_of_show_grants() {
        let reads = Grant::default();
        let beyond = Grant {
            beyond_reading: true,
            ..Grant::default()
        };
        for (line, want) in [
            ("GRANT USAGE ON *.* TO `u`@`%`", &reads),
            (
                "GRANT USAGE ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD '*D821809F'",
                &reads,
            ),
            ("GRANT SELECT, SHOW VIEW ON *.* TO 'u'@'%'", &reads),
            ("GRANT SELECT ON `appdb`.* TO `u`@`%`", &reads),
            ("GRANT INSERT, DELETE ON `appdb`.`t` TO `u`@`%`", &reads),
            ("GRANT SELECT (`a`, `b`) ON `appdb`.`t` TO `u`@`%`", &reads),
            ("GRANT `filer`@`%`,`mid`@`%` TO `u`@`%`", &reads),
            ("GRANT `filer` TO `u`@`%` WITH ADMIN OPTION", &reads),
            (
                "GRANT PROXY ON ''@'' TO 'root'@'localhost' WITH GRANT OPTION",
                &reads,
            ),
            ("REVOKE INSERT ON `mysql`.* FROM `u`@`%`", &reads),
            ("SET DEFAULT ROLE `filer` FOR `u`@`%`", &reads),
            ("GRANT FILE ON *.* TO `u`@`%`", &beyond),
            ("GRANT FILE ON *.* TO PUBLIC", &beyond),
            ("GRANT PROCESS ON *.* TO `pubr`", &beyond),
            ("GRANT SELECT, FILE ON *.* TO `u`@`%`", &beyond),
            ("GRANT BINLOG ADMIN ON *.* TO `u`@`%`", &beyond),
            ("GRANT SHOW_ROUTINE,SYSTEM_USER ON *.* TO `u`@`%`", &beyond),
            ("grant file on *.* to `u`@`%`", &beyond),
            // Names that look like keywords stay names.
            ("GRANT SELECT ON `on *.* to`.* TO `u`@`%`", &reads),
            ("GRANT `on`@`%` TO `u`@`%`", &reads),
            ("GRANT `FILE`@`%` TO `u`@`%`", &reads),
            (
                "GRANT SELECT ON *.* TO `od'd,ON *.* TO`@`%` WITH GRANT OPTION",
                &reads,
            ),
            (
                "GRANT DROP, ALTER ON `we``ird, ON *.* TO (x`.* TO `od'd,ON *.* TO`@`%` \
                 WITH GRANT OPTION",
                &reads,
            ),
            (
                "GRANT SELECT (`c, ON *.*`, `d`), INSERT (`d`), UPDATE (`c, ON *.*`) \
                 ON `we``ird, ON *.* TO (x`.`t (y), ON` TO `od'd,ON *.* TO`@`%`",
                &reads,
            ),
            // MySQL 5.7 quotes neither columns nor accounts with backticks.
            (
                "GRANT SELECT (c, ON *.*, d) ON `w`.`t` TO 'od\\'d,ON *.* TO'@'%'",
                &reads,
            ),
            (
                "GRANT FILE ON *.* TO 'od\\'d,ON `x`.* TO'@'%' WITH GRANT OPTION",
                &beyond,
            ),
        ] {
            assert_eq!(&grant(line), want, "{line}");
        }
        for line in [
            "GRANT ALL PRIVILEGES ON `appdb`.* TO `u`@`%`",
            "GRANT SELECT, EXECUTE ON `appdb`.* TO `u`@`%`",
            "GRANT EXECUTE ON `procedure`.* TO `u`@`%`",
        ] {
            let execute = Grant {
                execute: true,
                ..Grant::default()
            };
            assert_eq!(grant(line), execute, "{line}");
        }
        // A grant on one routine, which `ROUTINES` may hide.
        for line in [
            "GRANT EXECUTE ON PROCEDURE `appdb`.`p` TO `u`@`%`",
            "GRANT EXECUTE, ALTER ROUTINE ON FUNCTION `appdb`.`f` TO PUBLIC",
            "GRANT EXECUTE ON PACKAGE BODY `appdb`.`k` TO `r`",
        ] {
            let routine = Grant {
                execute: true,
                routine: true,
                ..Grant::default()
            };
            assert_eq!(grant(line), routine, "{line}");
        }
        assert_eq!(
            grant("GRANT ALTER ROUTINE ON PROCEDURE `appdb`.`p` TO `u`@`%`"),
            Grant::default()
        );
        // What it can't read counts as a right beyond reading.
        for line in [
            "",
            "SHOW ME",
            "GRANT SELECT ON *.*",
            "GRANT SELECT ON `appdb.* TO `u`@`%`",
            "GRANT SELECT (`a` ON *.* TO `u`@`%`",
        ] {
            assert!(grant(line).beyond_reading, "{line}");
        }
    }

    fn grants_xml(
        privileged: &str,
        definers: &str,
        roles: &str,
        count: &str,
        lines: &[&str],
    ) -> String {
        let mut xml = format!(
            "<?xml version=\"1.0\"?>\n<resultset statement=\"SELECT 1\">\n  <row>\n\
             \t<field name=\"privileged\">{privileged}</field>\n\
             \t<field name=\"definers\">{definers}</field>\n\
             \t<field name=\"roles\">{roles}</field>\n\
             \t<field name=\"role_count\">{count}</field>\n  </row>\n</resultset>\n\
             <?xml version=\"1.0\"?>\n<resultset statement=\"SHOW GRANTS\">\n"
        );
        for line in lines {
            xml.push_str(&format!(
                "  <row>\n\t<field name=\"Grants for u@%\">{line}</field>\n  </row>\n"
            ));
        }
        xml.push_str("</resultset>\n");
        xml
    }

    #[test]
    fn tells_what_a_mysql_login_may_do() {
        let usage = "GRANT USAGE ON *.* TO `u`@`%`";
        let reads = mysql_rights(grants_xml("0", "0", "", "0", &[usage]).as_bytes(), false);
        assert_eq!(reads, Rights::default());
        assert!(!reads.can_do_more());
        // Its own rights, a role's, or a cut output.
        for (xml, cut) in [
            (grants_xml("1", "0", "", "0", &[usage]), false),
            (
                grants_xml("0", "0", "", "0", &["GRANT FILE ON *.* TO `u`@`%`"]),
                false,
            ),
            (grants_xml("0", "0", "", "0", &[usage]), true),
            (grants_xml("0", "0", "", "0", &[]), false),
            (grants_xml("0", "0", "", "1", &[usage]), false),
            (grants_xml("0", "0", "zz", "1", &[usage]), false),
            (
                grants_xml("0", "0", "", "0", &[usage])[..120].to_owned(),
                false,
            ),
            (String::new(), false),
        ] {
            let rights = mysql_rights(xml.as_bytes(), cut);
            assert!(rights.can_do_more(), "{xml}: {rights:?}");
        }
        // A routine that runs as another account counts once it may be run.
        let definer = mysql_rights(grants_xml("0", "1", "", "0", &[usage]).as_bytes(), false);
        assert!(definer.definer_routines && !definer.can_do_more());
        let lines = [usage, "GRANT EXECUTE ON `appdb`.* TO `u`@`%`"];
        let callable = mysql_rights(grants_xml("0", "1", "", "0", &lines).as_bytes(), false);
        assert!(callable.can_do_more());
        let hidden = mysql_rights(grants_xml("0", "0", "", "0", &lines).as_bytes(), false);
        assert!(!hidden.can_do_more());
        // A query of the SQL editor also counts the right to run a routine
        // that runs as its caller, which a procedure may use to end the
        // read-only transaction (#370).
        assert!(hidden.runs_beyond_reading(true) && !hidden.runs_beyond_reading(false));
        assert!(!reads.runs_beyond_reading(true));
        // A grant on one routine counts, even when `ROUTINES` hides it.
        let lines = [usage, "GRANT EXECUTE ON PROCEDURE `appdb`.`p` TO `u`@`%`"];
        let one = mysql_rights(grants_xml("0", "0", "", "0", &lines).as_bytes(), false);
        assert!(one.can_do_more());
        // MariaDB's roles, to set in turn.
        let roles = mysql_rights(
            grants_xml("0", "0", "66696C6572,6D6964", "2", &[usage]).as_bytes(),
            false,
        );
        assert_eq!(roles.roles, ["filer", "mid"]);
        assert!(!roles.can_do_more());
        assert_eq!(
            mysql_roles_script(&roles.roles)
                .lines()
                .filter(|l| l.starts_with("SET ROLE"))
                .collect::<Vec<_>>(),
            ["SET ROLE `filer`;", "SET ROLE `mid`;"]
        );
        assert_eq!(
            mysql_roles_script(&["a`b".into()]).lines().nth(1),
            Some("SET ROLE `a``b`;")
        );
    }

    #[test]
    fn tells_whether_mariadb_reader_reads_only_everywhere() {
        let own = "GRANT SELECT, SHOW VIEW ON *.* TO `hinoko_reader`@`localhost` \
                   IDENTIFIED BY PASSWORD '*D02204823DE740CF8FE4A6C74FAEBFD57FEEA205'";
        for lines in [
            vec![own],
            vec![own, "GRANT SELECT (`a`) ON `appdb`.`t` TO PUBLIC"],
            vec![own, "GRANT USAGE ON *.* TO PUBLIC"],
            vec![own, "SET DEFAULT ROLE NONE FOR `hinoko_reader`@`localhost`"],
        ] {
            let rights = mysql_rights(grants_xml("0", "1", "", "0", &lines).as_bytes(), false);
            assert!(rights.reads_only_everywhere(), "{lines:?}: {rights:?}");
        }
        // A right below `*.*` that the read-only transaction alone covered.
        for (lines, roles, count) in [
            (vec![own, "GRANT INSERT ON `appdb`.* TO PUBLIC"], "", "0"),
            (vec![own, "GRANT DELETE ON `appdb`.`t` TO PUBLIC"], "", "0"),
            (
                vec![own, "GRANT SELECT, UPDATE (`a`) ON `appdb`.`t` TO PUBLIC"],
                "",
                "0",
            ),
            (vec![own, "GRANT EXECUTE ON `appdb`.* TO PUBLIC"], "", "0"),
            (
                vec![own, "GRANT EXECUTE ON PROCEDURE `appdb`.`p` TO PUBLIC"],
                "",
                "0",
            ),
            (
                vec![own, "GRANT `wr` TO `hinoko_reader`@`localhost`"],
                "",
                "0",
            ),
            (vec![own], "7772", "1"),
            (vec![own, "GRANT FILE ON *.* TO PUBLIC"], "", "0"),
            (vec![own, "GRANT SELECT ON `appdb.* TO PUBLIC"], "", "0"),
        ] {
            let rights = mysql_rights(grants_xml("0", "0", roles, count, &lines).as_bytes(), false);
            assert!(!rights.reads_only_everywhere(), "{lines:?}: {rights:?}");
        }
        let cut = mysql_rights(grants_xml("0", "0", "", "0", &[own]).as_bytes(), true);
        assert!(!cut.reads_only_everywhere());
    }

    #[test]
    fn keeps_the_number_of_a_version() {
        assert_eq!(short_version("16.4 (Debian 16.4-1.pgdg120+1)"), "16.4");
        assert_eq!(short_version("11.4.2-MariaDB-ubu2404"), "11.4.2");
        assert_eq!(short_version("8.4.3"), "8.4.3");
        assert_eq!(short_version("devel"), "devel");
    }

    #[tokio::test]
    async fn reads_who_images_sign_in_as() {
        async fn login(
            engine: DatabaseEngine,
            env: &[(&str, &str)],
        ) -> (Option<(String, Option<String>)>, Option<String>) {
            let env: HashMap<&str, &str> = env.iter().copied().collect();
            // `_FILE` variants are read in the container: here, from the map.
            let files: HashMap<&str, &str> = env.clone();
            let read = |name: &'static str| {
                let value = files.get(name).map(|v| (*v).to_owned()).or_else(|| {
                    files
                        .get(format!("{name}_FILE").as_str())
                        .map(|path| format!("from {path}"))
                });
                async move { value }
            };
            let (login, database) = match engine {
                DatabaseEngine::Postgres => postgres_login(&env, read).await,
                _ => mysql_login(&env, read).await,
            };
            (login.map(|l| (l.user, l.password)), database)
        }
        let some = |user: &str, password: Option<&str>| {
            Some((user.to_owned(), password.map(String::from)))
        };
        assert_eq!(
            login(DatabaseEngine::Postgres, &[("POSTGRES_PASSWORD", "pw")]).await,
            (some("postgres", Some("pw")), Some("postgres".into()))
        );
        assert_eq!(
            login(
                DatabaseEngine::Postgres,
                &[
                    ("POSTGRES_USER", "app"),
                    ("POSTGRES_PASSWORD_FILE", "/run/secrets/pw"),
                    ("POSTGRES_DB", "shop")
                ]
            )
            .await,
            (
                some("app", Some("from /run/secrets/pw")),
                Some("shop".into())
            )
        );
        assert_eq!(
            login(
                DatabaseEngine::Postgres,
                &[
                    ("POSTGRESQL_USERNAME", "app"),
                    ("POSTGRESQL_PASSWORD", "pw"),
                    ("POSTGRESQL_DATABASE", "shop")
                ]
            )
            .await,
            (some("app", Some("pw")), Some("shop".into()))
        );
        assert_eq!(
            login(
                DatabaseEngine::Postgres,
                &[
                    ("POSTGRESQL_POSTGRES_PASSWORD", "root"),
                    ("POSTGRESQL_USERNAME", "app")
                ]
            )
            .await
            .0,
            some("postgres", Some("root"))
        );
        assert_eq!(
            login(
                DatabaseEngine::Mysql,
                &[
                    ("MYSQL_ROOT_PASSWORD", "root"),
                    ("MYSQL_USER", "app"),
                    ("MYSQL_PASSWORD", "pw"),
                    ("MYSQL_DATABASE", "shop")
                ]
            )
            .await,
            (some("root", Some("root")), Some("shop".into()))
        );
        assert_eq!(
            login(
                DatabaseEngine::Mariadb,
                &[("MARIADB_ROOT_PASSWORD_FILE", "/run/secrets/root")]
            )
            .await
            .0,
            some("root", Some("from /run/secrets/root"))
        );
        assert_eq!(
            login(
                DatabaseEngine::Mariadb,
                &[
                    ("MARIADB_RANDOM_ROOT_PASSWORD", "1"),
                    ("MARIADB_USER", "app"),
                    ("MARIADB_PASSWORD", "pw")
                ]
            )
            .await
            .0,
            some("app", Some("pw"))
        );
        assert_eq!(
            login(
                DatabaseEngine::Mysql,
                &[("MYSQL_ALLOW_EMPTY_PASSWORD", "yes")]
            )
            .await
            .0,
            some("root", None)
        );
        assert_eq!(
            login(
                DatabaseEngine::Mysql,
                &[("MYSQL_RANDOM_ROOT_PASSWORD", "yes")]
            )
            .await
            .0,
            None
        );
    }
}
