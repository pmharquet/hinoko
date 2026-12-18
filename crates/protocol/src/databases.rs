//! Wire types of a project's databases: the database servers of its
//! containers (PostgreSQL, MySQL, MariaDB) and the SQLite files of its folder,
//! browsed read-only from the hub (`AgentRequest::Databases`,
//! `AgentRequest::Database`).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Most rows a query returns; past them its result is cut.
pub const MAX_QUERY_ROWS: u32 = 1_000;
/// Rows in a page of a table.
pub const TABLE_PAGE: u32 = 100;
/// Most bytes of a result's values, counted as JSON writes them: past them
/// its result is cut, far below the hub's 16 MiB frame.
pub const MAX_RESULT_BYTES: usize = 4 << 20;
/// Longest value kept in a cell, in bytes; the rest is cut.
pub const MAX_CELL: usize = 16 << 10;
/// Longest query accepted, in bytes.
pub const MAX_SQL: usize = 64 << 10;
/// How long a statement may run before the engine stops it.
pub const QUERY_TIMEOUT_SECS: u64 = 15;
/// Most tables listed in a database.
pub const MAX_TABLES: usize = 2_000;
/// Characters of a query kept in the activity journal.
pub const MAX_LOGGED_QUERY: usize = 500;

/// A database engine hinoko browses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DatabaseEngine {
    Postgres,
    Mysql,
    Mariadb,
    Sqlite,
}

impl DatabaseEngine {
    /// The engine of a container from its image's name, whatever its
    /// registry, tag or digest: `postgres`, `postgis/*`, `mysql`, `mariadb`
    /// and their `bitnami/*` variants.
    pub fn of_image(image: &str) -> Option<Self> {
        let name = image.split('@').next().unwrap_or_default();
        // A tag follows the last `:` after the last `/` (a registry may have a port).
        let name = match name.rfind(':') {
            Some(at) if !name[at..].contains('/') => &name[..at],
            _ => name,
        };
        let mut parts: Vec<&str> = name.split('/').collect();
        if parts.len() > 1
            && (parts[0].contains('.') || parts[0].contains(':') || parts[0] == "localhost")
        {
            parts.remove(0);
        }
        if parts.first() == Some(&"library") {
            parts.remove(0);
        }
        match parts.as_slice() {
            ["postgres"] | ["bitnami", "postgresql"] | ["postgis", _] => Some(Self::Postgres),
            ["mysql"] | ["bitnami", "mysql"] => Some(Self::Mysql),
            ["mariadb"] | ["bitnami", "mariadb"] => Some(Self::Mariadb),
            _ => None,
        }
    }
}

/// Where a database is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DatabaseLocation {
    /// A database server in a container of the project, by name.
    Container { container: String },
    /// A SQLite file in the project's folder, by its absolute path on the server.
    File { path: String },
}

/// A user and password to sign in to a database server with, in place of
/// those of its container's environment. Never sent to a browser.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseLogin {
    pub user: String,
    pub password: String,
}

impl std::fmt::Debug for DatabaseLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseLogin")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// A container of a project whose image is a database's, with the sign-in
/// entered for it, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseContainer {
    pub container: String,
    pub login: Option<DatabaseLogin>,
}

/// Whether a database can be browsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DatabaseStatus {
    Ready,
    /// Its container does not run.
    Stopped,
    /// Its container's environment holds no user to sign in with.
    LoginMissing,
    /// The engine refused the sign-in.
    LoginRefused,
    /// The engine could not be reached; `error` says why.
    Failed,
}

/// A database server of a project, or one of its SQLite files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DatabaseSource {
    pub location: DatabaseLocation,
    pub engine: DatabaseEngine,
    /// The server's version; none for a SQLite file, or when unknown.
    pub version: Option<String>,
    /// Bytes on disk: the databases' total, or the file's size.
    #[ts(type = "number | null")]
    pub size: Option<u64>,
    /// The databases of a server it may connect to; none for a SQLite file.
    pub databases: Vec<DatabaseInfo>,
    /// The database to open first: the one its container's environment names.
    pub database: Option<String>,
    pub status: DatabaseStatus,
    /// What the engine or Docker said, when it is not ready.
    pub error: Option<String>,
    /// Who it signs in as.
    pub user: Option<String>,
    /// The sign-in was entered in hinoko rather than read from the container.
    #[serde(default)]
    pub saved_login: bool,
    /// `status` is `Failed` because the read-only account a privileged login
    /// reads through (`hinoko_reader`) failed, not the server.
    #[serde(default)]
    pub reader_failed: bool,
}

/// A database of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DatabaseInfo {
    pub name: String,
    /// None when the engine does not tell.
    #[ts(type = "number | null")]
    pub size: Option<u64>,
}

/// Answer of `GET /api/projects/{id}/databases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProjectDatabases {
    pub sources: Vec<DatabaseSource>,
    /// The search of the folder stopped at its bound: SQLite files further
    /// down are not listed.
    pub truncated: bool,
}

/// What to read in a database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DatabaseAsk {
    /// Its tables and views, with their row estimates.
    Tables,
    /// A table's columns and indexes.
    Table {
        schema: Option<String>,
        table: String,
    },
    /// A page of `TABLE_PAGE` rows of a table, from `offset`, sorted by the
    /// column `sort` when given.
    Rows {
        schema: Option<String>,
        table: String,
        sort: Option<String>,
        #[serde(default)]
        descending: bool,
        #[serde(default)]
        offset: u32,
    },
    /// A query, run in a read-only transaction.
    Query { sql: String },
}

/// Body of `POST /api/projects/{id}/databases/read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DatabaseRequest {
    pub location: DatabaseLocation,
    /// The database of a server to connect to; its default one when none.
    pub database: Option<String>,
    pub ask: DatabaseAsk,
}

/// Body of `PUT /api/projects/{id}/databases/login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DatabaseLoginInput {
    pub container: String,
    pub user: String,
    pub password: String,
}

/// What a read of a database found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DatabaseAnswer {
    /// `truncated` past `MAX_TABLES`.
    Tables {
        tables: Vec<DatabaseTable>,
        truncated: bool,
    },
    Table {
        columns: Vec<TableColumn>,
        indexes: Vec<TableIndex>,
    },
    /// A page of a table, or a query's result.
    Rows { result: QueryResult },
    /// The engine, or the way to it, failed; `message` is what it said.
    /// Built with `DatabaseAnswer::failed`.
    Failed {
        failure: DatabaseFailure,
        message: String,
        /// The failure when older hubs don't know it: `failure` then holds
        /// its fallback (`DatabaseFailure::fallback`), which they read
        /// instead. A failure this hub doesn't know is ignored.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "known_failure"
        )]
        #[ts(skip)]
        exact: Option<DatabaseFailure>,
    },
}

impl DatabaseAnswer {
    /// A failed read: a failure older hubs don't know goes with its
    /// fallback, see `DatabaseAnswer::Failed::exact`.
    pub fn failed(failure: DatabaseFailure, message: String) -> Self {
        let fallback = failure.fallback();
        Self::Failed {
            failure: fallback,
            message,
            exact: (fallback != failure).then_some(failure),
        }
    }
}

/// A `DatabaseFailure` from its name, none when this version doesn't know it.
fn known_failure<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<DatabaseFailure>, D::Error> {
    use serde::de::IntoDeserializer;
    let name = Option::<String>::deserialize(de)?;
    Ok(name.and_then(|name| {
        let name: serde::de::value::StringDeserializer<serde::de::value::Error> =
            name.into_deserializer();
        DatabaseFailure::deserialize(name).ok()
    }))
}

/// Why a read of a database failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DatabaseFailure {
    /// Its container does not run.
    Stopped,
    /// No user to sign in with.
    LoginMissing,
    LoginRefused,
    /// No such container, file, database or table.
    NotFound,
    /// The statement ran past `QUERY_TIMEOUT_SECS`.
    TimedOut,
    /// The engine refused the statement: a write, a syntax error, a right missing.
    Refused,
    /// The engine could not be reached, or its client failed.
    Unavailable,
    /// The read-only account a privileged login reads through
    /// (`hinoko_reader`) could not be set up, or could not sign in.
    Reader,
    /// A query of the SQL editor on MariaDB runs only as `hinoko_reader`,
    /// which the login could not set up.
    ReaderRequired,
}

impl DatabaseFailure {
    /// The failure sent in its place to hubs that don't know it, see
    /// `DatabaseAnswer::failed`.
    pub fn fallback(self) -> Self {
        match self {
            Self::Reader => Self::Unavailable,
            Self::ReaderRequired => Self::Refused,
            failure => failure,
        }
    }
}

/// A table or view of a database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DatabaseTable {
    /// Its schema, for PostgreSQL; none elsewhere.
    pub schema: Option<String>,
    pub name: String,
    pub view: bool,
    /// The engine's estimate; none when it has none.
    #[ts(type = "number | null")]
    pub rows: Option<u64>,
    #[ts(type = "number | null")]
    pub size: Option<u64>,
}

/// A column of a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TableColumn {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub default: Option<String>,
    pub primary_key: bool,
    /// The columns its foreign keys point to, as `table(column)`.
    pub references: Option<String>,
}

/// An index of a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TableIndex {
    pub name: String,
    /// Its columns or expressions, comma-separated.
    pub columns: String,
    pub unique: bool,
    pub primary: bool,
}

/// Rows a query returned, as text; `None` for SQL `NULL`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct QueryResult {
    /// Empty when the engine names none, e.g. MySQL for no row.
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    /// Why the rows stop short; none when they are all there.
    pub cut: Option<ResultCut>,
    /// A value longer than `MAX_CELL` was cut.
    pub cells_cut: bool,
    #[ts(type = "number")]
    pub elapsed_ms: u64,
}

/// Why a result holds fewer rows than the query returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ResultCut {
    /// There are more rows than a page or `MAX_QUERY_ROWS`.
    Rows,
    /// Past `MAX_RESULT_BYTES`.
    Bytes,
}

/// Bytes `value` takes as a JSON string, quotes included.
pub fn json_size(value: &str) -> usize {
    2 + value
        .bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0..0x20 => 6,
            _ => 1,
        })
        .sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_database_images_whatever_their_registry_and_tag() {
        for (image, engine) in [
            ("postgres", DatabaseEngine::Postgres),
            ("postgres:16-alpine", DatabaseEngine::Postgres),
            ("docker.io/library/postgres:17", DatabaseEngine::Postgres),
            ("postgis/postgis:16-3.4", DatabaseEngine::Postgres),
            ("bitnami/postgresql:latest", DatabaseEngine::Postgres),
            ("postgres@sha256:abcd", DatabaseEngine::Postgres),
            ("mysql:8.4", DatabaseEngine::Mysql),
            (
                "registry.example.com:5000/bitnami/mysql:8",
                DatabaseEngine::Mysql,
            ),
            ("mariadb:11", DatabaseEngine::Mariadb),
            ("bitnami/mariadb", DatabaseEngine::Mariadb),
        ] {
            assert_eq!(DatabaseEngine::of_image(image), Some(engine), "{image}");
        }
        for image in [
            "redis:7",
            "myorg/postgres",
            "postgres-exporter",
            "bitnami/redis",
            "nginx",
            "",
        ] {
            assert_eq!(DatabaseEngine::of_image(image), None, "{image}");
        }
    }

    #[test]
    fn never_shows_a_login_s_password() {
        let login = DatabaseLogin {
            user: "app".into(),
            password: "s3cret".into(),
        };
        let shown = format!("{login:?}");
        assert!(
            shown.contains("app") && !shown.contains("s3cret"),
            "{shown}"
        );
    }

    #[test]
    fn new_failures_reach_older_hubs_as_their_fallback() {
        let answer = DatabaseAnswer::failed(DatabaseFailure::Reader, "x".into());
        let json = serde_json::to_string(&answer).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"failed","failure":"unavailable","message":"x","exact":"reader"}"#
        );
        let failure = |json: &str| match serde_json::from_str(json).unwrap() {
            DatabaseAnswer::Failed { failure, exact, .. } => exact.unwrap_or(failure),
            other => panic!("{other:?}"),
        };
        assert_eq!(failure(&json), DatabaseFailure::Reader);
        // A failure this hub doesn't know leaves the fallback.
        let newer = json.replace(r#""reader""#, r#""from_the_future""#);
        assert_eq!(failure(&newer), DatabaseFailure::Unavailable);
        // The editor's refusal reaches older hubs as a refused query.
        let required = serde_json::to_string(&DatabaseAnswer::failed(
            DatabaseFailure::ReaderRequired,
            "x".into(),
        ))
        .unwrap();
        assert_eq!(
            required,
            r#"{"kind":"failed","failure":"refused","message":"x","exact":"reader_required"}"#
        );
        assert_eq!(failure(&required), DatabaseFailure::ReaderRequired);
        // A failure every hub knows goes as is, with nothing apart.
        let known = serde_json::to_string(&DatabaseAnswer::failed(
            DatabaseFailure::Refused,
            "x".into(),
        ))
        .unwrap();
        assert!(!known.contains("exact"), "{known}");
        assert_eq!(failure(&known), DatabaseFailure::Refused);
    }

    #[test]
    fn counts_bytes_as_json_writes_them() {
        for value in ["", "abc", "a\"b\\c", "line\nnext\t", "\u{1}\u{1f}", "é日本"] {
            assert_eq!(
                json_size(value),
                serde_json::to_string(value).unwrap().len(),
                "{value:?}"
            );
        }
    }
}
