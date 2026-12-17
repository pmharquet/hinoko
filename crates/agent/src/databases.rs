//! A project's databases, browsed read-only from the hub: the database
//! servers of its containers (PostgreSQL, MySQL, MariaDB), reached with their
//! own client through `docker exec` (see `server`), and the SQLite files of
//! its folder, opened by the agent itself (see `sqlite`).
//!
//! - Every statement runs in a read-only transaction (a read-only open for
//!   SQLite) with a statement timeout of `QUERY_TIMEOUT_SECS`: a write is
//!   refused by the engine, not by reading the SQL. The query goes to the
//!   engine as one value it runs as one statement, so it cannot end that
//!   transaction and run more.
//! - A server's login that can do more than read (a superuser, root) never
//!   runs a query itself: the agent signs in as an account it creates with
//!   it, `hinoko_reader`, that may only read (see `server`). The SQL
//!   editor's queries that name what acts beyond the transaction are also
//!   refused (see `screen`), as a second layer.
//! - A server signs in with what its container's environment says, or with
//!   the login the hub sends, entered in hinoko. Neither shows on a command
//!   line: the password goes in the client's environment.
//! - A result holds at most `MAX_QUERY_ROWS` rows and `MAX_RESULT_BYTES` of
//!   values, and says when it was cut; what the client prints is read up to
//!   `MAX_OUTPUT` bytes. At most `AT_ONCE` requests run at a time.
//! - `HINOKO_AGENT_DATABASES=false` refuses every request, whatever the hub.

#[cfg(all(test, unix))]
mod engines;
mod screen;
mod server;
mod sqlite;

use std::sync::Arc;

use futures_util::future::join_all;
use hinoko_protocol::{
    AgentError, AgentReply, DatabaseAnswer, DatabaseAsk, DatabaseContainer, DatabaseEngine,
    DatabaseFailure, DatabaseLocation, DatabaseLogin, DatabaseSource, DatabaseStatus, MAX_CELL,
    MAX_RESULT_BYTES, QueryResult, ResultCut, json_size,
};
use tokio::sync::Semaphore;

use crate::{docker::Docker, files::HostFs};

/// The variable that turns databases off.
const ENABLED_VAR: &str = "HINOKO_AGENT_DATABASES";
/// Database requests run at once on this server; more are refused as busy.
const AT_ONCE: usize = 4;
/// Most containers of a project looked into.
const MAX_CONTAINERS: usize = 16;
/// Most bytes of a client's output read: twice the result's own bound, for
/// what the output adds around the values.
const MAX_OUTPUT: usize = 2 * MAX_RESULT_BYTES;
/// Longest column name kept, in bytes: a SQLite file's 2,000 columns stay
/// far below the hub's frame.
const MAX_COLUMN_NAME: usize = 1 << 10;
/// Longest message of an engine or Docker kept, in bytes.
const MAX_MESSAGE: usize = 4 << 10;

/// Whether this agent browses databases: on unless `HINOKO_AGENT_DATABASES`
/// is `false`.
pub fn enabled() -> bool {
    parse_enabled(std::env::var(ENABLED_VAR).ok().as_deref())
}

fn parse_enabled(value: Option<&str>) -> bool {
    !value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
}

/// Why a read failed, and what the engine or Docker said.
type Refusal = (DatabaseFailure, String);

/// The databases of the server's projects, across connections to the hub.
pub struct Databases {
    /// `HINOKO_AGENT_DATABASES`: false refuses every request.
    enabled: bool,
    permits: Arc<Semaphore>,
}

impl Databases {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            permits: Arc::new(Semaphore::new(AT_ONCE)),
        }
    }

    /// A permit to run a request now, or the error that refuses it.
    fn admit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, (AgentError, String)> {
        if !self.enabled {
            tracing::warn!("database request refused: {ENABLED_VAR} is false");
            return Err((
                AgentError::DatabasesOff,
                "databases are turned off on this server".into(),
            ));
        }
        self.permits.clone().try_acquire_owned().map_err(|_| {
            (
                AgentError::Busy,
                format!("this server already reads {AT_ONCE} databases"),
            )
        })
    }

    /// The databases of the project at `path`: the servers of `containers`,
    /// then the SQLite files of its folder.
    pub async fn list(
        &self,
        fs: &HostFs,
        docker: &Docker,
        path: &str,
        containers: Vec<DatabaseContainer>,
    ) -> AgentReply {
        let _permit = match self.admit() {
            Ok(permit) => permit,
            Err((code, message)) => return AgentReply::Error { code, message },
        };
        let dir = match fs.resolve(path) {
            Ok(dir) => dir,
            Err(failure) => {
                return AgentReply::Error {
                    code: failure.code,
                    message: failure.message,
                };
            }
        };
        let servers = join_all(
            containers
                .into_iter()
                .take(MAX_CONTAINERS)
                .map(|container| server::source(docker, container)),
        );
        let project = path.to_owned();
        let files = tokio::task::spawn_blocking(move || sqlite::find(&dir, &project));
        let (servers, files) = tokio::join!(servers, files);
        let (files, truncated) = files.unwrap_or_default();
        let mut sources: Vec<_> = servers.into_iter().flatten().collect();
        sources.extend(files.into_iter().map(|(path, size)| DatabaseSource {
            location: DatabaseLocation::File { path },
            engine: DatabaseEngine::Sqlite,
            version: None,
            size: Some(size),
            databases: Vec::new(),
            database: None,
            status: DatabaseStatus::Ready,
            error: None,
            user: None,
            saved_login: false,
            reader_failed: false,
        }));
        AgentReply::Databases { sources, truncated }
    }

    /// Reads a database of a project.
    pub async fn read(&self, fs: &HostFs, docker: &Docker, read: Read) -> AgentReply {
        let _permit = match self.admit() {
            Ok(permit) => permit,
            Err((code, message)) => return AgentReply::Error { code, message },
        };
        let answer = match read.location {
            DatabaseLocation::Container { container } => {
                server::read(
                    docker,
                    &container,
                    read.login,
                    read.database.as_deref(),
                    read.ask,
                )
                .await
            }
            DatabaseLocation::File { path: file } => {
                sqlite::read(fs, &read.path, &file, read.ask).await
            }
        };
        AgentReply::Database {
            answer: answer.unwrap_or_else(|(failure, mut message)| {
                cut(&mut message, MAX_MESSAGE);
                DatabaseAnswer::failed(failure, message)
            }),
        }
    }
}

/// A read of a database of the project at `path`, as the hub asks it
/// (`AgentRequest::Database`).
pub struct Read {
    pub path: String,
    pub location: DatabaseLocation,
    pub login: Option<DatabaseLogin>,
    pub database: Option<String>,
    pub ask: DatabaseAsk,
}

/// Builds a result within its bounds: `limit` rows, `MAX_RESULT_BYTES` of
/// values, `MAX_CELL` bytes a value.
struct Shaper {
    result: QueryResult,
    limit: usize,
    bytes: usize,
}

impl Shaper {
    fn new(limit: u32) -> Self {
        Self {
            result: QueryResult::default(),
            limit: limit as usize,
            bytes: 0,
        }
    }

    fn columns(&mut self, mut columns: Vec<String>) {
        for column in &mut columns {
            cut(column, MAX_COLUMN_NAME);
        }
        self.bytes += columns.iter().map(|c| json_size(c)).sum::<usize>();
        self.result.columns = columns;
    }

    /// Adds a row; false once the result is full, and the row left out.
    fn push(&mut self, row: Vec<Option<String>>) -> bool {
        if self.result.cut.is_some() {
            return false;
        }
        if self.result.rows.len() == self.limit {
            self.result.cut = Some(ResultCut::Rows);
            return false;
        }
        let row: Vec<_> = row
            .into_iter()
            .map(|cell| {
                cell.map(|mut value| {
                    self.result.cells_cut |= cut(&mut value, MAX_CELL);
                    value
                })
            })
            .collect();
        let size = row
            .iter()
            .map(|cell| cell.as_deref().map_or(4, json_size) + 1)
            .sum::<usize>()
            + 2;
        if self.bytes + size > MAX_RESULT_BYTES {
            self.result.cut = Some(ResultCut::Bytes);
            return false;
        }
        self.bytes += size;
        self.result.rows.push(row);
        true
    }

    /// The result; `cut_short` when the output was not read to its end.
    fn finish(mut self, cut_short: bool) -> QueryResult {
        if cut_short && self.result.cut.is_none() {
            self.result.cut = Some(ResultCut::Bytes);
        }
        self.result
    }
}

/// Cuts `value` to at most `max` bytes, then `…`; true when it was longer.
fn cut(value: &mut String, max: usize) -> bool {
    if value.len() <= max {
        return false;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push('…');
    true
}

/// A cell as a number, when it is one.
fn number(cell: Option<&Option<String>>) -> Option<u64> {
    cell?.as_deref()?.trim().parse::<f64>().ok().and_then(|n| {
        // Estimates may come as floats, and -1 for none.
        (n >= 0.0).then_some(n as u64)
    })
}

/// A cell as a boolean, as engines print them.
fn boolean(cell: Option<&Option<String>>) -> bool {
    matches!(
        cell.and_then(Option::as_deref),
        Some("t" | "true" | "1" | "TRUE")
    )
}

/// A cell as text.
fn text(cell: Option<&Option<String>>) -> Option<String> {
    cell.cloned().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hinoko_protocol::MAX_CELL;

    #[test]
    fn databases_are_on_unless_turned_off() {
        assert!(parse_enabled(None));
        assert!(parse_enabled(Some("true")));
        assert!(parse_enabled(Some("")));
        for off in ["false", "FALSE", " no ", "0"] {
            assert!(!parse_enabled(Some(off)), "{off}");
        }
    }

    #[tokio::test]
    async fn refuses_every_request_when_turned_off() {
        let databases = Databases::new(false);
        let fs = HostFs::new(std::env::temp_dir());
        let docker = Docker::new(fs.clone());
        let list = databases.list(&fs, &docker, "/", Vec::new()).await;
        let read = Read {
            path: "/".into(),
            location: DatabaseLocation::File {
                path: "/app.db".into(),
            },
            login: None,
            database: None,
            ask: DatabaseAsk::Tables,
        };
        let read = databases.read(&fs, &docker, read).await;
        for reply in [list, read] {
            assert!(
                matches!(
                    reply,
                    AgentReply::Error {
                        code: AgentError::DatabasesOff,
                        ..
                    }
                ),
                "{reply:?}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_more_requests_than_it_runs_at_once() {
        let databases = Databases::new(true);
        let held: Vec<_> = (0..AT_ONCE).map(|_| databases.admit().unwrap()).collect();
        assert!(matches!(databases.admit(), Err((AgentError::Busy, _))));
        drop(held);
        assert!(databases.admit().is_ok());
    }

    #[test]
    fn cuts_results_at_their_bounds() {
        let mut rows = Shaper::new(2);
        rows.columns(vec!["a".into()]);
        assert!(rows.push(vec![Some("1".into())]));
        assert!(rows.push(vec![None]));
        assert!(!rows.push(vec![Some("3".into())]));
        let result = rows.finish(false);
        assert_eq!(result.rows.len(), 2);
        assert_eq!(result.cut, Some(ResultCut::Rows));

        let mut wide = Shaper::new(u32::MAX);
        let mut pushed = 0;
        while wide.push(vec![Some("x".repeat(MAX_CELL * 2))]) {
            pushed += 1;
        }
        let result = wide.finish(false);
        assert_eq!(result.cut, Some(ResultCut::Bytes));
        assert!(result.cells_cut);
        assert_eq!(result.rows.len(), pushed);
        assert!(result.rows[0][0].as_ref().unwrap().len() <= MAX_CELL + '…'.len_utf8());
        let size: usize = serde_json::to_string(&result).unwrap().len();
        assert!(size <= MAX_RESULT_BYTES + 1024, "{size}");

        let mut named = Shaper::new(1);
        named.columns(vec!["é".repeat(MAX_COLUMN_NAME)]);
        let result = named.finish(false);
        assert!(result.columns[0].len() <= MAX_COLUMN_NAME + '…'.len_utf8());

        let short = Shaper::new(10).finish(true);
        assert_eq!(short.cut, Some(ResultCut::Bytes));
    }

    #[test]
    fn reads_numbers_and_booleans_as_engines_print_them() {
        let cell = |v: &str| Some(v.to_owned());
        assert_eq!(number(Some(&cell("42"))), Some(42));
        assert_eq!(number(Some(&cell("1.5e3"))), Some(1500));
        assert_eq!(number(Some(&cell("-1"))), None);
        assert_eq!(number(Some(&None)), None);
        assert!(boolean(Some(&cell("t"))) && boolean(Some(&cell("1"))));
        assert!(!boolean(Some(&cell("f"))) && !boolean(Some(&None)) && !boolean(None));
    }
}
