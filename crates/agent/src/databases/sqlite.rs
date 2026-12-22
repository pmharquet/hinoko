//! The SQLite files of a project's folder, opened by the agent.
//!
//! A file is found by its header within a bounded walk of the folder that
//! follows no link and skips the folders of dependencies and tools. It is
//! opened read-only and immutable (`?mode=ro&immutable=1`): SQLite takes no
//! lock and writes nothing beside it, no `-shm` nor journal, so the app that
//! owns it is never disturbed; changes still in its write-ahead log show once
//! the app checkpoints them. SQLite refuses a path with a link anywhere
//! (`SQLITE_OPEN_NOFOLLOW`), and the connection can attach no other file.

use std::{
    collections::VecDeque,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use hinoko_protocol::{
    DatabaseAnswer, DatabaseAsk, DatabaseFailure, DatabaseTable, MAX_QUERY_ROWS, MAX_TABLES,
    QUERY_TIMEOUT_SECS, QueryResult, TABLE_PAGE, TableColumn, TableIndex, paths::normalize,
};
use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit, types::ValueRef};

use super::{Refusal, Shaper, boolean, server::query_text, text};
use crate::files::HostFs;

/// The first bytes of every SQLite database.
const HEADER: &[u8; 16] = b"SQLite format 3\0";
/// How deep the walk goes below the project's folder.
const MAX_DEPTH: usize = 6;
/// Most entries of folders the walk reads.
const MAX_ENTRIES: usize = 20_000;
/// Most files listed.
const MAX_FILES: usize = 32;
/// Folders never walked into: dependencies, version control, caches.
const SKIPPED: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".cache",
    ".npm",
    ".yarn",
    ".pnpm-store",
    ".next",
    ".nuxt",
    "target",
];
/// How long counting a database's rows may take before the rest go uncounted.
const COUNT_BUDGET: Duration = Duration::from_secs(2);

/// The SQLite files under `dir` (the project's folder, `path` on the
/// server), with their sizes; and whether the walk stopped at a bound.
pub fn find(dir: &Path, path: &str) -> (Vec<(String, u64)>, bool) {
    let base = path.trim_end_matches('/');
    let mut found = Vec::new();
    let mut entries = 0;
    let mut queue = VecDeque::from([(dir.to_path_buf(), String::new(), 0)]);
    while let Some((folder, relative, depth)) = queue.pop_front() {
        let Ok(read) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut names: Vec<_> = read.flatten().collect();
        names.sort_by_key(std::fs::DirEntry::file_name);
        for entry in names {
            entries += 1;
            if entries > MAX_ENTRIES || found.len() == MAX_FILES {
                return (found, true);
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            // The entry itself: a link is neither a file nor a folder here.
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let child = format!("{relative}/{name}");
            if kind.is_dir() {
                if depth < MAX_DEPTH && !SKIPPED.contains(&name.as_str()) {
                    queue.push_back((entry.path(), child, depth + 1));
                }
            } else if kind.is_file()
                && let Some(size) = sqlite_size(&entry.path())
            {
                found.push((format!("{base}{child}"), size));
            }
        }
    }
    (found, false)
}

/// The size of a SQLite database at `path`, none when it is no such file
/// (a link included).
fn sqlite_size(path: &Path) -> Option<u64> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Neither a link nor a pipe put in its place.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() < 512 {
        return None;
    }
    let mut header = [0u8; 16];
    file.read_exact(&mut header).ok()?;
    (&header == HEADER).then_some(meta.len())
}

/// The file `file` of the project at `project`, where the agent sees it:
/// refused unless it is a SQLite database in the project's folder, with no
/// link on the way down from the folder.
fn checked(fs: &HostFs, project: &str, file: &str) -> Result<PathBuf, Refusal> {
    let missing = || {
        (
            DatabaseFailure::NotFound,
            format!("{file}: no SQLite database of the project"),
        )
    };
    let project = normalize(project).ok_or_else(missing)?;
    let file = normalize(file).ok_or_else(missing)?;
    let inside = file
        .strip_prefix(project.trim_end_matches('/'))
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|rest| !rest.is_empty())
        .ok_or_else(missing)?;
    let mut local = fs.resolve(&project).map_err(|_| missing())?;
    let names: Vec<&str> = inside.split('/').collect();
    for (i, name) in names.iter().enumerate() {
        local.push(name);
        let meta = std::fs::symlink_metadata(&local).map_err(|_| missing())?;
        let last = i + 1 == names.len();
        if (last && !meta.is_file()) || (!last && !meta.is_dir()) {
            return Err(missing());
        }
    }
    sqlite_size(&local).ok_or_else(missing)?;
    Ok(local)
}

/// `path` as a SQLite URI, read-only and immutable.
fn uri(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    let mut uri = String::from("file:");
    if !text.starts_with('/') {
        // A Windows drive: `file:/C:/…`.
        uri.push('/');
    }
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/:".contains(&byte) {
            uri.push(byte as char);
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    uri
}

/// The most bytes SQLite builds for a value, a statement or a row. Stored values
/// rarely reach it: a larger one is a computed value, like `randomblob(5e8)`.
const MAX_VALUE_BYTES: i32 = 64 << 20;

/// The most memory SQLite may hold at once, past which a statement stops. A row
/// of many columns holds one value of up to `MAX_VALUE_BYTES` per column. SQLite
/// counts it for the whole process, which the agent uses it for only here.
const MAX_MEMORY_BYTES: i64 = 512 << 20;

/// Opens the database read-only, for reading only.
fn open(path: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(uri(path), flags)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    // No other file: `ATTACH` and `VACUUM INTO` fail.
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    // `hex(randomblob(499999999))` would make 1 GB of text, and the default
    // limit allows it. Only the first bytes of a stored value reach the result,
    // so the limit may sit well above what a table holds.
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES)?;
    db.pragma_update(None, "query_only", true)?;
    Ok(db)
}

/// Reads the SQLite file `file` of the project at `project`.
pub async fn read(
    fs: &HostFs,
    project: &str,
    file: &str,
    ask: DatabaseAsk,
) -> Result<DatabaseAnswer, Refusal> {
    if let DatabaseAsk::Query { sql } = &ask {
        query_text(sql)?;
    }
    let local = checked(fs, project, file)?;
    let mut db = tokio::task::spawn_blocking(move || open(&local))
        .await
        .map_err(|err| (DatabaseFailure::Unavailable, err.to_string()))?
        .map_err(refusal)?;
    // Stops a statement that holds too much, whatever its columns: the length
    // limit bounds each value, not their sum.
    let too_much = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&too_much);
    let _ = db.progress_handler(
        1,
        Some(move || {
            // SAFETY: reads a counter of SQLite, which has no precondition.
            let over = unsafe { rusqlite::ffi::sqlite3_memory_used() } > MAX_MEMORY_BYTES;
            if over {
                flag.store(true, Ordering::Relaxed);
            }
            over
        }),
    );
    let interrupt = db.get_interrupt_handle();
    let mut task = tokio::task::spawn_blocking(move || answer(&db, ask));
    let done = match tokio::time::timeout(Duration::from_secs(QUERY_TIMEOUT_SECS), &mut task).await
    {
        Ok(done) => done,
        Err(_) => {
            // SQLite stops at its next step.
            interrupt.interrupt();
            task.await
        }
    };
    let done = done.map_err(|err| (DatabaseFailure::Unavailable, err.to_string()))?;
    if too_much.load(Ordering::Relaxed) {
        return Err((
            DatabaseFailure::Refused,
            "the statement holds too much data".to_owned(),
        ));
    }
    done.map_err(refusal)
}

/// Why SQLite failed.
fn refusal(err: rusqlite::Error) -> Refusal {
    use rusqlite::ErrorCode;
    let failure = match err.sqlite_error_code() {
        Some(ErrorCode::OperationInterrupted) => DatabaseFailure::TimedOut,
        Some(ErrorCode::CannotOpen | ErrorCode::NotADatabase) => DatabaseFailure::Unavailable,
        _ => DatabaseFailure::Refused,
    };
    let message = match err {
        rusqlite::Error::MultipleStatement => "only one statement can run at a time".to_owned(),
        rusqlite::Error::SqliteFailure(_, Some(message)) => message,
        err => err.to_string(),
    };
    (failure, message)
}

fn answer(db: &Connection, ask: DatabaseAsk) -> rusqlite::Result<DatabaseAnswer> {
    match ask {
        DatabaseAsk::Tables => {
            let started = Instant::now();
            // Through the result's bounds, like what a server answers.
            let listed = rows(
                db,
                "SELECT name, type = 'view' FROM sqlite_schema WHERE type IN ('table', 'view') \
                 AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
                [],
                MAX_TABLES as u32,
            )?;
            let truncated = listed.cut.is_some();
            let mut tables: Vec<DatabaseTable> = listed
                .rows
                .iter()
                .filter_map(|row| {
                    Some(DatabaseTable {
                        schema: None,
                        name: text(row.first())?,
                        view: boolean(row.get(1)),
                        rows: None,
                        size: None,
                    })
                })
                .collect();
            for table in tables.iter_mut().filter(|t| !t.view) {
                if started.elapsed() > COUNT_BUDGET {
                    break;
                }
                let count = format!("SELECT count(*) FROM {}", ident(&table.name));
                table.rows = db
                    .query_row(&count, [], |row| row.get::<_, i64>(0))
                    .ok()
                    .and_then(|n| u64::try_from(n).ok());
            }
            Ok(DatabaseAnswer::Tables { tables, truncated })
        }
        DatabaseAsk::Table { table, .. } => {
            // Through the result's bounds: a file may hold any schema.
            let columns = rows(
                db,
                "SELECT c.name, c.type, NOT c.\"notnull\", c.dflt_value, c.pk > 0, \
                 (SELECT group_concat(f.\"table\" || coalesce('(' || f.\"to\" || ')', ''), ', ') \
                 FROM pragma_foreign_key_list(?1) f WHERE f.\"from\" = c.name) \
                 FROM pragma_table_info(?1) c ORDER BY c.cid",
                [&table],
                MAX_TABLES as u32,
            )?;
            if columns.rows.is_empty() {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(format!("no such table: {table}")),
                ));
            }
            let indexes = rows(
                db,
                "SELECT il.name, (SELECT group_concat(coalesce(ii.name, '?'), ', ') \
                 FROM pragma_index_info(il.name) ii), il.\"unique\", il.origin = 'pk' \
                 FROM pragma_index_list(?1) il ORDER BY il.origin <> 'pk', il.name",
                [&table],
                MAX_TABLES as u32,
            )?;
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
            table,
            sort,
            descending,
            offset,
            ..
        } => {
            let order = match sort {
                Some(column) => format!(
                    " ORDER BY {} {}",
                    ident(&column),
                    if descending { "DESC" } else { "ASC" }
                ),
                None => String::new(),
            };
            let sql = format!(
                "SELECT * FROM {}{order} LIMIT {} OFFSET {offset}",
                ident(&table),
                TABLE_PAGE + 1
            );
            Ok(DatabaseAnswer::Rows {
                result: rows(db, &sql, [], TABLE_PAGE)?,
            })
        }
        DatabaseAsk::Query { sql } => {
            let sql = query_text(&sql).unwrap_or_default();
            Ok(DatabaseAnswer::Rows {
                result: rows(db, sql, [], MAX_QUERY_ROWS)?,
            })
        }
    }
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Runs one statement: at most `limit` rows of it, within a result's bounds.
fn rows(
    db: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    limit: u32,
) -> rusqlite::Result<QueryResult> {
    let started = Instant::now();
    let mut statement = db.prepare(sql)?;
    let columns: Vec<String> = statement.column_names().map(String::from).collect();
    let width = columns.len();
    let mut shaper = Shaper::new(limit);
    shaper.columns(columns);
    let mut rows = statement.query(params)?;
    while let Some(row) = rows.next()? {
        let values = (0..width)
            .map(|i| row.get_ref(i).map(value))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !shaper.push(values) {
            break;
        }
    }
    let mut result = shaper.finish(false);
    result.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(result)
}

/// A value as text; a blob in hexadecimal, like PostgreSQL's `bytea`.
fn value(value: ValueRef<'_>) -> Option<String> {
    match value {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Real(x) => Some(x.to_string()),
        ValueRef::Text(text) => {
            // No more than a cell keeps, and a few bytes more to tell it is cut.
            let shown = &text[..text.len().min(hinoko_protocol::MAX_CELL + 4)];
            Some(String::from_utf8_lossy(shown).into_owned())
        }
        ValueRef::Blob(bytes) => {
            use std::fmt::Write as _;
            // No more than a cell keeps.
            let shown = &bytes[..bytes.len().min(hinoko_protocol::MAX_CELL / 2 + 1)];
            let mut hex = String::with_capacity(2 + shown.len() * 2);
            hex.push_str("\\x");
            for byte in shown {
                let _ = write!(hex, "{byte:02x}");
            }
            Some(hex)
        }
    }
}

#[cfg(test)]
mod tests;
