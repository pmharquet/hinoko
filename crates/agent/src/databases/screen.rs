//! A second layer over the engine's own refusals: the SQL editor's queries
//! that name a function or statement known to act beyond the transaction
//! are refused before they reach the server.
//!
//! What keeps a query from writing is the account it runs as and its
//! read-only transaction (see `server`). This list only narrows what those
//! leave: a function an unprivileged login may still call, such as ending
//! its own app's sessions, or another connection opened with a password the
//! query knows (`dblink`). It reads names, so it can be fooled; it is never
//! the only guard.
//!
//! Every word of the query counts, string literals included, so a name
//! hidden in the text of `query_to_xml` is found too. A table or column
//! named like one of these is refused as well.

use hinoko_protocol::{DatabaseEngine, DatabaseFailure};

use super::Refusal;

/// PostgreSQL functions that act beyond the transaction, read the server's
/// files, or run a query given as text.
const PG_NAMES: &[&str] = &[
    "set_config",
    "nextval",
    "setval",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_promote",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_backup_start",
    "pg_start_backup",
    "pg_log_backend_memory_contexts",
    "pg_import_system_collations",
    "pg_notify",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_stat_file",
    "lo_import",
    "lo_export",
    "lo_create",
    "lo_creat",
    "lo_unlink",
    "lo_from_bytea",
    "lo_put",
    "lo_truncate",
    "lo_truncate64",
    "lowrite",
    "query_to_xml",
    "query_to_xmlschema",
    "query_to_xml_and_xmlschema",
    "cursor_to_xml",
    "cursor_to_xmlschema",
    "ts_stat",
    "ts_rewrite",
    "xpath_table",
    "connectby",
];

/// Prefixes of PostgreSQL function families of the same kinds, extensions
/// included: `dblink`, `postgres_fdw`, adminpack's `pg_file_*`, replication.
const PG_PREFIXES: &[&str] = &[
    "dblink",
    "postgres_fdw",
    "pg_file_",
    "pg_ls_",
    "pg_advisory",
    "pg_create_",
    "pg_drop_",
    "pg_replication_",
    "pg_wal_replay_",
    "pg_logical_",
    "crosstab",
];

/// MySQL and MariaDB words that write or read the server's files, hold
/// locks past the query, move a sequence or run a program.
const MYSQL_NAMES: &[&str] = &[
    "outfile",
    "dumpfile",
    "load_file",
    "get_lock",
    "release_lock",
    "release_all_locks",
    "nextval",
    "setval",
    "sys_exec",
    "sys_eval",
];

/// The statements a MySQL or MariaDB query may begin with: reads only.
/// `KILL`, `SET`, `DO`, `CALL` and the admin statements are left out.
const MYSQL_FIRST: &[&str] = &[
    "select", "with", "table", "values", "show", "describe", "desc", "explain",
];

/// Refuses `sql` when it names what the editor never runs.
pub(super) fn check(engine: DatabaseEngine, sql: &str) -> Result<(), Refusal> {
    let lower = sql.to_lowercase();
    let mysql = matches!(engine, DatabaseEngine::Mysql | DatabaseEngine::Mariadb);
    if mysql {
        // A versioned comment runs its text: `/*! KILL 1 */`.
        if lower.contains("/*!") || lower.contains("/*m!") {
            return Err(refused("an executable comment (/*! … */)"));
        }
        let first = first_word(&lower);
        if !MYSQL_FIRST.contains(&first) {
            return Err(refused(if first.is_empty() {
                "this statement"
            } else {
                first
            }));
        }
    }
    let (names, prefixes): (&[&str], &[&str]) = if mysql {
        (MYSQL_NAMES, &[])
    } else {
        (PG_NAMES, PG_PREFIXES)
    };
    // `U&"pg\005fterminate\005fbackend"` names a function by escapes the
    // words below never decode.
    if !mysql && has_unicode_escape(&lower) {
        return Err(refused("a Unicode escape (U&\"…\")"));
    }
    for word in words(&lower) {
        if names.contains(&word) || prefixes.iter().any(|p| word.starts_with(p)) {
            return Err(refused(word));
        }
    }
    Ok(())
}

/// Whether `sql` holds `u&` and then a quote, blanks between aside: the start
/// of a PostgreSQL Unicode escape string or identifier.
fn has_unicode_escape(sql: &str) -> bool {
    sql.match_indices("u&").any(|(at, _)| {
        // `flu&'x'` is not one: the `u` ends a name.
        let alone = !sql[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$');
        alone && sql[at + 2..].trim_start().starts_with(['"', '\''])
    })
}

fn refused(what: &str) -> Refusal {
    (
        DatabaseFailure::Refused,
        format!("the SQL editor runs reads only and refuses {what}"),
    )
}

/// The words of `sql`, quotes left out: `"dblink_exec"` is `dblink_exec`.
fn words(sql: &str) -> impl Iterator<Item = &str> {
    sql.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .filter(|word| !word.is_empty())
}

/// The first word of a MySQL statement, past blanks, comments and
/// parentheses.
fn first_word(sql: &str) -> &str {
    let mut rest = sql;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '(');
        if let Some(comment) = rest.strip_prefix("/*") {
            rest = comment.split_once("*/").map_or("", |(_, after)| after);
        } else if rest.starts_with('#') || rest.starts_with("--") {
            rest = rest.split_once('\n').map_or("", |(_, after)| after);
        } else {
            break;
        }
    }
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    &rest[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(engine: DatabaseEngine, sql: &str) -> bool {
        check(engine, sql).is_err()
    }

    #[test]
    fn refuses_postgres_functions_that_act_beyond_the_transaction() {
        let pg = DatabaseEngine::Postgres;
        for sql in [
            "SELECT dblink_exec('dbname=appdb', 'DELETE FROM posts')",
            "SELECT \"DBLINK_EXEC\"('x', 'y')",
            "SELECT public.dblink('x', 'y')",
            "SELECT lo_export(lo_from_bytea(0, 'x'), '/tmp/x')",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_terminate_backend(42)",
            "SELECT set_config('role', 'app', false)",
            "SELECT nextval('posts_id_seq')",
            "SELECT pg_ls_dir('.')",
            "SELECT query_to_xml('select db' || 'link_exec(1)', true, false, '')",
            "SELECT * FROM x WHERE y = 'pg_terminate_backend'",
            "SELECT pg_advisory_lock(1)",
            "SELECT U&\"pg\\005fterminate\\005fbackend\"(pid) FROM pg_stat_activity",
            "SELECT u& \"pg\\005fadvisory\\005flock\"(1)",
            "SELECT U&'x'",
        ] {
            assert!(refused(pg, sql), "{sql}");
        }
        for sql in [
            "SELECT * FROM posts",
            "SELECT lo_get(1)",
            "SELECT config, settings FROM pg_settings",
            "WITH a AS (SELECT 1) SELECT * FROM a",
            "SELECT pg_sleep(1)",
            "SELECT nextvalue FROM t",
            "SELECT a&b FROM t WHERE c = 'x'",
            "SELECT 1 WHERE flu&'1' = 'x'",
        ] {
            assert!(!refused(pg, sql), "{sql}");
        }
    }

    #[test]
    fn lets_mysql_run_reads_only() {
        for engine in [DatabaseEngine::Mysql, DatabaseEngine::Mariadb] {
            for sql in [
                "SELECT * FROM posts INTO OUTFILE '/tmp/x'",
                "SELECT 1 INTO DUMPFILE '/tmp/x'",
                "SELECT LOAD_FILE('/etc/passwd')",
                "SET GLOBAL max_connections = 1",
                "KILL 12",
                "  /* note */ KILL QUERY 12",
                "/*!50000 KILL 12 */",
                "SELECT /*!50000 1 */",
                "DO SLEEP(1)",
                "CALL p()",
                "OPTIMIZE TABLE posts",
                "SELECT GET_LOCK('a', 1)",
                "SELECT NEXTVAL(s)",
                "",
            ] {
                assert!(refused(engine, sql), "{sql}");
            }
            for sql in [
                "SELECT * FROM posts",
                "select 1",
                "(SELECT 1) UNION (SELECT 2)",
                "-- why\nSELECT 1",
                "# why\nSELECT 1",
                "/* why */ SELECT 1",
                "WITH a AS (SELECT 1) SELECT * FROM a",
                "SHOW TABLES",
                "EXPLAIN SELECT 1",
                "DESCRIBE posts",
                "TABLE posts",
            ] {
                assert!(!refused(engine, sql), "{sql}");
            }
        }
    }
}
