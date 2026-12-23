use super::*;
use hinoko_protocol::{MAX_CELL, ResultCut};

/// SQLite counts its memory for the whole process: tests that fill it run alone.
static MEMORY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A project folder with an app's database, written by SQLite itself.
fn project(name: &str) -> (PathBuf, HostFs, String) {
    let root = std::env::temp_dir().join(format!("hinoko-sqlite-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("srv/app");
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
    let db = Connection::open(dir.join("data/app.db")).unwrap();
    db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, note TEXT DEFAULT 'x', avatar BLOB);
             CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), title TEXT);
             CREATE UNIQUE INDEX users_name ON users(name);
             CREATE VIEW names AS SELECT name FROM users;
             INSERT INTO users (name, note, avatar) VALUES ('ada', NULL, x'cafe'), ('bob', '', NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 250)
             INSERT INTO posts (user_id, title) SELECT 1, 'post ' || i FROM n;",
        )
        .unwrap();
    drop(db);
    // A copy where tools keep theirs: never listed.
    std::fs::copy(
        dir.join("data/app.db"),
        dir.join("node_modules/pkg/cache.db"),
    )
    .unwrap();
    std::fs::write(dir.join("data/notes.txt"), "SQLite format 3 is not here").unwrap();
    (root.clone(), HostFs::new(root), "/srv/app".into())
}

#[test]
fn finds_databases_by_their_header_but_not_in_dependencies() {
    let (root, fs, path) = project("find");
    let (found, truncated) = find(&fs.resolve(&path).unwrap(), &path);
    assert!(!truncated);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "/srv/app/data/app.db");
    assert!(found[0].1 >= 512);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn browses_a_database_read_only() {
    let (root, fs, path) = project("read");
    let file = "/srv/app/data/app.db";
    let read = |ask| read(&fs, &path, file, ask);

    let Ok(DatabaseAnswer::Tables { tables, truncated }) = read(DatabaseAsk::Tables).await else {
        panic!("tables");
    };
    assert!(!truncated);
    let names: Vec<_> = tables
        .iter()
        .map(|t| (t.name.as_str(), t.view, t.rows))
        .collect();
    assert_eq!(
        names,
        [
            ("names", true, None),
            ("posts", false, Some(250)),
            ("users", false, Some(2))
        ]
    );

    let Ok(DatabaseAnswer::Table { columns, indexes }) = read(DatabaseAsk::Table {
        schema: None,
        table: "posts".into(),
    })
    .await
    else {
        panic!("table");
    };
    assert_eq!(columns.len(), 3);
    assert!(columns[0].primary_key);
    assert_eq!(columns[1].references.as_deref(), Some("users(id)"));
    assert!(indexes.is_empty());
    let Ok(DatabaseAnswer::Table { columns, indexes }) = read(DatabaseAsk::Table {
        schema: None,
        table: "users".into(),
    })
    .await
    else {
        panic!("table");
    };
    assert!(!columns[1].nullable && columns[2].nullable);
    assert_eq!(columns[2].default.as_deref(), Some("'x'"));
    assert_eq!(indexes.len(), 1);
    assert!(indexes[0].unique && indexes[0].columns == "name");

    // A page, sorted, and the one after it.
    let Ok(DatabaseAnswer::Rows { result }) = read(DatabaseAsk::Rows {
        schema: None,
        table: "posts".into(),
        sort: Some("id".into()),
        descending: true,
        offset: 0,
    })
    .await
    else {
        panic!("rows");
    };
    assert_eq!(result.columns, ["id", "user_id", "title"]);
    assert_eq!(result.rows.len(), TABLE_PAGE as usize);
    assert_eq!(result.rows[0][0].as_deref(), Some("250"));
    assert_eq!(result.cut, Some(ResultCut::Rows));
    let Ok(DatabaseAnswer::Rows { result }) = read(DatabaseAsk::Rows {
        schema: None,
        table: "posts".into(),
        sort: None,
        descending: false,
        offset: 200,
    })
    .await
    else {
        panic!("rows");
    };
    assert_eq!(result.rows.len(), 50);
    assert_eq!(result.cut, None);

    // A value larger than SQLite may build is refused, not held in memory.
    for sql in [
        "SELECT hex(randomblob(499999999))",
        "SELECT length(randomblob(499999999))",
    ] {
        let answer = read(DatabaseAsk::Query { sql: sql.into() }).await;
        assert!(
            matches!(&answer, Err((DatabaseFailure::Refused, message)) if message.contains("too big")),
            "{sql}: {answer:?}"
        );
    }
    // A value under the limit is cut to a cell.
    let Ok(DatabaseAnswer::Rows { result }) = read(DatabaseAsk::Query {
        sql: "SELECT hex(randomblob(1000000))".into(),
    })
    .await
    else {
        panic!("large");
    };
    assert!(result.cells_cut);
    assert!(result.rows[0][0].as_ref().unwrap().len() <= MAX_CELL + 3);

    // NULL, empty text and blobs.
    let Ok(DatabaseAnswer::Rows { result }) = read(DatabaseAsk::Query {
        sql: "SELECT note, avatar FROM users ORDER BY id;".into(),
    })
    .await
    else {
        panic!("query");
    };
    assert_eq!(
        result.rows,
        [
            vec![None, Some("\\xcafe".into())],
            vec![Some(String::new()), None]
        ]
    );

    // Writes fail, and change nothing.
    for sql in [
        "INSERT INTO users (name) VALUES ('eve')",
        "UPDATE users SET name = 'x'",
        "DELETE FROM users",
        "DROP TABLE users",
        "CREATE TABLE t (a)",
        "SELECT 1; DELETE FROM users",
        "ATTACH DATABASE 'other.db' AS other",
        "VACUUM INTO '/tmp/hinoko-copy.db'",
    ] {
        let answer = read(DatabaseAsk::Query { sql: sql.into() }).await;
        assert!(
            matches!(answer, Err((DatabaseFailure::Refused, _))),
            "{sql}: {answer:?}"
        );
    }
    let Ok(DatabaseAnswer::Rows { result }) = read(DatabaseAsk::Query {
        sql: "SELECT count(*) FROM users".into(),
    })
    .await
    else {
        panic!("count");
    };
    assert_eq!(result.rows, [vec![Some("2".into())]]);

    // More rows than a query returns, and values past a cell.
    let Ok(DatabaseAnswer::Rows { result }) = read(DatabaseAsk::Query {
        sql: format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000) \
                 SELECT i, printf('%.*c', {}, 'x') FROM n",
            MAX_CELL + 10
        ),
    })
    .await
    else {
        panic!("big");
    };
    assert!(result.cells_cut);
    assert!(result.cut.is_some());
    assert!(result.rows.len() <= MAX_QUERY_ROWS as usize);

    // No file of the project's but its databases.
    for (project, file) in [
        ("/srv/app", "/srv/app/data/notes.txt"),
        ("/srv/app", "/srv/other.db"),
        ("/srv/app", "/srv/app/../app/data/../../etc/passwd"),
        ("/srv/other", "/srv/app/data/app.db"),
        ("/srv/app", "/srv/app/data/missing.db"),
    ] {
        let answer = super::read(&fs, project, file, DatabaseAsk::Tables).await;
        assert!(
            matches!(answer, Err((DatabaseFailure::NotFound, _))),
            "{file}: {answer:?}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn browses_large_stored_values_and_bounds_wide_rows() {
    let _alone = MEMORY.lock().await;
    let (root, fs, path) = project("large");
    let dir = fs.resolve(&path).unwrap();
    let db = Connection::open(dir.join("data/app.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE photos (id INTEGER PRIMARY KEY, data BLOB, caption TEXT);
             INSERT INTO photos (data, caption) VALUES (zeroblob(10485760), 'a'), (x'ff', 'b');",
    )
    .unwrap();
    db.execute(
        "INSERT INTO photos (data, caption) VALUES (NULL, ?1)",
        [&"c".repeat(10 << 20)],
    )
    .unwrap();
    drop(db);
    let file = "/srv/app/data/app.db";

    // A stored value of 10 MiB shows, cut to a cell, in a table and a query.
    for ask in [
        DatabaseAsk::Rows {
            schema: None,
            table: "photos".into(),
            sort: None,
            descending: false,
            offset: 0,
        },
        DatabaseAsk::Query {
            sql: "SELECT * FROM photos".into(),
        },
    ] {
        let Ok(DatabaseAnswer::Rows { result }) = read(&fs, &path, file, ask).await else {
            panic!("photos");
        };
        assert_eq!(result.rows.len(), 3);
        assert!(result.cells_cut);
        assert!(result.rows[0][1].as_ref().unwrap().len() <= MAX_CELL + 3);
        assert_eq!(result.rows[1][1].as_deref(), Some("\\xff"));
        assert!(result.rows[2][2].as_ref().unwrap().len() <= MAX_CELL + 3);
    }

    // A computed value past the limit fails cleanly.
    let answer = read(
        &fs,
        &path,
        file,
        DatabaseAsk::Query {
            sql: "SELECT hex(randomblob(499999999))".into(),
        },
    )
    .await;
    assert!(
        matches!(&answer, Err((DatabaseFailure::Refused, message)) if message.contains("too big")),
        "{answer:?}"
    );

    // A wide row of values under the limit stops once it holds too much.
    let columns = vec!["randomblob(30000000)"; 40].join(", ");
    let answer = read(
        &fs,
        &path,
        file,
        DatabaseAsk::Query {
            sql: format!("SELECT {columns}"),
        },
    )
    .await;
    assert!(
        matches!(&answer, Err((DatabaseFailure::Refused, message)) if message.contains("too much")),
        "{answer:?}"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn stops_a_query_past_its_time() {
    let _alone = MEMORY.lock().await;
    let (root, fs, path) = project("slow");
    let started = Instant::now();
    let answer = read(
        &fs,
        &path,
        "/srv/app/data/app.db",
        DatabaseAsk::Query {
            sql: "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) \
                      SELECT count(*) FROM n"
                .into(),
        },
    )
    .await;
    assert!(
        matches!(answer, Err((DatabaseFailure::TimedOut, _))),
        "{answer:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(QUERY_TIMEOUT_SECS + 5));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn bounds_what_a_schema_holds() {
    let (root, fs, path) = project("schema");
    let dir = fs.resolve(&path).unwrap();
    let long = "n".repeat(MAX_CELL * 2);
    let db = Connection::open(dir.join("data/app.db")).unwrap();
    db.execute_batch(&format!(
        "CREATE TABLE \"{long}\" (\"{long}\" TEXT DEFAULT '{long}');"
    ))
    .unwrap();
    drop(db);
    let file = "/srv/app/data/app.db";
    let Ok(DatabaseAnswer::Tables { tables, .. }) =
        read(&fs, &path, file, DatabaseAsk::Tables).await
    else {
        panic!("tables");
    };
    assert!(tables.iter().all(|t| t.name.len() <= MAX_CELL + 3));
    assert!(tables.iter().any(|t| t.name.starts_with("nnn")));
    let Ok(DatabaseAnswer::Table { columns, .. }) = read(
        &fs,
        &path,
        file,
        DatabaseAsk::Table {
            schema: None,
            table: "users".into(),
        },
    )
    .await
    else {
        panic!("table");
    };
    assert_eq!(columns.len(), 4);
    let shown =
        serde_json::to_string(&read(&fs, &path, file, DatabaseAsk::Tables).await.unwrap()).unwrap();
    assert!(shown.len() < 4 * MAX_CELL, "{}", shown.len());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn follows_no_link() {
    let (root, fs, path) = project("links");
    let dir = fs.resolve(&path).unwrap();
    std::os::unix::fs::symlink(dir.join("data/app.db"), dir.join("linked.db")).unwrap();
    std::os::unix::fs::symlink(dir.join("data"), dir.join("linked")).unwrap();
    let (found, _) = find(&dir, &path);
    assert_eq!(found.len(), 1, "{found:?}");
    for file in ["/srv/app/linked.db", "/srv/app/linked/app.db"] {
        let answer = read(&fs, &path, file, DatabaseAsk::Tables).await;
        assert!(
            matches!(answer, Err((DatabaseFailure::NotFound, _))),
            "{file}: {answer:?}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}
