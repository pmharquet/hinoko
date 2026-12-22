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
    let some =
        |user: &str, password: Option<&str>| Some((user.to_owned(), password.map(String::from)));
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
