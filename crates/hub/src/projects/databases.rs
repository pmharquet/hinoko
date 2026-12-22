//! A project's databases, read through its server's agent: the database
//! servers among its containers and the SQLite files of its folder, browsed
//! read-only (see the agent's `databases`).
//!
//! The hub picks what may be read: a container of the project whose image is
//! a known database server, or a file in the project's folder. A sign-in
//! entered in hinoko replaces what the container's environment says; its
//! password is sealed in Postgres and never sent back to a browser. Each
//! query run from the UI is recorded in the activity log.

use std::time::Duration;

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, DatabaseAnswer, DatabaseAsk,
    DatabaseContainer, DatabaseEngine, DatabaseFailure, DatabaseLocation, DatabaseLogin,
    DatabaseLoginInput, DatabaseRequest, MAX_SQL, ProjectDatabases, ProjectSummary, paths,
};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    agents::{
        self,
        reply::{connected, unexpected},
    },
    ai::{context::clip, redact::redact},
    containers,
    http::error::ApiError,
    projects,
    secrets::{self, Column},
    state::AppState,
};

/// Longest wait for the list: each server's catalog, a few at a time.
const LIST_TIMEOUT: Duration = Duration::from_secs(90);
/// Longest wait for a read: a bit more than the agent's own limits.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest container name, database, schema, table or column name, user and
/// password, in bytes.
const MAX_NAME: usize = 256;
const MAX_PASSWORD: usize = 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects/{id}/databases", get(list))
        .route("/projects/{id}/databases/read", post(read))
        .route(
            "/projects/{id}/databases/login",
            put(set_login).delete(remove_login),
        )
}

/// The project, on a server whose agent reads databases.
async fn readable(state: &AppState, id: Uuid) -> Result<ProjectSummary, ApiError> {
    let project = projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    connected(state, project.server_id)?;
    match state.proxies.capabilities(project.server_id).databases {
        Some(true) => Ok(project),
        Some(false) => Err(ApiError::code(StatusCode::CONFLICT, "databases_off")),
        None => Err(ApiError::code(StatusCode::CONFLICT, "agent_outdated")),
    }
}

/// The containers of the project that run a database server.
async fn database_containers(
    state: &AppState,
    project: &ProjectSummary,
) -> Result<Vec<String>, ApiError> {
    let list = containers::project_list(state, project).await?;
    Ok(list
        .containers
        .into_iter()
        .filter(|c| DatabaseEngine::of_image(&c.image).is_some())
        .map(|c| c.name)
        .collect())
}

/// The sign-ins entered in hinoko for the project's containers.
async fn logins(db: &PgPool, project: Uuid) -> Result<Vec<(String, DatabaseLogin)>, ApiError> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT container, username, password FROM database_logins WHERE project_id = $1",
    )
    .bind(project)
    .fetch_all(db)
    .await?;
    let mut logins = Vec::with_capacity(rows.len());
    for (container, user, sealed) in rows {
        match secrets::open_text(Column::DatabasePassword, &sealed) {
            Ok(password) => logins.push((container, DatabaseLogin { user, password })),
            // As if none was entered: the environment's is tried.
            Err(err) => tracing::warn!(%err, %container, "cannot open a database password"),
        }
    }
    Ok(logins)
}

/// Sends a request to the project's agent.
async fn ask(
    state: &AppState,
    project: &ProjectSummary,
    request: AgentRequest,
    timeout: Duration,
) -> Result<AgentReply, ApiError> {
    let link = connected(state, project.server_id)?;
    match link.request(request, timeout).await {
        Ok(AgentReply::Error {
            code: AgentError::Busy,
            ..
        }) => Err(ApiError::code(
            StatusCode::TOO_MANY_REQUESTS,
            "databases_busy",
        )),
        reply => agents::reply::answer(reply),
    }
}

async fn list(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProjectDatabases>, ApiError> {
    let project = readable(&state, id).await?;
    let mut saved = logins(&state.db, id).await?;
    let containers = database_containers(&state, &project)
        .await?
        .into_iter()
        .map(|container| {
            let login = saved
                .iter()
                .position(|(name, _)| *name == container)
                .map(|at| saved.swap_remove(at).1);
            DatabaseContainer { container, login }
        })
        .collect();
    let request = AgentRequest::Databases {
        path: project.path.clone(),
        containers,
    };
    match ask(&state, &project, request, LIST_TIMEOUT).await? {
        AgentReply::Databases { sources, truncated } => {
            Ok(Json(ProjectDatabases { sources, truncated }))
        }
        other => Err(unexpected(other)),
    }
}

fn invalid(code: &'static str) -> ApiError {
    ApiError::code(StatusCode::BAD_REQUEST, code)
}

/// A name the UI sends: a container, database, schema, table or column.
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME && !name.contains('\0')
}

/// What may be asked, checked before the agent sees it.
fn valid_ask(ask: &DatabaseAsk) -> Result<(), ApiError> {
    let names_ok = |schema: &Option<String>, table: &str| {
        schema.as_deref().is_none_or(valid_name) && valid_name(table)
    };
    let ok = match ask {
        DatabaseAsk::Tables => true,
        DatabaseAsk::Table { schema, table } => names_ok(schema, table),
        DatabaseAsk::Rows {
            schema,
            table,
            sort,
            ..
        } => names_ok(schema, table) && sort.as_deref().is_none_or(valid_name),
        DatabaseAsk::Query { sql } => {
            if sql.trim().is_empty() {
                return Err(invalid("empty_query"));
            }
            if sql.len() > MAX_SQL {
                return Err(invalid("query_too_long"));
            }
            !sql.contains('\0')
        }
    };
    if ok {
        Ok(())
    } else {
        Err(invalid("invalid_name"))
    }
}

/// The API error of a read the database refused or could not run.
fn failed(failure: DatabaseFailure, message: String) -> ApiError {
    let (status, code) = match failure {
        DatabaseFailure::Stopped => (StatusCode::CONFLICT, "database_stopped"),
        DatabaseFailure::LoginMissing => (StatusCode::CONFLICT, "database_login_missing"),
        DatabaseFailure::LoginRefused => (StatusCode::CONFLICT, "database_login_refused"),
        DatabaseFailure::NotFound => (StatusCode::NOT_FOUND, "database_not_found"),
        DatabaseFailure::TimedOut => (StatusCode::GATEWAY_TIMEOUT, "query_timed_out"),
        DatabaseFailure::Refused => (StatusCode::UNPROCESSABLE_ENTITY, "query_failed"),
        DatabaseFailure::Unavailable => (StatusCode::BAD_GATEWAY, "database_unavailable"),
        DatabaseFailure::Reader => (StatusCode::BAD_GATEWAY, "database_reader_failed"),
        DatabaseFailure::ReaderRequired => (StatusCode::CONFLICT, "database_reader_required"),
    };
    ApiError::code(status, code).with_detail(message)
}

/// The first characters of a query, for the activity log. Redacted before it
/// is clipped, so a token the cut crosses is masked whole, not left in part.
fn logged(sql: &str) -> String {
    clip(&redact(sql.trim()))
}

async fn read(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<DatabaseRequest>,
) -> Result<Json<DatabaseAnswer>, ApiError> {
    valid_ask(&body.ask)?;
    if body.database.as_deref().is_some_and(|d| !valid_name(d)) {
        return Err(invalid("invalid_name"));
    }
    let project = readable(&state, id).await?;
    let missing = || ApiError::code(StatusCode::NOT_FOUND, "database_not_found");
    let (location, login) = match body.location {
        DatabaseLocation::Container { container } => {
            if !database_containers(&state, &project)
                .await?
                .contains(&container)
            {
                return Err(missing());
            }
            let login = logins(&state.db, id)
                .await?
                .into_iter()
                .find(|(name, _)| *name == container)
                .map(|(_, login)| login);
            (DatabaseLocation::Container { container }, login)
        }
        DatabaseLocation::File { path } => {
            let path = paths::normalize(&path).ok_or_else(missing)?;
            let inside = path
                .strip_prefix(project.path.trim_end_matches('/'))
                .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1);
            if !inside {
                return Err(missing());
            }
            (DatabaseLocation::File { path }, None)
        }
    };
    if let DatabaseAsk::Query { sql } = &body.ask {
        let entry = Entry::new(ActivityKind::DatabaseQueried)
            .server(project.server_id)
            .project(project.id)
            .user(user.id);
        let entry = match &location {
            DatabaseLocation::Container { container } => entry.detail("container", container),
            DatabaseLocation::File { path } => entry.detail("file", path),
        };
        let entry = entry
            .detail_opt("database", body.database.as_deref())
            .detail("query", logged(sql));
        activity::record(&state, entry).await;
    }
    let request = AgentRequest::Database {
        path: project.path.clone(),
        location,
        login,
        database: body.database,
        ask: body.ask,
    };
    match ask(&state, &project, request, READ_TIMEOUT).await? {
        AgentReply::Database {
            answer:
                DatabaseAnswer::Failed {
                    failure,
                    message,
                    exact,
                },
        } => Err(failed(exact.unwrap_or(failure), message)),
        AgentReply::Database { answer } => Ok(Json(answer)),
        other => Err(unexpected(other)),
    }
}

async fn set_login(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<DatabaseLoginInput>,
) -> Result<StatusCode, ApiError> {
    let user = body.user.trim();
    if !valid_name(&body.container) || !valid_name(user) {
        return Err(invalid("invalid_name"));
    }
    if body.password.len() > MAX_PASSWORD || body.password.contains('\0') {
        return Err(invalid("invalid_password"));
    }
    projects::get_project(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    sqlx::query(
        "INSERT INTO database_logins (project_id, container, username, password) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (project_id, container) DO UPDATE \
         SET username = EXCLUDED.username, password = EXCLUDED.password, updated_at = now()",
    )
    .bind(id)
    .bind(&body.container)
    .bind(user)
    .bind(secrets::seal_text(Column::DatabasePassword, &body.password))
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct LoginQuery {
    container: String,
}

async fn remove_login(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<LoginQuery>,
) -> Result<StatusCode, ApiError> {
    sqlx::query("DELETE FROM database_logins WHERE project_id = $1 AND container = $2")
        .bind(id)
        .bind(&q.container)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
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
                        DatabaseAsk::Query { sql } if sql.contains("INSERT") => {
                            DatabaseAnswer::failed(
                                DatabaseFailure::Refused,
                                "cannot execute INSERT in a read-only transaction".into(),
                            )
                        }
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
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')")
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
}
