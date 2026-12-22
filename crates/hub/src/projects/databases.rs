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
mod tests;
