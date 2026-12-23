//! `/api/users`: the hub's accounts, managed by administrators only (see
//! `auth::require_admin`). An account is an administrator, with every right,
//! or a member, who only signs in to the projects chosen here: their
//! protected domains and the apps that sign in with hinoko
//! ([`may_sign_in_to`]).
//!
//! The hub always keeps an administrator: the last one can neither be
//! deleted nor lose the role. An administrator changes the access of other
//! accounts only, and taking rights away signs that account out everywhere,
//! so that it holds nothing it may no longer have. Deleting someone else
//! needs the caller's own password; one's own account is deleted from the
//! profile page (`/api/me`).

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, put},
};
use hinoko_protocol::{
    AccountRole, ActivityKind, Member, MemberAccess, MemberDeletion, NewMember, Timestamp,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    accounts::auth::{self, CurrentUser},
    activity::{self, Entry},
    http::error::ApiError,
    mcp,
    oidc::logout::{self, Ended},
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/users", get(list).post(create))
        .route("/users/{id}", delete(remove))
        .route("/users/{id}/access", put(set_access))
}

/// Whether `user` may pass the sign-in of `project` (its protected domains,
/// its apps): every administrator, and the members given that project. An
/// app of no project is for administrators only.
pub async fn may_sign_in_to(db: &PgPool, user: Uuid, project: Option<Uuid>) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users u WHERE u.id = $1 AND (u.role = 'admin' OR EXISTS (
             SELECT 1 FROM user_projects a WHERE a.user_id = u.id AND a.project_id = $2)))",
    )
    .bind(user)
    .bind(project)
    .fetch_one(db)
    .await
}

/// The projects a member was given ([`may_sign_in_to`] passes them): none
/// for an administrator, who has every one.
pub async fn member_projects(db: &PgPool, user: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT project_id FROM user_projects WHERE user_id = $1")
        .bind(user)
        .fetch_all(db)
        .await
}

/// The administrators left. Checked under the setup lock, before committing
/// a change that may take the last one away.
pub async fn admin_count(db: &mut PgConnection) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin'")
        .fetch_one(db)
        .await
}

/// Refused when no administrator would be left.
pub fn last_admin() -> ApiError {
    ApiError::code(StatusCode::CONFLICT, "last_admin")
}

/// Takes the lock of the first-run setup, which every change of the accounts
/// takes: two of them cannot both see an administrator left.
pub async fn lock_accounts(db: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hinoko-setup'))")
        .execute(db)
        .await
        .map(|_| ())
}

/// Takes the accounts lock, then checks that `caller` is still an
/// administrator: it may have lost the role while its request waited.
async fn lock_as_admin(db: &mut PgConnection, caller: Uuid) -> Result<(), ApiError> {
    lock_accounts(&mut *db).await?;
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
        .bind(caller)
        .fetch_optional(&mut *db)
        .await?;
    if role.as_deref().map(auth::role_of) != Some(AccountRole::Admin) {
        return Err(ApiError::code(StatusCode::FORBIDDEN, "admin_required"));
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    username: String,
    created_at: Timestamp,
    last_active: Option<Timestamp>,
    two_factor: bool,
    role: String,
    projects: Vec<Uuid>,
}

impl Row {
    fn into_member(self, current: Uuid) -> Member {
        Member {
            current: self.id == current,
            id: self.id,
            username: self.username,
            created_at: self.created_at,
            last_active: self.last_active,
            two_factor: self.two_factor,
            role: auth::role_of(&self.role),
            projects: self.projects,
        }
    }
}

/// The accounts as listed, `$1` for one of them or `NULL` for all.
const SELECT: &str = "SELECT u.id, u.username, u.created_at,
        (SELECT max(s.last_seen_at) FROM sessions s WHERE s.user_id = u.id) AS last_active,
        EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id
                AND t.enabled_at IS NOT NULL) AS two_factor,
        u.role,
        ARRAY(SELECT a.project_id FROM user_projects a JOIN projects p ON p.id = a.project_id
              WHERE a.user_id = u.id ORDER BY p.name, p.id) AS projects
     FROM users u WHERE $1::uuid IS NULL OR u.id = $1
     ORDER BY u.created_at, u.username";

async fn list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<Vec<Member>>, ApiError> {
    let rows: Vec<Row> = sqlx::query_as(SELECT)
        .bind(None::<Uuid>)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter().map(|r| r.into_member(user.id)).collect(),
    ))
}

async fn member(db: &PgPool, id: Uuid, current: Uuid) -> Result<Member, ApiError> {
    let row: Option<Row> = sqlx::query_as(SELECT).bind(id).fetch_optional(db).await?;
    row.map(|r| r.into_member(current))
        .ok_or_else(ApiError::not_found)
}

/// The projects a member gets, without repeats; none for an administrator.
fn granted(role: AccountRole, projects: &[Uuid]) -> Vec<Uuid> {
    if role == AccountRole::Admin {
        return Vec::new();
    }
    let mut projects = projects.to_vec();
    projects.sort_unstable();
    projects.dedup();
    projects
}

/// Replaces the projects of `user` with `projects`; `400` for a project that
/// does not exist.
async fn grant(db: &mut PgConnection, user: Uuid, projects: &[Uuid]) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM user_projects WHERE user_id = $1")
        .bind(user)
        .execute(&mut *db)
        .await?;
    sqlx::query("INSERT INTO user_projects (user_id, project_id) SELECT $1, unnest($2::uuid[])")
        .bind(user)
        .bind(projects)
        .execute(&mut *db)
        .await
        .map_err(|err| match &err {
            sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
                ApiError::code(StatusCode::BAD_REQUEST, "unknown_project")
            }
            _ => err.into(),
        })?;
    Ok(())
}

/// The names of `projects` for the journal, one per line in name order;
/// `None` for no project.
async fn project_names(db: &mut PgConnection, projects: &[Uuid]) -> sqlx::Result<Option<String>> {
    if projects.is_empty() {
        return Ok(None);
    }
    let names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM projects WHERE id = ANY($1) ORDER BY name, id")
            .bind(projects)
            .fetch_all(db)
            .await?;
    Ok((!names.is_empty()).then(|| names.join("\n")))
}

async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(new): Json<NewMember>,
) -> Result<(StatusCode, Json<Member>), ApiError> {
    let username = auth::validate_username(&new.username)?.to_owned();
    auth::validate_password(&new.password)?;
    let hash = auth::hash_blocking(&state, new.password).await?;
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    lock_as_admin(&mut tx, user.id).await?;
    sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(&username)
        .bind(hash)
        .bind(new.role.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|err| match &err {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                ApiError::new(StatusCode::CONFLICT, "username already taken")
            }
            _ => err.into(),
        })?;
    let projects = granted(new.role, &new.projects);
    grant(&mut tx, id, &projects).await?;
    let given = project_names(&mut tx, &projects).await?;
    tx.commit().await?;
    tracing::info!(%username, role = new.role.as_str(), by = %user.username, "account created");
    activity::record(
        &state,
        Entry::new(ActivityKind::MemberAdded)
            .user(user.id)
            .detail("username", &username)
            .detail("role", new.role.as_str())
            .detail_opt("given", given),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(member(&state.db, id, user.id).await?),
    ))
}

/// Changes what another account may do. Taking a right away (the
/// administrator role, a project) signs it out everywhere.
async fn set_access(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(access): Json<MemberAccess>,
) -> Result<Json<Member>, ApiError> {
    if id == user.id {
        return Err(ApiError::bad_request(
            "your own access is changed by another administrator",
        ));
    }
    let projects = granted(access.role, &access.projects);
    let mut tx = state.db.begin().await?;
    lock_as_admin(&mut tx, user.id).await?;
    let before: Option<(String, String, Vec<Uuid>)> = sqlx::query_as(
        "SELECT u.username, u.role,
                ARRAY(SELECT a.project_id FROM user_projects a WHERE a.user_id = u.id)
         FROM users u WHERE u.id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((username, role, had)) = before else {
        return Err(ApiError::not_found());
    };
    let role_before = auth::role_of(&role);
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2")
        .bind(access.role.as_str())
        .bind(id)
        .execute(&mut *tx)
        .await?;
    grant(&mut tx, id, &projects).await?;
    if admin_count(&mut tx).await? == 0 {
        return Err(last_admin());
    }
    let demoted = role_before == AccountRole::Admin && access.role == AccountRole::Member;
    let lost_project =
        access.role == AccountRole::Member && had.iter().any(|p| !projects.contains(p));
    let signed_out = if demoted || lost_project {
        // Sessions go, and with them the gate sessions, app tokens and MCP tokens.
        let apps = logout::collect(&mut *tx, &Ended::User(id)).await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        Some((apps, mcp::end_all(&mut tx, id).await?))
    } else {
        None
    };
    let mut had = had;
    had.sort_unstable();
    let changed = role_before != access.role || had != projects;
    // The projects a member got and lost; an administrator passes them all.
    let (given, taken) = if access.role == AccountRole::Member {
        let given: Vec<Uuid> = projects
            .iter()
            .filter(|p| !had.contains(p))
            .copied()
            .collect();
        let taken: Vec<Uuid> = had
            .iter()
            .filter(|p| !projects.contains(p))
            .copied()
            .collect();
        (
            project_names(&mut tx, &given).await?,
            project_names(&mut tx, &taken).await?,
        )
    } else {
        (None, None)
    };
    tx.commit().await?;
    if let Some((apps, tokens)) = signed_out {
        logout::notify(&state, apps);
        mcp::journal_ended(&state, user.id, &username, tokens).await;
    }
    if changed {
        tracing::info!(%username, role = access.role.as_str(), by = %user.username, "account access changed");
        activity::record(
            &state,
            Entry::new(ActivityKind::MemberAccessChanged)
                .user(user.id)
                .detail("username", &username)
                .detail("role", access.role.as_str())
                .detail_opt("given", given)
                .detail_opt("taken", taken),
        )
        .await;
    }
    Ok(Json(member(&state.db, id, user.id).await?))
}

/// Deletes another account and, with it, its sessions.
async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(deletion): Json<MemberDeletion>,
) -> Result<StatusCode, ApiError> {
    if id == user.id {
        return Err(ApiError::bad_request(
            "your own account is deleted from your profile",
        ));
    }
    auth::confirm_password(&state, &user, deletion.password).await?;

    // Same lock as the first-run setup and `DELETE /api/me`: two deletions
    // cannot both see an administrator left.
    let mut tx = state.db.begin().await?;
    lock_as_admin(&mut tx, user.id).await?;
    // Sessions go with the user (ON DELETE CASCADE).
    let apps = logout::collect(&mut *tx, &Ended::User(id)).await?;
    let username: Option<String> =
        sqlx::query_scalar("DELETE FROM users WHERE id = $1 RETURNING username")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(username) = username else {
        return Err(ApiError::not_found());
    };
    if admin_count(&mut tx).await? == 0 {
        return Err(last_admin());
    }
    tx.commit().await?;
    logout::notify(&state, apps);
    tracing::info!(%username, by = %user.username, "account deleted");
    activity::record(
        &state,
        Entry::new(ActivityKind::MemberRemoved)
            .user(user.id)
            .detail("username", &username),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// These tests need Postgres: run them with `DATABASE_URL` set to a server
/// where the user may create databases, and `cargo test -- --include-ignored`.
#[cfg(test)]
mod tests;
