//! `/api/oidc/apps`: the apps registered in the settings, and
//! `/api/security/app-tokens`: what they hold, per account and session. Like
//! the rest of the settings, administrators manage them.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post, put},
};
use chrono::{DateTime, Utc};
use hinoko_protocol::{
    ActivityKind, AppToken, NewOidcApp, OidcApp, OidcAppSecret, OidcAppUpdate, OidcApps,
};
use uuid::Uuid;

use sqlx::PgConnection;

use super::{
    hash, issuer,
    logout::{self, Ended, Notice},
    random_secret,
};
use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::CurrentUser,
    state::AppState,
};

const MAX_NAME_LEN: usize = 64;
/// Redirect URIs per list, and the longest one.
const MAX_URIS: usize = 10;
const MAX_URI_LEN: usize = 2000;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/oidc/apps", get(list).post(create))
        .route("/oidc/apps/{id}", put(update).delete(remove))
        .route("/oidc/apps/{id}/secret", post(rotate_secret))
        .route("/security/app-tokens", get(app_tokens))
        .route("/security/app-tokens/{id}", delete(revoke_app_token))
}

/// The columns read into a [`Row`].
macro_rules! columns {
    () => {
        "id, name, public, redirect_uris, post_logout_redirect_uris, refresh_tokens, \
         backchannel_logout_uri, backchannel_logout_session_required, \
         project_id, enabled, created_at, secret_rotated_at, last_used_at"
    };
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    public: bool,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    refresh_tokens: bool,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    project_id: Option<Uuid>,
    enabled: bool,
    created_at: DateTime<Utc>,
    secret_rotated_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
}

impl From<Row> for OidcApp {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            name: row.name,
            public: row.public,
            redirect_uris: row.redirect_uris,
            post_logout_redirect_uris: row.post_logout_redirect_uris,
            refresh_tokens: row.refresh_tokens,
            backchannel_logout_uri: row.backchannel_logout_uri,
            backchannel_logout_session_required: row.backchannel_logout_session_required,
            project_id: row.project_id,
            enabled: row.enabled,
            created_at: row.created_at,
            secret_rotated_at: row.secret_rotated_at,
            last_used_at: row.last_used_at,
        }
    }
}

/// Where an app may send accounts: an absolute `http` or `https` URL without
/// a fragment or credentials, kept as written (it is matched exactly).
fn valid_uri(uri: &str) -> bool {
    uri.len() <= MAX_URI_LEN
        && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
        && url::Url::parse(uri).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

/// The URIs, trimmed and without repeats, if all are valid.
fn uris(list: &[String], at_least_one: bool) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::new();
    for uri in list.iter().map(|u| u.trim()).filter(|u| !u.is_empty()) {
        if !valid_uri(uri) {
            return Err(ApiError::code(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
            ));
        }
        if !out.iter().any(|u| u == uri) {
            out.push(uri.to_owned());
        }
    }
    if (at_least_one && out.is_empty()) || out.len() > MAX_URIS {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
        ));
    }
    Ok(out)
}

/// The back-channel logout URI, trimmed, if there is one and it is valid like
/// a redirect URI; blank means none.
fn backchannel_uri(uri: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(uri) = uri.map(str::trim).filter(|u| !u.is_empty()) else {
        return Ok(None);
    };
    if valid_uri(uri) {
        Ok(Some(uri.to_owned()))
    } else {
        Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_backchannel_logout_uri",
        ))
    }
}

fn name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_app_name"));
    }
    Ok(name.to_owned())
}

async fn check_project(state: &AppState, project: Option<Uuid>) -> Result<(), ApiError> {
    let Some(project) = project else {
        return Ok(());
    };
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)")
        .bind(project)
        .fetch_one(&state.db)
        .await?;
    if exists {
        Ok(())
    } else {
        Err(ApiError::code(StatusCode::BAD_REQUEST, "unknown_project"))
    }
}

/// An entry about `app`, linked to its project when it has one.
fn entry(kind: ActivityKind, user: &CurrentUser, app: &str, project: Option<Uuid>) -> Entry {
    let entry = Entry::new(kind).user(user.id).detail("app", app);
    match project {
        Some(project) => entry.project(project),
        None => entry,
    }
}

async fn list(State(state): State<AppState>) -> Result<Json<OidcApps>, ApiError> {
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM oidc_apps ORDER BY lower(name), created_at"
    ))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(OidcApps {
        issuer: issuer(&state),
        apps: rows.into_iter().map(Into::into).collect(),
    }))
}

async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(input): Json<NewOidcApp>,
) -> Result<(StatusCode, Json<OidcAppSecret>), ApiError> {
    let name = name(&input.name)?;
    let redirect_uris = uris(&input.redirect_uris, true)?;
    let logout_uris = uris(&input.post_logout_redirect_uris, false)?;
    let backchannel = backchannel_uri(input.backchannel_logout_uri.as_deref())?;
    check_project(&state, input.project_id).await?;
    let secret = (!input.public).then(random_secret);
    let row: Row = sqlx::query_as(concat!(
        "INSERT INTO oidc_apps (id, name, public, secret_hash, redirect_uris, \
         post_logout_redirect_uris, refresh_tokens, backchannel_logout_uri, \
         backchannel_logout_session_required, project_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING ",
        columns!()
    ))
    .bind(Uuid::new_v4())
    .bind(&name)
    .bind(input.public)
    .bind(secret.as_deref().map(hash))
    .bind(&redirect_uris)
    .bind(&logout_uris)
    .bind(input.refresh_tokens)
    .bind(&backchannel)
    .bind(input.backchannel_logout_session_required)
    .bind(input.project_id)
    .fetch_one(&state.db)
    .await?;
    tracing::info!(app = %row.id, by = %user.username, "OpenID Connect app added");
    activity::record(
        &state,
        entry(ActivityKind::AppAdded, &user, &name, input.project_id),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(OidcAppSecret {
            app: row.into(),
            client_secret: secret,
        }),
    ))
}

/// Revokes the grants of `apps` held by members who may no longer sign in to
/// them (see `users::may_sign_in_to`): the app moved to another project, or
/// its project is gone. What to tell the apps once committed.
pub async fn revoke_lost(db: &mut PgConnection, apps: &[Uuid]) -> sqlx::Result<Vec<Notice>> {
    let lost: Vec<Uuid> = sqlx::query_scalar(
        "SELECT g.id FROM oidc_grants g
         JOIN oidc_apps a ON a.id = g.app_id
         JOIN sessions s ON s.id = g.session_id
         JOIN users u ON u.id = s.user_id
         WHERE g.app_id = ANY($1) AND u.role <> 'admin' AND NOT EXISTS (
             SELECT 1 FROM user_projects p WHERE p.user_id = u.id AND p.project_id = a.project_id)",
    )
    .bind(apps)
    .fetch_all(&mut *db)
    .await?;
    if lost.is_empty() {
        return Ok(Vec::new());
    }
    let notices = logout::collect(&mut *db, &Ended::Grants(lost.clone())).await?;
    // Their tokens go with them.
    sqlx::query("DELETE FROM oidc_grants WHERE id = ANY($1)")
        .bind(&lost)
        .execute(&mut *db)
        .await?;
    Ok(notices)
}

/// Disabling an app revokes what it holds; so does turning off its refresh
/// tokens, for those. Moving it to another project signs the members who
/// lose it out of it.
async fn update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(input): Json<OidcAppUpdate>,
) -> Result<Json<OidcApp>, ApiError> {
    let name = name(&input.name)?;
    let redirect_uris = uris(&input.redirect_uris, true)?;
    let logout_uris = uris(&input.post_logout_redirect_uris, false)?;
    let backchannel = backchannel_uri(input.backchannel_logout_uri.as_deref())?;
    check_project(&state, input.project_id).await?;
    let mut tx = state.db.begin().await?;
    let was: Option<(bool, Option<Uuid>)> =
        sqlx::query_as("SELECT enabled, project_id FROM oidc_apps WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((was_enabled, project_before)) = was else {
        return Err(ApiError::not_found());
    };
    let row: Row = sqlx::query_as(concat!(
        "UPDATE oidc_apps SET name = $2, redirect_uris = $3, post_logout_redirect_uris = $4, \
         refresh_tokens = $5, project_id = $6, enabled = $7, backchannel_logout_uri = $8, \
         backchannel_logout_session_required = $9 WHERE id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(&name)
    .bind(&redirect_uris)
    .bind(&logout_uris)
    .bind(input.refresh_tokens)
    .bind(input.project_id)
    .bind(input.enabled)
    .bind(&backchannel)
    .bind(input.backchannel_logout_session_required)
    .fetch_one(&mut *tx)
    .await?;
    let mut lost = Vec::new();
    if !input.enabled {
        sqlx::query("DELETE FROM oidc_grants WHERE app_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM oidc_codes WHERE app_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    } else {
        if input.project_id != project_before {
            lost = revoke_lost(&mut tx, &[id]).await?;
        }
        if !input.refresh_tokens {
            sqlx::query(
                "DELETE FROM oidc_tokens t USING oidc_grants g \
                 WHERE g.id = t.grant_id AND g.app_id = $1 AND t.kind = 'refresh'",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    logout::notify(&state, lost);
    if was_enabled != input.enabled {
        let kind = if input.enabled {
            ActivityKind::AppEnabled
        } else {
            ActivityKind::AppDisabled
        };
        activity::record(&state, entry(kind, &user, &name, input.project_id)).await;
    }
    Ok(Json(row.into()))
}

/// A new secret for a confidential app; the old one stops working at once.
async fn rotate_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<OidcAppSecret>, ApiError> {
    let secret = random_secret();
    let row: Option<Row> = sqlx::query_as(concat!(
        "UPDATE oidc_apps SET secret_hash = $2, secret_rotated_at = now() \
         WHERE id = $1 AND NOT public RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(hash(&secret))
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        let public: Option<bool> = sqlx::query_scalar("SELECT public FROM oidc_apps WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
        return Err(match public {
            Some(_) => ApiError::code(StatusCode::BAD_REQUEST, "public_app"),
            None => ApiError::not_found(),
        });
    };
    tracing::info!(app = %id, by = %user.username, "OpenID Connect app secret replaced");
    activity::record(
        &state,
        entry(
            ActivityKind::AppSecretRotated,
            &user,
            &row.name,
            row.project_id,
        ),
    )
    .await;
    Ok(Json(OidcAppSecret {
        app: row.into(),
        client_secret: Some(secret),
    }))
}

async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let removed: Option<(String, Option<Uuid>)> =
        sqlx::query_as("DELETE FROM oidc_apps WHERE id = $1 RETURNING name, project_id")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let Some((name, project)) = removed else {
        return Err(ApiError::not_found());
    };
    tracing::info!(app = %id, by = %user.username, "OpenID Connect app removed");
    activity::record(
        &state,
        entry(ActivityKind::AppRemoved, &user, &name, project),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Grants still holding a valid token, of every account, the most recently
/// used first.
async fn app_tokens(State(state): State<AppState>) -> Result<Json<Vec<AppToken>>, ApiError> {
    type Row = (
        Uuid,
        Uuid,
        String,
        String,
        Option<String>,
        DateTime<Utc>,
        DateTime<Utc>,
        bool,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT g.id, a.id, a.name, u.username, s.device, g.created_at, g.last_used_at, \
         EXISTS (SELECT 1 FROM oidc_tokens t WHERE t.grant_id = g.id \
                 AND t.kind = 'refresh' AND t.used_at IS NULL AND t.expires_at > now()) \
         FROM oidc_grants g \
         JOIN oidc_apps a ON a.id = g.app_id \
         JOIN sessions s ON s.id = g.session_id \
         JOIN users u ON u.id = s.user_id \
         WHERE s.expires_at > now() \
         AND EXISTS (SELECT 1 FROM oidc_tokens t WHERE t.grant_id = g.id \
                     AND t.used_at IS NULL AND t.expires_at > now()) \
         ORDER BY g.last_used_at DESC, g.id",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, app_id, app_name, username, device, created_at, last_used_at, refresh)| {
                    AppToken {
                        id,
                        app_id,
                        app_name,
                        username,
                        device,
                        created_at,
                        last_used_at,
                        refresh,
                    }
                },
            )
            .collect(),
    ))
}

/// Revokes every token an app holds from one session; the account stays
/// signed in to hinoko, and signing in to the app again gives new ones.
async fn revoke_app_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let revoked: Option<(String, Option<Uuid>, String)> = sqlx::query_as(
        "DELETE FROM oidc_grants g USING oidc_apps a, sessions s, users u \
         WHERE g.id = $1 AND a.id = g.app_id AND s.id = g.session_id AND u.id = s.user_id \
         RETURNING a.name, a.project_id, u.username",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let Some((app, project, username)) = revoked else {
        return Err(ApiError::not_found());
    };
    tracing::info!(grant = %id, by = %user.username, "app tokens revoked");
    activity::record(
        &state,
        entry(ActivityKind::AppAccessRevoked, &user, &app, project).detail("username", username),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
