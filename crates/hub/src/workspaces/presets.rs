//! The AI agents a workspace can run: the built-in presets (Claude Code,
//! Codex, opencode, Aider, Goose), made by the migration and never changed
//! from the API, and custom ones. A workspace keeps what its preset was when
//! it was made.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use hinoko_protocol::{
    ActivityKind, AiPreset, AiPresetInput, MAX_STATE_DIRS, is_workspace_var, state_dir,
};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    http::error::ApiError,
    state::AppState,
};

const MAX_NAME: usize = 60;
const MAX_IMAGE: usize = 512;
const MAX_COMMAND: usize = 1_000;
/// Most variables of each kind a preset names.
const MAX_VARS: usize = 16;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ai/presets", get(list).post(add))
        .route("/ai/presets/{id}", put(update).delete(delete))
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    builtin: Option<String>,
    name: String,
    image: Option<String>,
    command: String,
    key_vars: Vec<String>,
    token_vars: Vec<String>,
    state_dirs: Vec<String>,
}

impl From<Row> for AiPreset {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            builtin: row.builtin,
            name: row.name,
            image: row.image,
            command: row.command,
            key_vars: row.key_vars,
            token_vars: row.token_vars,
            state_dirs: row.state_dirs,
        }
    }
}

/// A statement around the columns read into a `Row`.
macro_rules! with_columns {
    ($before:literal, $after:literal) => {
        concat!(
            $before,
            "id, builtin, name, image, command, key_vars, token_vars, state_dirs",
            $after
        )
    };
}

pub async fn find(db: &PgPool, id: Uuid) -> sqlx::Result<Option<AiPreset>> {
    let row: Option<Row> =
        sqlx::query_as(with_columns!("SELECT ", " FROM ai_presets WHERE id = $1"))
            .bind(id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(Into::into))
}

/// An image reference Docker takes as is: no option, no space.
pub fn is_image(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= MAX_IMAGE
        && !image.starts_with('-')
        && !image.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn invalid(code: &'static str) -> ApiError {
    ApiError::code(StatusCode::BAD_REQUEST, code)
}

/// Variables, each once, that a container may get.
fn valid_vars(vars: Vec<String>) -> Result<Vec<String>, ApiError> {
    let mut valid: Vec<String> = Vec::with_capacity(vars.len());
    for var in vars {
        let var = var.trim().to_owned();
        if !is_workspace_var(&var) {
            return Err(invalid("invalid_variable"));
        }
        if !valid.contains(&var) {
            valid.push(var);
        }
    }
    if valid.len() > MAX_VARS {
        return Err(invalid("invalid_variable"));
    }
    Ok(valid)
}

/// A custom preset, trimmed and checked.
fn valid(input: AiPresetInput) -> Result<AiPresetInput, ApiError> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(invalid("invalid_name"));
    }
    let image = input
        .image
        .map(|image| image.trim().to_owned())
        .filter(|image| !image.is_empty());
    if image.as_deref().is_some_and(|image| !is_image(image)) {
        return Err(invalid("invalid_image"));
    }
    let command = input.command.trim().to_owned();
    if command.is_empty()
        || command.len() > MAX_COMMAND
        || command.chars().any(|c| c.is_control() && c != '\t')
    {
        return Err(invalid("invalid_command"));
    }
    let mut state_dirs: Vec<String> = Vec::new();
    for dir in input.state_dirs {
        let dir = state_dir(&dir).ok_or_else(|| invalid("invalid_state_dir"))?;
        if !state_dirs.contains(&dir) {
            state_dirs.push(dir);
        }
    }
    if state_dirs.len() > MAX_STATE_DIRS {
        return Err(invalid("invalid_state_dir"));
    }
    Ok(AiPresetInput {
        name,
        image,
        command,
        key_vars: valid_vars(input.key_vars)?,
        token_vars: valid_vars(input.token_vars)?,
        state_dirs,
    })
}

/// Built-in presets first, then custom ones, each by name.
async fn list(State(state): State<AppState>) -> Result<Json<Vec<AiPreset>>, ApiError> {
    let rows: Vec<Row> = sqlx::query_as(with_columns!(
        "SELECT ",
        " FROM ai_presets ORDER BY builtin IS NULL, lower(name), created_at, id"
    ))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

fn recorded(kind: ActivityKind, user: Uuid, name: &str) -> Entry {
    Entry::new(kind).user(user).detail("preset", name)
}

async fn add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<AiPresetInput>,
) -> Result<(StatusCode, Json<AiPreset>), ApiError> {
    let input = valid(body)?;
    let row: Row = sqlx::query_as(with_columns!(
        "INSERT INTO ai_presets (name, image, command, key_vars, token_vars, state_dirs) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        ""
    ))
    .bind(&input.name)
    .bind(&input.image)
    .bind(&input.command)
    .bind(&input.key_vars)
    .bind(&input.token_vars)
    .bind(&input.state_dirs)
    .fetch_one(&state.db)
    .await?;
    activity::record(
        &state,
        recorded(ActivityKind::AiPresetAdded, user.id, &row.name),
    )
    .await;
    Ok((StatusCode::CREATED, Json(row.into())))
}

/// Why a preset that was not changed was not: none, or built in.
async fn refused(db: &PgPool, id: Uuid) -> ApiError {
    match find(db, id).await {
        Ok(Some(_)) => ApiError::code(StatusCode::CONFLICT, "builtin_preset"),
        Ok(None) => ApiError::not_found(),
        Err(err) => err.into(),
    }
}

/// Changes a custom preset. Its workspaces keep what it was.
async fn update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<AiPresetInput>,
) -> Result<Json<AiPreset>, ApiError> {
    let input = valid(body)?;
    let row: Option<Row> = sqlx::query_as(with_columns!(
        "UPDATE ai_presets SET name = $2, image = $3, command = $4, key_vars = $5, \
         token_vars = $6, state_dirs = $7 WHERE id = $1 AND builtin IS NULL RETURNING ",
        ""
    ))
    .bind(id)
    .bind(&input.name)
    .bind(&input.image)
    .bind(&input.command)
    .bind(&input.key_vars)
    .bind(&input.token_vars)
    .bind(&input.state_dirs)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Err(refused(&state.db, id).await);
    };
    activity::record(
        &state,
        recorded(ActivityKind::AiPresetChanged, user.id, &row.name),
    )
    .await;
    Ok(Json(row.into()))
}

/// Deletes a custom preset. Its workspaces keep what it was.
async fn delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let name: Option<String> = sqlx::query_scalar(
        "DELETE FROM ai_presets WHERE id = $1 AND builtin IS NULL RETURNING name",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let Some(name) = name else {
        return Err(refused(&state.db, id).await);
    };
    activity::record(
        &state,
        recorded(ActivityKind::AiPresetDeleted, user.id, &name),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> AiPresetInput {
        AiPresetInput {
            name: " Gemini CLI ".into(),
            image: Some(" ".into()),
            command: " gemini ".into(),
            key_vars: vec!["GEMINI_API_KEY".into(), "GEMINI_API_KEY".into()],
            token_vars: Vec::new(),
            state_dirs: vec!["~/.gemini/".into()],
        }
    }

    #[test]
    fn trims_and_checks_a_custom_preset() {
        let preset = valid(input()).unwrap();
        assert_eq!(preset.name, "Gemini CLI");
        assert_eq!(preset.image, None);
        assert_eq!(preset.command, "gemini");
        assert_eq!(preset.key_vars, ["GEMINI_API_KEY"]);
        assert_eq!(preset.state_dirs, [".gemini"]);

        let refused = |change: fn(&mut AiPresetInput)| {
            let mut preset = input();
            change(&mut preset);
            valid(preset).is_err()
        };
        assert!(refused(|p| p.name = " ".into()));
        assert!(refused(|p| p.image = Some("--privileged".into())));
        assert!(refused(|p| p.image = Some("img with space".into())));
        assert!(refused(|p| p.command = "\n".into()));
        assert!(refused(|p| p.command = "claude\nrm -rf /".into()));
        assert!(refused(|p| p.key_vars = vec!["HINOKO_AGENT_TOKEN".into()]));
        assert!(refused(|p| p.token_vars = vec!["PATH".into()]));
        assert!(refused(|p| p.state_dirs = vec!["../.ssh".into()]));
        assert!(refused(|p| p.state_dirs = vec!["/etc".into()]));
        assert!(refused(|p| {
            p.key_vars = (0..=MAX_VARS).map(|n| format!("K{n}")).collect();
        }));
    }
}
