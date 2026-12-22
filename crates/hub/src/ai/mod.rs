//! `/api/ai`: the provider and limits of the AI analysis of alerts, and a
//! test of the provider.
//!
//! The hub calls the provider, an OpenAI-compatible API (`client`), and
//! reads its answers leniently (`json`). The API key is sealed and never
//! sent back. Nothing is sent while the analysis is off, the test included.
//! Every call's tokens are counted per day in UTC (`ai_usage`), for the
//! daily and monthly budgets.

pub mod actions;
pub mod analysis;
pub mod auto;
pub mod client;
pub mod context;
pub mod json;
pub mod prompt;
pub mod redact;

use std::{ops::RangeInclusive, time::Instant};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use hinoko_protocol::{AiSettings, AiSettingsUpdate, AiTest, AlertSeverity};
use sqlx::{FromRow, PgExecutor, PgPool};
use url::Url;
use uuid::Uuid;

use crate::{
    http::error::ApiError,
    secrets::{self, Column},
    state::AppState,
};
use client::{Ask, Provider};

/// Bounds of the limits, as the database checks them.
pub const DAILY_TOKENS: RangeInclusive<u32> = 1_000..=100_000_000;
pub const MONTHLY_TOKENS: RangeInclusive<u32> = 1_000..=1_000_000_000;
pub const INPUT_TOKENS: RangeInclusive<u32> = 1_000..=1_000_000;
pub const OUTPUT_TOKENS: RangeInclusive<u32> = 100..=100_000;
/// The languages an automatic analysis may be written in: the web UI's.
pub const LANGUAGES: [&str; 7] = ["en", "fr", "zh-CN", "pt-BR", "es", "de", "ja"];
const MAX_URL_LEN: usize = 2048;
const MAX_MODEL_LEN: usize = 200;
const MAX_KEY_LEN: usize = 4096;

/// What the test asks: a JSON object, which every analysis needs.
const TEST_SYSTEM: &str = "You check that a monitoring tool can reach you. \
    Answer with this JSON object and nothing else: {\"ok\": true}";
const TEST_USER: &str = "Test from hinoko.";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ai", get(get_settings).patch(update_settings))
        .route("/ai/test", post(test))
        .merge(analysis::router())
        .merge(actions::router())
}

/// The settings as stored: the key is sealed.
#[derive(Debug, Clone, FromRow)]
struct Row {
    enabled: bool,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
    auto_min_severity: Option<String>,
    language: String,
    daily_tokens: i32,
    monthly_tokens: i32,
    max_input_tokens: i32,
    max_output_tokens: i32,
    pseudonymize_ips: bool,
}

async fn load_row(db: impl PgExecutor<'_>, lock: bool) -> sqlx::Result<Row> {
    let query = if lock {
        "SELECT enabled, base_url, model, api_key, auto_min_severity, language, daily_tokens, \
         monthly_tokens, max_input_tokens, max_output_tokens, pseudonymize_ips FROM ai_settings FOR UPDATE"
    } else {
        "SELECT enabled, base_url, model, api_key, auto_min_severity, language, daily_tokens, \
         monthly_tokens, max_input_tokens, max_output_tokens, pseudonymize_ips FROM ai_settings"
    };
    sqlx::query_as(query).fetch_one(db).await
}

/// A limit as stored, within its bounds.
fn limit(value: i32, bounds: &RangeInclusive<u32>) -> u32 {
    u32::try_from(value)
        .unwrap_or(*bounds.start())
        .clamp(*bounds.start(), *bounds.end())
}

fn stored(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl Row {
    fn settings(
        &self,
        (used_today, used_this_month): (u64, u64),
        excluded: Vec<Uuid>,
    ) -> AiSettings {
        AiSettings {
            enabled: self.enabled,
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            has_api_key: self.api_key.is_some(),
            auto_min_severity: self
                .auto_min_severity
                .as_deref()
                .and_then(AlertSeverity::parse),
            language: self.language.clone(),
            daily_tokens: limit(self.daily_tokens, &DAILY_TOKENS),
            monthly_tokens: limit(self.monthly_tokens, &MONTHLY_TOKENS),
            max_input_tokens: limit(self.max_input_tokens, &INPUT_TOKENS),
            max_output_tokens: limit(self.max_output_tokens, &OUTPUT_TOKENS),
            used_today,
            used_this_month,
            pseudonymize_ips: self.pseudonymize_ips,
            excluded_projects: excluded,
        }
    }

    /// Where to send, with the key opened; none while it is off.
    fn provider(&self) -> Result<Option<Provider>, String> {
        let (true, Some(base_url), Some(model)) = (self.enabled, &self.base_url, &self.model)
        else {
            return Ok(None);
        };
        let endpoint = Provider::endpoint(base_url).ok_or("the base URL is not valid")?;
        let api_key = self
            .api_key
            .as_deref()
            .map(|key| secrets::open_text(Column::AiApiKey, key))
            .transpose()
            .map_err(|err| err.to_string())?;
        Ok(Some(Provider {
            endpoint,
            api_key,
            model: model.clone(),
        }))
    }
}

async fn settings(db: &PgPool) -> sqlx::Result<AiSettings> {
    let row = load_row(db, false).await?;
    Ok(row.settings(usage(db).await?, excluded_projects(db).await?))
}

/// What an analysis goes by: where to send, and the limits.
pub struct Analyst {
    pub provider: Provider,
    pub settings: AiSettings,
}

/// The provider and settings of an analysis, with the tokens used: `409
/// ai_off` while the analysis is off, `502 ai_failed` when the key cannot be
/// opened.
pub async fn analyst(db: &PgPool) -> Result<Analyst, ApiError> {
    let row = load_row(db, false).await?;
    let provider = row
        .provider()
        .map_err(|detail| ApiError::code(StatusCode::BAD_GATEWAY, "ai_failed").with_detail(detail))?
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "ai_off"))?;
    let settings = row.settings(usage(db).await?, excluded_projects(db).await?);
    Ok(Analyst { provider, settings })
}

/// Whether the tokens of the day or of the month are used up: automatic
/// analyses stop, on-demand ones still run.
pub fn budget_reached(settings: &AiSettings) -> bool {
    settings.used_today >= u64::from(settings.daily_tokens)
        || settings.used_this_month >= u64::from(settings.monthly_tokens)
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<AiSettings>, ApiError> {
    Ok(Json(settings(&state.db).await?))
}

fn invalid(code: &'static str) -> ApiError {
    ApiError::code(StatusCode::BAD_REQUEST, code)
}

/// A text that may be cleared: trimmed, `None` when blank.
fn cleared(text: Option<&str>) -> Option<&str> {
    text.map(str::trim).filter(|t| !t.is_empty())
}

/// An `http` or `https` URL with a host, without credentials or fragment. A
/// pasted endpoint (`…/chat/completions`) is taken back to its base.
fn valid_base_url(text: &str) -> Result<String, ApiError> {
    let invalid = || invalid("invalid_ai_url");
    if text.len() > MAX_URL_LEN {
        return Err(invalid());
    }
    let mut url = Url::parse(text).map_err(|_| invalid())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    let path = url.path().trim_end_matches('/');
    let path = path
        .strip_suffix("/chat/completions")
        .unwrap_or(path)
        .to_owned();
    url.set_path(&path);
    let mut base = url.to_string();
    // `Url` writes an empty path as `/`.
    if url.query().is_none() && base.ends_with('/') {
        base.pop();
    }
    Ok(base)
}

/// A model's name, as the provider knows it: no control character.
fn valid_model(text: &str) -> Result<String, ApiError> {
    if text.chars().count() > MAX_MODEL_LEN || text.chars().any(char::is_control) {
        return Err(invalid("invalid_ai_model"));
    }
    Ok(text.to_owned())
}

/// A key sent in a header: printable ASCII, no space.
fn valid_key(text: &str) -> Result<String, ApiError> {
    if text.len() > MAX_KEY_LEN || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid("invalid_ai_key"));
    }
    Ok(text.to_owned())
}

fn valid_limit(value: u32, bounds: &RangeInclusive<u32>) -> Result<i32, ApiError> {
    if !bounds.contains(&value) {
        return Err(invalid("invalid_ai_limits"));
    }
    Ok(stored(value))
}

/// Whether a key saved with the base URL `from` may go to `to`: the same
/// scheme, host and port. A key saved before any base URL goes to the first.
fn same_origin(from: Option<&str>, to: Option<&str>) -> bool {
    let origin = |url: &str| Url::parse(url).ok().map(|u| u.origin());
    match (from, to) {
        (None, _) => true,
        (Some(from), Some(to)) => origin(from).is_some_and(|from| Some(from) == origin(to)),
        (Some(_), None) => false,
    }
}

/// The row once `update` applies to it, validated; the key is sealed. A key
/// saved for one host is not sent to another: moving the base URL to another
/// origin, or clearing it, drops the key unless the update brings a new one.
fn apply(mut row: Row, update: &AiSettingsUpdate) -> Result<Row, ApiError> {
    if let Some(base_url) = &update.base_url {
        let base_url = cleared(base_url.as_deref())
            .map(valid_base_url)
            .transpose()?;
        if !same_origin(row.base_url.as_deref(), base_url.as_deref()) {
            row.api_key = None;
        }
        row.base_url = base_url;
    }
    if let Some(model) = &update.model {
        row.model = cleared(model.as_deref()).map(valid_model).transpose()?;
    }
    if let Some(key) = &update.api_key {
        row.api_key = cleared(key.as_deref())
            .map(valid_key)
            .transpose()?
            .map(|key| secrets::seal_text(Column::AiApiKey, &key));
    }
    if let Some(severity) = update.auto_min_severity {
        row.auto_min_severity = severity.map(|s| s.as_str().to_owned());
    }
    if let Some(language) = &update.language {
        if !LANGUAGES.contains(&language.as_str()) {
            return Err(invalid("invalid_ai_language"));
        }
        row.language.clone_from(language);
    }
    let limits = [
        (update.daily_tokens, &DAILY_TOKENS, &mut row.daily_tokens),
        (
            update.monthly_tokens,
            &MONTHLY_TOKENS,
            &mut row.monthly_tokens,
        ),
        (
            update.max_input_tokens,
            &INPUT_TOKENS,
            &mut row.max_input_tokens,
        ),
        (
            update.max_output_tokens,
            &OUTPUT_TOKENS,
            &mut row.max_output_tokens,
        ),
    ];
    for (value, bounds, field) in limits {
        if let Some(value) = value {
            *field = valid_limit(value, bounds)?;
        }
    }
    if let Some(pseudonymize) = update.pseudonymize_ips {
        row.pseudonymize_ips = pseudonymize;
    }
    if let Some(enabled) = update.enabled {
        row.enabled = enabled;
    }
    if row.enabled && (row.base_url.is_none() || row.model.is_none()) {
        return Err(ApiError::code(StatusCode::CONFLICT, "ai_not_configured"));
    }
    Ok(row)
}

async fn update_settings(
    State(state): State<AppState>,
    Json(update): Json<AiSettingsUpdate>,
) -> Result<Json<AiSettings>, ApiError> {
    let mut tx = state.db.begin().await?;
    let row = apply(load_row(&mut *tx, true).await?, &update)?;
    sqlx::query(
        r"
        UPDATE ai_settings SET enabled = $1, base_url = $2, model = $3, api_key = $4,
            auto_min_severity = $5, language = $6, daily_tokens = $7, monthly_tokens = $8,
            max_input_tokens = $9, max_output_tokens = $10, pseudonymize_ips = $11",
    )
    .bind(row.enabled)
    .bind(&row.base_url)
    .bind(&row.model)
    .bind(&row.api_key)
    .bind(&row.auto_min_severity)
    .bind(&row.language)
    .bind(row.daily_tokens)
    .bind(row.monthly_tokens)
    .bind(row.max_input_tokens)
    .bind(row.max_output_tokens)
    .bind(row.pseudonymize_ips)
    .execute(&mut *tx)
    .await?;
    if let Some(projects) = &update.excluded_projects {
        sqlx::query("DELETE FROM ai_excluded_projects")
            .execute(&mut *tx)
            .await?;
        // Projects that are gone are left out.
        sqlx::query(
            "INSERT INTO ai_excluded_projects (project_id) \
             SELECT id FROM projects WHERE id = ANY($1)",
        )
        .bind(projects)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Json(settings(&state.db).await?))
}

/// Sends the provider a short request and checks it answers with a JSON
/// object: `409 ai_off` while the analysis is off, `502 ai_failed` with what
/// went wrong otherwise. Its tokens count like an analysis'.
async fn test(State(state): State<AppState>) -> Result<Json<AiTest>, ApiError> {
    let row = load_row(&state.db, false).await?;
    let failed =
        |detail: String| ApiError::code(StatusCode::BAD_GATEWAY, "ai_failed").with_detail(detail);
    let provider = row
        .provider()
        .map_err(failed)?
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "ai_off"))?;
    let settings = row.settings((0, 0), Vec::new());
    let ask = Ask {
        system: TEST_SYSTEM,
        user: TEST_USER,
        max_input_tokens: settings.max_input_tokens,
        max_output_tokens: settings.max_output_tokens,
    };
    let started = Instant::now();
    let answer = match client::complete(&provider, &ask).await {
        Ok(answer) => answer,
        Err(failure) => {
            if let Some((input, output)) = failure.spent() {
                record_usage(&state.db, input, output).await?;
            }
            return Err(failed(failure.to_string()));
        }
    };
    let millis = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    record_usage(&state.db, answer.input_tokens, answer.output_tokens).await?;
    if json::object(&answer.content).is_none() {
        let start: String = answer.content.chars().take(200).collect();
        return Err(failed(format!(
            "the model answered without a JSON object: {start}"
        )));
    }
    Ok(Json(AiTest {
        model: answer.model.unwrap_or(provider.model),
        millis,
        tokens: u32::try_from(answer.input_tokens + answer.output_tokens).unwrap_or(u32::MAX),
    }))
}

/// Whether visitor addresses get pseudonyms in what leaves the hub for an AI
/// (`redact::Pseudonyms`).
pub async fn pseudonymizes_ips(db: &PgPool) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT pseudonymize_ips FROM ai_settings")
        .fetch_one(db)
        .await
}

/// The projects nothing is sent about.
pub async fn excluded_projects(db: impl PgExecutor<'_>) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT project_id FROM ai_excluded_projects ORDER BY project_id")
        .fetch_all(db)
        .await
}

// ---------------------------------------------------------------- usage

/// Counts one call's tokens on today's row, in UTC.
pub async fn record_usage<'e>(
    db: impl PgExecutor<'e>,
    input: u64,
    output: u64,
) -> sqlx::Result<()> {
    let tokens = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    sqlx::query(
        r"
        INSERT INTO ai_usage (day, calls, input_tokens, output_tokens)
        VALUES ((now() AT TIME ZONE 'UTC')::date, 1, $1, $2)
        ON CONFLICT (day) DO UPDATE SET
            calls = ai_usage.calls + 1,
            input_tokens = ai_usage.input_tokens + EXCLUDED.input_tokens,
            output_tokens = ai_usage.output_tokens + EXCLUDED.output_tokens",
    )
    .bind(tokens(input))
    .bind(tokens(output))
    .execute(db)
    .await?;
    Ok(())
}

/// The tokens used today and this month, in UTC.
async fn usage<'e>(db: impl PgExecutor<'e>) -> sqlx::Result<(u64, u64)> {
    let (today, month): (i64, i64) = sqlx::query_as(
        r"
        WITH today AS (SELECT (now() AT TIME ZONE 'UTC')::date AS day)
        SELECT
            COALESCE(sum(input_tokens + output_tokens)
                FILTER (WHERE ai_usage.day = today.day), 0)::BIGINT,
            COALESCE(sum(input_tokens + output_tokens), 0)::BIGINT
        FROM today LEFT JOIN ai_usage
            ON ai_usage.day >= date_trunc('month', today.day)::date
        GROUP BY today.day",
    )
    .fetch_one(db)
    .await?;
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    Ok((count(today), count(month)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use client::tests::{MockProvider, completion};

    fn default_row() -> Row {
        Row {
            enabled: false,
            base_url: None,
            model: None,
            api_key: None,
            auto_min_severity: None,
            language: "en".into(),
            daily_tokens: 200_000,
            monthly_tokens: 2_000_000,
            max_input_tokens: 16_000,
            max_output_tokens: 2_000,
            pseudonymize_ips: false,
        }
    }

    fn code(result: Result<impl std::fmt::Debug, ApiError>) -> String {
        format!("{:?}", result.unwrap_err())
    }

    #[test]
    fn keeps_the_base_of_a_url() {
        let base = |text: &str| valid_base_url(text).unwrap();
        assert_eq!(
            base("https://api.openai.com/v1"),
            "https://api.openai.com/v1"
        );
        assert_eq!(
            base("https://api.openai.com/v1/"),
            "https://api.openai.com/v1"
        );
        assert_eq!(
            base("https://api.openai.com/v1/chat/completions"),
            "https://api.openai.com/v1"
        );
        assert_eq!(
            base("http://192.168.1.10:11434"),
            "http://192.168.1.10:11434"
        );
        assert_eq!(
            base("https://llm.example.com/v1?api-version=1"),
            "https://llm.example.com/v1?api-version=1"
        );
        for wrong in [
            "api.openai.com/v1",
            "ftp://llm.example.com/v1",
            "https://user:pass@llm.example.com/v1",
            "https://llm.example.com/v1#x",
            "file:///etc/hosts",
        ] {
            assert!(
                code(valid_base_url(wrong)).contains("invalid_ai_url"),
                "{wrong}"
            );
        }
    }

    #[test]
    fn checks_each_field() {
        let update = |value: serde_json::Value| {
            apply(default_row(), &serde_json::from_value(value).unwrap())
        };
        assert!(code(update(json!({"model": "a\nb"}))).contains("invalid_ai_model"));
        assert!(code(update(json!({"api_key": "sk two"}))).contains("invalid_ai_key"));
        assert!(code(update(json!({"language": "it"}))).contains("invalid_ai_language"));
        assert!(code(update(json!({"daily_tokens": 999}))).contains("invalid_ai_limits"));
        assert!(code(update(json!({"max_output_tokens": 100_001}))).contains("invalid_ai_limits"));
        // Somewhere to send first.
        assert!(code(update(json!({"enabled": true}))).contains("ai_not_configured"));
        let row = update(json!({
            "enabled": true,
            "base_url": " http://10.0.0.2:11434/v1/ ",
            "model": " llama3.1:8b ",
            "auto_min_severity": "critical",
            "language": "pt-BR",
            "monthly_tokens": 1_000_000_000,
        }))
        .unwrap();
        assert!(row.enabled);
        assert_eq!(row.base_url.as_deref(), Some("http://10.0.0.2:11434/v1"));
        assert_eq!(row.model.as_deref(), Some("llama3.1:8b"));
        assert_eq!(row.auto_min_severity.as_deref(), Some("critical"));
        assert_eq!(row.language, "pt-BR");
        assert_eq!(row.monthly_tokens, 1_000_000_000);
        // Clearing what it needs while on is refused; off, it may.
        let on = apply(
            row.clone(),
            &serde_json::from_value(json!({"model": " "})).unwrap(),
        );
        assert!(code(on).contains("ai_not_configured"));
        let off = apply(
            row,
            &serde_json::from_value(json!({"enabled": false, "model": null})).unwrap(),
        )
        .unwrap();
        assert_eq!(off.model, None);
    }

    #[test]
    fn seals_the_key_and_never_shows_it() {
        let row = apply(
            default_row(),
            &serde_json::from_value(json!({"api_key": "sk-proj-s3cr3t"})).unwrap(),
        )
        .unwrap();
        let sealed = row.api_key.clone().unwrap();
        assert!(!sealed.contains("s3cr3t"), "{sealed}");
        assert_eq!(
            secrets::open_text(Column::AiApiKey, &sealed).unwrap(),
            "sk-proj-s3cr3t"
        );
        let shown = serde_json::to_string(&row.settings((0, 0), Vec::new())).unwrap();
        assert!(
            !shown.contains("s3cr3t") && !shown.contains(&sealed),
            "{shown}"
        );
        assert!(row.settings((0, 0), Vec::new()).has_api_key);
        // A blank key removes it; an absent one keeps it.
        let kept = apply(row.clone(), &AiSettingsUpdate::default()).unwrap();
        assert_eq!(kept.api_key, row.api_key);
        let removed = apply(
            row,
            &serde_json::from_value(json!({"api_key": ""})).unwrap(),
        )
        .unwrap();
        assert_eq!(removed.api_key, None);
    }

    #[test]
    fn sends_a_saved_key_to_its_own_host_only() {
        let saved = apply(
            default_row(),
            &serde_json::from_value(json!({
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-proj-s3cr3t",
            }))
            .unwrap(),
        )
        .unwrap();
        let moved = |base_url: &str| {
            apply(
                saved.clone(),
                &serde_json::from_value(json!({ "base_url": base_url })).unwrap(),
            )
            .unwrap()
            .api_key
        };
        // Same scheme, host and port: the key stays.
        assert_eq!(moved("https://api.openai.com/v1/"), saved.api_key);
        assert_eq!(moved("https://api.openai.com:443/v2"), saved.api_key);
        // Another one: it is dropped.
        for elsewhere in [
            "https://attacker.example.com/v1",
            "http://api.openai.com/v1",
            "https://api.openai.com:8443/v1",
        ] {
            assert_eq!(moved(elsewhere), None, "{elsewhere}");
        }
        // Cleared and set again: dropped too.
        let cleared = apply(
            saved.clone(),
            &serde_json::from_value(json!({ "base_url": null })).unwrap(),
        )
        .unwrap();
        assert_eq!(cleared.api_key, None);
        // Unless a new key comes with the new URL.
        let replaced = apply(
            saved,
            &serde_json::from_value(json!({
                "base_url": "https://llm.example.com/v1",
                "api_key": "sk-other-key",
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            secrets::open_text(Column::AiApiKey, &replaced.api_key.unwrap()).unwrap(),
            "sk-other-key"
        );
    }

    #[test]
    fn sends_nowhere_while_off() {
        let mut row = default_row();
        row.base_url = Some("https://api.openai.com/v1".into());
        row.model = Some("gpt-4.1-mini".into());
        assert_eq!(row.provider(), Ok(None));
        row.enabled = true;
        let provider = row.provider().unwrap().unwrap();
        assert_eq!(
            provider.endpoint.as_str(),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(provider.api_key, None);
        // A key another hub sealed does not open.
        row.api_key = Some("enc:v1:AAAA".into());
        assert!(row.provider().unwrap_err().contains("cannot be decrypted"));
    }

    async fn patch(state: &AppState, update: serde_json::Value) -> Result<AiSettings, ApiError> {
        update_settings(
            State(state.clone()),
            Json(serde_json::from_value(update).unwrap()),
        )
        .await
        .map(|Json(settings)| settings)
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn tests_the_provider_only_once_on_and_counts_its_tokens(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let mock = MockProvider::start(vec![
            (
                200,
                completion("```json\n{\"ok\": true}\n```", Some((30, 6))),
            ),
            (200, completion("I am fine, thanks.", Some((30, 5)))),
            (200, completion("", Some((30, 2000)))),
            (401, json!({ "error": { "message": "invalid key" } })),
        ])
        .await;
        let Json(initial) = get_settings(State(state.clone())).await.unwrap();
        assert!(!initial.enabled);
        assert_eq!((initial.used_today, initial.used_this_month), (0, 0));

        let saved = patch(
            &state,
            json!({"base_url": mock.base_url, "model": "mock-1", "api_key": "sk-test-s3cr3t"}),
        )
        .await
        .unwrap();
        assert!(saved.has_api_key && !saved.enabled);
        // Off: nothing is sent.
        assert!(code(test(State(state.clone())).await).contains("ai_off"));
        assert!(mock.received().is_empty());

        patch(&state, json!({"enabled": true})).await.unwrap();
        let Json(tested) = test(State(state.clone())).await.unwrap();
        assert_eq!(tested.model, "mock-1");
        assert_eq!(tested.tokens, 36);
        let received = mock.received();
        assert_eq!(
            received[0].authorization.as_deref(),
            Some("Bearer sk-test-s3cr3t")
        );
        assert_eq!(received[0].body["max_tokens"], 2_000);

        // An answer without JSON fails, its tokens still counted.
        let err = code(test(State(state.clone())).await);
        assert!(
            err.contains("ai_failed") && err.contains("without a JSON object"),
            "{err}"
        );
        // No text at all: its tokens counted too.
        let err = code(test(State(state.clone())).await);
        assert!(
            err.contains("ai_failed") && err.contains("no text"),
            "{err}"
        );
        // Refused: nothing spent.
        let err = code(test(State(state.clone())).await);
        assert!(err.contains("ai_failed") && err.contains("401"), "{err}");

        let Json(shown) = get_settings(State(state.clone())).await.unwrap();
        assert_eq!((shown.used_today, shown.used_this_month), (2101, 2101));
        let text = serde_json::to_string(&shown).unwrap();
        assert!(!text.contains("s3cr3t"), "{text}");
        let stored: String = sqlx::query_scalar("SELECT api_key FROM ai_settings")
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(!stored.contains("s3cr3t"), "{stored}");

        // Off again, the key kept.
        let off = patch(&state, json!({"enabled": false})).await.unwrap();
        assert!(!off.enabled && off.has_api_key);
        assert!(code(test(State(state)).await).contains("ai_off"));
        assert_eq!(mock.received().len(), 4);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn counts_the_tokens_of_the_day_and_the_month(db: PgPool) {
        record_usage(&db, 10, 0).await.unwrap();
        record_usage(&db, 2, 3).await.unwrap();
        for (days_ago, tokens) in [(1, 100i64), (40, 1000)] {
            sqlx::query(
                "INSERT INTO ai_usage (day, calls, input_tokens, output_tokens) \
                 VALUES ((now() AT TIME ZONE 'UTC')::date - $1, 1, $2, 0)",
            )
            .bind(days_ago)
            .bind(tokens)
            .execute(&db)
            .await
            .unwrap();
        }
        let calls: i32 = sqlx::query_scalar(
            "SELECT calls FROM ai_usage WHERE day = (now() AT TIME ZONE 'UTC')::date",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(calls, 2);
        let (today, month) = usage(&db).await.unwrap();
        assert_eq!(today, 15);
        // Yesterday is in this month unless today is the 1st.
        let first: bool =
            sqlx::query_scalar("SELECT extract(day FROM now() AT TIME ZONE 'UTC') = 1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(month, if first { 15 } else { 115 });
    }
}
