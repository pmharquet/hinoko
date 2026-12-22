//! Analyses on demand: an alert or a failed deployment, its context and one
//! call to the provider, whose JSON answer the hub checks.
//!
//! What the model says is kept only when it brings something the alert does
//! not say: a cause backed by evidence the hub finds among the items it sent,
//! or a concrete step. Evidence that only says something failed (a
//! deployment's `Deployment failed.`, the command itself) backs nothing.
//! Steps that only repeat the obvious (retry, redeploy, restart, read the
//! logs) are dropped unless the evidence shows a failure that may pass by
//! itself: a timeout, a network error, a rate limit. Otherwise the analysis
//! says plainly that no cause was found.
//!
//! An analysis runs on the side and never touches its alert: a failure, a
//! timeout or a request over the input cap shows on the analysis only. The
//! hub also starts one when an alert opens (`super::auto`); such an analysis
//! is shown only when it is relevant.

use std::collections::{HashMap, HashSet};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use hinoko_protocol::{
    AiAnalysis, AiAnalysisStatus, AiConfidence, AiEvidence, AiFeedback, AiFeedbackUpdate,
    AiFindings, AiSent, AlertDetail, AnalyzeRequest, IncidentContext, Timestamp,
};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

use super::{
    Analyst, LANGUAGES, actions,
    client::{self, Ask},
    context::{self, Scope},
    json,
    prompt::{self, Item, Options, Prompt, Subject},
};
use crate::{
    accounts::auth::CurrentUser, alerts, http::error::ApiError, projects::deployments::parse,
    state::AppState,
};

/// Longest cause, step or note kept, in characters, and how many of each.
const CAUSE_CHARS: usize = 1_000;
const ITEM_CHARS: usize = 400;
const EVIDENCE: usize = 8;
const STEPS: usize = 5;
const UNCHECKED: usize = 5;
/// Analyses kept per alert or deployment, the newest; the pages show them all.
const KEPT: i64 = 20;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/alerts/{id}", get(alert_detail))
        .route("/alerts/{id}/analyze", post(analyze_alert))
        .route("/deployments/{id}/analyses", get(deployment_analyses))
        .route("/deployments/{id}/analyze", post(analyze_deployment))
        .route("/ai/analyses/{id}/feedback", put(feedback))
        .route("/ai/analyses/{id}/sent", get(sent))
}

// ---------------------------------------------------------------- routes

/// An alert, open or resolved, with its context and analyses.
async fn alert_detail(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AlertDetail>, ApiError> {
    let alert = alerts::get_alert(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(AlertDetail {
        context: context::of_alert(&state.db, id).await?,
        analyses: analyses(&state.db, "a.alert_id", id).await?,
        applied: actions::runs(&state.db, &alert).await?,
        alert,
    }))
}

async fn deployment_analyses(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<AiAnalysis>>, ApiError> {
    Ok(Json(analyses(&state.db, "a.deployment_id", id).await?))
}

/// Starts an analysis of the alert: `409 ai_off` while the analysis is off,
/// `ai_unsupported` for a kind without context, `ai_excluded` for an
/// excluded project, `ai_running` while one runs.
pub(super) async fn analyze_alert(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<AnalyzeRequest>,
) -> Result<(StatusCode, Json<AiAnalysis>), ApiError> {
    let alert = alerts::get_alert(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if !alert.kind.investigated() {
        return Err(ApiError::code(StatusCode::CONFLICT, "ai_unsupported"));
    }
    let analyst = super::analyst(&state.db).await?;
    refuse_excluded(&analyst, alert.project_id)?;
    // An alert opened before contexts were kept gets one now.
    let context = match context::of_alert(&state.db, id).await? {
        Some(context) => context,
        None => {
            let context = context::capture(&state, &Scope::of_alert(&alert)).await;
            context::store(&state.db, id, &context).await?;
            context
        }
    };
    let target = Target::Alert(id);
    start(
        &state,
        &user,
        target,
        &Subject::Alert(alert),
        &context,
        analyst,
        body,
    )
    .await
}

/// Starts an analysis of a failed deployment, with a context read now.
async fn analyze_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<AnalyzeRequest>,
) -> Result<(StatusCode, Json<AiAnalysis>), ApiError> {
    #[derive(FromRow)]
    struct Row {
        status: String,
        started_at: Timestamp,
        finished_at: Option<Timestamp>,
        project_id: Uuid,
        project: String,
        server_id: Uuid,
        server: String,
    }
    let row: Row = sqlx::query_as(
        r"
        SELECT d.status, d.started_at, d.finished_at, p.id AS project_id, p.name AS project,
               s.id AS server_id, s.name AS server
        FROM deployments d JOIN projects p ON p.id = d.project_id
        JOIN servers s ON s.id = p.server_id
        WHERE d.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if row.status != "failed" {
        return Err(ApiError::code(
            StatusCode::CONFLICT,
            "deployment_not_failed",
        ));
    }
    let analyst = super::analyst(&state.db).await?;
    refuse_excluded(&analyst, Some(row.project_id))?;
    let scope = Scope {
        kind: None,
        at: row.finished_at.unwrap_or(row.started_at),
        server_id: Some(row.server_id),
        project_id: Some(row.project_id),
        domain_id: None,
        deployment_id: Some(id),
        details: Default::default(),
    };
    let context = context::capture(&state, &scope).await;
    let subject = Subject::Deployment {
        project: row.project,
        server: row.server,
    };
    let target = Target::Deployment(id);
    start(&state, &user, target, &subject, &context, analyst, body).await
}

fn refuse_excluded(analyst: &Analyst, project: Option<Uuid>) -> Result<(), ApiError> {
    match project {
        Some(id) if analyst.settings.excluded_projects.contains(&id) => {
            Err(ApiError::code(StatusCode::CONFLICT, "ai_excluded"))
        }
        _ => Ok(()),
    }
}

async fn feedback(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<AiFeedbackUpdate>,
) -> Result<StatusCode, ApiError> {
    let feedback = body
        .feedback
        .map(|f| crate::projects::deployments::name(&f));
    let done = sqlx::query("UPDATE ai_analyses SET feedback = $2 WHERE id = $1")
        .bind(id)
        .bind(feedback)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Exactly what was sent to the provider.
async fn sent(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AiSent>, ApiError> {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT sent_system, sent_user FROM ai_analyses WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    match row {
        Some((Some(system), Some(user))) => Ok(Json(AiSent { system, user })),
        _ => Err(ApiError::not_found()),
    }
}

// ---------------------------------------------------------------- running

/// What an analysis is attached to.
#[derive(Debug, Clone, Copy)]
pub(super) enum Target {
    Alert(Uuid),
    Deployment(Uuid),
}

/// Who starts an analysis: an account, or the hub when an alert opens.
#[derive(Debug, Clone, Copy)]
pub(super) enum Origin {
    Asked(Uuid),
    Automatic,
}

async fn start(
    state: &AppState,
    user: &CurrentUser,
    target: Target,
    subject: &Subject,
    context: &IncidentContext,
    analyst: Analyst,
    body: AnalyzeRequest,
) -> Result<(StatusCode, Json<AiAnalysis>), ApiError> {
    let language = body
        .language
        .filter(|l| LANGUAGES.contains(&l.as_str()))
        .unwrap_or_else(|| analyst.settings.language.clone());
    let origin = Origin::Asked(user.id);
    let Some((id, prompt)) =
        prepare(state, origin, target, subject, context, &analyst, language).await?
    else {
        return Err(ApiError::code(StatusCode::CONFLICT, "ai_running"));
    };
    let db = state.db.clone();
    tokio::spawn(async move {
        let asked = ask(&analyst, &prompt).await;
        let stored = async {
            let mut conn = db.acquire().await?;
            finish(&mut conn, id, &asked).await
        };
        if let Err(err) = stored.await {
            tracing::warn!(%err, "cannot store an analysis");
        }
    });
    let analysis = analysis(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::ACCEPTED, Json(analysis)))
}

/// Stores an analysis as running, with the request it sends: `409
/// ai_running` while another one of its alert or deployment runs. An
/// automatic one is not stored, and none is returned, when an alert of the
/// same kind and subject was analyzed automatically lately, or when the
/// budget is used up, analyses still running included.
pub(super) async fn prepare(
    state: &AppState,
    origin: Origin,
    target: Target,
    subject: &Subject,
    context: &IncidentContext,
    analyst: &Analyst,
    language: String,
) -> Result<Option<(Uuid, Prompt)>, ApiError> {
    let db = &state.db;
    let id = Uuid::new_v4();
    let (alert_id, deployment_id) = match target {
        Target::Alert(id) => (Some(id), None),
        Target::Deployment(id) => (None, Some(id)),
    };
    let (requested_by, automatic) = match origin {
        Origin::Asked(user) => (Some(user), false),
        Origin::Automatic => (None, true),
    };
    let options = Options {
        excluded: analyst.settings.excluded_projects.iter().copied().collect(),
        pseudonymize: analyst.settings.pseudonymize_ips,
        language: language.clone(),
        nonce: prompt::nonce(),
    };
    let mut prompt = prompt::build(
        subject,
        context,
        &options,
        analyst.settings.max_input_tokens,
    );
    // Asked or automatic alike: the model may only pick from this list.
    if let Subject::Alert(alert) = subject {
        actions::offer(state, alert, context, &options, &mut prompt).await;
    }
    let mut tx = db.begin().await?;
    if let (true, Some(alert_id)) = (automatic, alert_id)
        && (super::auto::analyzed_lately(&mut tx, alert_id).await?
            || super::auto::over_budget(&mut tx, &analyst.settings).await?)
    {
        return Ok(None);
    }
    // Stored with what it sends, so none is left running without it.
    let inserted = sqlx::query(
        "INSERT INTO ai_analyses (id, alert_id, deployment_id, requested_by, automatic, status, \
         language, sent_system, sent_user) VALUES ($1, $2, $3, $4, $5, 'running', $6, $7, $8)",
    )
    .bind(id)
    .bind(alert_id)
    .bind(deployment_id)
    .bind(requested_by)
    .bind(automatic)
    .bind(&language)
    .bind(&prompt.system)
    .bind(&prompt.user)
    .execute(&mut *tx)
    .await;
    match inserted {
        Err(sqlx::Error::Database(err)) if err.is_unique_violation() => {
            return Err(ApiError::code(StatusCode::CONFLICT, "ai_running"));
        }
        other => other?,
    };
    // The newest analyses of an alert or a deployment only: each keeps a
    // whole request.
    sqlx::query(
        "DELETE FROM ai_analyses WHERE id IN (SELECT id FROM ai_analyses \
         WHERE alert_id = $1 OR deployment_id = $2 ORDER BY created_at DESC OFFSET $3)",
    )
    .bind(alert_id)
    .bind(deployment_id)
    .bind(KEPT)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((id, prompt)))
}

/// What came of asking.
#[derive(Debug)]
pub struct Asked {
    pub model: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub findings: Result<AiFindings, String>,
}

/// Asks the provider, then checks its answer against what was sent.
pub async fn ask(analyst: &Analyst, prompt: &Prompt) -> Asked {
    let ask = Ask {
        system: &prompt.system,
        user: &prompt.user,
        max_input_tokens: analyst.settings.max_input_tokens,
        max_output_tokens: analyst.settings.max_output_tokens,
    };
    match client::complete(&analyst.provider, &ask).await {
        Ok(answer) => Asked {
            findings: findings(&answer.content, &prompt.items)
                .map(|found| actions::chosen(found, &answer.content, prompt)),
            model: answer.model,
            input_tokens: answer.input_tokens,
            output_tokens: answer.output_tokens,
        },
        Err(failure) => {
            let (input_tokens, output_tokens) = failure.spent().unwrap_or((0, 0));
            Asked {
                model: None,
                input_tokens,
                output_tokens,
                findings: Err(failure.to_string()),
            }
        }
    }
}

/// Ends the analysis and counts its tokens. Takes a connection so a caller can
/// do more in the same transaction.
pub(super) async fn finish(conn: &mut PgConnection, id: Uuid, asked: &Asked) -> sqlx::Result<()> {
    if asked.input_tokens + asked.output_tokens > 0 {
        super::record_usage(&mut *conn, asked.input_tokens, asked.output_tokens).await?;
    }
    let tokens = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let (status, findings, error) = match &asked.findings {
        Ok(findings) => (AiAnalysisStatus::Done, Some(findings), None),
        Err(error) => (AiAnalysisStatus::Failed, None, Some(error)),
    };
    sqlx::query(
        r"
        UPDATE ai_analyses SET status = $2, model = $3, findings = $4, error = $5,
            input_tokens = $6, output_tokens = $7, finished_at = now()
        WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(crate::projects::deployments::name(&status))
    .bind(&asked.model)
    .bind(findings.map(sqlx::types::Json))
    .bind(error)
    .bind(tokens(asked.input_tokens))
    .bind(tokens(asked.output_tokens))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Marks the analyses that were running when the hub stopped as failed.
pub async fn interrupt_running(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE ai_analyses SET status = 'failed', error = 'the hub restarted', \
         finished_at = now() WHERE status = 'running'",
    )
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- the answer

/// What the model's answer brings, as the hub checks it against the items
/// it sent; an error when it holds no JSON object.
pub fn findings(content: &str, items: &HashMap<String, Item>) -> Result<AiFindings, String> {
    let Some(object) = json::object(content) else {
        let start: String = content.chars().take(200).collect();
        return Err(format!("the model answered without a JSON object: {start}"));
    };
    let said_relevant = match object.get("relevant") {
        Some(Value::Bool(relevant)) => *relevant,
        Some(Value::String(relevant)) => relevant.trim().eq_ignore_ascii_case("true"),
        _ => false,
    };
    let cause = object.get("cause").and_then(|c| text(c, CAUSE_CHARS));
    let confidence = object
        .get("confidence")
        .and_then(Value::as_str)
        .and_then(|c| match c.trim().to_ascii_lowercase().as_str() {
            "low" => Some(AiConfidence::Low),
            "medium" => Some(AiConfidence::Medium),
            "high" => Some(AiConfidence::High),
            _ => None,
        });
    let mut evidence = Vec::new();
    let mut cited = HashSet::new();
    // Whether the items cited say more than that something failed, and
    // whether they show a failure that may pass by itself.
    let (mut telling, mut transient) = (false, false);
    for entry in list(object.get("evidence")) {
        let (reference, note) = match entry {
            Value::String(reference) => (Some(reference.as_str()), None),
            Value::Object(entry) => (
                ["ref", "reference", "id"]
                    .iter()
                    .find_map(|k| entry.get(*k).and_then(Value::as_str)),
                ["note", "why", "description", "shows"]
                    .iter()
                    .find_map(|k| entry.get(*k).and_then(|n| text(n, ITEM_CHARS))),
            ),
            _ => (None, None),
        };
        let Some(reference) = reference.map(normalize) else {
            continue;
        };
        // Only what was sent: a made-up reference is dropped.
        let Some(item) = items.get(&reference) else {
            continue;
        };
        if cited.insert(reference) && evidence.len() < EVIDENCE {
            telling |= item.telling;
            transient |= item.transient;
            evidence.push(AiEvidence {
                part: item.part,
                index: item.index,
                line: item.line,
                quote: item.quote.clone(),
                note: note.unwrap_or_default(),
            });
        }
    }
    // A cause the items back, beyond repeating the alert.
    let backed = cause.is_some() && telling;
    // Retrying is worth saying only after a failure that may pass by itself.
    // Without a backed cause, a step that says to retry, however long, only
    // dresses up the alert.
    let next_steps: Vec<String> = strings(object.get("next_steps"), STEPS)
        .into_iter()
        .filter(|step| transient || !obvious(step, backed))
        .collect();
    let unchecked = strings(object.get("unchecked"), UNCHECKED);
    if !said_relevant || (!backed && next_steps.is_empty()) {
        return Ok(AiFindings {
            relevant: false,
            unchecked,
            ..AiFindings::default()
        });
    }
    Ok(AiFindings {
        relevant: true,
        cause: cause.filter(|_| backed),
        confidence: confidence.filter(|_| backed),
        evidence: if backed { evidence } else { Vec::new() },
        next_steps,
        unchecked,
        actions: Vec::new(),
    })
}

/// A reference as the prompt writes it, whatever the model wrapped it in.
pub(super) fn normalize(reference: &str) -> String {
    reference
        .trim()
        .trim_matches(|c: char| matches!(c, '[' | ']' | '#' | '`' | '"') || c.is_whitespace())
        .to_ascii_lowercase()
}

/// Plain text within `max` characters: no control characters but line
/// breaks; none when blank.
pub(super) fn text(value: &Value, max: usize) -> Option<String> {
    let text: String = value
        .as_str()?
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    })
}

pub(super) fn list(value: Option<&Value>) -> &[Value] {
    match value {
        Some(Value::Array(items)) => items,
        Some(value) => std::slice::from_ref(value),
        None => &[],
    }
}

/// Texts of a list, or of objects holding one, at most `max`.
fn strings(value: Option<&Value>, max: usize) -> Vec<String> {
    list(value)
        .iter()
        .filter_map(|item| match item {
            Value::Object(item) => ["step", "text", "description"]
                .iter()
                .find_map(|k| item.get(*k).and_then(|t| text(t, ITEM_CHARS))),
            item => text(item, ITEM_CHARS),
        })
        .take(max)
        .collect()
}

/// Words of steps that only repeat what anyone would try first, in the
/// languages analyses are written in.
const OBVIOUS: [&str; 52] = [
    "retry",
    "re-run",
    "rerun",
    "run it again",
    "try again",
    "redeploy",
    "re-deploy",
    "deploy again",
    "restart",
    "reboot",
    "check the logs",
    "check logs",
    "look at the logs",
    "review the logs",
    "read the logs",
    "inspect the logs",
    "investigate",
    "contact support",
    "réessa",
    "relanc",
    "redéploy",
    "redémarr",
    "consulter les logs",
    "vérifier les logs",
    "erneut",
    "wiederhol",
    "neu start",
    "neustart",
    "logs prüfen",
    "logs überprüfen",
    "reintent",
    "volver a intentar",
    "volver a desplegar",
    "reinici",
    "redesplegar",
    "revisar los logs",
    "tentar novamente",
    "tente novamente",
    "reimplant",
    "verificar os logs",
    "再試行",
    "再デプロイ",
    "再起動",
    "もう一度",
    "ログを確認",
    "重试",
    "重新部署",
    "重启",
    "再试",
    "查看日志",
    "检查日志",
    "再次部署",
];

/// Whether a step only repeats the obvious: saying to retry, redeploy,
/// restart or read the logs. Next to a backed cause, only a short one does,
/// since a longer one may act on that cause (`Restart db once its volume is
/// freed`).
fn obvious(step: &str, backed: bool) -> bool {
    let step = step.to_lowercase();
    let short = if step.contains(' ') {
        step.split_whitespace().count() <= 6
    } else {
        step.chars().count() <= 24
    };
    (short || !backed) && OBVIOUS.iter().any(|word| step.contains(word))
}

// ---------------------------------------------------------------- database

#[derive(FromRow)]
struct AnalysisRow {
    id: Uuid,
    alert_id: Option<Uuid>,
    deployment_id: Option<Uuid>,
    status: String,
    requested_by: Option<String>,
    automatic: bool,
    language: String,
    model: Option<String>,
    created_at: Timestamp,
    finished_at: Option<Timestamp>,
    input_tokens: Option<i64>,
    output_tokens: Option<i64>,
    findings: Option<sqlx::types::Json<AiFindings>>,
    error: Option<String>,
    feedback: Option<String>,
}

impl AnalysisRow {
    fn into_analysis(self) -> AiAnalysis {
        let tokens = match (self.input_tokens, self.output_tokens) {
            (None, None) => None,
            (input, output) => {
                u32::try_from(input.unwrap_or(0).saturating_add(output.unwrap_or(0))).ok()
            }
        };
        AiAnalysis {
            id: self.id,
            alert_id: self.alert_id,
            deployment_id: self.deployment_id,
            status: parse(&self.status).unwrap_or(AiAnalysisStatus::Failed),
            requested_by: self.requested_by,
            automatic: self.automatic,
            language: self.language,
            model: self.model,
            created_at: self.created_at,
            finished_at: self.finished_at,
            tokens,
            findings: self.findings.map(|f| f.0),
            error: self.error,
            feedback: self.feedback.as_deref().and_then(parse::<AiFeedback>),
        }
    }
}

macro_rules! select {
    ($where:literal) => {
        concat!(
            r"
            SELECT a.id, a.alert_id, a.deployment_id, a.status, u.username AS requested_by,
                   a.automatic, a.language, a.model, a.created_at, a.finished_at, a.input_tokens,
                   a.output_tokens, a.findings, a.error, a.feedback
            FROM ai_analyses a LEFT JOIN users u ON u.id = a.requested_by ",
            $where
        )
    };
}

/// The analyses of an alert or a deployment (`column`), newest first. An
/// automatic analysis that found nothing relevant is left out: it shows
/// nothing.
pub(super) async fn analyses(db: &PgPool, column: &str, id: Uuid) -> sqlx::Result<Vec<AiAnalysis>> {
    let query = match column {
        "a.alert_id" => select!(
            "WHERE a.alert_id = $1 AND NOT (a.automatic AND a.status = 'done' \
             AND (a.findings ->> 'relevant') IS DISTINCT FROM 'true') \
             ORDER BY a.created_at DESC LIMIT 20"
        ),
        _ => select!("WHERE a.deployment_id = $1 ORDER BY a.created_at DESC LIMIT 20"),
    };
    let rows: Vec<AnalysisRow> = sqlx::query_as(query).bind(id).fetch_all(db).await?;
    Ok(rows.into_iter().map(AnalysisRow::into_analysis).collect())
}

pub(super) async fn analysis(db: &PgPool, id: Uuid) -> sqlx::Result<Option<AiAnalysis>> {
    let row: Option<AnalysisRow> = sqlx::query_as(select!("WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(AnalysisRow::into_analysis))
}

#[cfg(test)]
mod tests;
