//! Automatic analyses: when an alert of the severity set in the settings
//! opens, the hub analyzes it once its context is kept, in the language of
//! the settings.
//!
//! It runs on the side, after the alert and its notifications are committed:
//! neither waits for it. A relevant analysis goes to the channels that got
//! the alert's opening, as a second message. One that is not relevant sends
//! nothing and shows nothing. An alert of the same kind and subject is
//! analyzed once per `WINDOW`, so a flapping alert costs one analysis. Once
//! the tokens of the day or the month are used up, automatic analyses stop.
//! Analyses still running count at their caps, so alerts opening at once
//! don't all start past the budget.

use std::time::Duration;

use hinoko_protocol::{AiSettings, Alert, IncidentContext};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    analysis::{self, Origin, Target},
    prompt::Subject,
};
use crate::{
    alerts::{
        self,
        notify::{self, Change},
    },
    state::AppState,
};

/// How long an automatic analysis stands for the alerts of its kind and
/// subject that open after it.
pub const WINDOW: Duration = Duration::from_secs(6 * 60 * 60);

/// Analyzes an alert that just opened, with the context kept for it, when
/// the settings ask for it.
pub async fn analyze(state: &AppState, alert: &Alert, context: &IncidentContext) {
    let analyst = match super::analyst(&state.db).await {
        Ok(analyst) => analyst,
        // Off, or the key can't be opened: the alert's page says it.
        Err(err) => {
            tracing::debug!(?err, "no automatic analysis");
            return;
        }
    };
    if !wanted(&analyst.settings, alert) {
        return;
    }
    if super::budget_reached(&analyst.settings) {
        tracing::info!(alert = %alert.id, "the AI token budget is used up: no automatic analysis");
        return;
    }
    // Resolved while its context was read: nothing left to explain.
    match alerts::get_alert(&state.db, alert.id).await {
        Ok(Some(current)) if current.resolved_at.is_none() => {}
        Ok(_) => return,
        Err(err) => {
            tracing::warn!(%err, "cannot read an alert to analyze");
            return;
        }
    }
    let language = analyst.settings.language.clone();
    let subject = Subject::Alert(alert.clone());
    let target = Target::Alert(alert.id);
    let prepared = analysis::prepare(
        state,
        Origin::Automatic,
        target,
        &subject,
        context,
        &analyst,
        language,
    )
    .await;
    let (id, prompt) = match prepared {
        Ok(Some(prepared)) => prepared,
        // Analyzed lately, or no budget left for it.
        Ok(None) => return,
        Err(err) => {
            tracing::warn!(?err, "cannot start an automatic analysis");
            return;
        }
    };
    let asked = analysis::ask(&analyst, &prompt).await;
    // One transaction: the analysis never ends without its notification.
    let stored = async {
        let mut tx = state.db.begin().await?;
        analysis::finish(&mut tx, id, &asked).await?;
        if asked.findings.as_ref().is_ok_and(|f| f.relevant) {
            notify::queue(&mut *tx, alert, Change::Analyzed).await?;
        }
        tx.commit().await
    };
    if let Err(err) = stored.await {
        tracing::warn!(%err, "cannot store an analysis or queue its notification");
    }
}

/// Whether the settings ask for an automatic analysis of `alert`: a kind the
/// hub keeps a context for, of the severity set or above, and not of a
/// project left out.
fn wanted(settings: &AiSettings, alert: &Alert) -> bool {
    alert.kind.investigated()
        && settings
            .auto_min_severity
            .is_some_and(|min| alert.severity >= min)
        && !alert
            .project_id
            .is_some_and(|id| settings.excluded_projects.contains(&id))
}

/// Whether an alert of the same kind and subject as `alert_id` was analyzed
/// automatically within `WINDOW`, whatever came of it. Holds that kind and
/// subject until the transaction ends, so two openings never both pass.
pub(super) async fn analyzed_lately(conn: &mut PgConnection, alert_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('ai_auto ' || kind || ' ' || subject_id::text, 0)) \
         FROM alerts WHERE id = $1",
    )
    .bind(alert_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_scalar(
        r"
        SELECT EXISTS (
            SELECT 1 FROM ai_analyses x
            JOIN alerts o ON o.id = x.alert_id
            JOIN alerts a ON a.id = $1 AND o.kind = a.kind AND o.subject_id = a.subject_id
            WHERE x.automatic AND x.created_at > now() - make_interval(secs => $2))",
    )
    .bind(alert_id)
    .bind(WINDOW.as_secs_f64())
    .fetch_one(&mut *conn)
    .await
}

/// Whether the day's or the month's tokens are used up, counting every
/// analysis still running at its caps. Holds the budget until the
/// transaction ends, so alerts opening at once never all pass it.
pub(super) async fn over_budget(
    conn: &mut PgConnection,
    settings: &AiSettings,
) -> sqlx::Result<bool> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('ai_auto budget', 0))")
        .execute(&mut *conn)
        .await?;
    let (used_today, used_this_month) = super::usage(&mut *conn).await?;
    // One left running by a task that never ended counts no longer than an
    // answer may take.
    let running: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ai_analyses WHERE status = 'running' \
         AND created_at > now() - make_interval(secs => $1)",
    )
    .bind((super::client::ANSWER_TIMEOUT + Duration::from_secs(60)).as_secs_f64())
    .fetch_one(&mut *conn)
    .await?;
    let caps = u64::from(settings.max_input_tokens) + u64::from(settings.max_output_tokens);
    let reserved = u64::try_from(running).unwrap_or(0).saturating_mul(caps);
    Ok(super::budget_reached(&AiSettings {
        used_today: used_today.saturating_add(reserved),
        used_this_month: used_this_month.saturating_add(reserved),
        ..settings.clone()
    }))
}

#[cfg(test)]
mod tests;
