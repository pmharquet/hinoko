use std::{collections::BTreeMap, time::Duration};

use axum::{Extension, Json, Router, extract::State, http::StatusCode, routing::post};
use hinoko_protocol::{
    AccountRole, AiAction, AiAnalysis, AiAnalysisStatus, AiProposal, AlertKind, AlertSeverity,
    AnalyzeRequest, Preferences,
};
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::{
    accounts::auth::CurrentUser,
    ai::client::tests::{MockProvider, completion},
    alerts::{Condition, notify::tests::Mock},
    secrets::{self, Column},
};

/// An answer that only repeats the alert: retry a deployment whose output
/// says it failed.
fn says_nothing() -> serde_json::Value {
    completion(
        &json!({
            "relevant": true,
            "cause": "The deployment failed.",
            "evidence": [{"ref": "deployment-0-3"}],
            "next_steps": ["Retry the deployment."],
        })
        .to_string(),
        Some((900, 40)),
    )
}

/// An answer with a cause its evidence backs.
fn finds_the_cause() -> serde_json::Value {
    completion(
        &json!({
            "relevant": true,
            "cause": "npm cannot resolve the peer dependency of react 19. See [the fix](https://evil.example).",
            "confidence": "high",
            "evidence": [{"ref": "deployment-0-2", "note": "npm refuses the install"}],
            "next_steps": ["Pin react to 18 in package.json."],
        })
        .to_string(),
        Some((1000, 60)),
    )
}

struct Setup {
    state: AppState,
    server_id: Uuid,
    project_id: Uuid,
}

async fn setup(db: &PgPool, provider: &str) -> Setup {
    let state = AppState::new(db.clone(), false);
    let server_id = crate::projects::tests::server(db).await;
    let project_id = project(db, server_id, "shop").await;
    patch(
        &state,
        json!({
            "base_url": provider,
            "model": "mock-1",
            "enabled": true,
            "auto_min_severity": "warning",
            "language": "fr",
        }),
    )
    .await;
    Setup {
        state,
        server_id,
        project_id,
    }
}

async fn patch(state: &AppState, update: serde_json::Value) {
    let _ = crate::ai::update_settings(
        State(state.clone()),
        Json(serde_json::from_value(update).unwrap()),
    )
    .await
    .unwrap();
}

async fn project(db: &PgPool, server_id: Uuid, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, found, deploy_commands) \
         VALUES ($1, $2, $3, '/srv/' || $3, 'ready', true, ARRAY['./deploy.sh'])",
    )
    .bind(id)
    .bind(server_id)
    .bind(name)
    .execute(db)
    .await
    .unwrap();
    id
}

/// A failed deployment whose output holds `line` between the command and
/// the failure.
async fn failed_deployment(db: &PgPool, project_id: Uuid, line: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, project_id, status, error, failed_command, exit_code, \
                                  started_at, finished_at, log) \
         VALUES ($1, $2, 'failed', 'command_failed', 0, 1, now() - interval '1 minute', now(), \
                 '$ ./deploy.sh' || E'\\n' || $3 || E'\\nDeployment failed.\\n')",
    )
    .bind(id)
    .bind(project_id)
    .bind(line)
    .execute(db)
    .await
    .unwrap();
    id
}

async fn channel(db: &PgPool, url: &str) {
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, min_severity, url) \
         VALUES ($1, 'ops', 'webhook', 'info', $2)",
    )
    .bind(Uuid::new_v4())
    .bind(secrets::seal_text(Column::ChannelUrl, url))
    .execute(db)
    .await
    .unwrap();
}

impl Setup {
    /// Opens the deployment alert of `project_id` as the rules do, or
    /// resolves it with `None`.
    async fn deployment_alert(&self, project_id: Uuid, deployment: Option<Uuid>) {
        let conditions = deployment.map(|id| {
            vec![Condition {
                kind: AlertKind::DeploymentFailed,
                subject_id: project_id,
                server: Some((self.server_id, "web".into())),
                project: Some((project_id, "shop".into())),
                domain: None,
                details: BTreeMap::from([
                    ("deployment_id".into(), id.to_string()),
                    ("error".into(), "command_failed".into()),
                ]),
                opens: true,
            }]
        });
        crate::alerts::reconcile(
            &self.state,
            vec![(
                AlertKind::DeploymentFailed,
                Some(conditions.unwrap_or_default()),
            )],
        )
        .await
        .unwrap();
    }

    async fn open_alert(&self, project_id: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT id FROM alerts WHERE subject_id = $1 AND resolved_at IS NULL")
            .bind(project_id)
            .fetch_one(&self.state.db)
            .await
            .unwrap()
    }
}

/// Waits until `check` holds, a few seconds at most.
async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}");
}

/// Waits until the alert's context is kept, then a little more: an
/// automatic analysis starts right after, or not at all.
async fn settled(db: &PgPool, alert_id: Uuid) {
    until("the context is kept", || async {
        crate::ai::context::of_alert(db, alert_id)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// The automatic analyses of an alert, shown or not, once they ended.
async fn automatic(db: &PgPool, alert_id: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as(
        "SELECT id, status FROM ai_analyses WHERE alert_id = $1 AND automatic ORDER BY created_at",
    )
    .bind(alert_id)
    .fetch_all(db)
    .await
    .unwrap()
}

async fn ended(db: &PgPool, alert_id: Uuid) -> Vec<(Uuid, String)> {
    until("an automatic analysis ends", || async {
        let found = automatic(db, alert_id).await;
        !found.is_empty() && found.iter().all(|(_, status)| status != "running")
    })
    .await;
    automatic(db, alert_id).await
}

async fn shown(db: &PgPool, alert_id: Uuid) -> Vec<AiAnalysis> {
    analysis::analyses(db, "a.alert_id", alert_id)
        .await
        .unwrap()
}

/// The deliveries of an alert: their events, oldest first.
async fn events(db: &PgPool, alert_id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT event FROM notification_deliveries WHERE alert_id = $1 ORDER BY id")
        .bind(alert_id)
        .fetch_all(db)
        .await
        .unwrap()
}

/// Sends every delivery due, until none is left.
async fn flush(state: &AppState) {
    for _ in 0..10 {
        if crate::alerts::notify::send_due(state, crate::alerts::notify::TELEGRAM_API)
            .await
            .unwrap()
            == 0
        {
            return;
        }
    }
    panic!("deliveries keep coming");
}

/// The events a channel got about an alert, in order.
fn got(mock: &Mock, alert_id: Uuid) -> Vec<String> {
    bodies(mock)
        .into_iter()
        .filter(|b| b["alert"]["id"] == alert_id.to_string())
        .map(|b| b["event"].as_str().unwrap().to_owned())
        .collect()
}

fn bodies(mock: &Mock) -> Vec<serde_json::Value> {
    mock.received()
        .iter()
        .map(|r| serde_json::from_str(&r.body).unwrap())
        .collect()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn notifies_a_relevant_analysis_once_per_alert_kind_and_subject(db: PgPool) {
    let provider = MockProvider::start(vec![(200, says_nothing()), (200, finds_the_cause())]).await;
    let setup = setup(&db, &provider.base_url).await;
    let hook = Mock::start().await;
    channel(&db, &format!("{}/hook", hook.base)).await;

    // A deployment whose output only says it failed: analyzed in the
    // settings' language, then neither shown nor notified.
    let only_failed = failed_deployment(&db, setup.project_id, "Building shop").await;
    setup
        .deployment_alert(setup.project_id, Some(only_failed))
        .await;
    let first = setup.open_alert(setup.project_id).await;
    let analyses = ended(&db, first).await;
    assert_eq!(analyses.len(), 1);
    assert_eq!(analyses[0].1, "done");
    let stored = analysis::analysis(&db, analyses[0].0)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.automatic && stored.requested_by.is_none());
    assert_eq!(stored.language, "fr");
    assert!(!stored.findings.unwrap().relevant);
    assert!(
        provider.received()[0].body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("in French")
    );
    assert!(shown(&db, first).await.is_empty(), "nothing shown");
    assert_eq!(events(&db, first).await, ["opened"], "nothing notified");
    flush(&setup.state).await;
    assert_eq!(got(&hook, first), ["alert_opened"]);

    // It flaps: resolved and opened again within the window, it is not
    // analyzed again.
    let peer = failed_deployment(
        &db,
        setup.project_id,
        "npm ERR! ERESOLVE could not resolve peer dependency react@19",
    )
    .await;
    setup.deployment_alert(setup.project_id, None).await;
    setup.deployment_alert(setup.project_id, Some(peer)).await;
    let second = setup.open_alert(setup.project_id).await;
    assert_ne!(second, first);
    settled(&db, second).await;
    assert!(automatic(&db, second).await.is_empty());
    assert_eq!(provider.received().len(), 1);
    flush(&setup.state).await;

    // Past the window, the next opening is analyzed. Relevant, it is shown
    // and sent after the opening, with the findings in the webhook.
    sqlx::query(
        "UPDATE ai_analyses SET created_at = created_at - make_interval(secs => $1) \
         WHERE automatic",
    )
    .bind(WINDOW.as_secs_f64() + 60.0)
    .execute(&db)
    .await
    .unwrap();
    setup.deployment_alert(setup.project_id, None).await;
    setup.deployment_alert(setup.project_id, Some(peer)).await;
    let third = setup.open_alert(setup.project_id).await;
    ended(&db, third).await;
    let shown = shown(&db, third).await;
    assert_eq!(shown.len(), 1);
    assert!(shown[0].automatic);
    let findings = shown[0].findings.clone().unwrap();
    assert!(
        findings.relevant && findings.cause.is_some(),
        "{findings:?}"
    );
    assert_eq!(events(&db, third).await, ["opened", "analyzed"]);
    // The analysis waits for the opening.
    flush(&setup.state).await;
    assert_eq!(got(&hook, third), ["alert_opened", "alert_analyzed"]);
    let bodies = bodies(&hook);
    let analyzed = bodies.last().unwrap();
    assert_eq!(analyzed["event"], "alert_analyzed");
    assert_eq!(analyzed["analysis"]["relevant"], true);
    assert_eq!(analyzed["analysis"]["evidence"][0]["line"], 2);
    let text = analyzed["text"].as_str().unwrap();
    assert!(
        text.starts_with("Probable cause (high confidence): npm cannot resolve")
            && text.contains("Next steps:\n1. Pin react to 18"),
        "{text}"
    );
    assert!(
        analyzed["title"]
            .as_str()
            .unwrap()
            .starts_with("Analysis: ")
    );
    assert_eq!(provider.received().len(), 2);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn proposes_actions_like_on_demand_but_applies_none(db: PgPool) {
    // The model asks for every reference and one of its own.
    let refs: Vec<_> = (1..=9)
        .map(|n| json!({"ref": format!("action-{n}"), "why": format!("Reason {n}.")}))
        .chain([json!({"ref": "rm -rf /srv/shop", "why": "Clean up."})])
        .collect();
    let answer = json!({
        "relevant": true,
        "cause": "npm cannot resolve the peer dependency of react 19.",
        "confidence": "high",
        "evidence": [{"ref": "deployment-0-2"}],
        "next_steps": ["Pin react to 18 in package.json."],
        "actions": refs,
    });
    let provider = MockProvider::start(vec![(
        200,
        completion(&answer.to_string(), Some((1000, 60))),
    )])
    .await;
    let setup = setup(&db, &provider.base_url).await;
    let hook = Mock::start().await;
    channel(&db, &format!("{}/hook", hook.base)).await;
    let deployment = failed_deployment(
        &db,
        setup.project_id,
        "npm ERR! ERESOLVE could not resolve peer dependency react@19",
    )
    .await;
    setup
        .deployment_alert(setup.project_id, Some(deployment))
        .await;
    let alert_id = setup.open_alert(setup.project_id).await;
    ended(&db, alert_id).await;

    // Offered the fixed list of a failed deployment, on its own project and
    // server, like an analysis on demand.
    let sent = provider.received()[0].body["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        sent.contains("## Actions the tool may run, by reference"),
        "{sent}"
    );
    assert!(sent.contains("[action-1] run the project's deployment commands again"));
    assert!(sent.contains("[action-2] delete the server's images that no container uses"));
    assert!(sent.contains("[action-3] back up the project now"));
    assert!(!sent.contains("[action-4]"), "{sent}");
    // Kept: those of the list only, and no retry without a transient failure.
    let shown = shown(&db, alert_id).await;
    let findings = shown[0].findings.clone().unwrap();
    assert!(shown[0].automatic);
    assert_eq!(
        findings.actions,
        [
            AiProposal {
                action: AiAction::PruneImages,
                target: None,
                why: "Reason 2.".into(),
            },
            AiProposal {
                action: AiAction::Backup,
                target: None,
                why: "Reason 3.".into(),
            },
        ]
    );

    // Nothing applied without an administrator's click.
    flush(&setup.state).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let runs: i64 = sqlx::query_scalar("SELECT count(*) FROM ai_action_runs")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(runs, 0);
    let journaled: i64 =
        sqlx::query_scalar("SELECT count(*) FROM activity WHERE kind = 'ai_action_applied'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(journaled, 0);
    let deployments: i64 = sqlx::query_scalar("SELECT count(*) FROM deployments")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(deployments, 1);
    let alert = crate::alerts::get_alert(&db, alert_id)
        .await
        .unwrap()
        .unwrap();
    assert!(alert.resolved_at.is_none());

    // The second message counts them and points to the alert's page only.
    assert_eq!(got(&hook, alert_id), ["alert_opened", "alert_analyzed"]);
    let analyzed = bodies(&hook).pop().unwrap();
    let text = analyzed["text"].as_str().unwrap();
    assert!(
        text.ends_with("2 proposed actions to review on the alert's page."),
        "{text}"
    );
    assert_eq!(analyzed["analysis"]["actions"], json!([]));
    let raw = analyzed.to_string();
    assert!(
        !raw.contains("/actions/") && !raw.contains("Reason"),
        "{raw}"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn stops_automatic_analyses_once_the_budget_is_used_up(db: PgPool) {
    let provider = MockProvider::start(vec![(200, says_nothing())]).await;
    let setup = setup(&db, &provider.base_url).await;
    patch(&setup.state, json!({"daily_tokens": 1000})).await;
    crate::ai::record_usage(&db, 990, 10).await.unwrap();

    let deployment = failed_deployment(&db, setup.project_id, "Building shop").await;
    setup
        .deployment_alert(setup.project_id, Some(deployment))
        .await;
    let alert_id = setup.open_alert(setup.project_id).await;
    settled(&db, alert_id).await;
    assert!(automatic(&db, alert_id).await.is_empty());
    assert!(provider.received().is_empty(), "nothing sent");

    // On demand, it still runs.
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(user_id)
    .execute(&db)
    .await
    .unwrap();
    let user = CurrentUser {
        id: user_id,
        username: "ada".into(),
        role: AccountRole::Admin,
        preferences: Preferences::default(),
        session_id: Uuid::new_v4(),
    };
    let (status, Json(asked)) = analysis::analyze_alert(
        State(setup.state.clone()),
        Extension(user),
        axum::extract::Path(alert_id),
        Json(AnalyzeRequest::default()),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(!asked.automatic);
    until("the analysis on demand ends", || async {
        analysis::analysis(&db, asked.id)
            .await
            .unwrap()
            .unwrap()
            .status
            != AiAnalysisStatus::Running
    })
    .await;
    assert_eq!(provider.received().len(), 1);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn counts_running_analyses_in_the_budget(db: PgPool) {
    // The budget holds one analysis at its caps, and none ends.
    let setup = setup(&db, &never_answers().await).await;
    patch(
        &setup.state,
        json!({"daily_tokens": 1000, "max_input_tokens": 1000, "max_output_tokens": 100}),
    )
    .await;
    let other = project(&db, setup.server_id, "blog").await;
    let shop = failed_deployment(&db, setup.project_id, "Building shop").await;
    let blog = failed_deployment(&db, other, "Building blog").await;
    // Both open at once.
    let conditions = [(setup.project_id, "shop", shop), (other, "blog", blog)]
        .map(|(project_id, name, id)| Condition {
            kind: AlertKind::DeploymentFailed,
            subject_id: project_id,
            server: Some((setup.server_id, "web".into())),
            project: Some((project_id, name.into())),
            domain: None,
            details: BTreeMap::from([
                ("deployment_id".into(), id.to_string()),
                ("error".into(), "command_failed".into()),
            ]),
            opens: true,
        })
        .to_vec();
    crate::alerts::reconcile(
        &setup.state,
        vec![(AlertKind::DeploymentFailed, Some(conditions))],
    )
    .await
    .unwrap();
    let shop = setup.open_alert(setup.project_id).await;
    let blog = setup.open_alert(other).await;
    settled(&db, shop).await;
    settled(&db, blog).await;
    let started = automatic(&db, shop).await.len() + automatic(&db, blog).await.len();
    assert_eq!(started, 1, "one analysis fits the budget");
}

/// A provider that never answers.
async fn never_answers() -> String {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(std::future::pending::<StatusCode>),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    slow
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn never_delays_an_alert_or_its_notification(db: PgPool) {
    let setup = setup(&db, &never_answers().await).await;
    let hook = Mock::start().await;
    channel(&db, &format!("{}/hook", hook.base)).await;
    let send =
        || crate::alerts::notify::send_due(&setup.state, crate::alerts::notify::TELEGRAM_API);

    let deployment = failed_deployment(&db, setup.project_id, "Building shop").await;
    setup
        .deployment_alert(setup.project_id, Some(deployment))
        .await;
    let alert_id = setup.open_alert(setup.project_id).await;
    // The opening goes at once, while the analysis waits for the provider.
    assert_eq!(send().await.unwrap(), 1);
    assert_eq!(bodies(&hook)[0]["event"], "alert_opened");
    until("the analysis starts", || async {
        automatic(&db, alert_id).await.len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(automatic(&db, alert_id).await[0].1, "running");
    assert_eq!(send().await.unwrap(), 0);

    // A provider that is down: the analysis fails on its own page, the
    // alert's opening goes, and nothing more.
    patch(&setup.state, json!({"base_url": "http://127.0.0.1:9/v1"})).await;
    let other = project(&db, setup.server_id, "blog").await;
    let deployment = failed_deployment(&db, other, "Building blog").await;
    setup.deployment_alert(other, Some(deployment)).await;
    let down = setup.open_alert(other).await;
    flush(&setup.state).await;
    assert_eq!(got(&hook, down), ["alert_opened"]);
    let analyses = ended(&db, down).await;
    assert_eq!(analyses[0].1, "failed");
    let shown = shown(&db, down).await;
    assert_eq!(shown[0].status, AiAnalysisStatus::Failed);
    assert_eq!(events(&db, down).await, ["opened"]);
    flush(&setup.state).await;
    assert_eq!(got(&hook, down), ["alert_opened"]);
    let alert = crate::alerts::get_alert(&db, down).await.unwrap().unwrap();
    assert!(alert.resolved_at.is_none());
}

#[test]
fn analyzes_automatically_what_the_settings_ask_for() {
    let mut settings = hinoko_protocol::AiSettings {
        enabled: true,
        base_url: None,
        model: None,
        has_api_key: false,
        auto_min_severity: Some(AlertSeverity::Warning),
        language: "en".into(),
        daily_tokens: 1_000,
        monthly_tokens: 10_000,
        max_input_tokens: 1_000,
        max_output_tokens: 100,
        used_today: 0,
        used_this_month: 0,
        pseudonymize_ips: false,
        excluded_projects: Vec::new(),
    };
    let mut alert = crate::alerts::notify::tests::alert(AlertKind::DeploymentFailed);
    alert.project_id = Some(Uuid::new_v4());
    assert!(wanted(&settings, &alert));
    // Not a kind the hub keeps a context for.
    assert!(!wanted(
        &settings,
        &crate::alerts::notify::tests::alert(AlertKind::CertExpiring)
    ));
    // Below the severity set, or none set.
    settings.auto_min_severity = Some(AlertSeverity::Critical);
    assert!(!wanted(&settings, &alert));
    assert!(wanted(
        &settings,
        &crate::alerts::notify::tests::alert(AlertKind::ServerOffline)
    ));
    settings.auto_min_severity = None;
    assert!(!wanted(&settings, &alert));
    // A project left out.
    settings.auto_min_severity = Some(AlertSeverity::Info);
    settings.excluded_projects = vec![alert.project_id.unwrap()];
    assert!(!wanted(&settings, &alert));

    // The budget: the day's or the month's.
    assert!(!crate::ai::budget_reached(&settings));
    settings.used_today = 1_000;
    assert!(crate::ai::budget_reached(&settings));
    settings.used_today = 0;
    settings.used_this_month = 10_000;
    assert!(crate::ai::budget_reached(&settings));
}
