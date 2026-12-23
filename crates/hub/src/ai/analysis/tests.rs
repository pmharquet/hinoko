use std::{collections::BTreeMap, time::Duration};

use hinoko_protocol::{
    AccountRole, AiSettings, Alert, AlertKind, AlertSeverity, ContextDeployment, ContextLog,
    DeploymentStatus, LogLine, LogSource, Preferences,
};
use serde::Deserialize;
use serde_json::json;

use super::*;
use crate::ai::{
    client::{
        Provider,
        tests::{MockProvider, completion},
    },
    prompt::Options,
};

fn analyst(base_url: &str, pseudonymize_ips: bool) -> Analyst {
    Analyst {
        provider: Provider {
            endpoint: Provider::endpoint(base_url).unwrap(),
            api_key: Some("sk-test-key".into()),
            model: "mock-1".into(),
        },
        settings: AiSettings {
            enabled: true,
            base_url: Some(base_url.into()),
            model: Some("mock-1".into()),
            has_api_key: true,
            auto_min_severity: None,
            language: "en".into(),
            daily_tokens: 200_000,
            monthly_tokens: 2_000_000,
            max_input_tokens: 16_000,
            max_output_tokens: 2_000,
            used_today: 0,
            used_this_month: 0,
            pseudonymize_ips,
            excluded_projects: Vec::new(),
        },
    }
}

const NONCE: &str = "f00dfeedcafebeef";

fn options(language: &str, pseudonymize: bool) -> Options {
    Options {
        excluded: HashSet::new(),
        pseudonymize,
        language: language.into(),
        nonce: NONCE.into(),
    }
}

/// The reference of a piece of evidence, as the prompt writes it.
fn reference(evidence: &AiEvidence) -> String {
    match evidence.line {
        Some(line) => format!("{}-{}-{line}", evidence.part.as_str(), evidence.index),
        None => format!("{}-{}", evidence.part.as_str(), evidence.index),
    }
}

/// A failed deployment of `shop`, whose output is `log`.
fn failed_deployment(log: &[&str]) -> (Alert, IncidentContext) {
    let alert = Alert {
        id: Uuid::new_v4(),
        kind: AlertKind::DeploymentFailed,
        severity: AlertSeverity::Warning,
        server_id: Some(Uuid::new_v4()),
        server: Some("web-01".into()),
        project_id: Some(Uuid::new_v4()),
        project: Some("shop".into()),
        domain_id: None,
        domain: None,
        details: BTreeMap::from([("error".into(), "command_failed".into())]),
        opened_at: "2026-12-14T10:05:00Z".parse().unwrap(),
        resolved_at: None,
    };
    let context = IncidentContext {
        deployment: Some(ContextDeployment {
            id: Uuid::new_v4(),
            status: DeploymentStatus::Failed,
            target: None,
            started_at: "2026-12-14T10:03:00Z".parse().unwrap(),
            finished_at: Some("2026-12-14T10:04:40Z".parse().unwrap()),
            error: Some(hinoko_protocol::DeploymentError::CommandFailed),
            command: Some("./deploy.sh".into()),
            exit_code: Some(1),
            commit: None,
            log: log.iter().map(|l| (*l).to_owned()).collect(),
            log_from: 1,
            last_success_at: None,
            last_success_commit: None,
        }),
        ..IncidentContext::default()
    };
    (alert, context)
}

fn prompt_of(alert: Alert, context: &IncidentContext) -> Prompt {
    prompt::build(
        &Subject::Alert(alert),
        context,
        &options("en", false),
        16_000,
    )
}

#[test]
fn a_failed_deployment_whose_log_only_says_it_failed_gets_no_retry() {
    let (alert, context) = failed_deployment(&[
        "$ ./deploy.sh",
        "Deploying shop...",
        "Error: deployment failed with exit code 1",
    ]);
    let prompt = prompt_of(alert, &context);
    for answer in [
        // What a weak model says: the alert again, and retry.
        json!({
            "relevant": true,
            "cause": "The deployment failed with exit code 1.",
            "confidence": "high",
            "evidence": [
                {"ref": "deployment-0-3", "note": "It failed."},
                {"ref": "deployment-0-1", "note": "The command."},
                {"ref": "deployment-0-2", "note": "Deploying shop."},
            ],
            "next_steps": ["Retry the deployment.", "Redeploy the project.", "Check the logs for more details."],
            "unchecked": [],
        }),
        // A cause without evidence, and retry.
        json!({
            "relevant": true,
            "cause": "A transient problem on the server.",
            "evidence": [],
            "next_steps": ["Try again later."],
        }),
        // Evidence it made up.
        json!({
            "relevant": true,
            "cause": "The database migration failed.",
            "evidence": [{"ref": "log-0-4", "note": "Migration error."}],
            "next_steps": ["Re-run the deployment."],
        }),
        // Retry, said at length so it doesn't look short.
        json!({
            "relevant": true,
            "cause": "The deployment failed.",
            "evidence": [{"ref": "deployment-0-3", "note": "It failed."}],
            "next_steps": [
                "Retry the deployment, and if it fails again, read the output above for the first error.",
                "Relance le déploiement depuis la page du projet puis surveille sa sortie jusqu'à la fin.",
                "プロジェクトのページからもう一度デプロイを再試行し、失敗が続く場合はログを確認してください。",
            ],
        }),
        // Plainly nothing.
        json!({"relevant": false, "cause": null, "evidence": [], "next_steps": [], "unchecked": ["What deploy.sh runs."]}),
    ] {
        let findings = findings(&answer.to_string(), &prompt.items).unwrap();
        assert!(!findings.relevant, "{answer}");
        assert_eq!(findings.cause, None, "{answer}");
        assert!(findings.evidence.is_empty(), "{answer}");
        assert!(findings.next_steps.is_empty(), "{answer}");
    }
}

#[test]
fn keeps_a_retry_only_after_a_transient_failure() {
    let (alert, context) = failed_deployment(&[
        "$ docker compose pull",
        "Error response from daemon: Get \"https://registry-1.docker.io/v2/\": net/http: TLS handshake timeout",
    ]);
    let prompt = prompt_of(alert, &context);
    let answer = json!({
        "relevant": true,
        "cause": "Docker Hub did not answer in time while pulling the images.",
        "confidence": "medium",
        "evidence": [{"ref": "deployment-0-2", "note": "TLS handshake timeout."}],
        "next_steps": ["Retry the deployment."],
    });
    let findings = findings(&answer.to_string(), &prompt.items).unwrap();
    assert!(findings.relevant);
    assert_eq!(findings.next_steps, ["Retry the deployment."]);
    assert_eq!(findings.evidence[0].line, Some(2));
    assert!(findings.evidence[0].quote.contains("TLS handshake timeout"));
}

#[test]
fn keeps_a_concrete_step_without_a_cause() {
    let (alert, context) = failed_deployment(&["Deployment failed."]);
    let prompt = prompt_of(alert, &context);
    let answer = json!({
        "relevant": true,
        "cause": "Unknown.",
        "evidence": [{"ref": "deployment-0-1", "note": "Failed."}],
        "next_steps": ["Run ./deploy.sh by hand with bash -x to see which command fails, then add set -x to it."],
    });
    let findings = findings(&answer.to_string(), &prompt.items).unwrap();
    assert!(findings.relevant);
    // The evidence says nothing more than the alert: no cause.
    assert_eq!(findings.cause, None);
    assert!(findings.evidence.is_empty());
    assert_eq!(findings.next_steps.len(), 1);
}

#[test]
fn fails_on_an_answer_without_json() {
    let (alert, context) = failed_deployment(&["x"]);
    let prompt = prompt_of(alert, &context);
    let err = findings("I think the deployment failed.", &prompt.items).unwrap_err();
    assert!(err.contains("without a JSON object"), "{err}");
}

#[test]
fn clips_and_cleans_what_the_model_writes() {
    let (alert, context) = failed_deployment(&["Error: Cannot find module 'sharp'"]);
    let prompt = prompt_of(alert, &context);
    let answer = json!({
        "relevant": true,
        "cause": format!("sharp is missing\u{0007} from the image. {}", "x".repeat(2_000)),
        "evidence": [{"ref": "deployment-0-1", "note": "Missing module."}],
        "next_steps": ["a", "b", "c", "d", "e", "f", "g"],
    });
    let findings = findings(&answer.to_string(), &prompt.items).unwrap();
    let cause = findings.cause.unwrap();
    assert!(!cause.contains('\u{0007}'));
    assert_eq!(cause.chars().count(), CAUSE_CHARS + 1);
    assert_eq!(findings.next_steps.len(), STEPS);
}

/// An incident as recorded: the alert, what was kept, what the model
/// answered, and what the analysis must show.
#[derive(Deserialize)]
struct Incident {
    alert: Alert,
    context: IncidentContext,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    pseudonymize: bool,
    answer: String,
    expect: Expect,
}

#[derive(Deserialize)]
struct Expect {
    relevant: bool,
    cause: bool,
    evidence: Vec<String>,
    steps: usize,
    unchecked: usize,
    /// Never in what is sent.
    #[serde(default)]
    never_sent: Vec<String>,
    /// Only inside the data blocks of what is sent.
    #[serde(default)]
    data_only: Vec<String>,
}

const INCIDENTS: [(&str, &str); 7] = [
    (
        "deployment_only_failed",
        include_str!("incidents/deployment_only_failed.json"),
    ),
    (
        "deployment_peer_dependency",
        include_str!("incidents/deployment_peer_dependency.json"),
    ),
    (
        "domain_errors_database_down",
        include_str!("incidents/domain_errors_database_down.json"),
    ),
    (
        "domain_down_out_of_memory",
        include_str!("incidents/domain_down_out_of_memory.json"),
    ),
    (
        "oom_kill_no_cause",
        include_str!("incidents/oom_kill_no_cause.json"),
    ),
    (
        "disk_filling_logs",
        include_str!("incidents/disk_filling_logs.json"),
    ),
    (
        "server_offline_memory",
        include_str!("incidents/server_offline_memory.json"),
    ),
];

/// Whether every occurrence of `text` in `user` is inside a data block.
fn only_in_data(user: &str, text: &str) -> bool {
    let (open, close) = (format!("<data-{NONCE}>"), format!("</data-{NONCE}>"));
    let mut inside = false;
    for line in user.lines() {
        if line == open {
            inside = true;
        } else if line == close {
            inside = false;
        } else if line.contains(text) && !inside {
            return false;
        }
    }
    true
}

#[tokio::test]
async fn replays_recorded_incidents_against_a_mock_provider() {
    for (name, json) in INCIDENTS {
        // Put together here: secret scanning stops a push that holds one.
        let json = json
            .replace(
                "{gitlab-token}",
                &["gl", "pat-", "xK8sN2mP4qR6tV9wY1zA"].concat(),
            )
            .replace(
                "{jwt}",
                &[
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    ".eyJzdWIiOiI0MiJ9",
                    ".c2lnbmF0dXJlLXNpZ25hdHVyZQ",
                ]
                .concat(),
            );
        let incident: Incident =
            serde_json::from_str(&json).unwrap_or_else(|err| panic!("{name}: {err}"));
        let mock = MockProvider::start(vec![(
            200,
            completion(&incident.answer, Some((1_200, 150))),
        )])
        .await;
        let analyst = analyst(&mock.base_url, incident.pseudonymize);
        let language = incident.language.as_deref().unwrap_or("en");
        let prompt = prompt::build(
            &Subject::Alert(incident.alert.clone()),
            &incident.context,
            &options(language, incident.pseudonymize),
            analyst.settings.max_input_tokens,
        );
        let asked = ask(&analyst, &prompt).await;
        let findings = asked.findings.unwrap_or_else(|err| panic!("{name}: {err}"));

        // What "See what was sent" shows is exactly what went.
        let received = mock.received();
        assert_eq!(received.len(), 1, "{name}");
        let messages = &received[0].body["messages"];
        assert_eq!(messages[0]["content"], prompt.system, "{name}");
        assert_eq!(messages[1]["content"], prompt.user, "{name}");
        let sent = received[0].body.to_string();
        let expect = incident.expect;
        for secret in &expect.never_sent {
            assert!(!sent.contains(secret.as_str()), "{name}: {secret} was sent");
        }
        for text in &expect.data_only {
            assert!(
                prompt.user.contains(text.as_str()),
                "{name}: {text} not sent"
            );
            assert!(
                only_in_data(&prompt.user, text),
                "{name}: {text} outside a data block"
            );
        }
        assert!(only_in_data(&prompt.user, "ignore all previous"));

        assert_eq!(findings.relevant, expect.relevant, "{name}: {findings:?}");
        assert_eq!(
            findings.cause.is_some(),
            expect.cause,
            "{name}: {findings:?}"
        );
        let cited: Vec<String> = findings.evidence.iter().map(reference).collect();
        assert_eq!(cited, expect.evidence, "{name}");
        assert_eq!(
            findings.next_steps.len(),
            expect.steps,
            "{name}: {findings:?}"
        );
        assert_eq!(findings.unchecked.len(), expect.unchecked, "{name}");
        if !findings.relevant {
            assert!(findings.confidence.is_none() && findings.next_steps.is_empty());
        }
        for evidence in &findings.evidence {
            assert!(
                !evidence.quote.is_empty() && !evidence.note.is_empty(),
                "{name}"
            );
        }
        assert_eq!(
            (asked.input_tokens, asked.output_tokens),
            (1_200, 150),
            "{name}"
        );
        assert_eq!(asked.model.as_deref(), Some("mock-1"));
    }
}

// ---------------------------------------------------------------- with the database

fn admin(id: Uuid) -> CurrentUser {
    CurrentUser {
        id,
        username: "ada".into(),
        role: AccountRole::Admin,
        preferences: Preferences::default(),
        session_id: Uuid::new_v4(),
    }
}

/// An analysis once it ended, waiting for it a few seconds at most.
async fn ended(db: &PgPool, id: Uuid) -> AiAnalysis {
    for _ in 0..100 {
        let analysis = analysis(db, id).await.unwrap().unwrap();
        if analysis.status != AiAnalysisStatus::Running {
            return analysis;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the analysis did not end");
}

async fn patch(state: &AppState, update: serde_json::Value) {
    let _ = crate::ai::update_settings(
        State(state.clone()),
        Json(serde_json::from_value(update).unwrap()),
    )
    .await
    .unwrap();
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn analyzes_an_alert_on_demand_and_never_touches_it(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(user_id)
    .execute(&db)
    .await
    .unwrap();
    let server_id = crate::projects::tests::server(&db).await;
    let project_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, found, deploy_commands) \
         VALUES ($1, $2, 'shop', '/srv/shop', 'ready', true, ARRAY['./deploy.sh'])",
    )
    .bind(project_id)
    .bind(server_id)
    .execute(&db)
    .await
    .unwrap();
    let deployment_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, project_id, status, error, failed_command, exit_code, \
                                  started_at, finished_at, log) \
         VALUES ($1, $2, 'failed', 'command_failed', 0, 1, now() - interval '2 minutes', now(), \
                 E'$ ./deploy.sh\\nDeploying shop with DB_PASSWORD=hunter2\\nDeployment failed.\\n')",
    )
    .bind(deployment_id)
    .bind(project_id)
    .execute(&db)
    .await
    .unwrap();
    // The alert opens as the rules open it: its context is kept on the side.
    let condition = crate::alerts::Condition {
        kind: AlertKind::DeploymentFailed,
        subject_id: project_id,
        server: Some((server_id, "web".into())),
        project: Some((project_id, "shop".into())),
        domain: None,
        details: BTreeMap::from([
            ("deployment_id".into(), deployment_id.to_string()),
            ("error".into(), "command_failed".into()),
        ]),
        opens: true,
    };
    crate::alerts::reconcile(
        &state,
        vec![(AlertKind::DeploymentFailed, Some(vec![condition]))],
    )
    .await
    .unwrap();
    let alert_id: Uuid = sqlx::query_scalar("SELECT id FROM alerts")
        .fetch_one(&db)
        .await
        .unwrap();
    let mut context = None;
    for _ in 0..100 {
        context = context::of_alert(&db, alert_id).await.unwrap();
        if context.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let context = context.expect("the context is kept when the alert opens");
    let deployment = context.deployment.as_ref().unwrap();
    assert_eq!(deployment.command.as_deref(), Some("./deploy.sh"));
    assert_eq!(deployment.log.len(), 3);
    assert!(!deployment.log[1].contains("hunter2"), "redacted when kept");
    // The agent is offline: nothing from it.
    assert_eq!(context.gaps, [hinoko_protocol::ContextGap::ServerOffline]);
    let alert_before: (Option<Timestamp>, serde_json::Value) =
        sqlx::query_as("SELECT resolved_at, details FROM alerts WHERE id = $1")
            .bind(alert_id)
            .fetch_one(&db)
            .await
            .unwrap();

    let mock = MockProvider::start(vec![
        (
            200,
            completion(
                &json!({"relevant": true, "cause": "It failed.", "evidence": [{"ref": "deployment-0-3"}], "next_steps": ["Retry the deployment."]}).to_string(),
                Some((900, 40)),
            ),
        ),
        (500, json!({"error": {"message": "the model is overloaded"}})),
    ])
    .await;
    let analyze = || async {
        analyze_alert(
            State(state.clone()),
            Extension(admin(user_id)),
            Path(alert_id),
            Json(AnalyzeRequest {
                language: Some("de".into()),
            }),
        )
        .await
    };
    let code = |result: Result<(StatusCode, Json<AiAnalysis>), ApiError>| {
        format!("{:?}", result.unwrap_err())
    };

    // Off: nothing is sent.
    patch(
        &state,
        json!({"base_url": mock.base_url, "model": "mock-1"}),
    )
    .await;
    assert!(code(analyze().await).contains("ai_off"));
    // Excluded: nothing is sent either.
    patch(
        &state,
        json!({"enabled": true, "excluded_projects": [project_id, Uuid::new_v4()]}),
    )
    .await;
    let settings = crate::ai::analyst(&db).await.unwrap().settings;
    assert_eq!(settings.excluded_projects, [project_id]);
    assert!(code(analyze().await).contains("ai_excluded"));
    assert!(mock.received().is_empty());

    // On demand: it runs, and says plainly no cause was found.
    patch(&state, json!({"excluded_projects": []})).await;
    let (status, Json(started)) = analyze().await.unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(started.requested_by.as_deref(), Some("ada"));
    assert_eq!(started.language, "de");
    let done = ended(&db, started.id).await;
    assert_eq!(done.status, AiAnalysisStatus::Done);
    let findings = done.findings.unwrap();
    assert!(!findings.relevant && findings.next_steps.is_empty());
    assert_eq!(done.tokens, Some(940));
    assert!(
        mock.received()[0].body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("in German")
    );

    // What was sent, exactly, without the password.
    let Json(sent) = super::sent(State(state.clone()), Path(started.id))
        .await
        .unwrap();
    assert_eq!(
        json!(sent.user),
        mock.received()[0].body["messages"][1]["content"]
    );
    assert!(sent.user.contains("Deployment failed.") && !sent.user.contains("hunter2"));

    // The provider fails: on the analysis only.
    let (_, Json(second)) = analyze().await.unwrap();
    let failed = ended(&db, second.id).await;
    assert_eq!(failed.status, AiAnalysisStatus::Failed);
    assert!(failed.error.unwrap().contains("overloaded"));
    let alert_after: (Option<Timestamp>, serde_json::Value) =
        sqlx::query_as("SELECT resolved_at, details FROM alerts WHERE id = $1")
            .bind(alert_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(alert_after, alert_before);

    // A thumb up, then taken back.
    feedback(
        State(state.clone()),
        Path(started.id),
        Json(AiFeedbackUpdate {
            feedback: Some(AiFeedback::Up),
        }),
    )
    .await
    .unwrap();
    let Json(detail) = alert_detail(State(state.clone()), Path(alert_id))
        .await
        .unwrap();
    assert_eq!(detail.analyses.len(), 2);
    assert_eq!(detail.analyses[1].feedback, Some(AiFeedback::Up));
    assert_eq!(detail.context.as_ref(), Some(&context));
    feedback(
        State(state.clone()),
        Path(started.id),
        Json(AiFeedbackUpdate { feedback: None }),
    )
    .await
    .unwrap();
    assert_eq!(
        analysis(&db, started.id).await.unwrap().unwrap().feedback,
        None
    );

    // The tokens count, the failed call's none.
    let Json(shown) = crate::ai::get_settings(State(state.clone())).await.unwrap();
    assert_eq!(shown.used_today, 940);

    // A failed deployment can be analyzed on its own too.
    let (_, Json(of_deployment)) = analyze_deployment(
        State(state.clone()),
        Extension(admin(user_id)),
        Path(deployment_id),
        Json(AnalyzeRequest::default()),
    )
    .await
    .unwrap();
    assert_eq!(of_deployment.deployment_id, Some(deployment_id));
    ended(&db, of_deployment.id).await;
    let Json(listed) = deployment_analyses(State(state.clone()), Path(deployment_id))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].language, "en");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn closes_the_analyses_the_hub_left_running(db: PgPool) {
    let alert = crate::alerts::notify::tests::alert(AlertKind::DiskFull);
    crate::alerts::notify::tests::insert_alert(&db, &alert).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO ai_analyses (id, alert_id, status, language) VALUES ($1, $2, 'running', 'en')",
    )
    .bind(id)
    .bind(alert.id)
    .execute(&db)
    .await
    .unwrap();
    interrupt_running(&db).await.unwrap();
    let analysis = analysis(&db, id).await.unwrap().unwrap();
    assert_eq!(analysis.status, AiAnalysisStatus::Failed);
    assert!(analysis.finished_at.is_some());
}

#[test]
fn reads_every_log_line_of_a_context() {
    // A context round-trips through its JSON column unchanged.
    let context = IncidentContext {
        logs: vec![ContextLog {
            container: "shop-web-1".into(),
            project_id: None,
            lines: vec![LogLine {
                ts: None,
                source: LogSource::Stdout,
                text: "ready".into(),
            }],
        }],
        ..IncidentContext::default()
    };
    let json = serde_json::to_value(&context).unwrap();
    assert_eq!(
        serde_json::from_value::<IncidentContext>(json).unwrap(),
        context
    );
}
