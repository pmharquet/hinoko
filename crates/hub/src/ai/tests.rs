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
    let update =
        |value: serde_json::Value| apply(default_row(), &serde_json::from_value(value).unwrap());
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
    let first: bool = sqlx::query_scalar("SELECT extract(day FROM now() AT TIME ZONE 'UTC') = 1")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(month, if first { 15 } else { 115 });
}
