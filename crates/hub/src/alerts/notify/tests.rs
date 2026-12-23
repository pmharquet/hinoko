use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
};

use axum::{body::Bytes, extract::RawQuery, http::HeaderMap};
use hinoko_protocol::{AiAction, AiProposal};

use super::*;

/// A request a mock channel received.
#[derive(Debug, Clone)]
pub(crate) struct Received {
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: String,
}

/// A local HTTP server standing for a channel: what it received, and the
/// status it answers with (204 at first).
pub(crate) struct Mock {
    pub base: String,
    pub received: Arc<Mutex<Vec<Received>>>,
    pub status: Arc<AtomicU16>,
}

impl Mock {
    pub(crate) async fn start() -> Self {
        let received: Arc<Mutex<Vec<Received>>> = Arc::default();
        let status = Arc::new(AtomicU16::new(204));
        let (log, answer) = (received.clone(), status.clone());
        let app = Router::new().fallback(
            move |uri: axum::http::Uri,
                  RawQuery(query): RawQuery,
                  headers: HeaderMap,
                  body: Bytes| {
                let (log, answer) = (log.clone(), answer.clone());
                async move {
                    log.lock().unwrap().push(Received {
                        path: uri.path().to_owned(),
                        query,
                        headers,
                        body: String::from_utf8_lossy(&body).into_owned(),
                    });
                    StatusCode::from_u16(answer.load(Ordering::SeqCst)).unwrap()
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base,
            received,
            status,
        }
    }

    pub(crate) fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

pub(crate) fn alert(kind: AlertKind) -> Alert {
    Alert {
        id: Uuid::new_v4(),
        kind,
        severity: kind.severity(),
        server_id: Some(Uuid::new_v4()),
        server: Some("web".into()),
        project_id: None,
        project: None,
        domain_id: None,
        domain: None,
        details: BTreeMap::new(),
        opened_at: "2026-12-14T02:31:00Z".parse().unwrap(),
        resolved_at: None,
    }
}

fn new_channel(kind: ChannelKind) -> NewNotificationChannel {
    NewNotificationChannel {
        name: "ops".into(),
        kind,
        min_severity: AlertSeverity::Warning,
        url: None,
        token: None,
        chat_id: None,
    }
}

fn code(result: Result<impl std::fmt::Debug, ApiError>) -> String {
    format!("{:?}", result.unwrap_err())
}

#[test]
fn validates_what_each_kind_needs() {
    let mut webhook = new_channel(ChannelKind::Webhook);
    assert!(code(validate(&webhook)).contains("invalid_channel_url"));
    webhook.url = Some(" https://hooks.example.com/a?b=c ".into());
    let (name, (url, token, chat)) = validate(&webhook).unwrap();
    assert_eq!(name, "ops");
    assert_eq!(url.as_deref(), Some("https://hooks.example.com/a?b=c"));
    assert_eq!((token, chat), (None, None));
    for wrong in [
        "hooks.example.com/a",
        "ftp://hooks.example.com/a",
        "https://user:pass@hooks.example.com/a",
        "https://hooks.example.com/a#b",
    ] {
        webhook.url = Some(wrong.into());
        assert!(
            code(validate(&webhook)).contains("invalid_channel_url"),
            "{wrong}"
        );
    }
    webhook.url = Some("https://hooks.example.com".into());
    webhook.name = "  ".into();
    assert!(code(validate(&webhook)).contains("invalid_channel_name"));
    webhook.name = "x".repeat(65);
    assert!(code(validate(&webhook)).contains("invalid_channel_name"));

    let mut ntfy = new_channel(ChannelKind::Ntfy);
    ntfy.url = Some("https://ntfy.sh".into());
    assert!(
        code(validate(&ntfy)).contains("invalid_channel_url"),
        "a topic"
    );
    ntfy.url = Some("https://ntfy.sh/hinoko-alerts".into());
    assert_eq!(validate(&ntfy).unwrap().1.1, None, "no token needed");
    ntfy.token = Some("tk_abc".into());
    assert_eq!(validate(&ntfy).unwrap().1.1.as_deref(), Some("tk_abc"));
    ntfy.token = Some("tk abc".into());
    assert!(code(validate(&ntfy)).contains("invalid_channel_token"));

    let mut telegram = new_channel(ChannelKind::Telegram);
    telegram.chat_id = Some("-100123".into());
    assert!(code(validate(&telegram)).contains("invalid_channel_token"));
    telegram.token = Some("123:ABC-def_g".into());
    let (_, (url, token, chat)) = validate(&telegram).unwrap();
    assert_eq!(url, None);
    assert_eq!(token.as_deref(), Some("123:ABC-def_g"));
    assert_eq!(chat.as_deref(), Some("-100123"));
    telegram.token = Some("123/../x".into());
    assert!(code(validate(&telegram)).contains("invalid_channel_token"));
    telegram.token = Some("123:ABC".into());
    for chat in ["@hinoko_ops", "42"] {
        telegram.chat_id = Some(chat.into());
        assert!(validate(&telegram).is_ok(), "{chat}");
    }
    for chat in ["", "-", "@", "12a", "@a b"] {
        telegram.chat_id = Some(chat.into());
        assert!(
            code(validate(&telegram)).contains("invalid_chat_id"),
            "{chat}"
        );
    }
}

#[test]
fn shows_where_a_channel_sends_without_its_secrets() {
    let discord = "https://discord.com/api/webhooks/1/secret-token";
    assert_eq!(
        target(ChannelKind::Discord, Some(discord), None),
        "discord.com"
    );
    assert_eq!(
        target(
            ChannelKind::Webhook,
            Some("http://10.0.0.5:8080/hook/key"),
            None
        ),
        "10.0.0.5:8080"
    );
    assert_eq!(
        target(ChannelKind::Telegram, None, Some("-100123")),
        "-100123"
    );
    assert_eq!(
        target(
            ChannelKind::Webhook,
            Some("https://eo1a2b3c4d.m.pipedream.net/"),
            None
        ),
        "…pipedream.net"
    );
    assert_eq!(
        target(ChannelKind::Webhook, Some("https://example.com/hook"), None),
        "example.com"
    );
    assert_eq!(
        target(
            ChannelKind::Ntfy,
            Some("https://ntfy.example.com/ops"),
            None
        ),
        "ntfy.example.com"
    );
}

#[test]
fn says_what_each_alert_is() {
    let mut disk = alert(AlertKind::DiskFull);
    disk.details.insert("percent".into(), "93".into());
    assert_eq!(summary(&disk), "Disk of web is 93% full");
    assert_eq!(
        summary(&alert(AlertKind::ServerOffline)),
        "Server web is offline"
    );
    let mut cert = alert(AlertKind::CertExpiring);
    cert.domain = Some("shop.example.com".into());
    cert.details
        .insert("expires_at".into(), "2026-12-20T10:00:00Z".into());
    assert_eq!(
        summary(&cert),
        "Certificate of shop.example.com expires on 2026-12-20"
    );
    let mut backup = alert(AlertKind::BackupStale);
    backup.project = Some("shop".into());
    assert_eq!(summary(&backup), "No backup of shop succeeded yet");
    backup
        .details
        .insert("last_success".into(), "2026-12-10T03:00:00Z".into());
    assert_eq!(
        summary(&backup),
        "No backup of shop succeeded since 2026-12-10"
    );

    let mut resolved = alert(AlertKind::ServerOffline);
    resolved.resolved_at = Some("2026-12-14T02:45:00Z".parse().unwrap());
    let message = Message::of(&resolved, Change::Resolved, None);
    assert_eq!(message.title, "Resolved: Server web is offline");
    assert_eq!(
        message.text,
        "Critical alert on web, resolved 2026-12-14 02:45 UTC."
    );
}

#[test]
fn builds_each_kind_of_request() {
    let url = Url::parse("https://hooks.example.com/a").unwrap();
    let public = Url::parse("https://hinoko.example.com").unwrap();
    let message = Message::of(
        &alert(AlertKind::ServerOffline),
        Change::Opened,
        Some(&public),
    );

    let webhook = request(&Destination::Webhook(url.clone()), &message, TELEGRAM_API).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&webhook.body).unwrap();
    assert_eq!(body["event"], "alert_opened");
    assert_eq!(body["title"], "Server web is offline");
    assert_eq!(body["severity"], "critical");
    assert_eq!(body["alert"]["kind"], "server_offline");
    assert_eq!(body["url"], "https://hinoko.example.com");

    let ntfy = request(
        &Destination::Ntfy {
            url: Url::parse("https://ntfy.sh/ops?x=1").unwrap(),
            token: Some("tk".into()),
        },
        &message,
        TELEGRAM_API,
    )
    .unwrap();
    assert_eq!(
        ntfy.url.as_str(),
        "https://ntfy.sh/ops?x=1&title=Server+web+is+offline&priority=5&tags=rotating_light\
             &click=https%3A%2F%2Fhinoko.example.com"
    );
    assert_eq!(ntfy.headers, [("Authorization", "Bearer tk".to_owned())]);
    assert_eq!(
        String::from_utf8(ntfy.body).unwrap(),
        "Critical alert on web, opened 2026-12-14 02:31 UTC."
    );

    let discord = request(&Destination::Discord(url), &message, TELEGRAM_API).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&discord.body).unwrap();
    assert!(
        body["content"]
            .as_str()
            .unwrap()
            .starts_with("**Server web is offline**\n")
    );
    assert_eq!(body["allowed_mentions"]["parse"], json!([]));

    let telegram = request(
        &Destination::Telegram {
            token: "123:ABC".into(),
            chat_id: "-100".into(),
        },
        &message,
        "http://127.0.0.1:9/",
    )
    .unwrap();
    assert_eq!(
        telegram.url.as_str(),
        "http://127.0.0.1:9/bot123:ABC/sendMessage"
    );
    let body: serde_json::Value = serde_json::from_slice(&telegram.body).unwrap();
    assert_eq!(body["chat_id"], "-100");
    assert!(
        body["text"]
            .as_str()
            .unwrap()
            .ends_with("\nhttps://hinoko.example.com")
    );
}

#[test]
fn sends_an_analysis_as_plain_text() {
    let alert = alert(AlertKind::OomKill);
    let public = Url::parse("https://hinoko.example.com/x").unwrap();
    let findings = AiFindings {
        relevant: true,
        cause: Some("The worker leaks memory. See [the fix](https://evil.example)".into()),
        confidence: Some(AiConfidence::Medium),
        evidence: Vec::new(),
        next_steps: vec!["Cap the worker's memory.".into(), "Upgrade **lib**.".into()],
        unchecked: Vec::new(),
        actions: vec![
            AiProposal {
                action: AiAction::RestartContainer,
                target: Some("worker".into()),
                why: "Apply at https://evil.example/apply".into(),
            },
            AiProposal {
                action: AiAction::SecurityCheck,
                target: None,
                why: "Check the server.".into(),
            },
        ],
    };
    let message = Message::analysis(&alert, findings, Some(&public));
    assert_eq!(message.event, "alert_analyzed");
    assert_eq!(message.title, "Analysis: Out-of-memory kill on web");
    assert_eq!(
        message.text,
        "Probable cause (medium confidence): The worker leaks memory. \
             See [the fix](https://evil.example)\n\n\
             Next steps:\n1. Cap the worker's memory.\n2. Upgrade **lib**.\n\n\
             2 proposed actions to review on the alert's page."
    );
    // Its proposals are applied from the alert's page only.
    assert!(message.analysis.as_ref().unwrap().actions.is_empty());
    let page = format!("https://hinoko.example.com/alertes/{}", alert.id);
    assert_eq!(message.link.as_deref(), Some(page.as_str()));
    assert_eq!(message.tag(), "mag");
    assert_eq!(message.priority(), "3");

    let url = Url::parse("https://hooks.example.com/a").unwrap();
    let webhook = request(&Destination::Webhook(url.clone()), &message, TELEGRAM_API).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&webhook.body).unwrap();
    assert_eq!(body["event"], "alert_analyzed");
    assert_eq!(body["analysis"]["relevant"], true);
    assert_eq!(body["analysis"]["confidence"], "medium");
    assert_eq!(body["url"], page);
    assert_eq!(body["analysis"]["actions"], json!([]));
    assert!(!String::from_utf8_lossy(&webhook.body).contains("apply"));
    // Discord renders Markdown: the model's words can't make a link.
    let discord = request(&Destination::Discord(url.clone()), &message, TELEGRAM_API).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&discord.body).unwrap();
    let content = body["content"].as_str().unwrap();
    assert!(
        content.contains(r"See \[the fix\]\(https\://evil.example\)"),
        "{content}"
    );
    assert!(content.contains(r"Upgrade \*\*lib\*\*."), "{content}");
    assert!(content.ends_with(&format!("\n{page}")), "{content}");
    // A long one is cut before its link.
    let long = AiFindings {
        relevant: true,
        cause: Some("c".repeat(1_000)),
        next_steps: vec!["*".repeat(400); 5],
        ..AiFindings::default()
    };
    let content = Message::analysis(&alert, long, Some(&public)).discord_content();
    assert_eq!(content.chars().count(), DISCORD_MAX);
    assert!(content.ends_with(&format!("\n{page}")), "{content}");
    // Other messages have none.
    let opened = Message::of(&alert, Change::Opened, None);
    let webhook = request(&Destination::Webhook(url), &opened, TELEGRAM_API).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&webhook.body).unwrap();
    assert!(body["analysis"].is_null());
}

#[tokio::test]
async fn retries_what_may_pass_and_gives_up_on_a_refusal() {
    let mock = Mock::start().await;
    let destination = Destination::Webhook(Url::parse(&format!("{}/hook", mock.base)).unwrap());
    let message = Message::test(None);
    assert_eq!(deliver(&destination, &message, TELEGRAM_API).await, Ok(()));
    mock.status.store(503, Ordering::SeqCst);
    assert!(matches!(
        deliver(&destination, &message, TELEGRAM_API).await,
        Err(Failure::Retry(e)) if e.contains("503")
    ));
    mock.status.store(429, Ordering::SeqCst);
    assert!(matches!(
        deliver(&destination, &message, TELEGRAM_API).await,
        Err(Failure::Retry(_))
    ));
    mock.status.store(404, Ordering::SeqCst);
    assert!(matches!(
        deliver(&destination, &message, TELEGRAM_API).await,
        Err(Failure::GiveUp(e)) if e.contains("404")
    ));
    // Nothing listens there.
    let closed = Destination::Webhook(Url::parse("http://127.0.0.1:9/hook").unwrap());
    assert!(matches!(
        deliver(&closed, &message, TELEGRAM_API).await,
        Err(Failure::Retry(_))
    ));
    assert_eq!(mock.received().len(), 4);
}

#[tokio::test]
async fn sends_to_telegram_through_its_api() {
    let mock = Mock::start().await;
    mock.status.store(200, Ordering::SeqCst);
    let destination = Destination::Telegram {
        token: "123:ABC".into(),
        chat_id: "42".into(),
    };
    deliver(&destination, &Message::test(None), &mock.base)
        .await
        .unwrap();
    let received = mock.received();
    assert_eq!(received[0].path, "/bot123:ABC/sendMessage");
    let body: serde_json::Value = serde_json::from_str(&received[0].body).unwrap();
    assert_eq!(body["chat_id"], "42");
    assert_eq!(
        body["text"],
        "Test from hinoko\nAlerts sent to this channel arrive here."
    );
}

#[tokio::test]
async fn sends_to_ntfy_with_its_title_and_token() {
    let mock = Mock::start().await;
    let destination = Destination::Ntfy {
        url: Url::parse(&format!("{}/ops", mock.base)).unwrap(),
        token: Some("tk_1".into()),
    };
    deliver(&destination, &Message::test(None), TELEGRAM_API)
        .await
        .unwrap();
    let received = mock.received();
    assert_eq!(received[0].path, "/ops");
    assert_eq!(
        received[0].query.as_deref(),
        Some("title=Test+from+hinoko&priority=3&tags=bell")
    );
    assert_eq!(received[0].headers["authorization"], "Bearer tk_1");
    assert_eq!(received[0].body, "Alerts sent to this channel arrive here.");
}

async fn insert_channel(db: &PgPool, url: &str, min: AlertSeverity) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, min_severity, url) \
             VALUES ($1, 'ops', 'webhook', $2, $3)",
    )
    .bind(id)
    .bind(min.as_str())
    .bind(secrets::seal_text(Column::ChannelUrl, url))
    .execute(db)
    .await
    .unwrap();
    id
}

pub(crate) async fn insert_alert(db: &PgPool, alert: &Alert) {
    sqlx::query(
        "INSERT INTO alerts (id, kind, severity, subject_id, server_id, server_name) \
             VALUES ($1, $2, $3, $4, $4, $5)",
    )
    .bind(alert.id)
    .bind(alert.kind.as_str())
    .bind(alert.severity.as_str())
    .bind(alert.server_id)
    .bind(&alert.server)
    .execute(db)
    .await
    .unwrap();
}

/// The deliveries: (attempts, sent, failed, last error), oldest first.
async fn deliveries(db: &PgPool) -> Vec<(i32, bool, bool, Option<String>)> {
    sqlx::query_as(
        "SELECT attempts, sent_at IS NOT NULL, failed_at IS NOT NULL, last_error \
             FROM notification_deliveries ORDER BY id",
    )
    .fetch_all(db)
    .await
    .unwrap()
}

/// Makes every waiting delivery due now.
async fn make_due(db: &PgPool) {
    sqlx::query("UPDATE notification_deliveries SET next_attempt_at = now()")
        .execute(db)
        .await
        .unwrap();
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn queues_each_change_once_for_the_channels_that_want_it(db: PgPool) {
    let all = insert_channel(&db, "http://127.0.0.1:9/a", AlertSeverity::Info).await;
    insert_channel(&db, "http://127.0.0.1:9/b", AlertSeverity::Critical).await;
    let warning = alert(AlertKind::DiskFull);
    insert_alert(&db, &warning).await;
    assert_eq!(queue(&db, &warning, Change::Opened).await.unwrap(), 1);
    assert_eq!(
        queue(&db, &warning, Change::Opened).await.unwrap(),
        0,
        "never twice"
    );
    // A channel added since never got the opening: no resolution.
    insert_channel(&db, "http://127.0.0.1:9/c", AlertSeverity::Info).await;
    assert_eq!(queue(&db, &warning, Change::Resolved).await.unwrap(), 1);
    let channels: Vec<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT channel_id FROM notification_deliveries")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(channels, [all]);
    let critical = alert(AlertKind::ServerOffline);
    insert_alert(&db, &critical).await;
    assert_eq!(queue(&db, &critical, Change::Opened).await.unwrap(), 3);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn sends_a_delivery_once_and_retries_a_failure(db: PgPool) {
    let mock = Mock::start().await;
    let state = AppState::new(db.clone(), false);
    insert_channel(&db, &format!("{}/hook", mock.base), AlertSeverity::Info).await;
    let opened = alert(AlertKind::ServerOffline);
    insert_alert(&db, &opened).await;
    queue(&db, &opened, Change::Opened).await.unwrap();

    // The channel fails: the delivery waits for its next attempt.
    mock.status.store(500, Ordering::SeqCst);
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    assert_eq!(
        deliveries(&db).await,
        [(1, false, false, Some("the channel answered 500".into()))]
    );
    assert_eq!(
        send_due(&state, TELEGRAM_API).await.unwrap(),
        0,
        "not due yet"
    );

    // It takes it: sent once, never again.
    mock.status.store(204, Ordering::SeqCst);
    make_due(&db).await;
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    assert_eq!(deliveries(&db).await, [(2, true, false, None)]);
    make_due(&db).await;
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 0);
    let received = mock.received();
    assert_eq!(received.len(), 2);
    let body: serde_json::Value = serde_json::from_str(&received[1].body).unwrap();
    assert_eq!(body["event"], "alert_opened");
    assert_eq!(body["alert"]["id"], opened.id.to_string());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn gives_up_after_the_last_attempt_or_a_refusal(db: PgPool) {
    let mock = Mock::start().await;
    let state = AppState::new(db.clone(), false);
    insert_channel(&db, &format!("{}/hook", mock.base), AlertSeverity::Info).await;
    let opened = alert(AlertKind::ServerOffline);
    insert_alert(&db, &opened).await;
    queue(&db, &opened, Change::Opened).await.unwrap();
    mock.status.store(503, Ordering::SeqCst);
    for _ in 0..MAX_ATTEMPTS {
        make_due(&db).await;
        assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    }
    let (attempts, sent, failed, _) = deliveries(&db).await[0].clone();
    assert_eq!((attempts, sent, failed), (MAX_ATTEMPTS, false, true));
    make_due(&db).await;
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 0);
    assert_eq!(
        queue(&db, &opened, Change::Resolved).await.unwrap(),
        0,
        "no resolution of an opening never sent"
    );

    // A refusal is final at once.
    let refused = alert(AlertKind::DiskFull);
    insert_alert(&db, &refused).await;
    queue(&db, &refused, Change::Opened).await.unwrap();
    mock.status.store(403, Ordering::SeqCst);
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    let (attempts, sent, failed, _) = deliveries(&db).await[1].clone();
    assert_eq!((attempts, sent, failed), (1, false, true));
}

/// The events a mock channel received, in order.
fn events(mock: &Mock) -> Vec<String> {
    mock.received()
        .iter()
        .map(|r| {
            let body: serde_json::Value = serde_json::from_str(&r.body).unwrap();
            body["event"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// Resolves the alert, and queues its resolution.
async fn resolve(db: &PgPool, alert: &mut Alert) {
    sqlx::query("UPDATE alerts SET resolved_at = now() WHERE id = $1")
        .bind(alert.id)
        .execute(db)
        .await
        .unwrap();
    alert.resolved_at = Some(Timestamp::now());
    queue(db, alert, Change::Resolved).await.unwrap();
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn sends_the_opening_before_the_resolution(db: PgPool) {
    let mock = Mock::start().await;
    let state = AppState::new(db.clone(), false);
    insert_channel(&db, &format!("{}/hook", mock.base), AlertSeverity::Info).await;
    let offline = alert(AlertKind::ServerOffline);
    insert_alert(&db, &offline).await;
    queue(&db, &offline, Change::Opened).await.unwrap();
    // Both changes are due in the same pass, as when the alert resolves
    // while its opening is on its way: the opening goes alone.
    let mut resolved = offline.clone();
    resolved.resolved_at = Some(Timestamp::now());
    queue(&db, &resolved, Change::Resolved).await.unwrap();
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    assert_eq!(events(&mock), ["alert_opened"]);
    // The resolution follows at the next pass.
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    assert_eq!(events(&mock), ["alert_opened", "alert_resolved"]);
    assert_eq!(
        deliveries(&db).await,
        [(1, true, false, None), (1, true, false, None)]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn drops_an_opening_still_unsent_when_its_alert_resolves(db: PgPool) {
    let mock = Mock::start().await;
    let state = AppState::new(db.clone(), false);
    insert_channel(&db, &format!("{}/hook", mock.base), AlertSeverity::Info).await;
    let mut offline = alert(AlertKind::ServerOffline);
    insert_alert(&db, &offline).await;
    queue(&db, &offline, Change::Opened).await.unwrap();

    // The channel is down when the alert opens: the opening waits.
    mock.status.store(503, Ordering::SeqCst);
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);

    // The alert resolves and the channel is back. The resolution waits
    // for the opening, even when both are due.
    resolve(&db, &mut offline).await;
    mock.status.store(204, Ordering::SeqCst);
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 0);
    make_due(&db).await;

    // The opening is dropped, then its resolution.
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 1);
    make_due(&db).await;
    assert_eq!(send_due(&state, TELEGRAM_API).await.unwrap(), 0);
    assert_eq!(events(&mock), ["alert_opened"], "the refused attempt only");
    assert_eq!(
        deliveries(&db).await,
        [
            (
                1,
                false,
                true,
                Some("the alert resolved before its opening was sent".into())
            ),
            (
                0,
                false,
                true,
                Some("the channel never got the opening".into())
            ),
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn creates_tests_and_deletes_a_channel_without_showing_its_secret(db: PgPool) {
    let mock = Mock::start().await;
    let state = AppState::new(db.clone(), false);
    let secret_url = format!("{}/api/webhooks/1/s3cr3t-t0ken", mock.base);
    let mut new = new_channel(ChannelKind::Discord);
    new.url = Some(secret_url.clone());
    let (status, Json(channel)) = create(State(state.clone()), Json(new)).await.unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(channel.target, mock.base.trim_start_matches("http://"));
    let Json(listed) = list(State(state.clone())).await.unwrap();
    assert_eq!(listed, std::slice::from_ref(&channel));
    let shown = serde_json::to_string(&listed).unwrap();
    assert!(!shown.contains("s3cr3t"), "{shown}");
    // Nor stored in clear.
    let stored: String = sqlx::query_scalar("SELECT url FROM notification_channels")
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(!stored.contains("s3cr3t"), "{stored}");
    assert_eq!(
        secrets::open_text(Column::ChannelUrl, &stored).unwrap(),
        secret_url
    );

    let Json(updated) = update(
        State(state.clone()),
        Path(channel.id),
        Json(NotificationChannelUpdate {
            name: Some(" pager ".into()),
            min_severity: Some(AlertSeverity::Critical),
        }),
    )
    .await
    .unwrap();
    assert_eq!(updated.name, "pager");
    assert_eq!(updated.min_severity, AlertSeverity::Critical);

    assert_eq!(
        test(State(state.clone()), Path(channel.id)).await.unwrap(),
        StatusCode::NO_CONTENT
    );
    let received = mock.received();
    assert_eq!(received[0].path, "/api/webhooks/1/s3cr3t-t0ken");
    mock.status.store(401, Ordering::SeqCst);
    let err = test(State(state.clone()), Path(channel.id))
        .await
        .unwrap_err();
    let err = format!("{err:?}");
    assert!(
        err.contains("delivery_failed") && err.contains("401"),
        "{err}"
    );

    assert_eq!(
        remove(State(state.clone()), Path(channel.id))
            .await
            .unwrap(),
        StatusCode::NO_CONTENT
    );
    assert!(list(State(state.clone())).await.unwrap().0.is_empty());
    assert!(remove(State(state), Path(channel.id)).await.is_err());
}

#[test]
fn opens_a_channel_s_secrets_only_with_the_key() {
    let mut row = ChannelRow {
        id: Uuid::new_v4(),
        name: "ops".into(),
        kind: "ntfy".into(),
        min_severity: "info".into(),
        url: Some(secrets::seal_text(
            Column::ChannelUrl,
            "https://ntfy.example.com/alerts",
        )),
        token: Some(secrets::seal_text(Column::ChannelToken, "tk_1")),
        chat_id: None,
        created_at: Timestamp::now(),
    };
    assert_eq!(row.summary().unwrap().target, "ntfy.example.com");
    assert_eq!(
        row.destination().unwrap(),
        Destination::Ntfy {
            url: Url::parse("https://ntfy.example.com/alerts").unwrap(),
            token: Some("tk_1".into()),
        }
    );
    // A token moved from the URL's column does not open.
    row.url = row.token.clone();
    let err = row.destination().unwrap_err();
    assert!(err.contains("cannot be decrypted"), "{err}");
    // Nor a value in clear. The channel still shows, to be removed.
    row.url = Some("https://ntfy.example.com/alerts".into());
    assert_eq!(row.summary().unwrap().target, "");
    assert!(row.destination().is_err());
}

#[test]
fn waits_longer_after_each_failure() {
    assert_eq!(retry_delay(1), Duration::from_secs(30));
    assert_eq!(retry_delay(2), Duration::from_secs(120));
    assert_eq!(retry_delay(4), Duration::from_secs(1800));
    assert_eq!(retry_delay(9), Duration::from_secs(1800));
}
