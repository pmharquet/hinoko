//! Notification channels: where alerts go outside the UI (a webhook, an ntfy
//! topic, Discord, Telegram), and the deliveries to them.
//!
//! When an alert opens, [`queue`] adds one delivery per channel that wants its
//! severity, in the alert's transaction; when it resolves, one per channel its
//! opening went to. A delivery is unique per channel, alert and change, so a
//! change is never sent twice. [`run_sender`] sends the due ones and retries a
//! failed one later with a growing delay, `MAX_ATTEMPTS` times at most.
//!
//! A relevant automatic analysis of an alert (`ai::auto`) goes as a second
//! message to the channels its opening went to.
//!
//! A channel gets an alert's changes in order: a resolution or an analysis
//! waits until the opening is sent or given up, and goes only after a sent
//! opening. An opening or an analysis still unsent when its alert resolves is
//! dropped. Messages are in English: the hub has no language of its own. An
//! analysis is in the language of the AI settings.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, patch, post},
};
use hinoko_protocol::{
    AiConfidence, AiFindings, Alert, AlertKind, AlertSeverity, ChannelKind, NewNotificationChannel,
    NotificationChannel, NotificationChannelUpdate, SecurityCheckId, Timestamp,
};
use serde_json::json;
use sqlx::{FromRow, PgExecutor, PgPool};
use time::macros::format_description;
use url::Url;
use uuid::Uuid;

use crate::{
    alerts,
    http::error::ApiError,
    secrets::{self, Column, Unreadable},
    state::AppState,
};

/// Time between two looks for due deliveries.
const SEND_EVERY: Duration = Duration::from_secs(5);
/// Connecting, sending and reading the status line, per attempt.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Attempts of a delivery before giving up.
pub const MAX_ATTEMPTS: i32 = 5;
/// Waits after the first, second… failed attempt.
const RETRY_DELAYS: [Duration; 4] = [
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
];
/// A delivery being sent is not picked again before this, should the hub
/// stop in the middle.
const LEASE: Duration = Duration::from_secs(2 * 60);
/// Deliveries sent per look.
const BATCH: i64 = 20;
const MAX_NAME_LEN: usize = 64;
const MAX_SECRET_LEN: usize = 2048;
const MAX_CHAT_ID_LEN: usize = 64;
/// Where Telegram bots are reached.
pub(crate) const TELEGRAM_API: &str = "https://api.telegram.org";
/// Longest message Discord takes.
const DISCORD_MAX: usize = 2000;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/notification-channels", get(list).post(create))
        .route("/notification-channels/{id}", patch(update).delete(remove))
        .route("/notification-channels/{id}/test", post(test))
}

// ---------------------------------------------------------------- channels

/// A channel as stored: its URL and token are encrypted.
#[derive(FromRow)]
struct ChannelRow {
    id: Uuid,
    name: String,
    kind: String,
    min_severity: String,
    url: Option<String>,
    token: Option<String>,
    chat_id: Option<String>,
    created_at: Timestamp,
}

macro_rules! channel_columns {
    () => {
        "id, name, kind, min_severity, url, token, chat_id, created_at"
    };
}

impl ChannelRow {
    fn url(&self) -> Result<Option<String>, Unreadable> {
        self.url
            .as_deref()
            .map(|url| secrets::open_text(Column::ChannelUrl, url))
            .transpose()
    }

    fn token(&self) -> Result<Option<String>, Unreadable> {
        self.token
            .as_deref()
            .map(|token| secrets::open_text(Column::ChannelToken, token))
            .transpose()
    }

    /// What the API shows: no secret. A channel of a kind this version does
    /// not know is skipped. One whose URL the key does not open shows no
    /// target, and can still be removed.
    fn summary(&self) -> Option<NotificationChannel> {
        let kind = ChannelKind::parse(&self.kind)?;
        let url = self.url().ok().flatten();
        Some(NotificationChannel {
            id: self.id,
            name: self.name.clone(),
            kind,
            min_severity: AlertSeverity::parse(&self.min_severity)?,
            target: target(kind, url.as_deref(), self.chat_id.as_deref()),
            created_at: self.created_at,
        })
    }

    fn destination(&self) -> Result<Destination, String> {
        let kind = ChannelKind::parse(&self.kind).ok_or("unknown channel kind")?;
        let url = || {
            self.url()
                .map_err(|err| err.to_string())?
                .and_then(|u| Url::parse(&u).ok())
                .ok_or_else(|| "the channel has no valid URL".to_owned())
        };
        let token = || self.token().map_err(|err| err.to_string());
        Ok(match kind {
            ChannelKind::Webhook => Destination::Webhook(url()?),
            ChannelKind::Discord => Destination::Discord(url()?),
            ChannelKind::Ntfy => Destination::Ntfy {
                url: url()?,
                token: token()?,
            },
            ChannelKind::Telegram => Destination::Telegram {
                token: token()?.ok_or("the channel has no bot token")?,
                chat_id: self.chat_id.clone().ok_or("the channel has no chat")?,
            },
        })
    }
}

/// Where a channel sends, without its secrets: the host of its URL (and its
/// port, when it says one), or the Telegram chat. A webhook's host name shows
/// its last two labels only, since some services put the secret in the
/// subdomain (`<id>.m.pipedream.net`).
fn target(kind: ChannelKind, url: Option<&str>, chat_id: Option<&str>) -> String {
    if kind == ChannelKind::Telegram {
        return chat_id.unwrap_or_default().to_owned();
    }
    let Some(url) = url.and_then(|u| Url::parse(u).ok()) else {
        return String::new();
    };
    let host = match url.host() {
        Some(url::Host::Domain(name)) if kind == ChannelKind::Webhook => {
            let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
            match labels.len() {
                0..=2 => name.to_owned(),
                n => format!("…{}", labels[n - 2..].join(".")),
            }
        }
        Some(host) => host.to_string(),
        None => return String::new(),
    };
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// Where a channel sends, with its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    Webhook(Url),
    Ntfy { url: Url, token: Option<String> },
    Discord(Url),
    Telegram { token: String, chat_id: String },
}

async fn list(State(state): State<AppState>) -> Result<Json<Vec<NotificationChannel>>, ApiError> {
    let rows: Vec<ChannelRow> = sqlx::query_as(concat!(
        "SELECT ",
        channel_columns!(),
        " FROM notification_channels ORDER BY created_at, id"
    ))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.iter().filter_map(ChannelRow::summary).collect()))
}

/// A channel's name: trimmed, 1 to `MAX_NAME_LEN` characters.
fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_channel_name",
        ));
    }
    Ok(name.to_owned())
}

/// An `http` or `https` URL with a host, without credentials or fragment.
/// An ntfy URL names its topic.
fn valid_url(url: Option<&str>, kind: ChannelKind) -> Result<String, ApiError> {
    let invalid = || ApiError::code(StatusCode::BAD_REQUEST, "invalid_channel_url");
    let text = url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or_else(invalid)?;
    if text.len() > MAX_SECRET_LEN {
        return Err(invalid());
    }
    let parsed = Url::parse(text).map_err(|_| invalid())?;
    let topic = parsed.path().trim_matches('/');
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || (kind == ChannelKind::Ntfy && (topic.is_empty() || topic.contains('/')))
    {
        return Err(invalid());
    }
    Ok(parsed.to_string())
}

/// A token sent in a URL path or a header: printable ASCII, no space.
fn valid_token(token: Option<&str>, required: bool) -> Result<Option<String>, ApiError> {
    let token = token.map(str::trim).filter(|t| !t.is_empty());
    match token {
        None if required => Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_channel_token",
        )),
        None => Ok(None),
        Some(t)
            if t.len() <= MAX_SECRET_LEN
                && t.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'?' && b != b'#') =>
        {
            Ok(Some(t.to_owned()))
        }
        Some(_) => Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_channel_token",
        )),
    }
}

/// A Telegram chat: its numeric id (negative for a group) or `@channel`.
fn valid_chat_id(chat_id: Option<&str>) -> Result<String, ApiError> {
    let chat = chat_id.map(str::trim).unwrap_or_default();
    let numeric = chat
        .strip_prefix('-')
        .unwrap_or(chat)
        .bytes()
        .all(|b| b.is_ascii_digit());
    let username = chat.strip_prefix('@').is_some_and(|name| {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    if chat.is_empty() || chat == "-" || chat.len() > MAX_CHAT_ID_LEN || !(numeric || username) {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "invalid_chat_id"));
    }
    Ok(chat.to_owned())
}

/// What a new channel stores: its URL, its token and its chat, in clear.
type Secrets = (Option<String>, Option<String>, Option<String>);

fn validate(new: &NewNotificationChannel) -> Result<(String, Secrets), ApiError> {
    let name = valid_name(&new.name)?;
    let secrets = match new.kind {
        ChannelKind::Webhook | ChannelKind::Discord => {
            (Some(valid_url(new.url.as_deref(), new.kind)?), None, None)
        }
        ChannelKind::Ntfy => (
            Some(valid_url(new.url.as_deref(), new.kind)?),
            valid_token(new.token.as_deref(), false)?,
            None,
        ),
        ChannelKind::Telegram => (
            None,
            valid_token(new.token.as_deref(), true)?,
            Some(valid_chat_id(new.chat_id.as_deref())?),
        ),
    };
    Ok((name, secrets))
}

async fn create(
    State(state): State<AppState>,
    Json(new): Json<NewNotificationChannel>,
) -> Result<(StatusCode, Json<NotificationChannel>), ApiError> {
    let (name, (url, token, chat_id)) = validate(&new)?;
    let row: ChannelRow = sqlx::query_as(concat!(
        r"
        INSERT INTO notification_channels (id, name, kind, min_severity, url, token, chat_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING ",
        channel_columns!()
    ))
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(new.kind.as_str())
    .bind(new.min_severity.as_str())
    .bind(url.map(|url| secrets::seal_text(Column::ChannelUrl, &url)))
    .bind(token.map(|token| secrets::seal_text(Column::ChannelToken, &token)))
    .bind(chat_id)
    .fetch_one(&state.db)
    .await?;
    let channel = row
        .summary()
        .ok_or_else(|| ApiError::internal("unreadable channel"))?;
    Ok((StatusCode::CREATED, Json(channel)))
}

async fn update(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(update): Json<NotificationChannelUpdate>,
) -> Result<Json<NotificationChannel>, ApiError> {
    let name = update.name.as_deref().map(valid_name).transpose()?;
    let row: Option<ChannelRow> = sqlx::query_as(concat!(
        r"
        UPDATE notification_channels
        SET name = COALESCE($2, name), min_severity = COALESCE($3, min_severity)
        WHERE id = $1
        RETURNING ",
        channel_columns!()
    ))
    .bind(id)
    .bind(name)
    .bind(update.min_severity.map(AlertSeverity::as_str))
    .fetch_optional(&state.db)
    .await?;
    let row = row.ok_or_else(ApiError::not_found)?;
    Ok(Json(
        row.summary()
            .ok_or_else(|| ApiError::internal("unreadable channel"))?,
    ))
}

/// Deletes the channel, and what was still to be sent to it.
async fn remove(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let done = sqlx::query("DELETE FROM notification_channels WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Sends a test message to the channel now: `502 delivery_failed` with what
/// went wrong when it does not take it.
async fn test(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<StatusCode, ApiError> {
    let row = get_channel(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let failed = |detail: String| {
        ApiError::code(StatusCode::BAD_GATEWAY, "delivery_failed").with_detail(detail)
    };
    let destination = row.destination().map_err(failed)?;
    let message = Message::test(state.public_url.as_ref());
    match deliver(&destination, &message, TELEGRAM_API).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(Failure::Retry(detail) | Failure::GiveUp(detail)) => Err(failed(detail)),
    }
}

async fn get_channel(db: &PgPool, id: Uuid) -> sqlx::Result<Option<ChannelRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        channel_columns!(),
        " FROM notification_channels WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await
}

// ---------------------------------------------------------------- messages

/// What an alert change is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Opened,
    Resolved,
    /// A relevant automatic analysis.
    Analyzed,
}

impl Change {
    fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Resolved => "resolved",
            Self::Analyzed => "analyzed",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Self::Opened, Self::Resolved, Self::Analyzed]
            .into_iter()
            .find(|c| c.as_str() == name)
    }
}

/// What a channel is sent.
#[derive(Debug, Clone)]
struct Message {
    /// `alert_opened`, `alert_resolved`, `alert_analyzed` or `test`.
    event: &'static str,
    title: String,
    text: String,
    severity: AlertSeverity,
    alert: Option<Alert>,
    /// The hub's address, when it knows its public one; the alert's page for
    /// an analysis.
    link: Option<String>,
    /// With `alert_analyzed`.
    analysis: Option<AiFindings>,
}

/// A time in a message: "2026-12-14 02:31 UTC".
fn when(at: Timestamp) -> String {
    at.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute] UTC"
    ))
}

/// A time from an alert's details, as a date: "2026-12-14".
fn day(details: &std::collections::BTreeMap<String, String>, key: &str) -> Option<String> {
    let at: Timestamp = details.get(key)?.parse().ok()?;
    Some(at.format(format_description!("[year]-[month]-[day]")))
}

/// What the alert says, in a short sentence without a final period.
pub fn summary(alert: &Alert) -> String {
    let server = alert.server.as_deref().unwrap_or("?");
    let project = alert.project.as_deref().unwrap_or("?");
    let domain = alert.domain.as_deref().unwrap_or("?");
    match alert.kind {
        AlertKind::ServerOffline => format!("Server {server} is offline"),
        AlertKind::DiskFull => match alert.details.get("percent") {
            Some(percent) => format!("Disk of {server} is {percent}% full"),
            None => format!("Disk of {server} is almost full"),
        },
        AlertKind::DomainDown => format!("Domain {domain} is down"),
        AlertKind::CertExpiring => match day(&alert.details, "expires_at") {
            Some(date) => format!("Certificate of {domain} expires on {date}"),
            None => format!("Certificate of {domain} expires soon"),
        },
        AlertKind::DeploymentFailed => format!("Deployment of {project} failed"),
        AlertKind::BackupStale => match day(&alert.details, "last_success") {
            Some(date) => format!("No backup of {project} succeeded since {date}"),
            None => format!("No backup of {project} succeeded yet"),
        },
        AlertKind::DomainErrors => match alert.details.get("percent") {
            Some(percent) => {
                format!("Domain {domain} answers {percent}% of requests with a server error")
            }
            None => format!("Domain {domain} answers many requests with a server error"),
        },
        AlertKind::SecurityCheckFailed => crate::servers::checklist::failure_summary(
            alert
                .details
                .get("check")
                .and_then(|c| SecurityCheckId::parse(c)),
            server,
        ),
        AlertKind::DiskFilling => match alert.details.get("days") {
            Some(days) if days == "1" => format!("Disk of {server} is full within a day"),
            Some(days) => format!("Disk of {server} is full in about {days} days"),
            None => format!("Disk of {server} is filling up"),
        },
        AlertKind::OomKill => {
            let what = match (alert.details.get("process"), alert.details.get("container")) {
                (Some(process), Some(container)) => format!(": {process} in {container}"),
                (Some(process), None) => format!(": {process}"),
                (None, Some(container)) => format!(": a process in {container}"),
                (None, None) => String::new(),
            };
            format!("Out-of-memory kill on {server}{what}")
        }
        AlertKind::CpuSteal => match alert.details.get("percent") {
            Some(percent) => format!("The host takes {percent}% of the CPU time of {server}"),
            None => format!("The host takes CPU time from {server}"),
        },
        AlertKind::AttackSpike => match alert.details.get("count") {
            Some(count) => format!("{count} attempts to get into {server} in the last hour"),
            None => format!("Far more attempts than usual to get into {server}"),
        },
        AlertKind::VulnerabilityExploited | AlertKind::VulnerabilityCritical => {
            crate::protection::vulnerabilities::summary(alert)
        }
        AlertKind::ScanOverdue => match day(&alert.details, "last_success") {
            Some(date) => format!("No vulnerability scan of {server} succeeded since {date}"),
            None => format!("No vulnerability scan of {server} succeeded yet"),
        },
    }
}

fn severity_name(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "Info",
        AlertSeverity::Warning => "Warning",
        AlertSeverity::Critical => "Critical",
    }
}

impl Message {
    fn of(alert: &Alert, change: Change, public_url: Option<&Url>) -> Self {
        let place = [alert.server.as_deref(), alert.project.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" / ");
        let (event, title, at) = match change {
            Change::Opened => ("alert_opened", summary(alert), alert.opened_at),
            Change::Resolved => (
                "alert_resolved",
                format!("Resolved: {}", summary(alert)),
                alert.resolved_at.unwrap_or(alert.opened_at),
            ),
            Change::Analyzed => (
                "alert_analyzed",
                format!("Analysis: {}", summary(alert)),
                alert.opened_at,
            ),
        };
        let text = format!(
            "{} alert on {place}, {} {}.",
            severity_name(alert.severity),
            change.as_str(),
            when(at)
        );
        Self {
            event,
            title,
            text,
            severity: alert.severity,
            alert: Some(alert.clone()),
            link: public_url.map(|u| u.origin().ascii_serialization()),
            analysis: None,
        }
    }

    /// What a relevant analysis found: its cause and next steps, which the
    /// model wrote, sent as plain text. Its proposed actions are only
    /// counted: they are applied from the alert's page, never from a message.
    fn analysis(alert: &Alert, mut findings: AiFindings, public_url: Option<&Url>) -> Self {
        let proposed = std::mem::take(&mut findings.actions).len();
        let mut parts = Vec::new();
        if let Some(cause) = &findings.cause {
            let confidence = match findings.confidence {
                Some(AiConfidence::Low) => " (low confidence)",
                Some(AiConfidence::Medium) => " (medium confidence)",
                Some(AiConfidence::High) => " (high confidence)",
                None => "",
            };
            parts.push(format!("Probable cause{confidence}: {cause}"));
        }
        if !findings.next_steps.is_empty() {
            let steps: Vec<String> = (1..)
                .zip(&findings.next_steps)
                .map(|(n, step)| format!("{n}. {step}"))
                .collect();
            parts.push(format!("Next steps:\n{}", steps.join("\n")));
        }
        match proposed {
            0 => {}
            1 => parts.push("1 proposed action to review on the alert's page.".into()),
            n => parts.push(format!(
                "{n} proposed actions to review on the alert's page."
            )),
        }
        let mut message = Self::of(alert, Change::Analyzed, public_url);
        message.text = parts.join("\n\n");
        message.link = public_url
            .map(|u| format!("{}/alertes/{}", u.origin().ascii_serialization(), alert.id));
        message.analysis = Some(findings);
        message
    }

    fn test(public_url: Option<&Url>) -> Self {
        Self {
            event: "test",
            title: "Test from hinoko".into(),
            text: "Alerts sent to this channel arrive here.".into(),
            severity: AlertSeverity::Info,
            alert: None,
            link: public_url.map(|u| u.origin().ascii_serialization()),
            analysis: None,
        }
    }

    /// The text with the link, if any, on its own line.
    fn body(&self) -> String {
        self.body_of(&self.text)
    }

    fn body_of(&self, text: &str) -> String {
        match &self.link {
            Some(link) => format!("{text}\n{link}"),
            None => text.to_owned(),
        }
    }

    /// What Discord gets, within `DISCORD_MAX`: the title in bold, the text,
    /// then the link, which a long text never cuts. Discord renders Markdown:
    /// the model's text of an analysis is escaped, so it can't hide a link
    /// behind other words.
    fn discord_content(&self) -> String {
        let mut text = String::with_capacity(self.text.len());
        for c in self.text.chars() {
            if self.analysis.is_some() && "\\*_~`|>[]()#-<:".contains(c) {
                text.push('\\');
            }
            text.push(c);
        }
        let link = self.body_of("");
        let room = DISCORD_MAX.saturating_sub(link.chars().count());
        format!(
            "{}{link}",
            clip(&format!("**{}**\n{text}", self.title), room)
        )
    }

    /// ntfy's priority: 5 for a critical alert opening, 4 for a warning, the
    /// default 3 otherwise.
    fn priority(&self) -> &'static str {
        match (self.event, self.severity) {
            ("alert_opened", AlertSeverity::Critical) => "5",
            ("alert_opened", AlertSeverity::Warning) => "4",
            _ => "3",
        }
    }

    /// ntfy's tag, shown as an emoji.
    fn tag(&self) -> &'static str {
        match (self.event, self.severity) {
            ("alert_opened", AlertSeverity::Critical) => "rotating_light",
            ("alert_opened", AlertSeverity::Warning) => "warning",
            ("alert_opened", AlertSeverity::Info) => "information_source",
            ("alert_resolved", _) => "white_check_mark",
            ("alert_analyzed", _) => "mag",
            _ => "bell",
        }
    }
}

/// The first `max` characters of `text`.
fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// A request to send.
#[derive(Debug)]
struct Request {
    url: Url,
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

/// What to post to `destination` for `message`; Telegram's API is at `telegram_api`.
fn request(
    destination: &Destination,
    message: &Message,
    telegram_api: &str,
) -> Result<Request, String> {
    const JSON: &str = "application/json";
    Ok(match destination {
        Destination::Webhook(url) => Request {
            url: url.clone(),
            content_type: JSON,
            headers: Vec::new(),
            body: json!({
                "event": message.event,
                "title": message.title,
                "text": message.text,
                "severity": message.severity,
                "alert": message.alert,
                "analysis": message.analysis,
                "url": message.link,
            })
            .to_string()
            .into_bytes(),
        },
        Destination::Ntfy { url, token } => {
            let mut url = url.clone();
            url.query_pairs_mut()
                .append_pair("title", &message.title)
                .append_pair("priority", message.priority())
                .append_pair("tags", message.tag());
            if let Some(link) = &message.link {
                url.query_pairs_mut().append_pair("click", link);
            }
            Request {
                url,
                content_type: "text/plain; charset=utf-8",
                headers: token
                    .iter()
                    .map(|t| ("Authorization", format!("Bearer {t}")))
                    .collect(),
                body: message.text.clone().into_bytes(),
            }
        }
        Destination::Discord(url) => Request {
            url: url.clone(),
            content_type: JSON,
            headers: Vec::new(),
            body: json!({
                "content": message.discord_content(),
                "username": "hinoko",
                // Names in a message never ping anyone.
                "allowed_mentions": { "parse": [] },
            })
            .to_string()
            .into_bytes(),
        },
        Destination::Telegram { token, chat_id } => {
            let url = Url::parse(&format!(
                "{}/bot{token}/sendMessage",
                telegram_api.trim_end_matches('/')
            ))
            .map_err(|_| "the bot token is not valid".to_owned())?;
            Request {
                url,
                content_type: JSON,
                headers: Vec::new(),
                body: json!({
                    "chat_id": chat_id,
                    "text": format!("{}\n{}", message.title, message.body()),
                    "disable_web_page_preview": true,
                })
                .to_string()
                .into_bytes(),
            }
        }
    })
}

/// Why a delivery failed: worth another try later, or not.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Retry(String),
    GiveUp(String),
}

/// Sends `message`. A refusal (a 4xx status, but for 408 and 429) is final;
/// no answer or a server error may pass.
async fn deliver(
    destination: &Destination,
    message: &Message,
    telegram_api: &str,
) -> Result<(), Failure> {
    let request = request(destination, message, telegram_api).map_err(Failure::GiveUp)?;
    let headers: Vec<(&str, &str)> = request
        .headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let sent =
        crate::http::outbound::post(&request.url, request.content_type, &headers, &request.body);
    match tokio::time::timeout(ATTEMPT_TIMEOUT, sent).await {
        Ok(Ok(status)) if (200..300).contains(&status) => Ok(()),
        Ok(Ok(status)) if status < 500 && status != 408 && status != 429 => {
            Err(Failure::GiveUp(format!("the channel answered {status}")))
        }
        Ok(Ok(status)) => Err(Failure::Retry(format!("the channel answered {status}"))),
        Ok(Err(err)) => Err(Failure::Retry(err.to_string())),
        Err(_) => Err(Failure::Retry(format!(
            "no answer within {} s",
            ATTEMPT_TIMEOUT.as_secs()
        ))),
    }
}

// ---------------------------------------------------------------- deliveries

/// Queues the alert's opening for every channel that wants its severity, or
/// its resolution or analysis for every channel the opening went to or is
/// still going to. Queuing the same change again adds nothing.
pub async fn queue<'e>(
    db: impl PgExecutor<'e>,
    alert: &Alert,
    change: Change,
) -> sqlx::Result<u64> {
    let done = match change {
        Change::Opened => {
            let wanted: Vec<&str> = AlertSeverity::ALL
                .into_iter()
                .filter(|s| *s <= alert.severity)
                .map(AlertSeverity::as_str)
                .collect();
            sqlx::query(
                r"
                INSERT INTO notification_deliveries (channel_id, alert_id, event)
                SELECT id, $1, 'opened' FROM notification_channels WHERE min_severity = ANY($2)
                ON CONFLICT (channel_id, alert_id, event) DO NOTHING",
            )
            .bind(alert.id)
            .bind(&wanted)
            .execute(db)
            .await?
        }
        Change::Resolved | Change::Analyzed => {
            sqlx::query(
                r"
                INSERT INTO notification_deliveries (channel_id, alert_id, event)
                SELECT channel_id, alert_id, $2 FROM notification_deliveries
                WHERE alert_id = $1 AND event = 'opened' AND failed_at IS NULL
                ON CONFLICT (channel_id, alert_id, event) DO NOTHING",
            )
            .bind(alert.id)
            .bind(change.as_str())
            .execute(db)
            .await?
        }
    };
    Ok(done.rows_affected())
}

/// A delivery to send now.
#[derive(FromRow)]
struct Due {
    id: i64,
    channel_id: Uuid,
    alert_id: Uuid,
    event: String,
    attempts: i32,
}

/// Takes the due deliveries, counting this attempt, and puts them out of
/// reach for `LEASE`. A resolution or an analysis is not due while its
/// opening to the same channel waits, so they never go out of order or at
/// once.
async fn claim(db: &PgPool) -> sqlx::Result<Vec<Due>> {
    sqlx::query_as(
        r"
        WITH due AS (
            SELECT d.id FROM notification_deliveries d
            WHERE d.sent_at IS NULL AND d.failed_at IS NULL AND d.next_attempt_at <= now()
              AND NOT (d.event <> 'opened' AND EXISTS (
                  SELECT 1 FROM notification_deliveries o
                  WHERE o.channel_id = d.channel_id AND o.alert_id = d.alert_id
                    AND o.event = 'opened' AND o.sent_at IS NULL AND o.failed_at IS NULL
              ))
            ORDER BY d.id LIMIT $1
            FOR UPDATE OF d SKIP LOCKED
        )
        UPDATE notification_deliveries d
        SET attempts = d.attempts + 1, next_attempt_at = now() + make_interval(secs => $2)
        FROM due WHERE d.id = due.id
        RETURNING d.id, d.channel_id, d.alert_id, d.event, d.attempts",
    )
    .bind(BATCH)
    .bind(LEASE.as_secs_f64())
    .fetch_all(db)
    .await
}

/// The wait after the `attempts`-th failed attempt.
fn retry_delay(attempts: i32) -> Duration {
    let index = usize::try_from(attempts.max(1) - 1).unwrap_or(0);
    RETRY_DELAYS[index.min(RETRY_DELAYS.len() - 1)]
}

/// Why a claimed change is no longer worth sending, if it is not: an opening
/// sent after its alert resolved would leave the channel saying it is open,
/// an analysis is no use once its alert resolved, and a resolution or an
/// analysis is news only to a channel that got the opening.
async fn outdated(
    db: &PgPool,
    due: &Due,
    alert: &Alert,
    change: Change,
) -> sqlx::Result<Option<&'static str>> {
    Ok(match change {
        Change::Opened => alert
            .resolved_at
            .is_some()
            .then_some("the alert resolved before its opening was sent"),
        Change::Analyzed if alert.resolved_at.is_some() => {
            Some("the alert resolved before its analysis was sent")
        }
        Change::Resolved | Change::Analyzed => {
            let opening_sent: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM notification_deliveries \
                 WHERE channel_id = $1 AND alert_id = $2 AND event = 'opened' \
                 AND sent_at IS NOT NULL)",
            )
            .bind(due.channel_id)
            .bind(due.alert_id)
            .fetch_one(db)
            .await?;
            (!opening_sent).then_some("the channel never got the opening")
        }
    })
}

/// Sends one claimed delivery and records how it went.
async fn send(state: &AppState, due: Due, telegram_api: &str) -> sqlx::Result<()> {
    let channel = get_channel(&state.db, due.channel_id).await?;
    let alert = alerts::get_alert(&state.db, due.alert_id).await?;
    let outcome = match (channel, alert, Change::parse(&due.event)) {
        (Some(channel), Some(alert), Some(change)) => {
            if let Some(reason) = outdated(&state.db, &due, &alert, change).await? {
                tracing::debug!(channel = %due.channel_id, alert = %due.alert_id, reason,
                    "notification dropped");
                // Not an attempt: the claim's count is taken back.
                sqlx::query(
                    "UPDATE notification_deliveries \
                     SET failed_at = now(), last_error = $2, attempts = attempts - 1 \
                     WHERE id = $1",
                )
                .bind(due.id)
                .bind(reason)
                .execute(&state.db)
                .await?;
                return Ok(());
            }
            let public_url = state.public_url.as_ref();
            let message = match change {
                Change::Analyzed => analysis_of(&state.db, alert.id)
                    .await?
                    .map(|findings| Message::analysis(&alert, findings, public_url)),
                _ => Some(Message::of(&alert, change, public_url)),
            };
            match (message, channel.destination()) {
                (Some(message), Ok(destination)) => {
                    deliver(&destination, &message, telegram_api).await
                }
                (None, _) => Err(Failure::GiveUp("the analysis is gone".into())),
                (_, Err(err)) => Err(Failure::GiveUp(err)),
            }
        }
        // Deleted meanwhile, or written by a newer hub.
        _ => Err(Failure::GiveUp("nothing to send".into())),
    };
    match outcome {
        Ok(()) => {
            sqlx::query(
                "UPDATE notification_deliveries SET sent_at = now(), last_error = NULL WHERE id = $1",
            )
            .bind(due.id)
            .execute(&state.db)
            .await?;
        }
        Err(Failure::Retry(error)) if due.attempts < MAX_ATTEMPTS => {
            sqlx::query(
                "UPDATE notification_deliveries \
                 SET next_attempt_at = now() + make_interval(secs => $2), last_error = $3 \
                 WHERE id = $1",
            )
            .bind(due.id)
            .bind(retry_delay(due.attempts).as_secs_f64())
            .bind(&error)
            .execute(&state.db)
            .await?;
        }
        Err(Failure::Retry(error) | Failure::GiveUp(error)) => {
            tracing::warn!(channel = %due.channel_id, alert = %due.alert_id, %error,
                attempts = due.attempts, "notification not sent");
            sqlx::query(
                "UPDATE notification_deliveries SET failed_at = now(), last_error = $2 WHERE id = $1",
            )
            .bind(due.id)
            .bind(&error)
            .execute(&state.db)
            .await?;
        }
    }
    Ok(())
}

/// What the alert's newest relevant automatic analysis found.
async fn analysis_of(db: &PgPool, alert_id: Uuid) -> sqlx::Result<Option<AiFindings>> {
    let findings: Option<sqlx::types::Json<AiFindings>> = sqlx::query_scalar(
        "SELECT findings FROM ai_analyses WHERE alert_id = $1 AND automatic \
         AND status = 'done' AND findings ->> 'relevant' = 'true' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(alert_id)
    .fetch_optional(db)
    .await?;
    Ok(findings.map(|f| f.0))
}

/// Sends the due deliveries, a batch at once; how many were tried.
pub(crate) async fn send_due(state: &AppState, telegram_api: &str) -> sqlx::Result<usize> {
    let due = claim(&state.db).await?;
    let count = due.len();
    let sends = due.into_iter().map(|d| send(state, d, telegram_api));
    for result in futures_util::future::join_all(sends).await {
        result?;
    }
    Ok(count)
}

/// Sends the due deliveries every `SEND_EVERY`.
pub async fn run_sender(state: AppState) {
    let mut tick = tokio::time::interval(SEND_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if let Err(err) = send_due(&state, TELEGRAM_API).await {
            tracing::warn!(%err, "cannot send notifications");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
