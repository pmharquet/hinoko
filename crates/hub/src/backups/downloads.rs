//! Downloads of a backup's file, a project's or the hub's database's.
//!
//! Backups hold secrets: the account's password, typed again, gives a link
//! (`DownloadLink`) for that account only, valid once and for a minute. The
//! browser follows it, and the hub streams the file from the agent that keeps
//! it, one chunk at a time: a chunk is asked for once the browser took the
//! previous one, so a slow download holds the agent back rather than filling
//! the hub's memory. The file never stays on the hub.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use hinoko_protocol::{
    ActivityKind, AgentError, AgentReply, AgentRequest, BackupDownload, BackupStatus, DownloadLink,
    Timestamp,
};
use time::{format_description::BorrowedFormatItem, macros::format_description};
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    agents::{
        self,
        link::{AgentLink, RequestError},
    },
    auth::{self, CurrentUser},
    backups,
    http::error::ApiError,
    hub_backups, projects,
    state::AppState,
};

/// How long a download link stays valid.
const LINK_LIFETIME: Duration = Duration::from_secs(60);
/// When a backup was taken, at the start of its file's name, in UTC.
const FILE_STAMP: &[BorrowedFormatItem<'_>] =
    format_description!("[year][month][day]-[hour][minute][second]");
/// Most links waiting to be followed.
const MAX_LINKS: usize = 100;
/// Bytes asked of the agent at once.
const CHUNK: u32 = 1 << 20;
/// Longest wait for a chunk.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/backups/{id}/download", post(project_link))
        .route("/hub-backups/{id}/download", post(hub_link))
        .route("/backups/downloads/{token}", get(download))
}

/// What a link downloads, and for whom.
#[derive(Debug, Clone)]
struct Ticket {
    user_id: Uuid,
    server_id: Uuid,
    /// The file, on the server.
    archive: String,
    /// The name the browser saves it under.
    filename: String,
    /// The project backed up; none for the hub's database.
    project_id: Option<Uuid>,
    taken_at: Timestamp,
    expires: Instant,
}

/// The links given and not followed yet, by token.
#[derive(Debug, Default)]
pub struct Downloads {
    tickets: Mutex<HashMap<String, Ticket>>,
}

impl Downloads {
    /// A new link's token; the oldest links go past `MAX_LINKS`.
    fn issue(&self, ticket: Ticket) -> String {
        let mut tickets = self.tickets.lock().expect("downloads lock poisoned");
        let now = Instant::now();
        tickets.retain(|_, t| t.expires > now);
        while tickets.len() >= MAX_LINKS {
            let Some(oldest) = tickets
                .iter()
                .min_by_key(|(_, t)| t.expires)
                .map(|(token, _)| token.clone())
            else {
                break;
            };
            tickets.remove(&oldest);
        }
        let token = auth::new_token();
        tickets.insert(token.clone(), ticket);
        token
    }

    /// What the link downloads, once: for the account it was given to, before it expires.
    fn take(&self, token: &str, user_id: Uuid) -> Option<Ticket> {
        let mut tickets = self.tickets.lock().expect("downloads lock poisoned");
        let ticket = tickets.get(token)?;
        if ticket.user_id != user_id {
            return None;
        }
        tickets.remove(token).filter(|t| t.expires > Instant::now())
    }
}

// ---------------------------------------------------------------- routes

/// A link to download a project's backup.
async fn project_link(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<BackupDownload>,
) -> Result<Json<DownloadLink>, ApiError> {
    auth::confirm_password(&state, &user, body.password).await?;
    let backup = backups::get_backup(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (BackupStatus::Succeeded, Some(archive)) = (backup.status, backup.location) else {
        return Err(ApiError::code(StatusCode::CONFLICT, "backup_unavailable"));
    };
    let project = projects::get_project(&state.db, backup.project_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let filename = format!(
        "hinoko-{}-{}.tar.gz",
        file_part(&project.name),
        backup.started_at.format(FILE_STAMP)
    );
    link(
        &state,
        Ticket {
            user_id: user.id,
            server_id: project.server_id,
            archive,
            filename,
            project_id: Some(project.id),
            taken_at: backup.started_at,
            expires: Instant::now() + LINK_LIFETIME,
        },
    )
}

/// A link to download a backup of the hub's database.
async fn hub_link(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<BackupDownload>,
) -> Result<Json<DownloadLink>, ApiError> {
    auth::confirm_password(&state, &user, body.password).await?;
    let backup = hub_backups::get_backup(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (BackupStatus::Succeeded, Some(archive), Some(server_id)) =
        (backup.status, backup.location, backup.server_id)
    else {
        return Err(ApiError::code(StatusCode::CONFLICT, "backup_unavailable"));
    };
    let filename = format!("hinoko-hub-{}.dump", backup.started_at.format(FILE_STAMP));
    link(
        &state,
        Ticket {
            user_id: user.id,
            server_id,
            archive,
            filename,
            project_id: None,
            taken_at: backup.started_at,
            expires: Instant::now() + LINK_LIFETIME,
        },
    )
}

/// A link for `ticket`, once its server can send the file.
fn link(state: &AppState, ticket: Ticket) -> Result<Json<DownloadLink>, ApiError> {
    agents::reply::connected(state, ticket.server_id)?;
    if !state.proxies.capabilities(ticket.server_id).backup_files {
        return Err(ApiError::code(StatusCode::CONFLICT, "agent_outdated"));
    }
    let token = state.downloads.issue(ticket);
    Ok(Json(DownloadLink {
        url: format!("/api/backups/downloads/{token}"),
    }))
}

/// The file of a link, streamed from its server.
async fn download(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(token): Path<String>,
) -> Result<Response, ApiError> {
    let ticket = state
        .downloads
        .take(&token, user.id)
        .ok_or_else(ApiError::not_found)?;
    let link = agents::reply::connected(&state, ticket.server_id)?;
    // The first chunk before answering: a file gone is an error, not a broken download.
    let (first, size) = read(&link, &ticket.archive, 0)
        .await
        .map_err(ReadError::into_api)?;
    let entry = Entry::new(ActivityKind::BackupDownloaded)
        .server(ticket.server_id)
        .user(user.id)
        .detail(
            "backup_at",
            ticket.taken_at.truncate(time::Duration::SECOND).to_string(),
        );
    let entry = match ticket.project_id {
        Some(project_id) => entry.project(project_id),
        None => entry.detail("hub", "true"),
    };
    activity::record(&state, entry).await;

    let offset = first.len() as u64;
    let archive = ticket.archive.clone();
    let rest = futures_util::stream::try_unfold(offset, move |offset| {
        let (link, archive) = (link.clone(), archive.clone());
        async move {
            if offset >= size {
                return Ok(None);
            }
            let (mut data, _) = read(&link, &archive, offset).await.map_err(|err| {
                tracing::warn!(%archive, error = %err.message(), "a backup download stopped");
                std::io::Error::other(err.message())
            })?;
            if data.is_empty() {
                return Err(std::io::Error::other("the file got shorter"));
            }
            // Never past the length announced, even if the file grew.
            data.truncate(usize::try_from(size - offset).unwrap_or(usize::MAX));
            let next = offset + data.len() as u64;
            Ok(Some((Bytes::from(data), next)))
        }
    });
    let body = Body::from_stream(futures_util::StreamExt::chain(
        futures_util::stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(first)) }),
        rest,
    ));
    let disposition =
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", ticket.filename))
            .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "bad file name"))?;
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CONTENT_LENGTH, size)
        .header(header::CACHE_CONTROL, "no-store")
        .body(body)
        .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))
}

/// Why a chunk could not be read.
#[derive(Debug)]
enum ReadError {
    Offline,
    TimedOut,
    Gone,
    Failed(String),
}

impl ReadError {
    fn into_api(self) -> ApiError {
        match self {
            Self::Offline => ApiError::code(StatusCode::CONFLICT, "server_offline"),
            Self::TimedOut => ApiError::code(StatusCode::GATEWAY_TIMEOUT, "timeout"),
            Self::Gone => ApiError::code(StatusCode::CONFLICT, "backup_unavailable"),
            Self::Failed(message) => {
                ApiError::code(StatusCode::BAD_GATEWAY, "agent_failed").with_detail(message)
            }
        }
    }

    fn message(&self) -> String {
        match self {
            Self::Offline => "the server went offline".to_owned(),
            Self::TimedOut => "the server took too long".to_owned(),
            Self::Gone => "the file is gone".to_owned(),
            Self::Failed(message) => message.clone(),
        }
    }
}

/// A chunk of `archive` from `offset`, and the file's size.
async fn read(
    link: &Arc<AgentLink>,
    archive: &str,
    offset: u64,
) -> Result<(Vec<u8>, u64), ReadError> {
    let request = AgentRequest::ReadBackup {
        archive: archive.to_owned(),
        offset,
        length: CHUNK,
    };
    match link.request(request, CHUNK_TIMEOUT).await {
        Ok(AgentReply::BackupChunk { data, size }) => Ok((data, size)),
        Ok(AgentReply::Error {
            code: AgentError::NotFound,
            ..
        }) => Err(ReadError::Gone),
        Ok(AgentReply::Error { message, .. }) => Err(ReadError::Failed(message)),
        Ok(other) => Err(ReadError::Failed(format!("unexpected answer: {other:?}"))),
        Err(RequestError::Disconnected) => Err(ReadError::Offline),
        Err(RequestError::TimedOut) => Err(ReadError::TimedOut),
    }
}

/// A project's name as part of a file name: letters, digits, `-`, `_` and `.`.
fn file_part(name: &str) -> String {
    let part: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let part = part.trim_matches(|c| c == '-' || c == '.');
    if part.is_empty() {
        "project".to_owned()
    } else {
        part.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::HubMessage;
    use tokio::sync::mpsc;

    use super::*;

    fn ticket(user_id: Uuid, expires: Instant) -> Ticket {
        Ticket {
            user_id,
            server_id: Uuid::new_v4(),
            archive: "/var/backups/hinoko/hub/a.dump".into(),
            filename: "hinoko-hub-20261214-030000.dump".into(),
            project_id: None,
            taken_at: Timestamp::now(),
            expires,
        }
    }

    #[test]
    fn a_link_works_once_for_its_account_only() {
        let downloads = Downloads::default();
        let (ada, bob) = (Uuid::new_v4(), Uuid::new_v4());
        let token = downloads.issue(ticket(ada, Instant::now() + LINK_LIFETIME));
        assert!(downloads.take(&token, bob).is_none(), "another account");
        assert!(downloads.take(&token, ada).is_some());
        assert!(downloads.take(&token, ada).is_none(), "used already");
        assert!(downloads.take("nope", ada).is_none());
    }

    #[test]
    fn an_expired_link_works_no_more() {
        let downloads = Downloads::default();
        let ada = Uuid::new_v4();
        let token = downloads.issue(ticket(ada, Instant::now()));
        std::thread::sleep(Duration::from_millis(5));
        assert!(downloads.take(&token, ada).is_none());
    }

    #[test]
    fn keeps_a_bounded_number_of_links() {
        let downloads = Downloads::default();
        let ada = Uuid::new_v4();
        let first = downloads.issue(ticket(ada, Instant::now() + LINK_LIFETIME));
        for _ in 0..MAX_LINKS {
            downloads.issue(ticket(ada, Instant::now() + LINK_LIFETIME));
        }
        assert_eq!(downloads.tickets.lock().unwrap().len(), MAX_LINKS);
        assert!(downloads.take(&first, ada).is_none(), "the oldest went");
    }

    #[test]
    fn names_the_file_after_the_project() {
        assert_eq!(file_part("my app"), "my-app");
        assert_eq!(file_part("../etc\"x"), "etc-x");
        assert_eq!(file_part("日本"), "project");
    }

    /// An agent that sends `file` in chunks of `chunk` bytes.
    fn agent_with(file: Vec<u8>, chunk: usize) -> Arc<AgentLink> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(tx));
        let answering = link.clone();
        tokio::spawn(async move {
            while let Some(HubMessage::Request { id, request }) = rx.recv().await {
                let reply = match request {
                    AgentRequest::ReadBackup { offset, .. } => {
                        let start = usize::try_from(offset).unwrap().min(file.len());
                        let end = (start + chunk).min(file.len());
                        AgentReply::BackupChunk {
                            data: file[start..end].to_vec(),
                            size: file.len() as u64,
                        }
                    }
                    _ => AgentReply::Error {
                        code: AgentError::NotFound,
                        message: "gone".into(),
                    },
                };
                answering.resolve(id, reply);
            }
        });
        link
    }

    #[tokio::test]
    async fn reads_a_file_by_chunks() {
        let file: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
        let link = agent_with(file.clone(), 4_096);
        let (first, size) = read(&link, "/var/backups/hinoko/hub/a.dump", 0)
            .await
            .unwrap();
        assert_eq!((first.len(), size), (4_096, 10_000));
        let (last, _) = read(&link, "/var/backups/hinoko/hub/a.dump", 8_192)
            .await
            .unwrap();
        assert_eq!(last, file[8_192..]);
    }
}
