//! The activity journal: what happened on the hub, newest first.
//!
//! Features write to it with [`record`], which stores the entry and sends it
//! to the web clients as a [`LiveEvent::Activity`]:
//!
//! ```ignore
//! activity::record(
//!     &state,
//!     Entry::new(ActivityKind::ProjectAdded)
//!         .server(project.server_id)
//!         .project(project.id)
//!         .user(user.id)
//!         .detail("path", &project.path),
//! )
//! .await;
//! ```
//!
//! To add a kind: a variant of `ActivityKind` (protocol crate) and one entry
//! in `web/src/activity/kinds.ts` (icon, tone, message), plus its translations.
//!
//! Server and project names are copied into the entry, so it still reads well
//! once the server or project is gone; pass them explicitly (`server_named`,
//! `project_named`) when recording the removal of one.

use std::{collections::BTreeMap, time::Duration};

use axum::{
    Extension, Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
};
use hinoko_protocol::{
    ActivityEntry, ActivityKind, ActivityPage, ActivityUnread, LiveEvent, Timestamp,
};
use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{accounts::auth::CurrentUser, http::error::ApiError, state::AppState};

/// How long entries are kept.
pub const RETENTION: time::Duration = time::Duration::days(90);
/// Entries per page when the client does not ask for a number.
const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 200;
/// How long a server must stay disconnected to count as offline: an agent
/// that drops and reconnects within it leaves no trace.
const OFFLINE_GRACE: Duration = Duration::from_secs(30);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/activity", get(list))
        .route("/activity/unread", get(unread))
        .route("/activity/seen", post(mark_seen))
}

/// An entry to record. Build it with [`Entry::new`] and the builder methods.
#[derive(Debug, Clone)]
pub struct Entry {
    pub kind: ActivityKind,
    pub server: Option<Subject>,
    pub project: Option<Subject>,
    pub user: Option<Uuid>,
    pub details: BTreeMap<String, String>,
}

/// A server or project an entry is about; the name is looked up unless given
/// (needed once it is deleted).
#[derive(Debug, Clone)]
pub struct Subject {
    /// None for a server that has not connected yet (no row to point at).
    pub id: Option<Uuid>,
    pub name: Option<String>,
}

impl Entry {
    pub fn new(kind: ActivityKind) -> Self {
        Self {
            kind,
            server: None,
            project: None,
            user: None,
            details: BTreeMap::new(),
        }
    }

    pub fn server(mut self, id: Uuid) -> Self {
        self.server = Some(Subject {
            id: Some(id),
            name: None,
        });
        self
    }

    /// A server known by its name only: a token was issued, nothing connected.
    pub fn server_label(mut self, name: &str) -> Self {
        self.server = Some(Subject {
            id: None,
            name: Some(name.to_owned()),
        });
        self
    }

    pub fn server_named(mut self, id: Uuid, name: &str) -> Self {
        self.server = Some(Subject {
            id: Some(id),
            name: Some(name.to_owned()),
        });
        self
    }

    pub fn project(mut self, id: Uuid) -> Self {
        self.project = Some(Subject {
            id: Some(id),
            name: None,
        });
        self
    }

    pub fn project_named(mut self, id: Uuid, name: &str) -> Self {
        self.project = Some(Subject {
            id: Some(id),
            name: Some(name.to_owned()),
        });
        self
    }

    /// Who did it; leave it out for what hinoko did by itself.
    pub fn user(mut self, id: Uuid) -> Self {
        self.user = Some(id);
        self
    }

    pub fn detail(mut self, key: &str, value: impl ToString) -> Self {
        self.details.insert(key.to_owned(), value.to_string());
        self
    }

    /// Adds the detail when there is a value.
    pub fn detail_opt(self, key: &str, value: Option<impl ToString>) -> Self {
        match value {
            Some(value) => self.detail(key, value),
            None => self,
        }
    }
}

/// Stores `entry` and sends it to the web clients. A failure is logged, never
/// returned: the journal must not break what it describes.
pub async fn record(state: &AppState, entry: Entry) {
    match insert(&state.db, &entry).await {
        Ok(entry) => state.publish(LiveEvent::Activity { entry }),
        Err(err) => tracing::warn!(%err, kind = entry.kind.as_str(), "cannot record activity"),
    }
}

/// A server's agent connected: recorded when it was last known as offline,
/// or never seen, so hub restarts and reconnections add nothing.
pub async fn server_connected(state: &AppState, server_id: Uuid) {
    match last_state(&state.db, server_id).await {
        Ok(Some(ActivityKind::ServerOnline)) => {}
        Ok(_) => {
            record(
                state,
                Entry::new(ActivityKind::ServerOnline).server(server_id),
            )
            .await
        }
        Err(err) => tracing::warn!(%err, "cannot read the server's last state"),
    }
}

/// A server's agent disconnected: recorded only if it has not come back after
/// a short while.
pub fn server_disconnected(state: &AppState, server_id: Uuid) {
    let state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(OFFLINE_GRACE).await;
        if state.is_online(server_id) {
            return;
        }
        let known =
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)")
                .bind(server_id)
                .fetch_one(&state.db)
                .await;
        if !matches!(known, Ok(true)) {
            return;
        }
        match last_state(&state.db, server_id).await {
            Ok(Some(ActivityKind::ServerOffline)) => {}
            Ok(_) => {
                record(
                    &state,
                    Entry::new(ActivityKind::ServerOffline).server(server_id),
                )
                .await
            }
            Err(err) => tracing::warn!(%err, "cannot read the server's last state"),
        }
    });
}

/// Whether the server's latest online/offline entry says online or offline.
async fn last_state(db: &PgPool, server_id: Uuid) -> sqlx::Result<Option<ActivityKind>> {
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM activity WHERE server_id = $1 \
         AND kind IN ('server_online', 'server_offline') ORDER BY id DESC LIMIT 1",
    )
    .bind(server_id)
    .fetch_optional(db)
    .await?;
    Ok(kind.as_deref().and_then(parse_kind))
}

/// Deletes the entries recorded before `before`.
pub async fn prune(db: &PgPool, before: Timestamp) -> sqlx::Result<u64> {
    let done = sqlx::query("DELETE FROM activity WHERE at < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

// ---------------------------------------------------------------- routes

#[derive(Deserialize)]
struct ListQuery {
    /// Entries older than this id (the previous page's `next_before`).
    before: Option<i64>,
    limit: Option<i64>,
    server: Option<Uuid>,
    project: Option<Uuid>,
    /// Comma-separated kinds.
    kind: Option<String>,
}

async fn list(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> Result<Json<ActivityPage>, ApiError> {
    let kinds = match q.kind.as_deref().filter(|k| !k.is_empty()) {
        Some(kinds) => Some(
            kinds
                .split(',')
                .map(|k| parse_kind(k).map(|k| k.as_str().to_owned()))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| ApiError::bad_request("unknown kind"))?,
        ),
        None => None,
    };
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let page = page(
        &state.db,
        q.before,
        limit,
        q.server,
        q.project.as_ref().map(std::slice::from_ref),
        kinds.as_deref(),
    )
    .await?;
    Ok(Json(page))
}

async fn unread(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<ActivityUnread>, ApiError> {
    let count = sqlx::query_scalar(
        "SELECT count(*) FROM activity \
         WHERE at > (SELECT activity_seen_at FROM users WHERE id = $1)",
    )
    .bind(user.id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(ActivityUnread { count }))
}

/// Marks everything up to now as seen by the account.
async fn mark_seen(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<StatusCode, ApiError> {
    sqlx::query("UPDATE users SET activity_seen_at = now() WHERE id = $1")
        .bind(user.id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- database

#[derive(FromRow, Clone)]
struct Row {
    id: i64,
    at: Timestamp,
    kind: String,
    server_id: Option<Uuid>,
    server_name: Option<String>,
    project_id: Option<Uuid>,
    project_name: Option<String>,
    username: Option<String>,
    details: sqlx::types::Json<BTreeMap<String, String>>,
}

impl Row {
    /// An entry of a kind this version does not know (written by a newer hub
    /// before a downgrade) is skipped.
    fn into_entry(self) -> Option<ActivityEntry> {
        Some(ActivityEntry {
            id: self.id,
            at: self.at,
            kind: parse_kind(&self.kind)?,
            server_id: self.server_id,
            server: self.server_name,
            project_id: self.project_id,
            project: self.project_name,
            user: self.username,
            details: self.details.0,
        })
    }
}

macro_rules! columns {
    () => {
        "id, at, kind, server_id, server_name, project_id, project_name, username, details"
    };
}

fn parse_kind(name: &str) -> Option<ActivityKind> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

pub(crate) async fn insert(db: &PgPool, entry: &Entry) -> sqlx::Result<ActivityEntry> {
    let (server_id, server_name) = split(entry.server.as_ref());
    let (project_id, project_name) = split(entry.project.as_ref());
    let row: Row = sqlx::query_as(concat!(
        r"
        INSERT INTO activity (kind, server_id, server_name, project_id, project_name,
                              user_id, username, details)
        VALUES ($1, $2, COALESCE($3, (SELECT name FROM servers WHERE id = $2)),
                $4, COALESCE($5, (SELECT name FROM projects WHERE id = $4)),
                $6, (SELECT username FROM users WHERE id = $6), $7)
        RETURNING ",
        columns!()
    ))
    .bind(entry.kind.as_str())
    .bind(server_id)
    .bind(server_name)
    .bind(project_id)
    .bind(project_name)
    .bind(entry.user)
    .bind(sqlx::types::Json(&entry.details))
    .fetch_one(db)
    .await?;
    row.into_entry()
        .ok_or_else(|| sqlx::Error::Protocol("unknown activity kind".into()))
}

fn split(subject: Option<&Subject>) -> (Option<Uuid>, Option<&str>) {
    (
        subject.and_then(|s| s.id),
        subject.and_then(|s| s.name.as_deref()),
    )
}

/// The `limit` entries before `before`, newest first, matching the filters:
/// with `projects`, only the entries about one of them.
pub(crate) async fn page(
    db: &PgPool,
    before: Option<i64>,
    limit: i64,
    server: Option<Uuid>,
    projects: Option<&[Uuid]>,
    kinds: Option<&[String]>,
) -> sqlx::Result<ActivityPage> {
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        r"
        FROM activity
        WHERE ($1::bigint IS NULL OR id < $1)
          AND ($2::uuid IS NULL OR server_id = $2)
          AND ($3::uuid[] IS NULL OR project_id = ANY($3))
          AND ($4::text[] IS NULL OR kind = ANY($4))
        ORDER BY id DESC
        LIMIT $5"
    ))
    .bind(before)
    .bind(server)
    .bind(projects)
    .bind(kinds)
    .bind(limit + 1)
    .fetch_all(db)
    .await?;
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let more = rows.len() > take;
    let rows = &rows[..rows.len().min(take)];
    // The cursor is the last row read, even if it is an unknown kind skipped below.
    let next_before = if more {
        rows.last().map(|r| r.id)
    } else {
        None
    };
    let entries = rows.iter().cloned().filter_map(Row::into_entry).collect();
    Ok(ActivityPage {
        entries,
        next_before,
    })
}

/// The newest `limit` entries about the server or the project between
/// `from` and `until`, oldest first.
pub(crate) async fn around(
    db: &PgPool,
    server: Option<Uuid>,
    project: Option<Uuid>,
    from: Timestamp,
    until: Timestamp,
    limit: usize,
) -> sqlx::Result<Vec<ActivityEntry>> {
    if server.is_none() && project.is_none() {
        return Ok(Vec::new());
    }
    let mut rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        r"
        FROM activity
        WHERE (server_id = $1 OR project_id = $2) AND at >= $3 AND at < $4
        ORDER BY id DESC
        LIMIT $5"
    ))
    .bind(server)
    .bind(project)
    .bind(from)
    .bind(until)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await?;
    rows.reverse();
    Ok(rows.into_iter().filter_map(Row::into_entry).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn server(db: &PgPool) -> Uuid {
        crate::projects::tests::server(db).await
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn records_entries_with_the_names_they_were_about(db: PgPool) {
        let server_id = server(&db).await;
        let entry = insert(
            &db,
            &Entry::new(ActivityKind::ServerOnline).server(server_id),
        )
        .await
        .unwrap();
        assert_eq!(entry.server.as_deref(), Some("web"));
        assert_eq!(entry.server_id, Some(server_id));
        // Once deleted, the name given by the caller is kept.
        let gone = Uuid::new_v4();
        let entry = insert(
            &db,
            &Entry::new(ActivityKind::ProjectRemoved)
                .project_named(gone, "shop")
                .detail("path", "/srv/shop"),
        )
        .await
        .unwrap();
        assert_eq!(entry.project.as_deref(), Some("shop"));
        assert_eq!(entry.details["path"], "/srv/shop");
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn migration_strips_url_credentials(db: PgPool) {
        for url in [
            "https://user:token@github.com/a/b.git",
            "https://user:p@ss@github.com/a/b.git",
            "ssh://git@host/a.git",
            "git@github.com:a/b.git",
            "https://github.com/a/b.git",
        ] {
            insert(
                &db,
                &Entry::new(ActivityKind::ProjectAdded).detail("url", url),
            )
            .await
            .unwrap();
        }
        sqlx::raw_sql(include_str!(
            "../migrations/0028_strip_activity_url_credentials.sql"
        ))
        .execute(&db)
        .await
        .unwrap();
        let urls: Vec<String> =
            sqlx::query_scalar("SELECT details->>'url' FROM activity ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            urls,
            [
                "https://github.com/a/b.git",
                "https://github.com/a/b.git",
                "ssh://git@host/a.git",
                "git@github.com:a/b.git",
                "https://github.com/a/b.git"
            ]
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn pages_newest_first_and_filters(db: PgPool) {
        let server_id = server(&db).await;
        for _ in 0..5 {
            insert(
                &db,
                &Entry::new(ActivityKind::ServerOnline).server(server_id),
            )
            .await
            .unwrap();
        }
        insert(&db, &Entry::new(ActivityKind::ServerAdded))
            .await
            .unwrap();

        let first = page(&db, None, 4, None, None, None).await.unwrap();
        assert_eq!(first.entries.len(), 4);
        assert_eq!(first.entries[0].kind, ActivityKind::ServerAdded);
        let cursor = first.next_before.expect("more entries");
        let second = page(&db, Some(cursor), 4, None, None, None).await.unwrap();
        assert_eq!(second.entries.len(), 2);
        assert_eq!(second.next_before, None);
        assert!(second.entries.iter().all(|e| e.id < cursor));

        let of_server = page(&db, None, 50, Some(server_id), None, None)
            .await
            .unwrap();
        assert_eq!(of_server.entries.len(), 5);
        let kinds = vec!["server_added".to_owned()];
        let added = page(&db, None, 50, None, None, Some(&kinds)).await.unwrap();
        assert_eq!(added.entries.len(), 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn prunes_old_entries_only(db: PgPool) {
        insert(&db, &Entry::new(ActivityKind::ServerAdded))
            .await
            .unwrap();
        sqlx::query("UPDATE activity SET at = now() - interval '100 days'")
            .execute(&db)
            .await
            .unwrap();
        insert(&db, &Entry::new(ActivityKind::ServerRemoved))
            .await
            .unwrap();
        let removed = prune(&db, Timestamp::now() - RETENTION).await.unwrap();
        assert_eq!(removed, 1);
        let left = page(&db, None, 50, None, None, None).await.unwrap();
        assert_eq!(left.entries.len(), 1);
        assert_eq!(left.entries[0].kind, ActivityKind::ServerRemoved);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn server_transitions_are_recorded_once(db: PgPool) {
        let server_id = server(&db).await;
        assert_eq!(last_state(&db, server_id).await.unwrap(), None);
        insert(
            &db,
            &Entry::new(ActivityKind::ServerOnline).server(server_id),
        )
        .await
        .unwrap();
        assert_eq!(
            last_state(&db, server_id).await.unwrap(),
            Some(ActivityKind::ServerOnline)
        );
        insert(
            &db,
            &Entry::new(ActivityKind::ServerOffline).server(server_id),
        )
        .await
        .unwrap();
        assert_eq!(
            last_state(&db, server_id).await.unwrap(),
            Some(ActivityKind::ServerOffline)
        );
    }

    #[test]
    fn kinds_round_trip_through_their_name() {
        for kind in [
            ActivityKind::DeploymentStarted,
            ActivityKind::DeploymentSucceeded,
            ActivityKind::DeploymentFailed,
            ActivityKind::ServerAdded,
            ActivityKind::ServerRemoved,
            ActivityKind::ServerOnline,
            ActivityKind::ServerOffline,
            ActivityKind::ProjectAdded,
            ActivityKind::ProjectRemoved,
            ActivityKind::ProjectRenamed,
            ActivityKind::ProjectVersionChanged,
            ActivityKind::ProjectTrackChanged,
            ActivityKind::DomainDown,
            ActivityKind::DomainUp,
            ActivityKind::DomainCertExpiring,
            ActivityKind::DomainAdded,
            ActivityKind::DomainRemoved,
            ActivityKind::DomainPortChanged,
            ActivityKind::AlertOpened,
            ActivityKind::AlertResolved,
        ] {
            assert_eq!(parse_kind(kind.as_str()), Some(kind));
        }
        assert_eq!(parse_kind("nope"), None);
    }
}
