//! Servers as the web UI manages them: list, add (issue a token), rename,
//! replace the token, remove. The CLI (`token …`) does the same from a shell.

pub mod checklist;
pub mod db;
pub mod forecast;
pub mod resources;
pub mod usage;

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use hinoko_protocol::{
    ActivityKind, LiveEvent, MetricHistory, MetricRange, PendingServer, ServerCredentials,
    ServerName, ServerSummary, Timestamp, VpnPeerConfig,
};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    agents::tokens,
    http::error::ApiError,
    state::AppState,
    vpn::{self, store::PeerKind},
};

/// Longest server name, in characters.
const MAX_NAME: usize = 64;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/servers", get(list).post(add))
        .route("/servers/pending", get(pending))
        .route(
            "/servers/pending/{name}",
            delete(cancel_pending).post(rotate_pending),
        )
        .route("/servers/{id}", get(get_one).patch(rename).delete(remove))
        .route("/servers/{id}/token", post(rotate))
        .route("/servers/{id}/metrics", get(get_metrics))
}

// ---------------------------------------------------------------- routes

async fn list(State(state): State<AppState>) -> Result<Json<Vec<ServerSummary>>, ApiError> {
    let servers = db::list_servers(&state.db, |id| state.is_online(id)).await?;
    Ok(Json(
        servers.into_iter().map(|s| state.with_tunnel(s)).collect(),
    ))
}

async fn get_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerSummary>, ApiError> {
    db::get_server(&state.db, id, state.is_online(id))
        .await?
        .map(|s| Json(state.with_tunnel(s)))
        .ok_or_else(ApiError::not_found)
}

async fn pending(State(state): State<AppState>) -> Result<Json<Vec<PendingServer>>, ApiError> {
    Ok(Json(list_pending(&state.db).await?))
}

/// Issues the token of a new server (and its VPN peer in VPN mode).
async fn add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<ServerName>,
) -> Result<(StatusCode, Json<ServerCredentials>), ApiError> {
    let name = valid_name(&body.name)?;
    let token = tokens::generate().map_err(ApiError::internal)?;
    if !create_token(&state.db, name, &tokens::hash(&token)).await? {
        return Err(name_taken());
    }
    let added = Entry::new(ActivityKind::ServerAdded)
        .server_label(name)
        .user(user.id);
    let Some(config) = state.vpn.as_ref().map(|v| &v.config) else {
        state.publish(LiveEvent::ServersChanged);
        activity::record(&state, added).await;
        return Ok((StatusCode::CREATED, Json(credentials(name, token, None))));
    };
    match vpn::issue_peer(&state.db, config, name, PeerKind::Server).await {
        Ok(peer) => {
            state.publish(LiveEvent::ServersChanged);
            activity::record(&state, added).await;
            Ok((
                StatusCode::CREATED,
                Json(credentials(name, token, Some((config, peer)))),
            ))
        }
        Err(err) => {
            // No half-enrolled server: without its tunnel the token is useless.
            let _ = forget(&state.db, name, None, &[]).await;
            Err(ApiError::internal(err))
        }
    }
}

async fn rename(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<ServerName>,
) -> Result<Json<ServerSummary>, ApiError> {
    let name = valid_name(&body.name)?;
    let Some(current) = server_name(&state.db, id).await? else {
        return Err(ApiError::not_found());
    };
    if current != name {
        rename_server(&state.db, id, &current, name).await?;
    }
    let server = db::get_server(&state.db, id, state.is_online(id))
        .await?
        .map(|s| state.with_tunnel(s))
        .ok_or_else(ApiError::not_found)?;
    state.publish(LiveEvent::ServersChanged);
    Ok(Json(server))
}

/// Replaces the server's token; its agent is cut off within seconds.
async fn rotate(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerCredentials>, ApiError> {
    let Some(name) = server_name(&state.db, id).await? else {
        return Err(ApiError::not_found());
    };
    let token = tokens::generate().map_err(ApiError::internal)?;
    let hash = tokens::hash(&token);
    if !tokens::rotate(&state.db, &name, &hash).await? {
        // A server always has a token row, unless it was deleted by hand.
        create_token(&state.db, &name, &hash).await?;
    }
    Ok(Json(rekey(&state, &name, token).await?))
}

async fn rotate_pending(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<ServerCredentials>, ApiError> {
    if !is_pending(&state.db, &name).await? {
        return Err(ApiError::not_found());
    }
    let token = tokens::generate().map_err(ApiError::internal)?;
    tokens::rotate(&state.db, &name, &tokens::hash(&token)).await?;
    Ok(Json(rekey(&state, &name, token).await?))
}

/// Forgets the server: token, VPN peer, metrics and projects. Its agent is
/// cut off within seconds. Its AI workspaces are deleted, folders included:
/// first when it is online, else when it is added again under its name.
/// Nothing else is touched on the server.
async fn remove(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let Some(name) = server_name(&state.db, id).await? else {
        return Err(ApiError::not_found());
    };
    let cleared = crate::workspaces::clear(&state, id).await;
    forget(&state.db, &name, Some(id), &cleared).await?;
    state.publish(LiveEvent::ServerRemoved { server_id: id });
    let removed = Entry::new(ActivityKind::ServerRemoved)
        .server_named(id, &name)
        .user(user.id);
    activity::record(&state, removed).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn cancel_pending(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !is_pending(&state.db, &name).await? {
        return Err(ApiError::not_found());
    }
    forget(&state.db, &name, None, &[]).await?;
    state.publish(LiveEvent::ServersChanged);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MetricsQuery {
    range: Option<MetricRange>,
    buckets: Option<u32>,
}

async fn get_metrics(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<MetricHistory>, ApiError> {
    let range = q.range.unwrap_or(MetricRange::Day);
    let buckets = q.buckets.unwrap_or(72).clamp(1, 500);
    let until = state.sample_date(id, Timestamp::now());
    Ok(Json(MetricHistory {
        until,
        points: db::metric_points(&state.db, id, range, buckets, until).await?,
    }))
}

// ---------------------------------------------------------------- helpers

fn valid_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(ApiError::code(
            StatusCode::BAD_REQUEST,
            "invalid_server_name",
        ));
    }
    Ok(name)
}

fn name_taken() -> ApiError {
    ApiError::code(StatusCode::CONFLICT, "name_taken")
}

/// New VPN keys when the server has a peer (a server enrolled without one,
/// such as the hub machine's own agent, keeps reaching the hub directly).
async fn rekey(state: &AppState, name: &str, token: String) -> Result<ServerCredentials, ApiError> {
    let Some(config) = state.vpn.as_ref().map(|v| &v.config) else {
        return Ok(credentials(name, token, None));
    };
    if !has_server_peer(&state.db, name).await? {
        return Ok(credentials(name, token, None));
    }
    let peer = vpn::issue_peer(&state.db, config, name, PeerKind::Server)
        .await
        .map_err(ApiError::internal)?;
    Ok(credentials(name, token, Some((config, peer))))
}

fn credentials(
    name: &str,
    token: String,
    peer: Option<(&vpn::Config, vpn::IssuedPeer)>,
) -> ServerCredentials {
    ServerCredentials {
        name: name.to_owned(),
        token,
        hub_url: peer
            .as_ref()
            .map(|(c, _)| format!("ws://{}:{}/api/agent", c.address.addr, c.http_port)),
        vpn: peer.map(|(c, p)| VpnPeerConfig {
            address: p.address.to_string(),
            config: p.conf,
            endpoint_missing: c.endpoint.is_none(),
        }),
        hub_version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

// ---------------------------------------------------------------- database

pub async fn list_pending(db: &PgPool) -> sqlx::Result<Vec<PendingServer>> {
    let rows: Vec<(String, Timestamp)> = sqlx::query_as(
        "SELECT t.server_name, t.created_at FROM server_tokens t
         WHERE t.revoked_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.name = t.server_name)
         ORDER BY t.created_at",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(name, created_at)| PendingServer { name, created_at })
        .collect())
}

async fn is_pending(db: &PgPool, name: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM server_tokens t
                        WHERE t.server_name = $1 AND t.revoked_at IS NULL
                          AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.name = t.server_name))",
    )
    .bind(name)
    .fetch_one(db)
    .await
}

async fn server_name(db: &PgPool, id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT name FROM servers WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

async fn has_server_peer(db: &PgPool, name: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vpn_peers WHERE name = $1 AND kind = 'server')",
    )
    .bind(name)
    .fetch_one(db)
    .await
}

/// Stores the token of a new server; `false` when the name is in use by a
/// server, a token or a VPN peer. A revoked token of a server that is gone
/// does not hold the name.
async fn create_token(db: &PgPool, name: &str, hash: &[u8]) -> sqlx::Result<bool> {
    let mut tx = db.begin().await?;
    sqlx::query(
        "DELETE FROM server_tokens t WHERE t.server_name = $1 AND t.revoked_at IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.name = t.server_name)",
    )
    .bind(name)
    .execute(&mut *tx)
    .await?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM servers WHERE name = $1)
             OR EXISTS (SELECT 1 FROM vpn_peers WHERE name = $1)",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await?;
    if taken {
        return Ok(false);
    }
    let id = tokens::create(&mut *tx, name, hash).await?;
    tx.commit().await?;
    Ok(id.is_some())
}

/// Renames the server everywhere its name is a key: the server, its token
/// and its VPN peer. The agent keeps its connection and token.
async fn rename_server(db: &PgPool, id: Uuid, from: &str, to: &str) -> Result<(), ApiError> {
    let mut tx = db.begin().await?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM servers WHERE name = $1)
             OR EXISTS (SELECT 1 FROM server_tokens WHERE server_name = $1)
             OR EXISTS (SELECT 1 FROM vpn_peers WHERE name = $1)",
    )
    .bind(to)
    .fetch_one(&mut *tx)
    .await?;
    if taken {
        return Err(name_taken());
    }
    let renamed = |sql: &'static str| sqlx::query(sql).bind(to).bind(from);
    renamed("UPDATE server_tokens SET server_name = $1 WHERE server_name = $2")
        .execute(&mut *tx)
        .await
        .map_err(unique_as_taken)?;
    renamed("UPDATE vpn_peers SET name = $1 WHERE name = $2 AND kind = 'server'")
        .execute(&mut *tx)
        .await
        .map_err(unique_as_taken)?;
    sqlx::query("UPDATE servers SET name = $1 WHERE id = $2")
        .bind(to)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(unique_as_taken)?;
    tx.commit().await?;
    Ok(())
}

/// A concurrent rename or creation took the name between the check and the write.
fn unique_as_taken(err: sqlx::Error) -> ApiError {
    match &err {
        sqlx::Error::Database(e) if e.is_unique_violation() => name_taken(),
        _ => err.into(),
    }
}

/// Deletes the server's token and VPN peer and, with `id`, the server itself
/// (its metrics and projects go with it). Its AI workspaces' removals are
/// queued, but those in `cleared`, done already.
async fn forget(db: &PgPool, name: &str, id: Option<Uuid>, cleared: &[Uuid]) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM server_tokens WHERE server_name = $1")
        .bind(name)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM vpn_peers WHERE name = $1 AND kind = 'server'")
        .bind(name)
        .execute(&mut *tx)
        .await?;
    if let Some(id) = id {
        sqlx::query("DELETE FROM servers WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        crate::workspaces::forget_done(&mut *tx, cleared).await?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compose files pull the images of the release being built: a version
    /// bump must move their tags too (docs/development.md, "Releases").
    #[test]
    fn compose_images_follow_the_workspace_version() {
        let version = env!("CARGO_PKG_VERSION");
        for (file, images) in [
            (
                include_str!("../../../docker-compose.yml"),
                &["hinoko-hub", "hinoko-agent"][..],
            ),
            (
                include_str!("../../../docker-compose.vpn.yml"),
                &["hinoko-hub-vpn"][..],
            ),
        ] {
            for image in images {
                let wanted = format!("image: ghcr.io/pmharquet/{image}:v{version}\n");
                assert!(file.contains(&wanted), "expected `{}`", wanted.trim_end());
            }
        }
    }

    #[test]
    fn validates_names() {
        assert_eq!(valid_name("  web-02 ").unwrap(), "web-02");
        assert!(valid_name("   ").is_err());
        assert!(valid_name("a\nb").is_err());
        assert!(valid_name(&"x".repeat(MAX_NAME + 1)).is_err());
        assert_eq!(
            valid_name(&"é".repeat(MAX_NAME)).unwrap().chars().count(),
            MAX_NAME
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn a_server_behind_has_all_its_points(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let minutes = time::Duration::minutes;
        let mut seen = Vec::new();
        for behind in [0, 90] {
            let id = crate::projects::tests::server(&db).await;
            let now = Timestamp::now();
            let clock = now - minutes(behind);
            state.set_clock(id, clock, now);
            let mut told: Vec<_> = (0..12).map(|i| clock - minutes(2 + 5 * i)).collect();
            if behind > 0 {
                // Before the clock was set back.
                told.push(now);
            }
            for ts in told {
                let sample = hinoko_protocol::MetricSample {
                    ts,
                    ..Default::default()
                };
                db::insert_sample(&db, id, &sample).await.unwrap();
            }
            let query = MetricsQuery {
                range: Some(MetricRange::Hour),
                buckets: Some(12),
            };
            let history = get_metrics(State(state.clone()), Path(id), Query(query))
                .await
                .unwrap();
            let ends = (history.until - clock).abs() < minutes(1);
            seen.push((behind, history.points.len(), ends));
            sqlx::query("DELETE FROM servers")
                .execute(&db)
                .await
                .unwrap();
        }
        assert_eq!(
            seen,
            [(0, 12, true), (90, 12, true)],
            "(minutes behind, points, ends on its clock)"
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn manages_a_server_lifecycle(db: PgPool) {
        assert!(create_token(&db, "web", b"hash-1").await.unwrap());
        assert!(!create_token(&db, "web", b"hash-2").await.unwrap());
        let pending = list_pending(&db).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert!(is_pending(&db, "web").await.unwrap());

        // The agent connects: the server exists and is no longer pending.
        let hello = hinoko_protocol::AgentHello {
            name: "whatever".into(),
            hostname: "host".into(),
            os: "linux".into(),
            ip: None,
            cpu_cores: 2,
            memory_total: 1,
            disk_total: 1,
            agent_version: "test".into(),
            install_dir: None,
            compose_project: None,
            local_key: None,
            gate: false,
            tunnel: false,
            containers: false,
            folders: false,
            access_log: false,
            headers: false,
            container_tools: false,
            gate_tokens: false,
            limits: false,
            security: false,
            redirects: false,
            backup_files: false,
            vulnerabilities: false,
            one_off_scans: false,
            traffic: false,
            network_on_demand: false,
            bans: false,
            terminal: true,
            workspaces: false,
            databases: None,
        };
        let id = db::upsert_server(&db, "web", &hello).await.unwrap();
        assert!(list_pending(&db).await.unwrap().is_empty());

        assert!(create_token(&db, "other", b"hash-3").await.unwrap());
        assert!(rename_server(&db, id, "web", "other").await.is_err());
        rename_server(&db, id, "web", "front").await.unwrap();
        assert_eq!(
            server_name(&db, id).await.unwrap().as_deref(),
            Some("front")
        );
        let token_of: String =
            sqlx::query_scalar("SELECT server_name FROM server_tokens WHERE token_hash = $1")
                .bind(&b"hash-1"[..])
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(token_of, "front");

        forget(&db, "front", Some(id), &[]).await.unwrap();
        assert!(server_name(&db, id).await.unwrap().is_none());
        // The name is free again.
        assert!(create_token(&db, "front", b"hash-4").await.unwrap());
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn tells_web_clients_when_the_server_list_changes(db: PgPool) {
        use crate::projects::tests::{server, user};

        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let mut told = || {
            let mut changes = 0;
            while let Ok(message) = live.try_recv() {
                if matches!(message.event, LiveEvent::ServersChanged) {
                    changes += 1;
                }
            }
            changes
        };
        let name = |name: &str| {
            Json(ServerName {
                name: name.to_owned(),
            })
        };

        // A pending server, added then cancelled.
        let (status, _) = add(State(state.clone()), Extension(user()), name("spare"))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(told(), 1);
        cancel_pending(State(state.clone()), Path("spare".to_owned()))
            .await
            .unwrap();
        assert_eq!(told(), 1);

        // A server renamed while its agent is away.
        assert!(create_token(&db, "web", b"hash").await.unwrap());
        let id = server(&db).await;
        let Json(renamed) = rename(State(state.clone()), Path(id), name("front"))
            .await
            .unwrap();
        assert!(!renamed.online);
        assert_eq!(told(), 1);
    }
}
