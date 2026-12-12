//! Domains of the projects, and their checks.
//!
//! Each domain is checked (DNS, HTTPS, certificate: see `domain_check`) every
//! `CHECK_EVERY` by the hub itself, and on demand. The last result is stored
//! with the domain; what it means (status, problems) is worked out when read,
//! since a certificate gets closer to its expiry on its own.

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use chrono::{DateTime, Utc};
use hinoko_protocol::{
    ActivityKind, DomainCheck, DomainProblem, DomainStatus, DomainSummary, LiveEvent, NewDomain,
    ServerNetwork,
};
use sqlx::{FromRow, PgPool};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    domain_check::{self, evaluate, normalize_hostname},
    state::AppState,
};

macro_rules! select {
    ($rest:literal) => {
        concat!(
            "SELECT id, project_id, hostname, is_primary, created_at, last_check::text AS last_check FROM domains ",
            $rest
        )
    };
}

/// Time between two rounds of checks of every domain.
const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// First round, once the hub has started and the agents had time to connect.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(20);
/// Checks running at once.
const CONCURRENCY: usize = 8;
/// Most domains per project.
const MAX_PER_PROJECT: i64 = 20;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/domains", get(list))
        .route("/projects/{id}/domains", post(add))
        .route("/domains/{id}", axum::routing::delete(remove))
        .route("/domains/{id}/primary", put(set_primary))
        .route("/domains/{id}/check", post(recheck))
        .route("/network", get(network))
}

// ---------------------------------------------------------------- routes

async fn list(State(state): State<AppState>) -> Result<Json<Vec<DomainSummary>>, ApiError> {
    Ok(Json(list_domains(&state.db).await?))
}

async fn network(State(state): State<AppState>) -> Json<Vec<ServerNetwork>> {
    Json(state.networks())
}

/// Adds a domain to a project and checks it right away.
async fn add(
    State(state): State<AppState>,
    Path(project_id): Path<Uuid>,
    Json(body): Json<NewDomain>,
) -> Result<(StatusCode, Json<DomainSummary>), ApiError> {
    let hostname = normalize_hostname(&body.hostname)
        .ok_or_else(|| ApiError::code(StatusCode::BAD_REQUEST, "invalid_domain"))?;
    let server_id = server_of(&state.db, project_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if count_for(&state.db, project_id).await? >= MAX_PER_PROJECT {
        return Err(ApiError::code(StatusCode::BAD_REQUEST, "too_many_domains"));
    }
    let id = insert(&state.db, project_id, &hostname)
        .await?
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "domain_taken"))?;
    let domain = run_check(&state, id, &hostname, server_id).await?;
    Ok((StatusCode::CREATED, Json(domain)))
}

async fn recheck(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainSummary>, ApiError> {
    let target = target(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(
        run_check(&state, id, &target.hostname, target.server_id).await?,
    ))
}

async fn set_primary(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainSummary>, ApiError> {
    let project_id = make_primary(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    publish_project(&state, project_id).await?;
    get_domain(&state.db, id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

async fn remove(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let project_id = delete(&state.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.publish(LiveEvent::DomainRemoved {
        domain_id: id,
        project_id,
    });
    // The oldest one that is left may have become the primary.
    publish_project(&state, project_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- checks

/// Checks a domain, stores the result and tells the web clients.
async fn run_check(
    state: &AppState,
    id: Uuid,
    hostname: &str,
    server_id: Uuid,
) -> Result<DomainSummary, ApiError> {
    let addresses = server_addresses(state, server_id).await;
    let before = get_domain(&state.db, id).await?;
    let result = domain_check::check(hostname, &addresses).await;
    let domain = save_check(&state.db, id, &result)
        .await?
        .ok_or_else(ApiError::not_found)?;
    for kind in transitions(before.as_ref(), &domain) {
        let entry = Entry::new(kind)
            .server(server_id)
            .project(domain.project_id)
            .detail("domain", hostname);
        activity::record(state, entry).await;
    }
    state.publish(LiveEvent::DomainUpdated {
        domain: domain.clone(),
    });
    Ok(domain)
}

/// What a check changed that the journal tells: a domain going down or coming
/// back, a certificate getting close to its expiry; each once, when it starts.
fn transitions(before: Option<&DomainSummary>, after: &DomainSummary) -> Vec<ActivityKind> {
    let was_down = before.is_some_and(|b| b.status == DomainStatus::Down);
    let had_expiring = before.is_some_and(|b| b.problems.contains(&DomainProblem::CertExpiring));
    let mut kinds = Vec::new();
    if after.status == DomainStatus::Down && !was_down {
        kinds.push(ActivityKind::DomainDown);
    } else if was_down && after.status != DomainStatus::Down {
        kinds.push(ActivityKind::DomainUp);
    }
    if after.problems.contains(&DomainProblem::CertExpiring) && !had_expiring {
        kinds.push(ActivityKind::DomainCertExpiring);
    }
    kinds
}

/// What the hub knows of a server's addresses: the one its agent said at
/// hello, and those of the host's interfaces.
async fn server_addresses(state: &AppState, server_id: Uuid) -> Vec<IpAddr> {
    let hello: Option<String> = sqlx::query_scalar("SELECT ip FROM servers WHERE id = $1")
        .bind(server_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let reported = state
        .network
        .read()
        .expect("network lock poisoned")
        .get(&server_id)
        .map(|n| {
            n.facts
                .interfaces
                .iter()
                .flat_map(|i| i.addresses.iter().cloned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut all: Vec<IpAddr> = Vec::new();
    for addr in hello.into_iter().chain(reported) {
        if let Ok(addr) = addr.parse::<IpAddr>()
            && !all.contains(&addr)
        {
            all.push(addr);
        }
    }
    all
}

/// Checks every domain now, then every `CHECK_EVERY`; a few at a time.
pub async fn run_checks(state: AppState) {
    tokio::time::sleep(FIRST_CHECK_AFTER).await;
    let mut tick = tokio::time::interval(CHECK_EVERY);
    let permits = Arc::new(Semaphore::new(CONCURRENCY));
    loop {
        tick.tick().await;
        let targets = match all_targets(&state.db).await {
            Ok(targets) => targets,
            Err(err) => {
                tracing::warn!(%err, "cannot list the domains to check");
                continue;
            }
        };
        let mut round = tokio::task::JoinSet::new();
        for (id, target) in targets {
            let (state, permits) = (state.clone(), permits.clone());
            round.spawn(async move {
                let Ok(_permit) = permits.acquire().await else {
                    return;
                };
                if let Err(err) = run_check(&state, id, &target.hostname, target.server_id).await {
                    tracing::warn!(domain = %target.hostname, ?err, "domain check not saved");
                }
            });
        }
        while round.join_next().await.is_some() {}
    }
}

// -------------------------------------------------------------- database

/// A domain to check: its name and the server its project is on.
#[derive(FromRow)]
struct Target {
    hostname: String,
    server_id: Uuid,
}

#[derive(FromRow)]
struct DomainRow {
    id: Uuid,
    project_id: Uuid,
    hostname: String,
    is_primary: bool,
    created_at: DateTime<Utc>,
    last_check: Option<String>,
}

impl DomainRow {
    fn into_summary(self, now: DateTime<Utc>) -> DomainSummary {
        let check: Option<DomainCheck> = self
            .last_check
            .and_then(|json| serde_json::from_str(&json).ok());
        let (status, problems) = evaluate(check.as_ref(), now);
        DomainSummary {
            id: self.id,
            project_id: self.project_id,
            hostname: self.hostname,
            primary: self.is_primary,
            created_at: self.created_at,
            status,
            problems,
            check,
        }
    }
}

async fn list_domains(db: &PgPool) -> sqlx::Result<Vec<DomainSummary>> {
    let rows: Vec<DomainRow> = sqlx::query_as(select!("ORDER BY is_primary DESC, hostname"))
        .fetch_all(db)
        .await?;
    let now = Utc::now();
    Ok(rows.into_iter().map(|r| r.into_summary(now)).collect())
}

async fn get_domain(db: &PgPool, id: Uuid) -> sqlx::Result<Option<DomainSummary>> {
    let row: Option<DomainRow> = sqlx::query_as(select!("WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.into_summary(Utc::now())))
}

async fn server_of(db: &PgPool, project_id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT server_id FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

async fn count_for(db: &PgPool, project_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM domains WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(db)
        .await
}

async fn target(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Target>> {
    sqlx::query_as(
        "SELECT d.hostname, p.server_id FROM domains d JOIN projects p ON p.id = d.project_id WHERE d.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

async fn all_targets(db: &PgPool) -> sqlx::Result<Vec<(Uuid, Target)>> {
    #[derive(FromRow)]
    struct Row {
        id: Uuid,
        hostname: String,
        server_id: Uuid,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.id, d.hostname, p.server_id FROM domains d JOIN projects p ON p.id = d.project_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.id,
                Target {
                    hostname: r.hostname,
                    server_id: r.server_id,
                },
            )
        })
        .collect())
}

/// Adds the domain, as the primary one when the project has none; `None` when
/// another project (or this one) already has the name.
async fn insert(db: &PgPool, project_id: Uuid, hostname: &str) -> sqlx::Result<Option<Uuid>> {
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO domains (id, project_id, hostname, is_primary)
         VALUES ($1, $2, $3, NOT EXISTS (SELECT 1 FROM domains WHERE project_id = $2))
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(project_id)
    .bind(hostname)
    .execute(db)
    .await?;
    Ok((inserted.rows_affected() == 1).then_some(id))
}

async fn save_check(
    db: &PgPool,
    id: Uuid,
    check: &DomainCheck,
) -> sqlx::Result<Option<DomainSummary>> {
    let json = serde_json::to_string(check).unwrap_or_default();
    let saved =
        sqlx::query("UPDATE domains SET checked_at = $2, last_check = $3::jsonb WHERE id = $1")
            .bind(id)
            .bind(check.checked_at)
            .bind(json)
            .execute(db)
            .await?;
    if saved.rows_affected() == 0 {
        // Removed while it was being checked.
        return Ok(None);
    }
    get_domain(db, id).await
}

/// Makes the domain the primary one of its project; the project's id.
async fn make_primary(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Uuid>> {
    let mut tx = db.begin().await?;
    let project: Option<Uuid> =
        sqlx::query_scalar("SELECT project_id FROM domains WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(project_id) = project else {
        return Ok(None);
    };
    sqlx::query("UPDATE domains SET is_primary = false WHERE project_id = $1 AND is_primary")
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE domains SET is_primary = true WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(project_id))
}

/// Removes the domain; the oldest of the project's others takes over as the
/// primary one. The project's id.
async fn delete(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Uuid>> {
    let mut tx = db.begin().await?;
    let removed: Option<(Uuid, bool)> =
        sqlx::query_as("DELETE FROM domains WHERE id = $1 RETURNING project_id, is_primary")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((project_id, was_primary)) = removed else {
        return Ok(None);
    };
    if was_primary {
        sqlx::query(
            "UPDATE domains SET is_primary = true WHERE id =
             (SELECT id FROM domains WHERE project_id = $1 ORDER BY created_at, id LIMIT 1)",
        )
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Some(project_id))
}

/// Sends the project's domains to the web clients, after a change of the primary one.
async fn publish_project(state: &AppState, project_id: Uuid) -> sqlx::Result<()> {
    for domain in list_domains(&state.db).await? {
        if domain.project_id == project_id {
            state.publish(LiveEvent::DomainUpdated { domain });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hinoko_protocol::{HttpsCheck, NetInterface, NetworkFacts};

    use super::*;
    use crate::projects::tests::server;

    async fn project(db: &PgPool, server_id: Uuid, path: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', $3, 'ready')")
            .bind(id)
            .bind(server_id)
            .bind(path)
            .execute(db)
            .await
            .unwrap();
        id
    }

    #[tokio::test]
    async fn refuses_names_that_are_not_public_domains_before_touching_anything() {
        use axum::response::IntoResponse;
        let pool = PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
        let state = AppState::new(pool, false);
        for bad in [
            "localhost",
            "10.0.0.1",
            "https://example.com",
            "nas.local",
            "",
        ] {
            let err = add(
                State(state.clone()),
                Path(Uuid::new_v4()),
                Json(NewDomain {
                    hostname: bad.into(),
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err.into_response().status(),
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn lists_the_networks_agents_reported() {
        let pool = PgPool::connect_lazy("postgres://invalid@127.0.0.1:1/none").unwrap();
        let state = AppState::new(pool, false);
        assert!(network(State(state.clone())).await.0.is_empty());
        let id = Uuid::new_v4();
        state.set_network(
            id,
            NetworkFacts {
                interfaces: vec![NetInterface {
                    name: "eth0".into(),
                    addresses: vec!["192.0.2.7".into()],
                }],
                listening: vec![],
            },
        );
        let all = network(State(state)).await.0;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].server_id, id);
        assert_eq!(all[0].facts.interfaces[0].addresses, ["192.0.2.7"]);
    }

    fn check() -> DomainCheck {
        DomainCheck {
            checked_at: Utc::now(),
            addresses: vec!["203.0.113.5".into()],
            points_to_server: Some(true),
            dns_error: None,
            https: Some(HttpsCheck {
                status: Some(200),
                error: None,
                latency_ms: Some(40),
            }),
            certificate: None,
        }
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_first_domain_is_primary_and_names_are_unique(db: PgPool) {
        let server_id = server(&db).await;
        let (a, b) = (
            project(&db, server_id, "/srv/a").await,
            project(&db, server_id, "/srv/b").await,
        );
        let first = insert(&db, a, "example.com").await.unwrap().unwrap();
        let second = insert(&db, a, "www.example.com").await.unwrap().unwrap();
        assert!(insert(&db, a, "example.com").await.unwrap().is_none());
        assert!(
            insert(&db, b, "example.com").await.unwrap().is_none(),
            "one project per name"
        );
        assert_eq!(count_for(&db, a).await.unwrap(), 2);

        let domains = list_domains(&db).await.unwrap();
        assert_eq!(domains.len(), 2);
        assert!(domains.iter().find(|d| d.id == first).unwrap().primary);
        assert!(!domains.iter().find(|d| d.id == second).unwrap().primary);
        assert_eq!(domains[0].status, DomainStatus::Pending);

        // Another project's first domain is its own primary.
        let other = insert(&db, b, "other.example").await.unwrap().unwrap();
        assert!(get_domain(&db, other).await.unwrap().unwrap().primary);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn changes_the_primary_domain_and_hands_it_over_on_removal(db: PgPool) {
        let server_id = server(&db).await;
        let p = project(&db, server_id, "/srv/a").await;
        let first = insert(&db, p, "a.example.com").await.unwrap().unwrap();
        let second = insert(&db, p, "b.example.com").await.unwrap().unwrap();
        let third = insert(&db, p, "c.example.com").await.unwrap().unwrap();

        assert_eq!(make_primary(&db, third).await.unwrap(), Some(p));
        let primaries: Vec<Uuid> = list_domains(&db)
            .await
            .unwrap()
            .into_iter()
            .filter(|d| d.primary)
            .map(|d| d.id)
            .collect();
        assert_eq!(primaries, [third]);
        assert_eq!(make_primary(&db, Uuid::new_v4()).await.unwrap(), None);

        assert_eq!(delete(&db, third).await.unwrap(), Some(p));
        let primaries: Vec<Uuid> = list_domains(&db)
            .await
            .unwrap()
            .into_iter()
            .filter(|d| d.primary)
            .map(|d| d.id)
            .collect();
        assert_eq!(primaries, [first], "the oldest takes over");
        assert_eq!(delete(&db, second).await.unwrap(), Some(p));
        assert_eq!(delete(&db, second).await.unwrap(), None);
        assert!(get_domain(&db, first).await.unwrap().unwrap().primary);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_last_check_and_follows_the_project(db: PgPool) {
        let server_id = server(&db).await;
        let p = project(&db, server_id, "/srv/a").await;
        let id = insert(&db, p, "example.com").await.unwrap().unwrap();
        let saved = save_check(&db, id, &check()).await.unwrap().unwrap();
        assert_eq!(saved.status, DomainStatus::Ok);
        assert_eq!(saved.check, Some(check_like(&saved)));
        assert!(
            save_check(&db, Uuid::new_v4(), &check())
                .await
                .unwrap()
                .is_none()
        );

        let found = target(&db, id).await.unwrap().unwrap();
        assert_eq!(
            (found.hostname.as_str(), found.server_id),
            ("example.com", server_id)
        );
        assert_eq!(all_targets(&db).await.unwrap().len(), 1);

        sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(p)
            .execute(&db)
            .await
            .unwrap();
        assert!(
            list_domains(&db).await.unwrap().is_empty(),
            "removed with the project"
        );
    }

    fn check_like(saved: &DomainSummary) -> DomainCheck {
        saved.check.clone().unwrap()
    }

    fn summary(status: DomainStatus, problems: Vec<DomainProblem>) -> DomainSummary {
        DomainSummary {
            id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            hostname: "example.com".into(),
            primary: true,
            created_at: Utc::now(),
            status,
            problems,
            check: None,
        }
    }

    #[test]
    fn tells_each_transition_once() {
        let ok = summary(DomainStatus::Ok, vec![]);
        let down = summary(DomainStatus::Down, vec![DomainProblem::ConnectFailed]);
        let expiring = summary(DomainStatus::Attention, vec![DomainProblem::CertExpiring]);
        let pending = summary(DomainStatus::Pending, vec![]);

        assert_eq!(transitions(Some(&ok), &down), [ActivityKind::DomainDown]);
        assert_eq!(
            transitions(Some(&pending), &down),
            [ActivityKind::DomainDown]
        );
        assert!(transitions(Some(&down), &down).is_empty(), "still down");
        assert_eq!(transitions(Some(&down), &ok), [ActivityKind::DomainUp]);
        assert!(transitions(Some(&ok), &ok).is_empty());
        assert!(
            transitions(Some(&pending), &ok).is_empty(),
            "first check, all well"
        );

        assert_eq!(
            transitions(Some(&ok), &expiring),
            [ActivityKind::DomainCertExpiring]
        );
        assert!(transitions(Some(&expiring), &expiring).is_empty());
        assert_eq!(
            transitions(Some(&down), &expiring),
            [ActivityKind::DomainUp, ActivityKind::DomainCertExpiring]
        );
    }
}
