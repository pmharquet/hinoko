//! A server's security checklist (`/api/servers/{id}/security`): what its
//! agent last reported (`SecurityReport`, kept in `security_reports`), with,
//! on the hub's own server, whether every account uses two-factor
//! authentication. Agents report on connect, every hour and when asked. A
//! failed check opens an alert (`alerts`), resolved once it passes.

use std::{collections::BTreeMap, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use hinoko_protocol::{
    AgentReply, AgentRequest, AlertKind, LiveEvent, SecurityCheck, SecurityCheckId,
    SecurityFinding, SecurityReport, SecurityStatus, ServerSecurity, Timestamp,
};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, types::Json as Jsonb};
use uuid::Uuid;

use crate::{agents, alerts::Condition, http::error::ApiError, state::AppState};

/// Longest an agent takes to check when asked: `apt-get` can be slow.
const CHECK_TIMEOUT: Duration = Duration::from_secs(180);

pub fn router() -> Router<AppState> {
    Router::new().route("/servers/{id}/security", get(get_one).post(check_now))
}

async fn get_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerSecurity>, ApiError> {
    checklist(&state, id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// The server's checklist as last checked; `None` without such a server.
pub(crate) async fn checklist(
    state: &AppState,
    server_id: Uuid,
) -> sqlx::Result<Option<ServerSecurity>> {
    if !server_exists(&state.db, server_id).await? {
        return Ok(None);
    }
    let report = stored(&state.db, server_id).await?;
    view(state, server_id, report).await.map(Some)
}

/// Has the server's agent check now, and answers the new checklist.
pub(crate) async fn check_now(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerSecurity>, ApiError> {
    if !server_exists(&state.db, id).await? {
        return Err(ApiError::not_found());
    }
    let link = agents::reply::connected(&state, id)?;
    if !state.proxies.capabilities(id).security {
        return Err(ApiError::code(StatusCode::CONFLICT, "security_unsupported"));
    }
    match agents::reply::answer(link.request(AgentRequest::Security, CHECK_TIMEOUT).await)? {
        AgentReply::Security { report } => Ok(Json(reported(&state, id, report).await?)),
        other => Err(agents::reply::unexpected(other)),
    }
}

/// Keeps what the agent of `server_id` found, replacing its last report,
/// and tells the web clients. A report older than the one kept (a check
/// asked for that ends after the hourly one) changes nothing.
pub async fn reported(
    state: &AppState,
    server_id: Uuid,
    report: SecurityReport,
) -> sqlx::Result<ServerSecurity> {
    let kept = sqlx::query(
        "INSERT INTO security_reports (server_id, checked_at, checks) VALUES ($1, $2, $3) \
         ON CONFLICT (server_id) DO UPDATE \
         SET checked_at = EXCLUDED.checked_at, checks = EXCLUDED.checks \
         WHERE security_reports.checked_at <= EXCLUDED.checked_at",
    )
    .bind(server_id)
    .bind(report.checked_at)
    .bind(Jsonb(&report.checks))
    .execute(&state.db)
    .await?
    .rows_affected()
        > 0;
    if !kept {
        let newer = stored(&state.db, server_id).await?;
        return view(state, server_id, newer).await;
    }
    let security = view(state, server_id, Some(report)).await?;
    state.publish(LiveEvent::SecurityUpdated {
        security: security.clone(),
    });
    Ok(security)
}

/// The checklist: the agent's checks, then the hub's on its own server,
/// whose agent runs next to it or finds the hub among its containers.
async fn view(
    state: &AppState,
    server_id: Uuid,
    report: Option<SecurityReport>,
) -> sqlx::Result<ServerSecurity> {
    let can = state.proxies.capabilities(server_id);
    let (checked_at, mut checks) = match report {
        Some(report) => (Some(report.checked_at), report.checks),
        None => (None, Vec::new()),
    };
    if can.local || checks.iter().any(|c| c.id == SecurityCheckId::HubPort) {
        checks.push(two_factor(&state.db).await?);
    }
    Ok(ServerSecurity {
        server_id,
        checked_at,
        checks,
        can_check: can.security && state.agent(server_id).is_some(),
    })
}

/// Whether every account signs in with a second factor. When the workspace
/// requires it, an account without one sets it up at its next sign-in, with
/// its password alone: still to watch until every account has.
async fn two_factor(db: &PgPool) -> sqlx::Result<SecurityCheck> {
    let (required, without): (bool, i64) = sqlx::query_as(
        "SELECT COALESCE((SELECT require_two_factor FROM settings), false), \
                (SELECT count(*) FROM users u WHERE NOT EXISTS ( \
                    SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.enabled_at IS NOT NULL))",
    )
    .fetch_one(db)
    .await?;
    let id = SecurityCheckId::TwoFactor;
    let (status, finding) = match (required, without) {
        (true, 0) => (SecurityStatus::Passed, SecurityFinding::Required),
        (true, _) => (SecurityStatus::Warning, SecurityFinding::NotSetUp),
        (false, 0) => (SecurityStatus::Passed, SecurityFinding::AllAccounts),
        (false, _) => (SecurityStatus::Warning, SecurityFinding::AccountsWithout),
    };
    let check = SecurityCheck::new(id, status, finding);
    Ok(if without == 0 {
        check
    } else {
        check.fact("count", without)
    })
}

// ---------------------------------------------------------------- alerts

/// The checks that failed on each server, one condition per server and
/// check. A check its agent could not do keeps an open alert open, without
/// opening one.
pub async fn failed_checks(db: &PgPool) -> sqlx::Result<Vec<Condition>> {
    let rows: Vec<(Uuid, String, Jsonb<Vec<serde_json::Value>>)> = sqlx::query_as(
        "SELECT r.server_id, s.name, r.checks \
         FROM security_reports r JOIN servers s ON s.id = r.server_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .flat_map(|(server_id, name, checks)| {
            known(checks.0).into_iter().filter_map(move |check| {
                let opens = match check.status {
                    SecurityStatus::Failed => true,
                    SecurityStatus::NotChecked => false,
                    SecurityStatus::Passed | SecurityStatus::Warning => return None,
                };
                Some(Condition {
                    kind: AlertKind::SecurityCheckFailed,
                    subject_id: subject(server_id, check.id),
                    server: Some((server_id, name.clone())),
                    project: None,
                    domain: None,
                    details: BTreeMap::from([("check".to_owned(), check.id.as_str().to_owned())]),
                    opens,
                })
            })
        })
        .collect())
}

/// What an alert about a failed check says, in notifications.
pub fn failure_summary(check: Option<SecurityCheckId>, server: &str) -> String {
    match check {
        Some(SecurityCheckId::Firewall) => {
            format!("No firewall blocks incoming connections on {server}")
        }
        Some(SecurityCheckId::SshPassword) => format!("SSH on {server} accepts passwords"),
        Some(SecurityCheckId::SshRoot) => format!("SSH on {server} lets root in with a password"),
        Some(SecurityCheckId::HubPort) => format!("The hub's port is public on {server}"),
        _ => format!("A security check failed on {server}"),
    }
}

/// The subject of a check's alerts: one per server and check, the same at
/// every evaluation.
fn subject(server_id: Uuid, check: SecurityCheckId) -> Uuid {
    let digest = Sha256::new()
        .chain_update(server_id.as_bytes())
        .chain_update(check.as_str().as_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

// ---------------------------------------------------------------- database

async fn server_exists(db: &PgPool, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)")
        .bind(id)
        .fetch_one(db)
        .await
}

async fn stored(db: &PgPool, server_id: Uuid) -> sqlx::Result<Option<SecurityReport>> {
    let row: Option<(Timestamp, Jsonb<Vec<serde_json::Value>>)> =
        sqlx::query_as("SELECT checked_at, checks FROM security_reports WHERE server_id = $1")
            .bind(server_id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(checked_at, checks)| SecurityReport {
        checked_at,
        checks: known(checks.0),
    }))
}

/// The stored checks this version knows; those of a newer agent are left out.
fn known(checks: Vec<serde_json::Value>) -> Vec<SecurityCheck> {
    checks
        .into_iter()
        .filter_map(|check| serde_json::from_value(check).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        alerts::reconcile,
        projects::tests::{server, user},
    };

    fn report(checks: Vec<SecurityCheck>) -> SecurityReport {
        SecurityReport {
            checked_at: "2026-12-14T10:00:00Z".parse().unwrap(),
            checks,
        }
    }

    fn check(
        id: SecurityCheckId,
        status: SecurityStatus,
        finding: SecurityFinding,
    ) -> SecurityCheck {
        SecurityCheck::new(id, status, finding)
    }

    #[test]
    fn a_check_keeps_its_subject() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(
            subject(a, SecurityCheckId::Firewall),
            subject(a, SecurityCheckId::Firewall)
        );
        assert_ne!(
            subject(a, SecurityCheckId::Firewall),
            subject(a, SecurityCheckId::SshRoot)
        );
        assert_ne!(
            subject(a, SecurityCheckId::Firewall),
            subject(b, SecurityCheckId::Firewall)
        );
        assert_ne!(subject(a, SecurityCheckId::Firewall), a);
    }

    #[test]
    fn notifications_name_the_failed_check() {
        assert_eq!(
            failure_summary(Some(SecurityCheckId::SshPassword), "web"),
            "SSH on web accepts passwords"
        );
        assert_eq!(
            failure_summary(None, "web"),
            "A security check failed on web"
        );
    }

    async fn call(state: &AppState, method: &str, id: Uuid) -> (StatusCode, serde_json::Value) {
        let app = router()
            .with_state(state.clone())
            .layer(axum::Extension(user()));
        let res = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(format!("/servers/{id}/security"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_last_report_and_tells_the_web(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let mut live = state.live.subscribe();
        let id = server(&db).await;
        let (status, body) = call(&state, "GET", id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["checked_at"], serde_json::Value::Null);
        assert_eq!(body["checks"], serde_json::json!([]));
        assert_eq!(body["can_check"], false);
        assert_eq!(
            call(&state, "GET", Uuid::new_v4()).await.0,
            StatusCode::NOT_FOUND
        );

        let first = report(vec![check(
            SecurityCheckId::Firewall,
            SecurityStatus::Failed,
            SecurityFinding::NoFirewall,
        )]);
        reported(&state, id, first).await.unwrap();
        let second = report(vec![
            check(
                SecurityCheckId::Firewall,
                SecurityStatus::Passed,
                SecurityFinding::FirewallOn,
            )
            .fact("tool", "ufw"),
            check(
                SecurityCheckId::HubPort,
                SecurityStatus::Passed,
                SecurityFinding::HubPortPrivate,
            ),
        ]);
        let security = reported(&state, id, second).await.unwrap();
        // The hub's server: two-factor authentication is checked too.
        let ids: Vec<_> = security.checks.iter().map(|c| c.id).collect();
        assert_eq!(
            ids,
            [
                SecurityCheckId::Firewall,
                SecurityCheckId::HubPort,
                SecurityCheckId::TwoFactor
            ]
        );
        assert_eq!(security.checks[2].finding, SecurityFinding::AllAccounts);
        let told = std::iter::from_fn(|| live.try_recv().ok())
            .filter(|m| matches!(m.event, LiveEvent::SecurityUpdated { .. }))
            .count();
        assert_eq!(told, 2);

        let (status, body) = call(&state, "GET", id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["checks"][0]["facts"]["tool"], "ufw");
        assert_eq!(body["checks"].as_array().unwrap().len(), 3);

        // An older report, from a check that ended late, replaces nothing.
        let older = SecurityReport {
            checked_at: "2026-12-14T09:00:00Z".parse().unwrap(),
            ..report(vec![check(
                SecurityCheckId::Firewall,
                SecurityStatus::Failed,
                SecurityFinding::NoFirewall,
            )])
        };
        let security = reported(&state, id, older).await.unwrap();
        assert_eq!(security.checks[0].finding, SecurityFinding::FirewallOn);
        assert_eq!(
            stored(&db, id).await.unwrap().unwrap().checks[0].finding,
            SecurityFinding::FirewallOn
        );
        assert!(
            live.try_recv().is_err(),
            "nothing new to tell the web clients"
        );

        // A check of a newer agent is left out.
        sqlx::query(
            "UPDATE security_reports SET checks = checks || \
             '[{\"id\":\"kernel\",\"status\":\"passed\",\"finding\":\"on\"}]'::jsonb",
        )
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(stored(&db, id).await.unwrap().unwrap().checks.len(), 2);

        // Removing the server removes its report.
        sqlx::query("DELETE FROM servers WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        assert!(stored(&db, id).await.unwrap().is_none());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn counts_the_accounts_without_two_factor(db: PgPool) {
        for name in ["ana", "bob"] {
            sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, 'x', 'admin')")
                .bind(Uuid::new_v4())
                .bind(name)
                .execute(&db)
                .await
                .unwrap();
        }
        let found = two_factor(&db).await.unwrap();
        assert_eq!(
            (found.status, found.finding),
            (SecurityStatus::Warning, SecurityFinding::AccountsWithout)
        );
        assert_eq!(found.facts["count"], "2");
        sqlx::query("UPDATE settings SET require_two_factor = true")
            .execute(&db)
            .await
            .unwrap();
        // Required, but whoever has their password sets the factor up.
        let found = two_factor(&db).await.unwrap();
        assert_eq!(
            (found.status, found.finding),
            (SecurityStatus::Warning, SecurityFinding::NotSetUp)
        );
        assert_eq!(found.facts["count"], "2");
        sqlx::query("DELETE FROM users").execute(&db).await.unwrap();
        let found = two_factor(&db).await.unwrap();
        assert_eq!(
            (found.status, found.finding),
            (SecurityStatus::Passed, SecurityFinding::Required)
        );
        assert!(found.facts.is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn checks_now_only_through_a_connected_agent(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;
        let (status, body) = call(&state, "POST", id).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("server_offline"))
        );
        assert_eq!(
            call(&state, "POST", Uuid::new_v4()).await.0,
            StatusCode::NOT_FOUND
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_failed_check_opens_an_alert_until_it_passes(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let id = server(&db).await;
        let found = |status| {
            report(vec![
                check(
                    SecurityCheckId::SshPassword,
                    status,
                    SecurityFinding::Passwords,
                ),
                check(
                    SecurityCheckId::SshRoot,
                    SecurityStatus::Warning,
                    SecurityFinding::RootKeysOnly,
                ),
                check(
                    SecurityCheckId::Firewall,
                    SecurityStatus::NotChecked,
                    SecurityFinding::UnsupportedSystem,
                ),
            ])
        };
        let open = || async {
            crate::alerts::open_alerts(&db)
                .await
                .unwrap()
                .into_iter()
                .map(|a| (a.kind, a.server.unwrap(), a.details["check"].clone()))
                .collect::<Vec<_>>()
        };
        let evaluate = || async {
            reconcile(
                &state,
                vec![(
                    AlertKind::SecurityCheckFailed,
                    Some(failed_checks(&db).await.unwrap()),
                )],
            )
            .await
            .unwrap();
        };

        reported(&state, id, found(SecurityStatus::Failed))
            .await
            .unwrap();
        evaluate().await;
        // Warnings and checks not done open nothing.
        assert_eq!(
            open().await,
            [(
                AlertKind::SecurityCheckFailed,
                "web".to_owned(),
                "ssh_password".to_owned()
            )]
        );
        // The agent could not tell this time: the alert stays.
        reported(&state, id, found(SecurityStatus::NotChecked))
            .await
            .unwrap();
        evaluate().await;
        assert_eq!(open().await.len(), 1);
        // It passes: resolved.
        reported(&state, id, found(SecurityStatus::Passed))
            .await
            .unwrap();
        evaluate().await;
        assert!(open().await.is_empty());
    }
}
