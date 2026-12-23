//! The domains in the database: reading them with what their server and their
//! last check say, adding, changing and removing them.

use hinoko_protocol::{
    DomainCheck, DomainLimits, DomainOverlap, DomainRefusal, DomainRefusalReason, DomainSummary,
    ProxyDomain, ResponseHeader, Timestamp,
};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    domains::{
        Endpoint, Lead, Target,
        check::{evaluate, validate, wildcard_base},
        overlaps::overlaps,
    },
    proxy,
};

macro_rules! select {
    ($rest:literal) => {
        concat!(
            "SELECT d.id, d.project_id, p.server_id, d.hostname, d.is_primary, d.port, d.container_service, d.container_port,
                    d.redirect_to, d.redirect_permanent, d.redirect_keep_path, d.created_at, d.last_check::text AS last_check,
                    s.proxy_enabled, p.gate_enabled, d.response_headers::text AS response_headers,
                    d.allowed_addresses, d.max_request_mb, d.sticky
             FROM domains d JOIN projects p ON p.id = d.project_id JOIN servers s ON s.id = p.server_id ",
            $rest
        )
    };
}

/// Most domains per project.
pub(super) const MAX_PER_PROJECT: i64 = 20;

#[derive(FromRow)]
struct DomainRow {
    id: Uuid,
    project_id: Uuid,
    server_id: Uuid,
    hostname: String,
    is_primary: bool,
    port: Option<i32>,
    container_service: Option<String>,
    container_port: Option<i32>,
    redirect_to: Option<String>,
    redirect_permanent: bool,
    redirect_keep_path: bool,
    created_at: Timestamp,
    last_check: Option<String>,
    /// Whether the server runs hinoko's reverse proxy.
    proxy_enabled: bool,
    /// Whether the project's sign-in gate is on.
    gate_enabled: bool,
    /// The response headers it sets, as JSON.
    response_headers: String,
    /// The client addresses its proxy serves; empty: anyone.
    allowed_addresses: Vec<String>,
    /// Largest request body, in MiB.
    max_request_mb: Option<i32>,
    /// A visitor stays on the same container of a spread service.
    sticky: bool,
}

impl DomainRow {
    fn endpoint(&self) -> Endpoint {
        Endpoint {
            id: self.id,
            project_id: self.project_id,
            server_id: self.server_id,
            hostname: self.hostname.clone(),
            is_primary: self.is_primary,
            port: self.port,
            container_service: self.container_service.clone(),
            container_port: self.container_port,
            redirect_to: self.redirect_to.clone(),
            redirect_permanent: self.redirect_permanent,
            redirect_keep_path: self.redirect_keep_path,
        }
    }

    fn into_summary(self, now: Timestamp, overlaps: Vec<DomainOverlap>) -> DomainSummary {
        let lead = self.endpoint().lead();
        let (port, container, redirect) = (
            lead.port(),
            lead.container().cloned(),
            lead.redirect().cloned(),
        );
        let check: Option<DomainCheck> = self
            .last_check
            .and_then(|json| serde_json::from_str(&json).ok());
        let (status, problems) = evaluate(check.as_ref(), port, self.project_id, now);
        let proxy = self.proxy_enabled.then(|| {
            proxy::target_publication(
                port,
                container.as_ref(),
                redirect.as_ref(),
                &overlaps,
                &problems,
            )
        });
        DomainSummary {
            id: self.id,
            project_id: self.project_id,
            hostname: self.hostname,
            primary: self.is_primary,
            port,
            container,
            redirect,
            created_at: self.created_at,
            status,
            problems,
            check,
            overlaps,
            proxy,
            protected: self.gate_enabled,
            headers: serde_json::from_str(&self.response_headers).unwrap_or_default(),
            limits: DomainLimits {
                allowed: self.allowed_addresses,
                max_request_mb: self.max_request_mb.and_then(|mb| u32::try_from(mb).ok()),
            },
            sticky: self.sticky,
        }
    }
}

pub(super) async fn list_domains(db: &PgPool) -> sqlx::Result<Vec<DomainSummary>> {
    Ok(list_with_servers(db)
        .await?
        .into_iter()
        .map(|(_, d)| d)
        .collect())
}

/// Every domain, with the server of its project.
pub(crate) async fn list_with_servers(db: &PgPool) -> sqlx::Result<Vec<(Uuid, DomainSummary)>> {
    let rows: Vec<DomainRow> = sqlx::query_as(select!("ORDER BY d.is_primary DESC, d.hostname"))
        .fetch_all(db)
        .await?;
    let mut overlaps = overlaps(&rows.iter().map(DomainRow::endpoint).collect::<Vec<_>>());
    let now = Timestamp::now();
    Ok(rows
        .into_iter()
        .map(|r| {
            let found = overlaps.remove(&r.id).unwrap_or_default();
            (r.server_id, r.into_summary(now, found))
        })
        .collect())
}

/// The domains of the server's projects, as its reverse proxy sees them
/// (whether it runs or not), in no particular order.
pub(crate) async fn of_server(db: &PgPool, server_id: Uuid) -> sqlx::Result<Vec<ProxyDomain>> {
    Ok(list_with_servers(db)
        .await?
        .into_iter()
        .filter(|(server, _)| *server == server_id)
        .map(|(_, d)| {
            let overlaps = d.overlaps;
            let problems = d.problems;
            ProxyDomain {
                domain_id: d.id,
                project_id: d.project_id,
                publication: proxy::target_publication(
                    d.port,
                    d.container.as_ref(),
                    d.redirect.as_ref(),
                    &overlaps,
                    &problems,
                ),
                hostname: d.hostname,
                port: d.port,
                container: d.container,
                redirect: d.redirect,
                protected: d.protected,
                headers: d.headers,
                limits: d.limits,
                sticky: d.sticky,
            }
        })
        .collect())
}

pub(crate) async fn get_domain(db: &PgPool, id: Uuid) -> sqlx::Result<Option<DomainSummary>> {
    let row: Option<DomainRow> = sqlx::query_as(select!("WHERE d.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let found = overlaps(&endpoints(db).await?)
        .remove(&id)
        .unwrap_or_default();
    Ok(Some(row.into_summary(Timestamp::now(), found)))
}

pub(super) async fn endpoints(db: &PgPool) -> sqlx::Result<Vec<Endpoint>> {
    sqlx::query_as(
        "SELECT d.id, d.project_id, p.server_id, d.hostname, d.is_primary, d.port,
                d.container_service, d.container_port,
                d.redirect_to, d.redirect_permanent, d.redirect_keep_path
         FROM domains d JOIN projects p ON p.id = d.project_id",
    )
    .fetch_all(db)
    .await
}

pub(super) async fn server_of(db: &PgPool, project_id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT server_id FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

pub(super) async fn target(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Target>> {
    sqlx::query_as(
        "SELECT d.hostname, p.server_id, d.port FROM domains d JOIN projects p ON p.id = d.project_id WHERE d.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

pub(super) async fn all_targets(db: &PgPool) -> sqlx::Result<Vec<(Uuid, Target)>> {
    #[derive(FromRow)]
    struct Row {
        id: Uuid,
        #[sqlx(flatten)]
        target: Target,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.id, d.hostname, p.server_id, d.port FROM domains d JOIN projects p ON p.id = d.project_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.target)).collect())
}

/// Adds every name of the list to the project, all leading to `port`.
#[cfg(test)]
pub(super) async fn insert_all(
    db: &PgPool,
    project_id: Uuid,
    names: &[String],
    port: Option<u16>,
) -> sqlx::Result<Result<Vec<Uuid>, Vec<DomainRefusal>>> {
    let lead = port.map_or(Lead::Nothing, Lead::Port);
    insert_leading(db, project_id, names, &lead).await
}

/// Adds every name of the list to the project, all leading to `lead`: their
/// ids, in the list's order. When a name is refused, adds none and tells why
/// for each refused name. The project's first exact name becomes its primary
/// domain when it has none (a wildcard only when the list has nothing else).
pub(super) async fn insert_leading(
    db: &PgPool,
    project_id: Uuid,
    names: &[String],
    lead: &Lead,
) -> sqlx::Result<Result<Vec<Uuid>, Vec<DomainRefusal>>> {
    let refusal = |hostname: &str, reason, project_id| DomainRefusal {
        hostname: hostname.to_owned(),
        reason,
        project_id,
    };
    let mut refused = Vec::new();
    let mut valid: Vec<String> = Vec::new();
    for name in names {
        match validate(name) {
            Ok(hostname) if !valid.contains(&hostname) => valid.push(hostname),
            Ok(_) => {}
            Err(reason) => refused.push(refusal(name, reason, None)),
        }
    }

    let mut tx = db.begin().await?;
    // One list at a time per project, so that the limit holds.
    sqlx::query("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE")
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
    let taken: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT hostname, project_id FROM domains WHERE hostname = ANY($1)")
            .bind(&valid)
            .fetch_all(&mut *tx)
            .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(&mut *tx)
        .await?;
    let mut room = usize::try_from(MAX_PER_PROJECT - count).unwrap_or(0);
    let mut fresh: Vec<String> = Vec::new();
    for hostname in valid {
        if let Some((_, owner)) = taken.iter().find(|(h, _)| *h == hostname) {
            refused.push(refusal(&hostname, DomainRefusalReason::Taken, Some(*owner)));
        } else if room == 0 {
            refused.push(refusal(&hostname, DomainRefusalReason::TooMany, None));
        } else {
            room -= 1;
            fresh.push(hostname);
        }
    }
    if !refused.is_empty() {
        refused.sort_by_key(|r| names.iter().position(|n| *n == r.hostname));
        return Ok(Err(refused));
    }

    let primary = (count == 0).then(|| {
        fresh
            .iter()
            .position(|h| wildcard_base(h).is_none())
            .unwrap_or(0)
    });
    let mut ids = Vec::with_capacity(fresh.len());
    for (i, hostname) in fresh.iter().enumerate() {
        let id = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO domains (id, project_id, hostname, is_primary, port, container_service, container_port,
                                  redirect_to, redirect_permanent, redirect_keep_path)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(project_id)
        .bind(hostname)
        .bind(primary == Some(i))
        .bind(lead.port().map(i32::from))
        .bind(lead.container().map(|c| c.service.as_str()))
        .bind(lead.container().map(|c| i32::from(c.port)))
        .bind(lead.redirect().map(|r| r.to.as_str()))
        .bind(lead.redirect().is_none_or(|r| r.permanent))
        .bind(lead.redirect().is_none_or(|r| r.keep_path))
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            // Another list took it meanwhile.
            return Ok(Err(vec![refusal(
                hostname,
                DomainRefusalReason::Taken,
                None,
            )]));
        }
        ids.push(id);
    }
    tx.commit().await?;
    Ok(Ok(ids))
}

/// Sets the domain's port: the one it had, and what checking it needs.
#[cfg(test)]
pub(super) async fn change_port(
    db: &PgPool,
    id: Uuid,
    port: Option<u16>,
) -> sqlx::Result<Option<(Option<u16>, Target)>> {
    let lead = port.map_or(Lead::Nothing, Lead::Port);
    let changed = change_lead(db, id, &lead).await?;
    Ok(changed.map(|(old, target)| (old.port(), target)))
}

/// Sets what the domain leads to: what it led to, and what checking it needs.
pub(super) async fn change_lead(
    db: &PgPool,
    id: Uuid,
    lead: &Lead,
) -> sqlx::Result<Option<(Lead, Target)>> {
    let mut tx = db.begin().await?;
    let old: Option<Endpoint> = sqlx::query_as(
        "SELECT d.id, d.project_id, p.server_id, d.hostname, d.is_primary, d.port,
                d.container_service, d.container_port,
                d.redirect_to, d.redirect_permanent, d.redirect_keep_path
         FROM domains d JOIN projects p ON p.id = d.project_id
         WHERE d.id = $1 FOR UPDATE OF d",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(old) = old else {
        return Ok(None);
    };
    let target: Target = sqlx::query_as(
        "UPDATE domains d SET port = $2, container_service = $3, container_port = $4,
             redirect_to = $5, redirect_permanent = $6, redirect_keep_path = $7
         FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING d.hostname, p.server_id, d.port",
    )
    .bind(id)
    .bind(lead.port().map(i32::from))
    .bind(lead.container().map(|c| c.service.as_str()))
    .bind(lead.container().map(|c| i32::from(c.port)))
    .bind(lead.redirect().map(|r| r.to.as_str()))
    .bind(lead.redirect().is_none_or(|r| r.permanent))
    .bind(lead.redirect().is_none_or(|r| r.keep_path))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((old.lead(), target)))
}

/// Stores the domain's response headers; the ones it had and its server.
pub(super) async fn change_headers(
    db: &PgPool,
    id: Uuid,
    headers: &[ResponseHeader],
) -> sqlx::Result<Option<(Vec<ResponseHeader>, Uuid)>> {
    let mut tx = db.begin().await?;
    let old: Option<String> =
        sqlx::query_scalar("SELECT response_headers::text FROM domains WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(old) = old else {
        return Ok(None);
    };
    let server_id: Uuid = sqlx::query_scalar(
        "UPDATE domains d SET response_headers = $2::jsonb FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING p.server_id",
    )
    .bind(id)
    .bind(serde_json::to_string(headers).unwrap_or_else(|_| "[]".into()))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((
        serde_json::from_str(&old).unwrap_or_default(),
        server_id,
    )))
}

/// Stores whether a visitor of the domain stays on one container; the
/// previous value and the domain's server.
pub(super) async fn change_sticky(
    db: &PgPool,
    id: Uuid,
    sticky: bool,
) -> sqlx::Result<Option<(bool, Uuid)>> {
    let mut tx = db.begin().await?;
    let old: Option<bool> =
        sqlx::query_scalar("SELECT sticky FROM domains WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(old) = old else {
        return Ok(None);
    };
    let server_id: Uuid = sqlx::query_scalar(
        "UPDATE domains d SET sticky = $2 FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING p.server_id",
    )
    .bind(id)
    .bind(sticky)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((old, server_id)))
}

/// Stores the domain's limits; the ones it had and its server.
pub(super) async fn change_limits(
    db: &PgPool,
    id: Uuid,
    limits: &DomainLimits,
) -> sqlx::Result<Option<(DomainLimits, Uuid)>> {
    let mut tx = db.begin().await?;
    let old: Option<(Vec<String>, Option<i32>)> = sqlx::query_as(
        "SELECT allowed_addresses, max_request_mb FROM domains WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((allowed, max_request_mb)) = old else {
        return Ok(None);
    };
    let server_id: Uuid = sqlx::query_scalar(
        "UPDATE domains d SET allowed_addresses = $2, max_request_mb = $3 FROM projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING p.server_id",
    )
    .bind(id)
    .bind(&limits.allowed)
    .bind(limits.max_request_mb.and_then(|mb| i32::try_from(mb).ok()))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let old = DomainLimits {
        allowed,
        max_request_mb: max_request_mb.and_then(|mb| u32::try_from(mb).ok()),
    };
    Ok(Some((old, server_id)))
}

pub(super) async fn save_check(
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
pub(super) async fn make_primary(db: &PgPool, id: Uuid) -> sqlx::Result<Option<Uuid>> {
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
/// primary one, an exact name before a wildcard. The project's id, and the
/// removed domain's name and server.
pub(super) async fn delete(db: &PgPool, id: Uuid) -> sqlx::Result<Option<(Uuid, Target)>> {
    let mut tx = db.begin().await?;
    #[derive(FromRow)]
    struct Removed {
        project_id: Uuid,
        is_primary: bool,
        #[sqlx(flatten)]
        target: Target,
    }
    let removed: Option<Removed> = sqlx::query_as(
        "DELETE FROM domains d USING projects p
         WHERE d.id = $1 AND p.id = d.project_id
         RETURNING d.project_id, d.is_primary, d.hostname, p.server_id, d.port",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(removed) = removed else {
        return Ok(None);
    };
    if removed.is_primary {
        sqlx::query(
            "UPDATE domains SET is_primary = true WHERE id =
             (SELECT id FROM domains WHERE project_id = $1
              ORDER BY hostname LIKE '*.%', created_at, id LIMIT 1)",
        )
        .bind(removed.project_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Some((removed.project_id, removed.target)))
}
