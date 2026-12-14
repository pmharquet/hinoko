//! `/api/settings`: hub-wide settings (workspace name, metrics retention) and
//! the versions of the hub and its agents.

use axum::Extension;
use axum::{Json, Router, extract::State, routing::get};
use hinoko_protocol::{
    About, ActivityKind, AgentVersion, AlertThresholds, Settings, SettingsUpdate,
};
use sqlx::PgPool;

use crate::{
    activity::{self, Entry},
    api::ApiError,
    auth::CurrentUser,
    db,
    state::AppState,
};

/// Metrics are kept at least as long as the longest chart (7 days).
pub const MIN_RETENTION_DAYS: u32 = 7;
pub const MAX_RETENTION_DAYS: u32 = 365;
const MAX_NAME_LEN: usize = 64;
/// Bounds of the alert thresholds, as the database checks them.
pub const OFFLINE_MINUTES: std::ops::RangeInclusive<u32> = 1..=1440;
pub const DISK_PERCENT: std::ops::RangeInclusive<u32> = 50..=99;
pub const ERROR_PERCENT: std::ops::RangeInclusive<u32> = 1..=99;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings", get(get_settings).patch(update_settings))
        .route("/settings/about", get(about))
}

#[derive(sqlx::FromRow)]
struct Row {
    workspace_name: Option<String>,
    metrics_retention_days: i32,
    require_two_factor: bool,
    alert_offline_minutes: i32,
    alert_disk_percent: i32,
    alert_error_percent: i32,
}

pub async fn load(db: &PgPool) -> sqlx::Result<Settings> {
    let row: Row = sqlx::query_as(
        "SELECT workspace_name, metrics_retention_days, require_two_factor, \
         alert_offline_minutes, alert_disk_percent, alert_error_percent FROM settings",
    )
    .fetch_one(db)
    .await?;
    Ok(Settings {
        workspace_name: row.workspace_name,
        metrics_retention_days: u32::try_from(row.metrics_retention_days)
            .unwrap_or(MIN_RETENTION_DAYS),
        metrics_retention_min_days: MIN_RETENTION_DAYS,
        metrics_retention_max_days: MAX_RETENTION_DAYS,
        require_two_factor: row.require_two_factor,
        alerts: AlertThresholds {
            offline_minutes: u32::try_from(row.alert_offline_minutes).unwrap_or(5),
            disk_percent: u32::try_from(row.alert_disk_percent).unwrap_or(90),
            error_percent: u32::try_from(row.alert_error_percent).unwrap_or(5),
        },
    })
}

/// The trimmed workspace name; blank means no name.
fn validate_name(name: &str) -> Result<Option<&str>, ApiError> {
    let name = name.trim();
    if name.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::bad_request("workspace name is too long"));
    }
    Ok((!name.is_empty()).then_some(name))
}

fn validate_retention(days: u32) -> Result<i32, ApiError> {
    if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) {
        return Err(ApiError::bad_request(format!(
            "retention must be {MIN_RETENTION_DAYS} to {MAX_RETENTION_DAYS} days"
        )));
    }
    Ok(i32::try_from(days).unwrap_or(i32::MAX))
}

fn validate_thresholds(thresholds: AlertThresholds) -> Result<(i32, i32, i32), ApiError> {
    let AlertThresholds {
        offline_minutes,
        disk_percent,
        error_percent,
    } = thresholds;
    if !OFFLINE_MINUTES.contains(&offline_minutes)
        || !DISK_PERCENT.contains(&disk_percent)
        || !ERROR_PERCENT.contains(&error_percent)
    {
        return Err(ApiError::bad_request("alert thresholds out of range"));
    }
    let to_i32 = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
    Ok((
        to_i32(offline_minutes),
        to_i32(disk_percent),
        to_i32(error_percent),
    ))
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<Settings>, ApiError> {
    Ok(Json(load(&state.db).await?))
}

async fn update_settings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(update): Json<SettingsUpdate>,
) -> Result<Json<Settings>, ApiError> {
    let name = match &update.workspace_name {
        Some(Some(name)) => Some(validate_name(name)?),
        Some(None) => Some(None),
        None => None,
    };
    let days = update
        .metrics_retention_days
        .map(validate_retention)
        .transpose()?;
    let thresholds = update.alerts.map(validate_thresholds).transpose()?;

    if let Some(required) = update.require_two_factor {
        crate::twofactor::set_required(&state, &user, required).await?;
    }
    let before = load(&state.db).await?.workspace_name;
    let mut tx = state.db.begin().await?;
    if let Some(name) = name {
        sqlx::query("UPDATE settings SET workspace_name = $1")
            .bind(name)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(days) = days {
        sqlx::query("UPDATE settings SET metrics_retention_days = $1")
            .bind(days)
            .execute(&mut *tx)
            .await?;
    }
    if let Some((minutes, disk, errors)) = thresholds {
        sqlx::query(
            "UPDATE settings SET alert_offline_minutes = $1, alert_disk_percent = $2, \
             alert_error_percent = $3",
        )
        .bind(minutes)
        .bind(disk)
        .bind(errors)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let settings = load(&state.db).await?;
    if name.is_some() && settings.workspace_name != before {
        activity::record(
            &state,
            Entry::new(ActivityKind::WorkspaceRenamed)
                .user(user.id)
                .detail_opt("from", before)
                .detail_opt("to", settings.workspace_name.clone()),
        )
        .await;
    }
    Ok(Json(settings))
}

/// The numeric parts of a version (`0.3.1` or `0.3.1-dev+abc`).
fn parse_version(version: &str) -> Option<Vec<u64>> {
    let core = version.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next()?;
    core.split('.').map(|part| part.parse().ok()).collect()
}

/// Whether `agent` is a known version older than `hub`; unparseable versions are not flagged.
pub fn is_outdated(agent: &str, hub: &str) -> bool {
    match (parse_version(agent), parse_version(hub)) {
        (Some(mut a), Some(mut h)) => {
            let len = a.len().max(h.len());
            a.resize(len, 0);
            h.resize(len, 0);
            a < h
        }
        _ => false,
    }
}

async fn about(State(state): State<AppState>) -> Result<Json<About>, ApiError> {
    let hub_version = env!("CARGO_PKG_VERSION").to_owned();
    let servers = db::list_servers(&state.db, |id| state.is_online(id)).await?;
    Ok(Json(About {
        agents: servers
            .into_iter()
            .map(|s| AgentVersion {
                outdated: is_outdated(&s.agent_version, &hub_version),
                server_id: s.id,
                name: s.name,
                version: s.agent_version,
                online: s.online,
            })
            .collect(),
        hub_version,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert!(is_outdated("0.1.0", "0.2.0"));
        assert!(is_outdated("0.9.9", "0.10.0"));
        assert!(is_outdated("0.2", "0.2.1"));
        assert!(!is_outdated("0.2.0", "0.2.0"));
        assert!(!is_outdated("0.3.0", "0.2.9"));
        assert!(!is_outdated("0.2.0-dev", "0.2.0"));
        assert!(!is_outdated("unknown", "0.2.0"));
        assert!(!is_outdated("", "0.2.0"));
        assert!(is_outdated("v0.1.0", "0.2.0"));
    }

    #[test]
    fn validates_the_name() {
        assert_eq!(validate_name("  Acme  ").unwrap(), Some("Acme"));
        assert_eq!(validate_name("   ").unwrap(), None);
        assert!(validate_name(&"x".repeat(65)).is_err());
        assert!(validate_name(&"é".repeat(64)).is_ok());
    }

    #[test]
    fn bounds_the_alert_thresholds() {
        let at = |offline_minutes, disk_percent, error_percent| {
            validate_thresholds(AlertThresholds {
                offline_minutes,
                disk_percent,
                error_percent,
            })
        };
        assert_eq!(at(5, 90, 5).unwrap(), (5, 90, 5));
        assert_eq!(at(1, 50, 1).unwrap(), (1, 50, 1));
        assert_eq!(at(1440, 99, 99).unwrap(), (1440, 99, 99));
        assert!(at(0, 90, 5).is_err());
        assert!(at(1441, 90, 5).is_err());
        assert!(at(5, 49, 5).is_err());
        assert!(at(5, 100, 5).is_err());
        assert!(at(5, 90, 0).is_err());
        assert!(at(5, 90, 100).is_err());
    }

    #[test]
    fn bounds_the_retention() {
        assert!(validate_retention(6).is_err());
        assert_eq!(validate_retention(7).unwrap(), 7);
        assert_eq!(validate_retention(365).unwrap(), 365);
        assert!(validate_retention(366).is_err());
    }
}
