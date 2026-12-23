//! Deletes what the hub keeps past its retention, every hour.

use std::time::Duration;

use hinoko_protocol::Timestamp;

use crate::{
    accounts::{auth, twofactor},
    activity, alerts, domains,
    protection::attacks,
    proxy::gate,
    servers::{db, resources, usage},
    settings,
    state::AppState,
};

pub(super) async fn prune_expired(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(3_600));
    loop {
        tick.tick().await;
        match db::prune_ahead(&state, Timestamp::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned metrics dated ahead"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "pruning of the metrics dated ahead failed"),
        }
        // The period is a setting, read at each pass.
        match settings::load(&state.db).await {
            Ok(settings) => {
                let keep = time::Duration::days(i64::from(settings.metrics_retention_days));
                match db::prune_metrics(&state.db, Timestamp::now() - keep).await {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old metrics"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "metrics pruning failed"),
                }
                match resources::prune_kills(&state.db, Timestamp::now() - keep).await {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old out-of-memory kills"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "out-of-memory kills pruning failed"),
                }
                match usage::prune(&state.db, Timestamp::now() - keep).await {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old container usage"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "container usage pruning failed"),
                }
                match domains::history::prune(&state.db, Timestamp::now() - keep).await {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old domain history"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "domain history pruning failed"),
                }
                let now = Timestamp::now();
                match attacks::prune(&state.db, now - attacks::RAW_KEPT, now - keep).await {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old attacks"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "attacks pruning failed"),
                }
            }
            Err(err) => tracing::warn!(%err, "reading the settings failed"),
        }
        match activity::prune(&state.db, Timestamp::now() - activity::RETENTION).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old activity"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "activity pruning failed"),
        }
        match alerts::prune(&state.db, Timestamp::now() - activity::RETENTION).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old alerts"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "alert pruning failed"),
        }
        match auth::prune_sessions(&state, Timestamp::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned expired sessions"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "session pruning failed"),
        }
        match twofactor::prune_pending(&state.db, Timestamp::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned expired pending sign-ins"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "pending sign-in pruning failed"),
        }
        match auth::prune_sign_ins(&state.db, Timestamp::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old sign-in attempts"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "sign-in journal pruning failed"),
        }
        if let Err(err) = gate::prune(&state.db).await {
            tracing::warn!(%err, "gate pruning failed");
        }
    }
}
