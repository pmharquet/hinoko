//! hinoko hub: stores what agents report and serves the API and the web UI.

mod activity;
mod agents;
mod api;
mod auth;
mod backups;
mod cli;
mod containers;
mod db;
mod deployments;
mod domain_check;
mod domains;
mod gate;
mod live;
mod me;
mod projects;
mod proxy;
mod security;
mod servers;
mod settings;
mod state;
mod terminal;
mod tokens;
mod totp;
mod twofactor;
mod users;
mod vpn;

use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use axum::{Router, routing::get};
use clap::Parser;
use sqlx::postgres::PgPoolOptions;
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use tracing_subscriber::EnvFilter;

use crate::{
    cli::{Cli, Command},
    state::AppState,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Logs go to stderr, so that CLI output on stdout can be redirected to a
    // file (e.g. `vpn peer add laptop > laptop.conf`).
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let database_url = env::var("DATABASE_URL").context("DATABASE_URL is not set")?;
    let bind: SocketAddr = env::var("HINOKO_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .context("HINOKO_BIND is not a valid socket address")?;
    let secure_cookie = env_flag("HINOKO_SECURE_COOKIE")?;
    let trust_proxy = env_flag("HINOKO_TRUST_PROXY")?;
    let web_dir = PathBuf::from(env::var("HINOKO_WEB_DIR").unwrap_or_else(|_| "web/dist".into()));
    let public_url = parse_public_url(&env::var("HINOKO_PUBLIC_URL").unwrap_or_default())?;
    let vpn_config = vpn::Config::from_env(bind.port())?;

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&database_url)
        .await
        .context("cannot connect to Postgres")?;
    sqlx::migrate!()
        .run(&pool)
        .await
        .context("migrations failed")?;
    deployments::interrupt_running(&pool)
        .await
        .context("cannot close interrupted deployments")?;

    match cli.command {
        Some(Command::Token(command)) => {
            return cli::run_token(&pool, command, vpn_config.as_ref()).await;
        }
        Some(Command::Vpn(command)) => {
            return cli::run_vpn(&pool, command, vpn_config.as_ref()).await;
        }
        Some(Command::User(command)) => {
            return cli::run_user(&pool, command).await;
        }
        None => {}
    }

    // Only when serving: a CLI command run beside a live hub must not end its backups.
    backups::interrupt_running(&pool)
        .await
        .context("cannot close interrupted backups")?;
    match projects::fail_interrupted_clones(&pool).await {
        Ok(n) if n > 0 => tracing::warn!(
            projects = n,
            "clones interrupted by the restart marked as failed"
        ),
        Ok(_) => {}
        Err(err) => tracing::warn!(%err, "cannot check interrupted clones"),
    }

    let vpn = match vpn_config {
        Some(config) => Some(vpn::start(pool.clone(), config).await?),
        None => None,
    };
    let vpn_only = vpn
        .as_ref()
        .filter(|v| v.config.only)
        .map(|v| Arc::new(v.config.clone()));
    let state = AppState::new(pool, secure_cookie)
        .with_vpn(vpn)
        .with_trust_proxy(trust_proxy)
        .with_public_url(public_url)
        .with_local_key_file(
            std::env::var_os("HINOKO_LOCAL_KEY_FILE")
                .filter(|f| !f.is_empty())
                .map(std::path::PathBuf::from),
        );
    tokio::spawn(prune_expired(state.clone()));
    tokio::spawn(backups::run_scheduler(state.clone()));
    tokio::spawn(domains::run_checks(state.clone()));

    let spa = ServeDir::new(&web_dir).fallback(ServeFile::new(web_dir.join("index.html")));
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .nest("/api", api::router(state.clone()))
        .fallback_service(spa);
    let app = app
        .layer(TraceLayer::new_for_http())
        .with_state(state)
        .into_make_service_with_connect_info::<auth::ClientAddr>();

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "hub listening");
    match vpn_only {
        // Connections from outside the tunnel are closed unanswered.
        Some(config) => {
            axum::serve(vpn::TunnelOnly::new(listener, config), app)
                .with_graceful_shutdown(shutdown_signal())
                .await?
        }
        None => {
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_signal())
                .await?
        }
    }
    Ok(())
}

/// Boolean environment variable: unset or empty is false.
fn env_flag(name: &str) -> anyhow::Result<bool> {
    parse_flag(name, &env::var(name).unwrap_or_default())
}

/// Value of the boolean variable `name`: empty is false.
pub(crate) fn parse_flag(name: &str, value: &str) -> anyhow::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => bail!("{name} must be true or false, got {other:?}"),
    }
}

/// `HINOKO_PUBLIC_URL`: the hub's public base URL, `http(s)://host[:port]`,
/// with neither path nor trailing slash; none when empty. Lowercase.
pub(crate) fn parse_public_url(value: &str) -> anyhow::Result<Option<String>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let invalid = || {
        anyhow::anyhow!(
            "HINOKO_PUBLIC_URL must be the hub's base URL, such as https://hinoko.example.com, got {value:?}"
        )
    };
    let lower = value.to_ascii_lowercase();
    let (scheme, authority) = lower.split_once("://").ok_or_else(invalid)?;
    if !matches!(scheme, "http" | "https") {
        return Err(invalid());
    }
    let (host, port) = match authority.rsplit_once(':') {
        // `[::1]` alone holds colons too.
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host.split('.').all(|l| {
                    !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
    };
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p != 0));
    if !host_ok || !port_ok {
        return Err(invalid());
    }
    Ok(Some(format!("{scheme}://{authority}")))
}

async fn prune_expired(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(3_600));
    loop {
        tick.tick().await;
        // The period is a setting, read at each pass.
        match settings::load(&state.db).await {
            Ok(settings) => {
                let keep = chrono::Duration::days(i64::from(settings.metrics_retention_days));
                match db::prune_metrics(&state.db, chrono::Utc::now() - keep).await {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old metrics"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "metrics pruning failed"),
                }
            }
            Err(err) => tracing::warn!(%err, "reading the settings failed"),
        }
        match activity::prune(&state.db, chrono::Utc::now() - activity::RETENTION).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old activity"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "activity pruning failed"),
        }
        match auth::prune_sessions(&state.db, chrono::Utc::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned expired sessions"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "session pruning failed"),
        }
        match twofactor::prune_pending(&state.db, chrono::Utc::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned expired pending sign-ins"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "pending sign-in pruning failed"),
        }
        match auth::prune_sign_ins(&state.db, chrono::Utc::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old sign-in attempts"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "sign-in journal pruning failed"),
        }
        if let Err(err) = gate::prune(&state.db).await {
            tracing::warn!(%err, "gate pruning failed");
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::parse_public_url;

    #[test]
    fn reads_the_public_url() {
        let url = |v: &str| parse_public_url(v).unwrap();
        assert_eq!(url(""), None);
        assert_eq!(url("  "), None);
        assert_eq!(
            url("https://Hinoko.Example.com").as_deref(),
            Some("https://hinoko.example.com")
        );
        assert_eq!(
            url("http://10.73.0.1:8080").as_deref(),
            Some("http://10.73.0.1:8080")
        );
        assert_eq!(
            url("http://[::1]:8080").as_deref(),
            Some("http://[::1]:8080")
        );
        assert_eq!(
            url("https://[fd00::1]").as_deref(),
            Some("https://[fd00::1]")
        );
        for bad in [
            "hinoko.example.com",
            "ftp://hinoko.example.com",
            "https://",
            "https://hinoko.example.com/",
            "https://hinoko.example.com/hinoko",
            "https://hinoko.example.com?a=b",
            "https://user@hinoko.example.com",
            "https://hinoko.example.com:0",
            "https://hinoko.example.com:99999",
            "https://hinoko..example.com",
            "https://[not-v6]",
        ] {
            assert!(parse_public_url(bad).is_err(), "{bad}");
        }
    }
}
