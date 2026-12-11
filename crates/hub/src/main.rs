//! hinoko hub: stores what agents report and serves the API and the web UI.

mod agents;
mod api;
mod auth;
mod cli;
mod db;
mod live;
mod state;
mod tokens;

use std::{env, net::SocketAddr, path::PathBuf, time::Duration};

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

/// Metrics older than this are deleted.
const RETENTION: chrono::Duration = chrono::Duration::days(8);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();
    let database_url = env::var("DATABASE_URL").context("DATABASE_URL is not set")?;
    let bind: SocketAddr = env::var("HINOKO_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .context("HINOKO_BIND is not a valid socket address")?;
    let secure_cookie = env_flag("HINOKO_SECURE_COOKIE")?;
    let web_dir = PathBuf::from(env::var("HINOKO_WEB_DIR").unwrap_or_else(|_| "web/dist".into()));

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

    if let Some(Command::Token(command)) = cli.command {
        return cli::run_token(&pool, command).await;
    }

    let state = AppState::new(pool, secure_cookie);
    tokio::spawn(prune_expired(state.clone()));

    let spa = ServeDir::new(&web_dir).fallback(ServeFile::new(web_dir.join("index.html")));
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .nest("/api", api::router(state.clone()))
        .fallback_service(spa)
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "hub listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Boolean environment variable: unset or empty is false.
fn env_flag(name: &str) -> anyhow::Result<bool> {
    match env::var(name)
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => bail!("{name} must be true or false, got {other:?}"),
    }
}

async fn prune_expired(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(3_600));
    loop {
        tick.tick().await;
        match db::prune_metrics(&state.db, chrono::Utc::now() - RETENTION).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old metrics"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "metrics pruning failed"),
        }
        match auth::prune_sessions(&state.db, chrono::Utc::now()).await {
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned expired sessions"),
            Ok(_) => {}
            Err(err) => tracing::warn!(%err, "session pruning failed"),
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
