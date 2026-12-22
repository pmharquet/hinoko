//! hinoko hub: stores what agents report and serves the API and the web UI.

mod accounts;
mod activity;
mod agents;
mod ai;
mod alerts;
mod api;
mod backups;
mod cli;
mod config;
mod containers;
mod domains;
mod http;
mod live;
mod maintenance;
mod mcp;
mod oidc;
mod projects;
mod protection;
mod proxy;
mod secrets;
mod servers;
mod settings;
mod state;
mod terminal;
mod vpn;
mod workspaces;

use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use axum::{Router, routing::get};
use clap::Parser;
use sqlx::postgres::PgPoolOptions;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use crate::{
    cli::{Cli, Command},
    config::{env_flag, env_or, env_switch, parse_public_url, secure_cookie},
    maintenance::prune_expired,
    state::AppState,
};

// The grouped modules by their former names, which the paths of the crate still use.
use accounts::{auth, me, revocations, security, totp, twofactor, users};
use agents::tokens;
use alerts::notify;
use backups::{downloads, hub as hub_backups};
use domains::{
    check as domain_check, headers as domain_headers, history as domain_history,
    limits as domain_limits, redirect as domain_redirect,
};
use http::{headers, outbound, serve, web};
use projects::{databases, deployments};
use protection::{attacks, bans, geoip, vuln_feeds, vulnerabilities};
use proxy::{cdn, gate};
use servers::{checklist as security_checks, db, forecast, resources, usage};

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
    let bind: SocketAddr = env_or("HINOKO_BIND", "0.0.0.0:8080")
        .parse()
        .context("HINOKO_BIND is not a valid socket address")?;
    let trust_proxy = env_flag("HINOKO_TRUST_PROXY")?;
    let terminal = env_switch("HINOKO_TERMINAL")?;
    let web_dir = PathBuf::from(env_or("HINOKO_WEB_DIR", "web/dist"));
    let public_url = parse_public_url(&env::var("HINOKO_PUBLIC_URL").unwrap_or_default())?;
    let secure_cookie = secure_cookie(
        &env::var("HINOKO_SECURE_COOKIE").unwrap_or_default(),
        public_url.as_ref(),
    )?;
    let vpn_config = vpn::Config::from_env(bind.port())?;
    let workspaces = workspaces::Live::from_env()?;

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
    // Before anything reads or writes a secret, the CLI's commands included.
    secrets::init(&pool).await?;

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

    // Only when serving: a CLI command run beside a live hub must not end what it runs.
    deployments::interrupt_running(&pool)
        .await
        .context("cannot close interrupted deployments")?;
    backups::interrupt_running(&pool)
        .await
        .context("cannot close interrupted backups")?;
    hub_backups::interrupt_running(&pool)
        .await
        .context("cannot close interrupted hub backups")?;
    ai::analysis::interrupt_running(&pool)
        .await
        .context("cannot close interrupted analyses")?;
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
    let hosts = public_url.as_ref().and_then(|url| {
        tracing::info!(
            host = url.host_str().unwrap_or_default(),
            "requests for other hosts are closed unanswered"
        );
        let tunnel = vpn.as_ref().map(|v| v.config.address.addr);
        serve::Hosts::new(url, tunnel, trust_proxy)
    });
    let geoip = Arc::new(geoip::GeoIp::from_env()?);
    let state = AppState::new(pool, secure_cookie)
        .with_geoip(geoip.clone())
        .with_vpn(vpn)
        .with_trust_proxy(trust_proxy)
        .with_terminal(terminal)
        .with_workspaces(workspaces)
        .with_public_url(public_url)
        .with_local_key_file(
            std::env::var_os("HINOKO_LOCAL_KEY_FILE")
                .filter(|f| !f.is_empty())
                .map(std::path::PathBuf::from),
        );
    if auth::user_count(&state.db).await? == 0 {
        let token = state.setup_token.issue();
        tracing::warn!(
            setup_token = %token,
            "no account yet: create the admin account in the web UI with this setup token"
        );
    }
    tokio::spawn(prune_expired(state.clone()));
    tokio::spawn(bans::expire(state.clone()));
    tokio::spawn(bans::automatic(state.clone()));
    tokio::spawn(revocations::listen(state.revocations.clone(), move || {
        let url = database_url.clone();
        async move { sqlx::postgres::PgListener::connect(&url).await }
    }));
    if let Some(vpn) = &state.vpn {
        tokio::spawn(vpn::publish_tunnel_changes(vpn.clone(), state.clone()));
    }
    tokio::spawn(backups::run_scheduler(state.clone()));
    tokio::spawn(hub_backups::run_scheduler(state.clone()));
    tokio::spawn(cdn::maintain(state.clone()));
    tokio::spawn(domains::run_checks(state.clone()));
    tokio::spawn(oidc::maintain(state.clone()));
    if vpn_only.is_some() {
        tokio::spawn(proxy::refresh_tunnel(state.clone()));
    }
    tokio::spawn(alerts::run(state.clone()));
    tokio::spawn(vulnerabilities::run_scheduler(state.clone()));
    tokio::spawn(vuln_feeds::maintain(state.clone()));
    tokio::spawn(notify::run_sender(state.clone()));
    tokio::spawn(attacks::run(state.clone()));
    tokio::spawn(geoip::maintain(geoip));
    tokio::spawn(workspaces::run(state.clone()));

    let attacks = state.attacks.clone();
    let app = app(state, &web_dir);

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "hub listening");
    match vpn_only {
        // Connections from outside the tunnel are closed unanswered.
        Some(config) => {
            let listener = vpn::TunnelOnly::new(listener, config, attacks);
            serve::serve(listener, app, hosts, shutdown_signal()).await;
        }
        None => serve::serve(listener, app, hosts, shutdown_signal()).await,
    }
    Ok(())
}

/// The router of the hub: the API, the OIDC provider and the web UI, all behind the security headers.
///
/// Every route is added before the layers, so none goes without headers.
fn app(state: AppState, web_dir: &Path) -> Router {
    let https = state
        .public_url
        .as_ref()
        .is_some_and(|u| u.scheme() == "https");
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .nest("/api", api::router(state.clone()))
        .merge(mcp::router())
        .merge(oidc::router(&state))
        .fallback_service(web::router(web_dir))
        .layer(axum::middleware::from_fn_with_state(
            headers::Headers::new(https),
            headers::apply,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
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
    use super::{AppState, app, parse_public_url};

    #[tokio::test]
    async fn every_route_of_the_hub_sends_the_security_headers() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://hinoko@127.0.0.1:1/hinoko")
            .unwrap();
        let state = AppState::new(pool, false)
            .with_public_url(parse_public_url("https://hinoko.example.com").unwrap());
        let dir = std::env::temp_dir();
        for path in [
            "/",
            "/servers/unknown",
            "/healthz",
            "/api/auth/status",
            "/.well-known/openid-configuration",
            "/oidc/jwks",
        ] {
            let res = app(state.clone(), &dir)
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let h = res.headers();
            for name in [
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "strict-transport-security",
            ] {
                assert!(h.contains_key(name), "{path} has no {name}");
            }
        }
    }
}
