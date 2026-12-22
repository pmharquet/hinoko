//! hinoko hub: stores what agents report and serves the API and the web UI.

mod accounts;
mod activity;
mod agents;
mod ai;
mod alerts;
mod api;
mod backups;
mod cli;
mod containers;
mod domains;
mod http;
mod live;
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

use anyhow::{Context, bail};
use axum::{Router, routing::get};
use clap::Parser;
use hinoko_protocol::Timestamp;
use sqlx::postgres::PgPoolOptions;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use crate::{
    cli::{Cli, Command},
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

/// Boolean environment variable: unset or empty is false.
/// Value of the variable `name`, or `default` when it is unset or empty: the
/// compose file passes an empty value for a setting left out of `.env`.
fn env_or(name: &str, default: &str) -> String {
    setting(env::var(name).ok(), default)
}

fn setting(value: Option<String>, default: &str) -> String {
    value
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn env_flag(name: &str) -> anyhow::Result<bool> {
    parse_flag(name, &env::var(name).unwrap_or_default())
}

/// Value of the boolean variable `name`, which is on unless set to false.
fn env_switch(name: &str) -> anyhow::Result<bool> {
    parse_switch(name, &env::var(name).unwrap_or_default())
}

/// Like `parse_flag`, but empty is true.
pub(crate) fn parse_switch(name: &str, value: &str) -> anyhow::Result<bool> {
    if value.trim().is_empty() {
        return Ok(true);
    }
    parse_flag(name, value)
}

/// Value of the boolean variable `name`: empty is false.
pub(crate) fn parse_flag(name: &str, value: &str) -> anyhow::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => bail!("{name} must be true or false, got {other:?}"),
    }
}

/// Whether the session cookie gets the `Secure` flag: `HINOKO_SECURE_COOKIE`
/// when set, else whether the public URL is `https`.
pub(crate) fn secure_cookie(value: &str, public_url: Option<&url::Url>) -> anyhow::Result<bool> {
    let https = public_url.is_some_and(|url| url.scheme() == "https");
    if value.trim().is_empty() {
        return Ok(https);
    }
    let secure = parse_flag("HINOKO_SECURE_COOKIE", value)?;
    if https && !secure {
        tracing::warn!(
            "HINOKO_SECURE_COOKIE=false with an https HINOKO_PUBLIC_URL: the session cookie is \
             also sent over plain HTTP; leave HINOKO_SECURE_COOKIE empty to have it follow the URL"
        );
    }
    Ok(secure)
}

/// `HINOKO_PUBLIC_URL`, the hub's public base URL: `http` or `https`, a host
/// and an optional port, nothing else. Empty is none.
pub(crate) fn parse_public_url(value: &str) -> anyhow::Result<Option<url::Url>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let url = url::Url::parse(value)
        .with_context(|| format!("HINOKO_PUBLIC_URL is not a valid URL: {value:?}"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || value.ends_with('/')
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!(
            "HINOKO_PUBLIC_URL must be the hub's base URL, such as https://hinoko.example.com \
             (scheme, host and port only, no trailing slash), got {value:?}"
        );
    }
    Ok(Some(url))
}

async fn prune_expired(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(3_600));
    loop {
        tick.tick().await;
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
                match domain_history::prune(&state.db, Timestamp::now() - keep).await {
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
    use super::{AppState, app, parse_public_url, parse_switch, secure_cookie, setting};

    #[test]
    fn a_switch_is_on_unless_set_to_false() {
        assert!(parse_switch("HINOKO_TERMINAL", "").unwrap());
        assert!(parse_switch("HINOKO_TERMINAL", " true ").unwrap());
        assert!(!parse_switch("HINOKO_TERMINAL", "false").unwrap());
        assert!(!parse_switch("HINOKO_TERMINAL", "0").unwrap());
        assert!(parse_switch("HINOKO_TERMINAL", "maybe").is_err());
    }

    #[test]
    fn an_empty_setting_keeps_its_default() {
        assert_eq!(setting(None, "0.0.0.0:8080"), "0.0.0.0:8080");
        assert_eq!(setting(Some(String::new()), "0.0.0.0:8080"), "0.0.0.0:8080");
        assert_eq!(setting(Some("  ".into()), "web/dist"), "web/dist");
        assert_eq!(setting(Some(" /srv/web ".into()), "web/dist"), "/srv/web");
        assert_eq!(
            setting(Some("127.0.0.1:9".into()), "0.0.0.0:8080"),
            "127.0.0.1:9"
        );
    }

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

    #[test]
    fn the_session_cookie_follows_an_https_public_url() {
        let https = parse_public_url("https://hinoko.example.com").unwrap();
        let http = parse_public_url("http://10.73.0.1:8080").unwrap();
        // Nothing set: on with an https public URL only.
        assert!(secure_cookie("", https.as_ref()).unwrap());
        assert!(secure_cookie(" ", https.as_ref()).unwrap());
        assert!(!secure_cookie("", http.as_ref()).unwrap());
        assert!(!secure_cookie("", None).unwrap());
        // HINOKO_SECURE_COOKIE wins when set.
        assert!(secure_cookie("true", None).unwrap());
        assert!(secure_cookie("true", http.as_ref()).unwrap());
        assert!(!secure_cookie("false", https.as_ref()).unwrap());
        assert!(secure_cookie("maybe", https.as_ref()).is_err());
    }

    #[test]
    fn reads_the_public_url() {
        assert!(parse_public_url("").unwrap().is_none());
        assert!(parse_public_url("  ").unwrap().is_none());
        let url = parse_public_url("https://hinoko.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(
            url.origin().ascii_serialization(),
            "https://hinoko.example.com"
        );
        let url = parse_public_url("http://10.73.0.1:8080").unwrap().unwrap();
        assert_eq!(url.origin().ascii_serialization(), "http://10.73.0.1:8080");
        for wrong in [
            "hinoko.example.com",
            "ftp://hinoko.example.com",
            "https://hinoko.example.com/",
            "https://hinoko.example.com/hinoko",
            "https://hinoko.example.com?a=b",
            "https://user:pass@hinoko.example.com",
        ] {
            assert!(parse_public_url(wrong).is_err(), "{wrong}");
        }
    }
}
