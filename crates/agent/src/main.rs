//! hinoko agent: runs on a server and streams its metrics to the hub.
//!
//! Configuration (environment):
//! - `HINOKO_HUB_URL`: hub agent endpoint, e.g. `wss://hinoko.example.com/api/agent`
//! - `HINOKO_AGENT_TOKEN`: this server's own token, issued by `hinoko-hub token create`
//! - `HINOKO_SERVER_NAME`: informational only, the hub names the server after its token

mod collector;

use std::{env, time::Duration};

use anyhow::Context;
use futures_util::{SinkExt, StreamExt};
use hinoko_protocol::{AgentMessage, SAMPLE_INTERVAL_SECS};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest, http::HeaderValue};
use tracing_subscriber::EnvFilter;

use crate::collector::Collector;

const MAX_BACKOFF: Duration = Duration::from_secs(60);

struct Config {
    hub_url: String,
    token: String,
    name: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let config = Config {
        hub_url: env::var("HINOKO_HUB_URL").context("HINOKO_HUB_URL is not set")?,
        token: env::var("HINOKO_AGENT_TOKEN").context("HINOKO_AGENT_TOKEN is not set")?,
        name: env::var("HINOKO_SERVER_NAME")
            .ok()
            .filter(|n| !n.trim().is_empty()),
    };

    let mut collector = Collector::new().context("cannot read system information")?;
    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::select! {
            result = run(&config, &mut collector, &mut backoff) => {
                match result {
                    Ok(()) => tracing::warn!("hub closed the connection"),
                    Err(err) => tracing::warn!("connection lost: {err:#}"),
                }
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
        tracing::info!(?backoff, "reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// One connection to the hub; resets `backoff` once connected, so a hub
/// restart is followed by a quick reconnect rather than the last long delay.
async fn run(
    config: &Config,
    collector: &mut Collector,
    backoff: &mut Duration,
) -> anyhow::Result<()> {
    let mut request = config.hub_url.as_str().into_client_request()?;
    request.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", config.token))?,
    );
    let (ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .context("cannot reach hub")?;
    *backoff = Duration::from_secs(1);
    let (mut tx, mut rx) = ws.split();

    let hello = collector.hello(config.name.clone());
    tracing::info!(name = %hello.name, url = %config.hub_url, "connected to hub");
    tx.send(Message::text(serde_json::to_string(&AgentMessage::Hello(
        hello,
    ))?))
    .await?;

    let mut tick = tokio::time::interval(Duration::from_secs(SAMPLE_INTERVAL_SECS));
    tick.tick().await; // CPU usage needs two refreshes; skip the instant first tick.
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let sample = collector.sample();
                tx.send(Message::text(serde_json::to_string(&AgentMessage::Metrics(sample))?)).await?;
            }
            incoming = rx.next() => match incoming {
                Some(Ok(Message::Close(_))) | None => return Ok(()),
                Some(Err(err)) => return Err(err.into()),
                Some(Ok(_)) => {}
            },
        }
    }
}
