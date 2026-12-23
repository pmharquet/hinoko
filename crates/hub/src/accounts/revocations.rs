//! Ends the connections standing on a session or an agent token as soon as
//! it ends, without asking the database every few seconds.
//!
//! The database tells: a trigger notifies `hinoko_ended` with
//! `session:<id>` when a session is deleted or cut short, and
//! `agent_token:<id>` when an agent token is revoked, replaced or deleted
//! (migration 0052), whoever does it: the hub, its CLI, a cascade, the
//! expiry sweep. The hub listens on a connection of its own (`listen`) and
//! relays each notice to the open connections: the live stream, followed
//! logs, terminals and agents. The one standing on that session or token
//! checks it again (`Revocations::ended`) and ends when it no longer holds.
//!
//! A notice sent while the hub does not listen is lost: the connections
//! then check every `POLL`, and all check again once it listens. Each also
//! checks at its session's expiry, and every `SAFETY_CHECK` in case a notice
//! never came (a hub backup restored replaces the tables without one).

use std::{future::Future, sync::Arc, time::Duration};

use hinoko_protocol::Timestamp;
use sqlx::postgres::PgListener;
use tokio::{
    sync::{broadcast, watch},
    time::Instant,
};
use uuid::Uuid;

/// The channel of the notices, as the triggers of migration 0052 name it.
const CHANNEL: &str = "hinoko_ended";
/// Notices kept for a connection that has not read them yet. One that falls
/// further behind checks again.
const NOTICES: usize = 64;
/// How often a connection checks while the hub does not listen, or after
/// the database did not answer.
const POLL: Duration = Duration::from_secs(3);
/// How often a connection checks while the hub listens.
const SAFETY_CHECK: Duration = Duration::from_secs(60);
/// Wait before listening again after the connection was lost.
const RETRY: Duration = Duration::from_secs(5);

/// What an open connection stands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    Session(Uuid),
    AgentToken(Uuid),
}

/// How a credential stands, as the database says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Ended,
    /// Holds, until its expiry when it has one.
    Holds {
        until: Option<Timestamp>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Notice {
    Ended(Credential),
    /// What ended meanwhile is not known: every connection checks again.
    Unknown,
}

impl Notice {
    /// The notice of a payload of the triggers; `Unknown` when it is not one.
    fn parse(payload: &str) -> Self {
        let ended = payload.split_once(':').and_then(|(kind, id)| {
            let id = id.parse().ok()?;
            match kind {
                "session" => Some(Credential::Session(id)),
                "agent_token" => Some(Credential::AgentToken(id)),
                _ => None,
            }
        });
        ended.map_or(Self::Unknown, Self::Ended)
    }

    fn concerns(self, credential: Credential) -> bool {
        match self {
            Self::Ended(ended) => ended == credential,
            Self::Unknown => true,
        }
    }
}

/// The notices relayed to the open connections.
pub struct Revocations {
    notices: broadcast::Sender<Notice>,
    /// Whether the hub listens for the notices right now.
    listening: watch::Sender<bool>,
}

impl Default for Revocations {
    fn default() -> Self {
        Self {
            notices: broadcast::channel(NOTICES).0,
            listening: watch::Sender::new(false),
        }
    }
}

impl Revocations {
    fn publish(&self, notice: Notice) {
        // Nobody may be connected.
        let _ = self.notices.send(notice);
    }

    /// Resolves once `check` says that `credential` no longer holds. Checks
    /// now, when a notice names it, at its expiry, and every `SAFETY_CHECK`;
    /// every `POLL` while the hub does not listen or the database did not
    /// answer.
    pub async fn ended<F, Fut>(&self, credential: Credential, mut check: F)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = sqlx::Result<Standing>>,
    {
        // Subscribed before the first check: what ends meanwhile is heard.
        let mut notices = self.notices.subscribe();
        let mut listening = self.listening.subscribe();
        loop {
            let (answered, until) = match check().await {
                Ok(Standing::Ended) => return,
                Ok(Standing::Holds { until }) => (true, until),
                Err(err) => {
                    tracing::warn!(%err, "cannot check a session or an agent token");
                    (false, None)
                }
            };
            let checked = Instant::now();
            let expiry = until.and_then(|until| {
                let left = Duration::try_from(until - Timestamp::now()).unwrap_or_default();
                checked.checked_add(left)
            });
            loop {
                let heard = *listening.borrow_and_update();
                let every = if heard && answered {
                    SAFETY_CHECK
                } else {
                    POLL
                };
                let next = expiry.map_or(checked + every, |e| e.min(checked + every));
                tokio::select! {
                    notice = notices.recv() => match notice {
                        Ok(notice) if notice.concerns(credential) => break,
                        Ok(_) => {}
                        // The missed notices may have named it.
                        Err(_) => break,
                    },
                    // Listening or not changes how often to check.
                    _ = listening.changed() => {}
                    () = tokio::time::sleep_until(next) => break,
                }
            }
        }
    }
}

/// Listens for the notices with the listeners `connect` gives, and relays
/// them; listens again `RETRY` after losing its connection. Runs forever.
pub async fn listen<F, Fut>(revocations: Arc<Revocations>, connect: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = sqlx::Result<PgListener>>,
{
    loop {
        match relay(&revocations, &connect).await {
            Ok(()) => tracing::warn!("lost the connection listening for ended sessions"),
            Err(err) => tracing::warn!(%err, "cannot listen for ended sessions"),
        }
        revocations.listening.send_replace(false);
        tokio::time::sleep(RETRY).await;
    }
}

/// Listens through `db`'s connections, as the hub does through its own, and
/// waits until it does.
#[cfg(test)]
pub async fn listen_through(
    revocations: &Arc<Revocations>,
    db: &sqlx::PgPool,
) -> tokio::task::JoinHandle<()> {
    let mut listening = revocations.listening.subscribe();
    let db = db.clone();
    let task = tokio::spawn(listen(revocations.clone(), move || {
        let db = db.clone();
        async move { PgListener::connect_with(&db).await }
    }));
    let _ = listening.wait_for(|l| *l).await;
    task
}

/// Relays the notices until the connection is lost.
async fn relay<F, Fut>(revocations: &Revocations, connect: &F) -> sqlx::Result<()>
where
    F: Fn() -> Fut,
    Fut: Future<Output = sqlx::Result<PgListener>>,
{
    let mut listener = connect().await?;
    // A lost connection ends this listener: the next one says it listens
    // once it does.
    listener.eager_reconnect(false);
    listener.listen(CHANNEL).await?;
    revocations.listening.send_replace(true);
    // What ended while nobody listened is not known.
    revocations.publish(Notice::Unknown);
    while let Some(notification) = listener.try_recv().await? {
        revocations.publish(Notice::parse(notification.payload()));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
