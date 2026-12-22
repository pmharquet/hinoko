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
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use sqlx::PgPool;

    use super::*;

    #[test]
    fn reads_the_notices_of_the_triggers() {
        let id = Uuid::new_v4();
        assert_eq!(
            Notice::parse(&format!("session:{id}")),
            Notice::Ended(Credential::Session(id))
        );
        assert_eq!(
            Notice::parse(&format!("agent_token:{id}")),
            Notice::Ended(Credential::AgentToken(id))
        );
        assert_eq!(Notice::parse("session:nope"), Notice::Unknown);
        assert_eq!(Notice::parse(&format!("user:{id}")), Notice::Unknown);
        assert_eq!(Notice::parse(""), Notice::Unknown);
    }

    #[test]
    fn a_notice_concerns_its_own_credential() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let ended = Notice::Ended(Credential::Session(a));
        assert!(ended.concerns(Credential::Session(a)));
        assert!(!ended.concerns(Credential::Session(b)));
        assert!(!ended.concerns(Credential::AgentToken(a)));
        assert!(Notice::Unknown.concerns(Credential::AgentToken(b)));
    }

    /// A check that counts its calls and answers what `standing` holds.
    struct Check {
        calls: AtomicUsize,
        standing: Mutex<sqlx::Result<Standing>>,
    }

    impl Check {
        fn new(standing: Standing) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                standing: Mutex::new(Ok(standing)),
            })
        }

        fn set(&self, standing: sqlx::Result<Standing>) {
            *self.standing.lock().unwrap() = standing;
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        async fn run(&self) -> sqlx::Result<Standing> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &*self.standing.lock().unwrap() {
                Ok(standing) => Ok(*standing),
                Err(_) => Err(sqlx::Error::PoolTimedOut),
            }
        }
    }

    const HOLDS: Standing = Standing::Holds { until: None };

    /// Watches `credential` in a task: it ends when the credential does.
    fn watch(
        revocations: &Arc<Revocations>,
        credential: Credential,
        check: &Arc<Check>,
    ) -> tokio::task::JoinHandle<()> {
        let (revocations, check) = (revocations.clone(), check.clone());
        tokio::spawn(async move {
            revocations.ended(credential, || check.run()).await;
        })
    }

    /// Lets the tasks run, the clock paused.
    async fn settle() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn checks_only_when_named_while_listening() {
        let revocations = Arc::new(Revocations::default());
        revocations.listening.send_replace(true);
        let mine = Credential::Session(Uuid::new_v4());
        let check = Check::new(HOLDS);
        let task = watch(&revocations, mine, &check);
        settle().await;
        assert_eq!(check.calls(), 1, "checked once at the start");

        // Others ending, and time passing, ask nothing of the database.
        revocations.publish(Notice::Ended(Credential::Session(Uuid::new_v4())));
        revocations.publish(Notice::Ended(Credential::AgentToken(Uuid::new_v4())));
        tokio::time::advance(SAFETY_CHECK - Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(check.calls(), 1);

        // Named while it still holds (a session cut short, then extended):
        // checked, kept.
        revocations.publish(Notice::Ended(mine));
        settle().await;
        assert_eq!(check.calls(), 2);
        assert!(!task.is_finished());

        // Named once gone: ended at once.
        check.set(Ok(Standing::Ended));
        revocations.publish(Notice::Ended(mine));
        settle().await;
        assert_eq!(check.calls(), 3);
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn checks_every_minute_in_case_a_notice_never_came() {
        let revocations = Arc::new(Revocations::default());
        revocations.listening.send_replace(true);
        let check = Check::new(HOLDS);
        let task = watch(&revocations, Credential::AgentToken(Uuid::new_v4()), &check);
        settle().await;
        check.set(Ok(Standing::Ended));
        tokio::time::advance(SAFETY_CHECK).await;
        settle().await;
        assert_eq!(check.calls(), 2);
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn polls_while_the_hub_does_not_listen() {
        let revocations = Arc::new(Revocations::default());
        let check = Check::new(HOLDS);
        let task = watch(&revocations, Credential::Session(Uuid::new_v4()), &check);
        settle().await;
        tokio::time::advance(POLL).await;
        settle().await;
        assert_eq!(check.calls(), 2);

        // Listening again: everyone checks once, then waits for notices.
        revocations.listening.send_replace(true);
        revocations.publish(Notice::Unknown);
        settle().await;
        assert_eq!(check.calls(), 3);
        tokio::time::advance(POLL * 3).await;
        settle().await;
        assert_eq!(check.calls(), 3);

        // Not listening any more: polled again.
        revocations.listening.send_replace(false);
        settle().await;
        check.set(Ok(Standing::Ended));
        tokio::time::advance(POLL).await;
        settle().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn checks_again_soon_after_the_database_failed() {
        let revocations = Arc::new(Revocations::default());
        revocations.listening.send_replace(true);
        let check = Check::new(HOLDS);
        check.set(Err(sqlx::Error::PoolTimedOut));
        let task = watch(&revocations, Credential::Session(Uuid::new_v4()), &check);
        settle().await;
        // A failure keeps the connection, and checks again soon.
        assert!(!task.is_finished());
        check.set(Ok(Standing::Ended));
        tokio::time::advance(POLL).await;
        settle().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn ends_a_session_at_its_expiry() {
        let revocations = Arc::new(Revocations::default());
        revocations.listening.send_replace(true);
        let until = Timestamp::now() + time::Duration::seconds(20);
        let check = Check::new(Standing::Holds { until: Some(until) });
        let task = watch(&revocations, Credential::Session(Uuid::new_v4()), &check);
        settle().await;
        check.set(Ok(Standing::Ended));
        tokio::time::advance(Duration::from_secs(19)).await;
        settle().await;
        assert_eq!(check.calls(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        settle().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn checks_again_after_missing_notices() {
        let revocations = Arc::new(Revocations::default());
        revocations.listening.send_replace(true);
        let check = Check::new(HOLDS);
        let task = watch(&revocations, Credential::Session(Uuid::new_v4()), &check);
        settle().await;
        check.set(Ok(Standing::Ended));
        // More notices than kept, none naming it, before it reads them.
        for _ in 0..NOTICES * 2 {
            revocations.publish(Notice::Ended(Credential::Session(Uuid::new_v4())));
        }
        settle().await;
        assert!(task.is_finished(), "{} checks", check.calls());
    }

    /// The triggers of migration 0052, heard through `listen`: what ends a
    /// session or an agent token, and only that, is told.
    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn the_database_tells_what_ended(db: PgPool) {
        let revocations = Arc::new(Revocations::default());
        let mut notices = revocations.notices.subscribe();
        let listener = listen_through(&revocations, &db).await;
        assert_eq!(notices.recv().await.unwrap(), Notice::Unknown);

        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', 'x', 'admin')")
            .bind(user)
            .execute(&db)
            .await
            .unwrap();
        crate::accounts::auth::create_session(&db, user, None)
            .await
            .unwrap();
        crate::accounts::auth::create_session(&db, user, None)
            .await
            .unwrap();
        let sessions: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1 ORDER BY id")
                .bind(user)
                .fetch_all(&db)
                .await
                .unwrap();
        let hash = crate::agents::tokens::hash("hk_test");
        let token = crate::agents::tokens::create(&db, "web", &hash)
            .await
            .unwrap()
            .unwrap();

        /// The notices received within a second, in order.
        async fn heard(notices: &mut broadcast::Receiver<Notice>) -> Vec<Notice> {
            let mut all = Vec::new();
            while let Ok(Ok(notice)) =
                tokio::time::timeout(Duration::from_secs(1), notices.recv()).await
            {
                all.push(notice);
            }
            all
        }

        // Signing in, using a session or a token, renaming a server: nothing.
        sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE user_id = $1")
            .bind(user)
            .execute(&db)
            .await
            .unwrap();
        crate::agents::tokens::authenticate(&db, "hk_test")
            .await
            .unwrap();
        sqlx::query("UPDATE server_tokens SET server_name = 'www' WHERE id = $1")
            .bind(token)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(heard(&mut notices).await, []);

        // A session cut short, then a session signed out.
        sqlx::query("UPDATE sessions SET expires_at = now() WHERE id = $1")
            .bind(sessions[0])
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(sessions[1])
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            heard(&mut notices).await,
            [
                Notice::Ended(Credential::Session(sessions[0])),
                Notice::Ended(Credential::Session(sessions[1])),
            ]
        );
        // The account removed: its sessions go with it.
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            heard(&mut notices).await,
            [Notice::Ended(Credential::Session(sessions[0]))]
        );

        // An agent token rotated, revoked, then deleted.
        crate::agents::tokens::rotate(&db, "www", &crate::agents::tokens::hash("hk_other"))
            .await
            .unwrap();
        crate::agents::tokens::revoke(&db, "www").await.unwrap();
        // Revoking it again changes nothing.
        crate::agents::tokens::revoke(&db, "www").await.unwrap();
        sqlx::query("DELETE FROM server_tokens WHERE id = $1")
            .bind(token)
            .execute(&db)
            .await
            .unwrap();
        let ended = Notice::Ended(Credential::AgentToken(token));
        assert_eq!(heard(&mut notices).await, [ended, ended, ended]);
        listener.abort();
    }
}
