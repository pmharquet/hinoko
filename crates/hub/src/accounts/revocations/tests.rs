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
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', 'x', 'admin')",
    )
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
