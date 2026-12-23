//! The connection to Postgres at startup. When the machine boots, the hub can
//! start before Postgres answers: it waits for it, for a bounded time.

use std::{io::ErrorKind, time::Duration};

use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use tokio::time::{Instant, sleep, timeout};

/// How long the hub waits for Postgres, in all.
const WAIT: Duration = Duration::from_secs(60);
/// The wait between two attempts.
const PAUSE: Duration = Duration::from_secs(2);
/// How long one attempt may take.
const ATTEMPT: Duration = Duration::from_secs(10);

/// The hub's pool, once Postgres answers.
pub async fn connect(url: &str) -> Result<PgPool, sqlx::Error> {
    wait_for(|| open(url)).await
}

async fn open(url: &str) -> Result<PgPool, sqlx::Error> {
    // A single connection first: the pool retries some errors on its own, and
    // then only says that it timed out.
    timeout(ATTEMPT, PgConnection::connect(url))
        .await
        .map_err(|_| sqlx::Error::Io(ErrorKind::TimedOut.into()))??
        .close()
        .await?;
    PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(ATTEMPT)
        .connect(url)
        .await
}

/// Runs `connect` until it succeeds, fails for good, or [`WAIT`] runs out.
async fn wait_for<T, F>(mut connect: impl FnMut() -> F) -> Result<T, sqlx::Error>
where
    F: Future<Output = Result<T, sqlx::Error>>,
{
    let deadline = Instant::now() + WAIT;
    let mut waiting = false;
    loop {
        let err = match connect().await {
            Err(err) if is_transient(&err) => err,
            done => return done,
        };
        if Instant::now() + PAUSE >= deadline {
            tracing::error!(%err, "Postgres is still not ready: giving up");
            return Err(err);
        }
        if !waiting {
            waiting = true;
            tracing::warn!(
                %err,
                seconds = WAIT.as_secs(),
                "Postgres is not ready: waiting for it"
            );
        }
        sleep(PAUSE).await;
    }
}

/// Whether the same attempt may succeed later, with nothing changed in the
/// hub's configuration.
fn is_transient(err: &sqlx::Error) -> bool {
    match err {
        // A host name that does not resolve yet has no kind of its own, so
        // the errors that waiting cannot fix are the ones listed.
        sqlx::Error::Io(err) => !matches!(
            err.kind(),
            // A missing or unreadable certificate file, or a bad address.
            ErrorKind::NotFound
                | ErrorKind::PermissionDenied
                | ErrorKind::InvalidInput
                | ErrorKind::InvalidData
        ),
        sqlx::Error::PoolTimedOut => true,
        // Postgres is starting up or shutting down, or has no free connection.
        sqlx::Error::Database(err) => matches!(
            err.code().as_deref(),
            Some("57P01" | "57P02" | "57P03" | "53300")
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
