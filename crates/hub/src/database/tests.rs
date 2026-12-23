use std::{borrow::Cow, cell::Cell, error::Error as StdError, fmt, io};

use sqlx::error::{DatabaseError, ErrorKind as DatabaseErrorKind};

use super::*;

/// An error Postgres answers with, by its SQLSTATE code.
#[derive(Debug)]
struct Answer(&'static str);

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl StdError for Answer {}

impl DatabaseError for Answer {
    fn message(&self) -> &str {
        self.0
    }

    fn code(&self) -> Option<Cow<'_, str>> {
        Some(self.0.into())
    }

    fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
        self
    }

    fn kind(&self) -> DatabaseErrorKind {
        DatabaseErrorKind::Other
    }
}

fn answer(code: &'static str) -> sqlx::Error {
    sqlx::Error::Database(Box::new(Answer(code)))
}

fn refused() -> sqlx::Error {
    sqlx::Error::Io(io::ErrorKind::ConnectionRefused.into())
}

#[test]
fn errors_of_a_postgres_not_ready_yet_are_transient() {
    for err in [
        refused(),
        sqlx::Error::Io(io::Error::other(
            "failed to lookup address information: Temporary failure in name resolution",
        )),
        sqlx::Error::Io(io::ErrorKind::ConnectionReset.into()),
        sqlx::Error::Io(io::ErrorKind::UnexpectedEof.into()),
        sqlx::Error::Io(io::ErrorKind::TimedOut.into()),
        sqlx::Error::PoolTimedOut,
        answer("57P03"),
        answer("57P01"),
        answer("53300"),
    ] {
        assert!(is_transient(&err), "{err}");
    }
}

#[test]
fn errors_of_the_configuration_are_not_transient() {
    for err in [
        // Wrong password, unknown role, unknown database.
        answer("28P01"),
        answer("28000"),
        answer("3D000"),
        sqlx::Error::Configuration("invalid port number".into()),
        sqlx::Error::Tls("server does not support TLS".into()),
        sqlx::Error::Io(io::ErrorKind::NotFound.into()),
        sqlx::Error::Io(io::ErrorKind::PermissionDenied.into()),
    ] {
        assert!(!is_transient(&err), "{err}");
    }
}

#[tokio::test(start_paused = true)]
async fn waits_until_postgres_answers() {
    let attempts = Cell::new(0);
    let start = Instant::now();
    let done = wait_for(async || {
        attempts.set(attempts.get() + 1);
        match attempts.get() {
            1 => Err(refused()),
            2 => Err(answer("57P03")),
            _ => Ok("connected"),
        }
    })
    .await;
    assert_eq!(done.unwrap(), "connected");
    assert_eq!(attempts.get(), 3);
    assert_eq!(start.elapsed(), PAUSE * 2);
}

#[tokio::test(start_paused = true)]
async fn gives_up_after_about_a_minute() {
    let attempts = Cell::new(0);
    let start = Instant::now();
    let done: Result<(), _> = wait_for(async || {
        attempts.set(attempts.get() + 1);
        Err(refused())
    })
    .await;
    assert!(matches!(done, Err(sqlx::Error::Io(_))));
    assert_eq!(start.elapsed(), WAIT - PAUSE);
    assert_eq!(attempts.get(), 30);
}

#[tokio::test(start_paused = true)]
async fn stops_at_once_on_a_wrong_password() {
    let attempts = Cell::new(0);
    let start = Instant::now();
    let done: Result<(), _> = wait_for(async || {
        attempts.set(attempts.get() + 1);
        Err(answer("28P01"))
    })
    .await;
    assert!(matches!(done, Err(sqlx::Error::Database(_))));
    assert_eq!(attempts.get(), 1);
    assert_eq!(start.elapsed(), Duration::ZERO);
}
