//! The limits on wrong passwords and codes, per user and per client address.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use hinoko_protocol::ThrottledClient;
use uuid::Uuid;

use crate::{accounts::auth::MAX_FIELD_LEN, http::error::ApiError};

/// Wrong passwords allowed per user on sensitive account actions, per window.
const MAX_PASSWORD_FAILURES: u32 = 5;
const PASSWORD_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Failed sign-ins allowed per client address, per window.
pub(crate) const MAX_SIGN_IN_FAILURES: u32 = 10;
const SIGN_IN_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Past this many tracked addresses, the expired ones are dropped.
const MAX_TRACKED_CLIENTS: usize = 10_000;

/// Counts wrong passwords and codes per user on sensitive account actions,
/// and refuses further attempts for a while once there are too many.
///
/// A password or code being checked counts against the limit until its
/// outcome is known (see [`PasswordThrottle::begin`]), so attempts sent all at
/// once cannot get past it. Passwords and codes are counted apart: the right
/// password clears only wrong passwords, so whoever knows it still has only a
/// few guesses at the code.
#[derive(Default)]
pub struct PasswordThrottle {
    users: Mutex<HashMap<(Uuid, Factor), PasswordFailures>>,
}

/// What a [`PasswordThrottle`] attempt checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Factor {
    Password,
    /// A code of the authenticator app or a recovery code.
    Code,
}

struct PasswordFailures {
    failures: u32,
    /// When the first failure of the window was counted.
    since: Instant,
    /// Passwords or codes of this user being checked right now.
    pending: u32,
}

type Users = HashMap<(Uuid, Factor), PasswordFailures>;

impl PasswordThrottle {
    fn lock(&self) -> MutexGuard<'_, Users> {
        self.users.lock().expect("throttle lock poisoned")
    }

    /// Starts a check of `user`'s password or code: 429 while the user has
    /// used up their attempts at that factor, those still being checked
    /// included. The attempt counts against the limit until it ends, and no
    /// longer counts if it is dropped without an outcome.
    pub fn begin(&self, user: Uuid, factor: Factor) -> Result<PasswordAttempt<'_>, ApiError> {
        self.begin_at(user, factor, Instant::now())
    }

    fn begin_at(
        &self,
        user: Uuid,
        factor: Factor,
        now: Instant,
    ) -> Result<PasswordAttempt<'_>, ApiError> {
        let mut users = self.lock();
        let f = users.entry((user, factor)).or_insert(PasswordFailures {
            failures: 0,
            since: now,
            pending: 0,
        });
        if f.failures > 0 && now.duration_since(f.since) >= PASSWORD_FAILURE_WINDOW {
            // The window ends, and so does the block.
            f.failures = 0;
        }
        if f.failures + f.pending >= MAX_PASSWORD_FAILURES {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                match factor {
                    Factor::Password => "too many wrong passwords, try again later",
                    Factor::Code => "too many wrong codes, try again later",
                },
            ));
        }
        f.pending += 1;
        Ok(PasswordAttempt {
            throttle: self,
            key: (user, factor),
            ended: false,
        })
    }

    /// Ends a check started by [`PasswordThrottle::begin`].
    fn end(&self, key: (Uuid, Factor), outcome: Outcome, now: Instant) {
        let mut users = self.lock();
        let Some(f) = users.get_mut(&key) else {
            return;
        };
        f.pending = f.pending.saturating_sub(1);
        match outcome {
            Outcome::Wrong => {
                if f.failures == 0 || now.duration_since(f.since) >= PASSWORD_FAILURE_WINDOW {
                    // The window starts at the first failure.
                    f.failures = 0;
                    f.since = now;
                }
                f.failures += 1;
            }
            Outcome::Right => f.failures = 0,
            Outcome::Unknown => {}
        }
        if f.failures == 0 && f.pending == 0 {
            users.remove(&key);
        }
    }
}

/// How a [`PasswordAttempt`] ended.
enum Outcome {
    Wrong,
    Right,
    /// Dropped before the check was over, as when the hub is busy.
    Unknown,
}

/// A password or code check for one user, counted by its [`PasswordThrottle`]
/// until it ends.
pub struct PasswordAttempt<'a> {
    throttle: &'a PasswordThrottle,
    key: (Uuid, Factor),
    ended: bool,
}

impl PasswordAttempt<'_> {
    /// A wrong password or code: counted against the user's limit for that
    /// factor.
    pub fn failed(self) {
        self.failed_at(Instant::now());
    }

    fn failed_at(mut self, now: Instant) {
        self.ended = true;
        self.throttle.end(self.key, Outcome::Wrong, now);
    }

    /// The right password or code: clears the user's failures at that factor
    /// only.
    pub fn succeeded(mut self) {
        self.ended = true;
        self.throttle.end(self.key, Outcome::Right, Instant::now());
    }
}

impl Drop for PasswordAttempt<'_> {
    fn drop(&mut self) {
        if !self.ended {
            self.throttle
                .end(self.key, Outcome::Unknown, Instant::now());
        }
    }
}

/// Counts failed sign-ins per client address, and refuses further attempts
/// from that address for a while once there are too many.
///
/// Failures count the same whether the username exists or not, so the limit
/// reveals nothing about accounts. They are kept per username so that a
/// successful sign-in clears only that username's failures: signing in to
/// one's own account does not buy more guesses on another one. There is no
/// per-account limit, which would let anyone lock a real user out.
///
/// A password being checked counts against the limit until its outcome is
/// known (see [`SignInThrottle::begin`]), so attempts sent all at once cannot
/// get past it.
#[derive(Default)]
pub struct SignInThrottle {
    clients: Mutex<HashMap<IpAddr, SignInFailures>>,
}

struct SignInFailures {
    since: Instant,
    by_username: HashMap<String, u32>,
    /// Passwords from this address being checked right now.
    pending: u32,
}

impl SignInFailures {
    fn failures(&self) -> u32 {
        self.by_username.values().sum()
    }

    fn is_empty(&self) -> bool {
        self.by_username.is_empty() && self.pending == 0
    }
}

type Clients = HashMap<IpAddr, SignInFailures>;

impl SignInThrottle {
    fn lock(&self) -> MutexGuard<'_, Clients> {
        self.clients.lock().expect("throttle lock poisoned")
    }

    /// 429 while the address has used up its attempts.
    pub fn check(&self, client: IpAddr) -> Result<(), ApiError> {
        self.check_at(client, Instant::now())
    }

    fn check_at(&self, client: IpAddr, now: Instant) -> Result<(), ApiError> {
        let mut clients = self.lock();
        Self::refusal(&mut clients, client, now)
    }

    /// Starts a password check from `client`: 429 while the address has used
    /// up its attempts, those still being checked included. The attempt
    /// counts against the limit until it ends, and no longer counts if it is
    /// dropped without an outcome.
    pub fn begin(&self, client: IpAddr) -> Result<SignInAttempt<'_>, ApiError> {
        self.begin_at(client, Instant::now())
    }

    fn begin_at(&self, client: IpAddr, now: Instant) -> Result<SignInAttempt<'_>, ApiError> {
        let mut clients = self.lock();
        Self::refusal(&mut clients, client, now)?;
        Self::entry(&mut clients, client, now).pending += 1;
        Ok(SignInAttempt {
            throttle: self,
            client,
            ended: false,
        })
    }

    fn refusal(clients: &mut Clients, client: IpAddr, now: Instant) -> Result<(), ApiError> {
        let Some(f) = clients.get_mut(&client) else {
            return Ok(());
        };
        if now.duration_since(f.since) >= SIGN_IN_FAILURE_WINDOW {
            f.by_username.clear();
            f.since = now;
            if f.is_empty() {
                clients.remove(&client);
            }
            return Ok(());
        }
        if f.failures() + f.pending >= MAX_SIGN_IN_FAILURES {
            tracing::warn!(%client, "sign-in refused: too many failures");
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed sign-ins, try again later",
            ));
        }
        Ok(())
    }

    fn entry(clients: &mut Clients, client: IpAddr, now: Instant) -> &mut SignInFailures {
        if clients.len() >= MAX_TRACKED_CLIENTS {
            clients.retain(|_, f| {
                f.pending > 0 || now.duration_since(f.since) < SIGN_IN_FAILURE_WINDOW
            });
        }
        clients.entry(client).or_insert_with(|| SignInFailures {
            since: now,
            by_username: HashMap::new(),
            pending: 0,
        })
    }

    /// Counts a failure; `true` when it is the one that gets the address refused.
    pub fn failed(&self, client: IpAddr, username: &str) -> bool {
        self.failed_at(client, username, Instant::now())
    }

    fn failed_at(&self, client: IpAddr, username: &str, now: Instant) -> bool {
        let mut clients = self.lock();
        Self::add_failure(&mut clients, client, username, now)
    }

    fn add_failure(clients: &mut Clients, client: IpAddr, username: &str, now: Instant) -> bool {
        let failures = Self::entry(clients, client, now);
        if failures.by_username.is_empty() {
            // The window starts at the first failure.
            failures.since = now;
        }
        // Bounded: an address stops being counted once it is refused.
        let username: String = username.chars().take(MAX_FIELD_LEN).collect();
        *failures.by_username.entry(username).or_default() += 1;
        failures.failures() == MAX_SIGN_IN_FAILURES
    }

    /// Ends a password check started by [`SignInThrottle::begin`].
    fn end(clients: &mut Clients, client: IpAddr) {
        if let Some(f) = clients.get_mut(&client) {
            f.pending = f.pending.saturating_sub(1);
            if f.is_empty() {
                clients.remove(&client);
            }
        }
    }

    /// The addresses refused right now, for the security page.
    pub fn refused(&self) -> Vec<ThrottledClient> {
        self.refused_at(Instant::now())
    }

    fn refused_at(&self, now: Instant) -> Vec<ThrottledClient> {
        let clients = self.lock();
        let mut refused: Vec<_> = clients
            .iter()
            .filter_map(|(client, f)| {
                let elapsed = now.duration_since(f.since);
                let failures = f.failures();
                (elapsed < SIGN_IN_FAILURE_WINDOW && failures >= MAX_SIGN_IN_FAILURES).then(|| {
                    ThrottledClient {
                        client: client.to_string(),
                        failures,
                        retry_after_secs: u32::try_from(
                            (SIGN_IN_FAILURE_WINDOW - elapsed).as_secs(),
                        )
                        .unwrap_or(u32::MAX),
                    }
                })
            })
            .collect();
        refused.sort_by_key(|c| std::cmp::Reverse(c.retry_after_secs));
        refused
    }

    pub fn succeeded(&self, client: IpAddr, username: &str) {
        let mut clients = self.lock();
        Self::clear(&mut clients, client, username);
    }

    fn clear(clients: &mut Clients, client: IpAddr, username: &str) {
        if let Some(failures) = clients.get_mut(&client) {
            failures.by_username.remove(username);
            if failures.is_empty() {
                clients.remove(&client);
            }
        }
    }
}

/// A password check from one address, counted by its [`SignInThrottle`]
/// until it ends.
pub struct SignInAttempt<'a> {
    throttle: &'a SignInThrottle,
    client: IpAddr,
    ended: bool,
}

impl SignInAttempt<'_> {
    /// A wrong password; `true` when it is the failure that gets the address
    /// refused (see [`SignInThrottle::failed`]).
    pub fn failed(self, username: &str) -> bool {
        self.failed_at(username, Instant::now())
    }

    fn failed_at(mut self, username: &str, now: Instant) -> bool {
        let mut clients = self.throttle.lock();
        SignInThrottle::end(&mut clients, self.client);
        self.ended = true;
        SignInThrottle::add_failure(&mut clients, self.client, username, now)
    }

    /// The right password: clears the failures of `username` (see
    /// [`SignInThrottle::succeeded`]).
    pub fn succeeded(mut self, username: &str) {
        let mut clients = self.throttle.lock();
        SignInThrottle::end(&mut clients, self.client);
        self.ended = true;
        SignInThrottle::clear(&mut clients, self.client, username);
    }
}

impl Drop for SignInAttempt<'_> {
    fn drop(&mut self) {
        if !self.ended {
            let mut clients = self.throttle.lock();
            SignInThrottle::end(&mut clients, self.client);
        }
    }
}

#[cfg(test)]
mod tests;
