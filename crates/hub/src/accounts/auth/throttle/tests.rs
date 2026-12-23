use std::{net::Ipv4Addr, sync::Arc};

use axum::response::IntoResponse;
use hinoko_protocol::{AccountRole, Preferences};
use sqlx::PgPool;

use super::*;
use crate::accounts::auth::{
    CurrentUser, confirm_password,
    tests::{hub_with_slots, login_from, sign_in},
};

#[test]
fn reports_the_failure_that_gets_an_address_refused_once() {
    let throttle = SignInThrottle::default();
    let client = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
    let now = Instant::now();
    let results: Vec<bool> = (0..MAX_SIGN_IN_FAILURES + 2)
        .map(|_| throttle.failed_at(client, "alice", now))
        .collect();
    assert_eq!(results.iter().filter(|r| **r).count(), 1);
    assert!(results[MAX_SIGN_IN_FAILURES as usize - 1]);
}

#[test]
fn lists_only_the_refused_addresses() {
    let throttle = SignInThrottle::default();
    let (blocked, fine) = (
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
    );
    let start = Instant::now();
    for _ in 0..MAX_SIGN_IN_FAILURES {
        throttle.failed_at(blocked, "alice", start);
    }
    throttle.failed_at(fine, "alice", start);
    let later = start + Duration::from_secs(60);
    let refused = throttle.refused_at(later);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].client, "203.0.113.1");
    assert_eq!(refused[0].failures, MAX_SIGN_IN_FAILURES);
    assert_eq!(refused[0].retry_after_secs, 15 * 60 - 60);
    assert!(
        throttle
            .refused_at(start + SIGN_IN_FAILURE_WINDOW)
            .is_empty()
    );
}

#[test]
fn throttles_wrong_passwords_per_user() {
    let throttle = PasswordThrottle::default();
    let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
    let start = Instant::now();
    for _ in 0..MAX_PASSWORD_FAILURES {
        throttle
            .begin_at(alice, Factor::Password, start)
            .unwrap()
            .failed_at(start);
    }
    assert_eq!(
        throttle
            .begin_at(alice, Factor::Password, start)
            .err()
            .unwrap()
            .into_response()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(throttle.begin_at(bob, Factor::Password, start).is_ok());
    // The window ends, and so does the block.
    assert!(
        throttle
            .begin_at(alice, Factor::Password, start + PASSWORD_FAILURE_WINDOW)
            .is_ok()
    );
    // A right password clears the count.
    throttle
        .begin_at(bob, Factor::Password, start)
        .unwrap()
        .failed_at(start);
    throttle
        .begin_at(bob, Factor::Password, start)
        .unwrap()
        .succeeded();
    assert!(
        throttle
            .users
            .lock()
            .unwrap()
            .get(&(bob, Factor::Password))
            .is_none()
    );
}

#[test]
fn counts_the_passwords_of_a_user_being_checked() {
    let throttle = PasswordThrottle::default();
    let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
    let now = Instant::now();
    let counted = |throttle: &PasswordThrottle| {
        throttle
            .users
            .lock()
            .unwrap()
            .get(&(alice, Factor::Password))
            .map(|f| (f.failures, f.pending))
    };

    // Sent all at once: the attempts beyond the limit are refused before
    // any outcome is known.
    let attempts: Vec<_> = (0..MAX_PASSWORD_FAILURES)
        .map(|_| throttle.begin_at(alice, Factor::Password, now).unwrap())
        .collect();
    assert!(throttle.begin_at(alice, Factor::Password, now).is_err());
    assert!(throttle.begin_at(bob, Factor::Password, now).is_ok());
    // Dropped without an outcome, as when the hub is busy: no longer counted.
    drop(attempts);
    assert_eq!(counted(&throttle), None);

    // A wrong password counts as a failure while the others still count
    // as pending; a right one clears the failures.
    let (a, b, c) = (
        throttle.begin_at(alice, Factor::Password, now).unwrap(),
        throttle.begin_at(alice, Factor::Password, now).unwrap(),
        throttle.begin_at(alice, Factor::Password, now).unwrap(),
    );
    assert_eq!(counted(&throttle), Some((0, 3)));
    a.failed_at(now);
    assert_eq!(counted(&throttle), Some((1, 2)));
    b.succeeded();
    assert_eq!(counted(&throttle), Some((0, 1)));
    c.failed_at(now);
    assert_eq!(counted(&throttle), Some((1, 0)));
}

#[test]
fn a_right_password_leaves_wrong_codes_counted() {
    let throttle = PasswordThrottle::default();
    let alice = Uuid::new_v4();
    let now = Instant::now();
    // The right password before each wrong code, as on turning two-factor
    // authentication off.
    for _ in 0..MAX_PASSWORD_FAILURES {
        throttle
            .begin_at(alice, Factor::Password, now)
            .unwrap()
            .succeeded();
        throttle
            .begin_at(alice, Factor::Code, now)
            .unwrap()
            .failed_at(now);
    }
    assert_eq!(
        throttle
            .begin_at(alice, Factor::Code, now)
            .err()
            .unwrap()
            .into_response()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Passwords are still checked, and a right one clears only them.
    throttle
        .begin_at(alice, Factor::Password, now)
        .unwrap()
        .succeeded();
    assert!(throttle.begin_at(alice, Factor::Code, now).is_err());
    // Wrong passwords don't use up the codes' attempts either.
    let bob = Uuid::new_v4();
    for _ in 0..MAX_PASSWORD_FAILURES {
        throttle
            .begin_at(bob, Factor::Password, now)
            .unwrap()
            .failed_at(now);
    }
    assert!(throttle.begin_at(bob, Factor::Password, now).is_err());
    assert!(throttle.begin_at(bob, Factor::Code, now).is_ok());
}

#[test]
fn throttles_failed_sign_ins_per_address() {
    let throttle = SignInThrottle::default();
    let (attacker, other): (IpAddr, IpAddr) = (
        "203.0.113.7".parse().unwrap(),
        "198.51.100.2".parse().unwrap(),
    );
    let start = Instant::now();
    // Known and unknown usernames count the same.
    for i in 0..MAX_SIGN_IN_FAILURES {
        assert!(throttle.check_at(attacker, start).is_ok());
        let username = if i % 2 == 0 { "admin" } else { "nobody" };
        throttle.failed_at(attacker, username, start);
    }
    assert_eq!(
        throttle
            .check_at(attacker, start)
            .unwrap_err()
            .into_response()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Other addresses, the real user's included, are not affected.
    assert!(throttle.check_at(other, start).is_ok());
    // The window ends, and so does the block.
    assert!(
        throttle
            .check_at(attacker, start + SIGN_IN_FAILURE_WINDOW)
            .is_ok()
    );
}

#[test]
fn a_sign_in_clears_only_its_own_username() {
    let throttle = SignInThrottle::default();
    let client: IpAddr = "203.0.113.7".parse().unwrap();
    let start = Instant::now();
    throttle.failed_at(client, "alice", start);
    throttle.failed_at(client, "alice", start);
    throttle.failed_at(client, "bob", start);
    throttle.succeeded(client, "alice");
    let total: u32 = throttle.clients.lock().unwrap()[&client]
        .by_username
        .values()
        .sum();
    assert_eq!(total, 1);
    throttle.succeeded(client, "bob");
    assert!(throttle.clients.lock().unwrap().is_empty());
}

#[test]
fn counts_the_passwords_being_checked() {
    let throttle = SignInThrottle::default();
    let (client, other): (IpAddr, IpAddr) = (
        "203.0.113.7".parse().unwrap(),
        "198.51.100.2".parse().unwrap(),
    );
    let now = Instant::now();
    let pending = |throttle: &SignInThrottle| {
        throttle
            .clients
            .lock()
            .unwrap()
            .get(&client)
            .map(|f| (f.failures(), f.pending))
    };

    // Sent all at once: the attempts beyond the limit are refused before
    // any outcome is known.
    let attempts: Vec<_> = (0..MAX_SIGN_IN_FAILURES)
        .map(|_| throttle.begin_at(client, now).unwrap())
        .collect();
    assert!(throttle.begin_at(client, now).is_err());
    assert!(throttle.check_at(client, now).is_err());
    assert!(throttle.begin_at(other, now).is_ok());
    // Dropped without an outcome, as when the hub is busy: no longer counted.
    drop(attempts);
    assert_eq!(pending(&throttle), None);

    // A wrong password counts as a failure, a right one clears its username.
    let (a, b) = (
        throttle.begin_at(client, now).unwrap(),
        throttle.begin_at(client, now).unwrap(),
    );
    assert_eq!(pending(&throttle), Some((0, 2)));
    assert!(!a.failed_at("alice", now));
    b.succeeded("bob");
    assert_eq!(pending(&throttle), Some((1, 0)));

    // The failure that gets the address refused is reported once.
    let attempts: Vec<_> = (1..MAX_SIGN_IN_FAILURES)
        .map(|_| throttle.begin_at(client, now).unwrap())
        .collect();
    let refused: Vec<bool> = attempts
        .into_iter()
        .map(|a| a.failed_at("alice", now))
        .collect();
    assert_eq!(refused.iter().filter(|r| **r).count(), 1);
    assert_eq!(refused.last(), Some(&true));
    assert!(throttle.begin_at(client, now).is_err());
    // The window ends, and so does the block.
    assert!(
        throttle
            .begin_at(client, now + SIGN_IN_FAILURE_WINDOW)
            .is_ok()
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn concurrent_sign_ins_are_capped(pool: PgPool) {
    let (hub, state) = hub_with_slots(&pool, 2, Duration::from_secs(60)).await;
    let attacker = "203.0.113.7";
    let client: IpAddr = attacker.parse().unwrap();
    let pending = || {
        state
            .sign_in_throttle
            .clients
            .lock()
            .unwrap()
            .get(&client)
            .map_or((0, 0), |f| (f.failures(), f.pending))
    };

    // Every slot taken: the sign-ins sent at once wait for one.
    let slots = Arc::clone(&state.password_hashing.slots)
        .acquire_many_owned(2)
        .await
        .unwrap();
    let extra = 5;
    let tries: Vec<_> = (0..MAX_SIGN_IN_FAILURES + extra)
        .map(|_| {
            let hub = hub.clone();
            tokio::spawn(async move { sign_in(&hub, attacker, "alice", "guess").await })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(30), async {
        while pending() != (0, MAX_SIGN_IN_FAILURES)
            || tries.iter().filter(|t| t.is_finished()).count() < extra as usize
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the sign-ins beyond the limit are refused at once");

    // The ones beyond the address's limit were refused before Argon2;
    // the others ran none yet.
    let journaled: i64 = sqlx::query_scalar("SELECT count(*) FROM sign_in_attempts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(journaled, 0);
    drop(slots);
    let mut answers = Vec::new();
    for task in tries {
        answers.push(task.await.unwrap().0);
    }
    let count = |status| answers.iter().filter(|s| **s == status).count() as u32;
    assert_eq!(count(StatusCode::UNAUTHORIZED), MAX_SIGN_IN_FAILURES);
    assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), extra);
    assert_eq!(pending(), (MAX_SIGN_IN_FAILURES, 0));
    // The slots are all free again.
    assert_eq!(state.password_hashing.slots.available_permits(), 2);
    let status = login_from(&hub, attacker, "alice", "correct horse").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn concurrent_password_confirmations_are_capped(pool: PgPool) {
    let (_, state) = hub_with_slots(&pool, 2, Duration::from_secs(60)).await;
    let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let user = CurrentUser {
        id,
        username: "alice".to_owned(),
        role: AccountRole::Admin,
        preferences: Preferences::default(),
        session_id: Uuid::new_v4(),
    };
    let confirm = |password: String| {
        let (state, user) = (state.clone(), user.clone());
        tokio::spawn(async move {
            match confirm_password(&state, &user, password).await {
                Ok(()) => StatusCode::OK,
                Err(e) => e.into_response().status(),
            }
        })
    };
    let counted = || {
        state
            .password_throttle
            .users
            .lock()
            .unwrap()
            .get(&(id, Factor::Password))
            .map_or((0, 0), |f| (f.failures, f.pending))
    };

    // Every slot taken: the confirmations sent at once wait for one.
    let slots = Arc::clone(&state.password_hashing.slots)
        .acquire_many_owned(2)
        .await
        .unwrap();
    let extra = 5;
    let tries: Vec<_> = (0..MAX_PASSWORD_FAILURES + extra)
        .map(|i| confirm(format!("guess {i}")))
        .collect();
    tokio::time::timeout(Duration::from_secs(30), async {
        while counted() != (0, MAX_PASSWORD_FAILURES)
            || tries.iter().filter(|t| t.is_finished()).count() < extra as usize
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the confirmations beyond the limit are refused at once");

    // The ones beyond the user's limit were refused before Argon2; the
    // others are counted once checked.
    drop(slots);
    let mut answers = Vec::new();
    for task in tries {
        answers.push(task.await.unwrap());
    }
    let count = |status| answers.iter().filter(|s| **s == status).count() as u32;
    assert_eq!(count(StatusCode::FORBIDDEN), MAX_PASSWORD_FAILURES);
    assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), extra);
    assert_eq!(counted(), (MAX_PASSWORD_FAILURES, 0));
    assert_eq!(state.password_hashing.slots.available_permits(), 2);
    // Even the right password is refused now.
    let status = confirm("correct horse".to_owned()).await.unwrap();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_busy_hub_refuses_sign_ins_without_counting_them(pool: PgPool) {
    let (hub, state) = hub_with_slots(&pool, 1, Duration::from_millis(100)).await;
    let user = "198.51.100.2";
    let slot = Arc::clone(&state.password_hashing.slots)
        .acquire_owned()
        .await
        .unwrap();
    for _ in 0..MAX_SIGN_IN_FAILURES + 1 {
        let refused = sign_in(&hub, user, "alice", "correct horse").await;
        assert_eq!(refused, (StatusCode::TOO_MANY_REQUESTS, "busy".to_owned()));
    }
    assert!(state.sign_in_throttle.clients.lock().unwrap().is_empty());
    // Once a slot is free, the same address signs in.
    drop(slot);
    let status = login_from(&hub, user, "alice", "correct horse").await;
    assert_eq!(status, StatusCode::OK);
}
