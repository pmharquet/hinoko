use std::{net::SocketAddr, time::Duration};

use axum::{
    body::Body,
    http::{Request, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::api;

const PASSWORD: &str = "correct horse";

fn hub(pool: &PgPool) -> Router {
    let state = AppState::new(pool.clone(), false);
    Router::new()
        .nest("/api", api::router(state.clone()))
        .with_state(state)
}

async fn create_user(pool: &PgPool, username: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, $3, 'admin')",
    )
    .bind(id)
    .bind(username)
    .bind(auth::hash_password(PASSWORD).unwrap())
    .execute(pool)
    .await
    .unwrap();
    id
}

/// Two-factor authentication on, with `secret`; returns two recovery codes.
async fn enable_for(pool: &PgPool, user: Uuid, secret: &[u8]) -> Vec<String> {
    sqlx::query("INSERT INTO user_totp (user_id, secret, enabled_at) VALUES ($1, $2, now())")
        .bind(user)
        .bind(secrets::seal(Column::TotpSecret, secret))
        .execute(pool)
        .await
        .unwrap();
    let codes = vec![totp::new_recovery_code(), totp::new_recovery_code()];
    for code in &codes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user)
            .bind(totp::hash_recovery_code(code))
            .execute(pool)
            .await
            .unwrap();
    }
    codes
}

/// The code of the step `offset` steps from now.
fn code(secret: &[u8], offset: i64) -> String {
    totp::code_at(secret, totp::step_at(unix_now()) + offset)
}

/// The current step, with more than `secs` seconds of it left: waits for
/// the next one when there are fewer. The hub reads the clock on its own,
/// so a test that needs it on a given step takes its codes from this one.
async fn step_lasting(secs: u64) -> i64 {
    let left = totp::STEP_SECS - unix_now() % totp::STEP_SECS;
    if left <= secs {
        tokio::time::sleep(Duration::from_secs(left)).await;
    }
    totp::step_at(unix_now())
}

struct Reply {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
}

impl Reply {
    /// The `name=value` of a cookie set by the answer, to send it back.
    fn cookie(&self, name: &str) -> Option<String> {
        self.cookies
            .iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(|c| c.split(';').next().unwrap().to_owned())
            .filter(|c| !c.ends_with('='))
    }
}

async fn call(hub: &Router, client: &str, uri: &str, cookie: Option<&str>, body: Value) -> Reply {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    let mut req = req.body(Body::from(body.to_string())).unwrap();
    let addr = SocketAddr::new(client.parse().unwrap(), 50_000);
    req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
    let res = hub.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookies = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookies,
    }
}

async fn login(hub: &Router, client: &str, username: &str) -> Reply {
    call(
        hub,
        client,
        "/api/auth/login",
        None,
        json!({ "username": username, "password": PASSWORD }),
    )
    .await
}

async fn sessions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(pool)
        .await
        .unwrap()
}

const CLIENT: &str = "198.51.100.2";

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_right_password_alone_does_not_sign_in(pool: PgPool) {
    let hub = hub(&pool);
    let secret = totp::new_secret();
    let alice = create_user(&pool, "alice").await;
    create_user(&pool, "bob").await;
    enable_for(&pool, alice, &secret).await;

    // An account without a second factor signs in as before.
    let bob = login(&hub, CLIENT, "bob").await;
    assert_eq!(bob.status, StatusCode::OK);
    assert!(bob.cookie(auth::COOKIE_NAME).is_some());
    assert_eq!(sessions(&pool).await, 1);

    // With one, the password gets a pending state and no session.
    let first = login(&hub, CLIENT, "alice").await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    assert_eq!(first.body, json!({ "step": "code" }));
    assert!(first.cookie(auth::COOKIE_NAME).is_none());
    assert!(
        first
            .cookies
            .iter()
            .any(|c| c.contains("HttpOnly") && c.contains("Path=/api/auth"))
    );
    assert_eq!(sessions(&pool).await, 1, "no session for alice yet");
    let pending = first.cookie(PENDING_COOKIE).unwrap();

    // Without or with a wrong pending token, nothing works.
    let body = json!({ "code": code(&secret, 0) });
    let none = call(&hub, CLIENT, "/api/auth/2fa/verify", None, body.clone()).await;
    assert_eq!(none.status, StatusCode::GONE);
    let forged = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        Some("hinoko_2fa=forged"),
        body.clone(),
    )
    .await;
    assert_eq!(forged.status, StatusCode::GONE);

    let wrong = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        Some(&pending),
        json!({ "code": "000000" }),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sessions(&pool).await, 1);

    // The right one ends the sign-in like an ordinary one.
    let ok = call(&hub, CLIENT, "/api/auth/2fa/verify", Some(&pending), body).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.body["username"], "alice");
    assert!(ok.cookie(auth::COOKIE_NAME).is_some());
    assert_eq!(sessions(&pool).await, 2);

    // The pending state is gone.
    let again = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        Some(&pending),
        json!({ "code": code(&secret, 1) }),
    )
    .await;
    assert_eq!(again.status, StatusCode::GONE);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_code_works_once_and_within_one_step(pool: PgPool) {
    let hub = hub(&pool);
    let secret = totp::new_secret();
    let alice = create_user(&pool, "alice").await;
    enable_for(&pool, alice, &secret).await;

    let sign_in = |code: String| {
        let hub = hub.clone();
        async move {
            let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
            call(
                &hub,
                CLIENT,
                "/api/auth/2fa/verify",
                pending.as_deref(),
                json!({ "code": code }),
            )
            .await
        }
    };
    // The steps are counted from one reading of the clock, which the hub
    // must still be on when it checks the replays of the previous step:
    // each sign-in checks a password first, which takes a while.
    let now = step_lasting(20).await;
    let code = |step: i64| totp::code_at(&secret, step);
    // Two steps back is too old, the previous one is fine.
    assert_eq!(
        sign_in(code(now - 2)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(sign_in(code(now - 1)).await.status, StatusCode::OK);
    // The same code, and any older step, is a replay.
    let replay = sign_in(code(now - 1)).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay.body["error"], "code already used");
    assert_eq!(
        sign_in(code(now - 1)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A later step is accepted, once.
    assert_eq!(sign_in(code(now + 1)).await.status, StatusCode::OK);
    assert_eq!(
        sign_in(code(now + 1)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(code(now)).await.status,
        StatusCode::UNAUTHORIZED,
        "older than the last accepted step"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_same_code_cannot_be_used_twice_at_once(pool: PgPool) {
    let secret = totp::new_secret();
    let alice = create_user(&pool, "alice").await;
    enable_for(&pool, alice, &secret).await;
    let now = unix_now();
    let code = totp::code_at(&secret, totp::step_at(now));
    let (a, b) = tokio::join!(
        check_code_at(&pool, alice, &code, now),
        check_code_at(&pool, alice, &code, now)
    );
    let results = [a.unwrap(), b.unwrap()];
    assert_eq!(results.iter().filter(|r| **r == Checked::Totp).count(), 1);
    assert_eq!(
        results.iter().filter(|r| **r == Checked::Replayed).count(),
        1
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_recovery_code_works_once(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let codes = enable_for(&pool, alice, &totp::new_secret()).await;

    // Typed in lower case, without the hyphens.
    let typed = codes[0].to_lowercase().replace('-', "");
    let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
    let ok = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        pending.as_deref(),
        json!({ "code": typed }),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);

    let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
    let again = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        pending.as_deref(),
        json!({ "code": codes[0] }),
    )
    .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 1);
    // Recorded in the activity journal.
    let used: i64 =
        sqlx::query_scalar("SELECT count(*) FROM activity WHERE kind = 'recovery_code_used'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(used, 1);
    // Only a hash is stored.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored.len(), 32);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_pending_sign_in_expires(pool: PgPool) {
    let hub = hub(&pool);
    let secret = totp::new_secret();
    let alice = create_user(&pool, "alice").await;
    enable_for(&pool, alice, &secret).await;
    let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);

    sqlx::query("UPDATE two_factor_pending SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let late = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        pending.as_deref(),
        json!({ "code": code(&secret, 0) }),
    )
    .await;
    assert_eq!(late.status, StatusCode::GONE);
    assert_eq!(sessions(&pool).await, 0);
    assert_eq!(prune_pending(&pool, Timestamp::now()).await.unwrap(), 1);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn wrong_codes_are_limited_and_journaled(pool: PgPool) {
    let hub = hub(&pool);
    let secret = totp::new_secret();
    let alice = create_user(&pool, "alice").await;
    enable_for(&pool, alice, &secret).await;
    let wrong = json!({ "code": "000000" });

    // A pending sign-in is deleted after a few wrong codes, even the
    // right one then fails: the password must be entered again.
    let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
    for _ in 0..MAX_PENDING_ATTEMPTS - 1 {
        let res = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            wrong.clone(),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let last = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        pending.as_deref(),
        wrong.clone(),
    )
    .await;
    assert_eq!(last.status, StatusCode::GONE);
    let right = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        pending.as_deref(),
        json!({ "code": code(&secret, 0) }),
    )
    .await;
    assert_eq!(right.status, StatusCode::GONE);

    // The journal tells the second factor from the password.
    let steps: Vec<(String, bool)> =
        sqlx::query_as("SELECT step, success FROM sign_in_attempts ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(steps.len(), MAX_PENDING_ATTEMPTS as usize);
    assert!(steps.iter().all(|(s, ok)| s == "second_factor" && !ok));
    let bad_password = call(
        &hub,
        CLIENT,
        "/api/auth/login",
        None,
        json!({ "username": "alice", "password": "typo" }),
    )
    .await;
    assert_eq!(bad_password.status, StatusCode::UNAUTHORIZED);
    let last_step: String =
        sqlx::query_scalar("SELECT step FROM sign_in_attempts ORDER BY id DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(last_step, "password");

    // Wrong codes count in the address throttle: past ten failures in all,
    // the address is refused, even before the password is looked at.
    for _ in 0..(auth::MAX_SIGN_IN_FAILURES as usize - MAX_PENDING_ATTEMPTS as usize - 1) {
        let pending = login(&hub, CLIENT, "alice").await.cookie(PENDING_COOKIE);
        let res = call(
            &hub,
            CLIENT,
            "/api/auth/2fa/verify",
            pending.as_deref(),
            wrong.clone(),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        login(&hub, CLIENT, "alice").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another address is not affected by that one...
    let other = login(&hub, "203.0.113.9", "alice").await;
    assert_eq!(other.status, StatusCode::ACCEPTED);
    // ... but the account itself is limited too: ten wrong second
    // factors lately close its second step to everyone.
    let pending = other.cookie(PENDING_COOKIE);
    sqlx::query(
        "INSERT INTO sign_in_attempts (username, client, success, step) \
             SELECT 'alice', '192.0.2.1', false, 'second_factor' FROM generate_series(1, $1)",
    )
    .bind(MAX_ACCOUNT_FAILURES)
    .execute(&pool)
    .await
    .unwrap();
    let locked = call(
        &hub,
        "203.0.113.9",
        "/api/auth/2fa/verify",
        pending.as_deref(),
        json!({ "code": code(&secret, 0) }),
    )
    .await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_workspace_can_require_a_second_factor(pool: PgPool) {
    let hub = hub(&pool);
    create_user(&pool, "alice").await;
    sqlx::query("UPDATE settings SET require_two_factor = true")
        .execute(&pool)
        .await
        .unwrap();

    let first = login(&hub, CLIENT, "alice").await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    assert_eq!(first.body, json!({ "step": "setup" }));
    let pending = first.cookie(PENDING_COOKIE).unwrap();

    // Nothing but the setup is possible meanwhile.
    let early = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/complete",
        Some(&pending),
        json!({}),
    )
    .await;
    assert_eq!(early.status, StatusCode::BAD_REQUEST);
    let verify = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/verify",
        Some(&pending),
        json!({ "code": "123456" }),
    )
    .await;
    assert_eq!(verify.status, StatusCode::BAD_REQUEST);

    let setup = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/setup",
        Some(&pending),
        json!({}),
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK);
    // The same secret until it is confirmed.
    let again = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/setup",
        Some(&pending),
        json!({}),
    )
    .await;
    assert_eq!(setup.body["secret"], again.body["secret"]);
    assert!(setup.body["qr_svg"].as_str().unwrap().contains("<svg"));
    let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM user_totp")
        .fetch_one(&pool)
        .await
        .unwrap();
    let secret = secrets::open(Column::TotpSecret, &secret).unwrap();
    assert_eq!(setup.body["secret"], totp::base32_encode(&secret));
    assert!(
        setup.body["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/hinoko:alice?")
    );

    let wrong = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/enable",
        Some(&pending),
        json!({ "code": "000000" }),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sessions(&pool).await, 0);

    let enabled = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/enable",
        Some(&pending),
        json!({ "code": code(&secret, 0) }),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK);
    assert_eq!(
        enabled.body["codes"].as_array().unwrap().len(),
        totp::RECOVERY_CODES
    );
    assert_eq!(sessions(&pool).await, 0, "the recovery codes come first");

    let done = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/complete",
        Some(&pending),
        json!({}),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK);
    assert!(done.cookie(auth::COOKIE_NAME).is_some());
    assert_eq!(sessions(&pool).await, 1);

    // From now on it is the ordinary second step.
    let next = login(&hub, CLIENT, "alice").await;
    assert_eq!(next.body, json!({ "step": "code" }));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_requirement_applies_to_members_too(pool: PgPool) {
    let hub = hub(&pool);
    let bob = create_user(&pool, "bob").await;
    sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE settings SET require_two_factor = true")
        .execute(&pool)
        .await
        .unwrap();

    let first = login(&hub, CLIENT, "bob").await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    assert_eq!(first.body, json!({ "step": "setup" }));
    let pending = first.cookie(PENDING_COOKIE).unwrap();
    let setup = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/setup",
        Some(&pending),
        json!({}),
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK);
    let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM user_totp WHERE user_id = $1")
        .bind(bob)
        .fetch_one(&pool)
        .await
        .unwrap();
    let secret = secrets::open(Column::TotpSecret, &secret).unwrap();
    let step = step_lasting(5).await;
    let enabled = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/enable",
        Some(&pending),
        json!({ "code": totp::code_at(&secret, step) }),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK);
    let done = call(
        &hub,
        CLIENT,
        "/api/auth/2fa/complete",
        Some(&pending),
        json!({}),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(done.body["role"], "member");
    assert!(done.cookie(auth::COOKIE_NAME).is_some());

    // From now on it is the ordinary second step.
    let next = login(&hub, CLIENT, "bob").await;
    assert_eq!(next.body, json!({ "step": "code" }));
}

/// A signed-in request.
async fn as_user(
    hub: &Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    let req = req
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let res = hub.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn sets_up_and_turns_off_two_factor_authentication(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let token = auth::create_session(&pool, alice, None).await.unwrap();
    let (status, body) = as_user(&hub, &token, "GET", "/api/me/2fa", None).await;
    assert_eq!((status, &body["enabled"]), (StatusCode::OK, &json!(false)));

    // A stolen session alone cannot add its own authenticator.
    let (status, _) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", Some(json!({}))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let wrong = Some(json!({ "password": "wrong horse" }));
    let (status, body) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", wrong).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "wrong password");
    let none: Option<Vec<u8>> = sqlx::query_scalar("SELECT secret FROM user_totp")
        .fetch_optional(&pool)
        .await
        .unwrap();
    assert!(none.is_none(), "no secret made without the password");

    let password = || Some(json!({ "password": PASSWORD }));
    let (status, setup) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", password()).await;
    assert_eq!(status, StatusCode::OK);
    let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM user_totp")
        .fetch_one(&pool)
        .await
        .unwrap();
    let secret = secrets::open(Column::TotpSecret, &secret).unwrap();
    assert_eq!(setup["secret"], totp::base32_encode(&secret));
    // Not protected before a first code.
    assert!(!is_enabled(&pool, alice).await.unwrap());

    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/enable",
        Some(json!({ "code": "000000" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // One reading of the clock for all the codes below: read again, it
    // could give the next step, whose code is no replay of this one's.
    let now = totp::step_at(unix_now());
    let (status, body) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/enable",
        Some(json!({ "code": totp::code_at(&secret, now) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["codes"].as_array().unwrap().len(), 10);
    assert!(is_enabled(&pool, alice).await.unwrap());
    let (status, _) = as_user(&hub, &token, "POST", "/api/me/2fa/setup", password()).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Turning it off, or new recovery codes, need the password and a code
    // that was not used yet (the first one was just used to turn it on).
    let attempt =
        |password: &'static str, code: String| json!({ "password": password, "code": code });
    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/disable",
        Some(attempt(PASSWORD, totp::code_at(&secret, now))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "replay of the code used to enable"
    );
    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/disable",
        Some(attempt("wrong password", totp::code_at(&secret, now + 1))),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_enabled(&pool, alice).await.unwrap());
    let (status, regenerated) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/recovery-codes",
        Some(attempt(PASSWORD, totp::code_at(&secret, now + 1))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(regenerated["codes"].as_array().unwrap().len(), 10);
    let (_, status_now) = as_user(&hub, &token, "GET", "/api/me/2fa", None).await;
    assert_eq!(status_now["recovery_codes_left"], 10);

    // A recovery code is a current code too.
    let recovery = regenerated["codes"][0].as_str().unwrap();
    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/disable",
        Some(attempt(PASSWORD, recovery.to_owned())),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!is_enabled(&pool, alice).await.unwrap());
    let journal: Vec<String> = sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        journal,
        [
            "two_factor_enabled",
            "recovery_codes_regenerated",
            "two_factor_disabled"
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_right_password_does_not_clear_wrong_codes(pool: PgPool) {
    let hub = hub(&pool);
    let alice = create_user(&pool, "alice").await;
    let token = auth::create_session(&pool, alice, None).await.unwrap();
    let recovery = enable_for(&pool, alice, &totp::new_secret()).await;
    let attempt = |code: &str| json!({ "password": PASSWORD, "code": code });

    // Both account actions count against the same codes' limit.
    for uri in [
        "/api/me/2fa/disable",
        "/api/me/2fa/recovery-codes",
        "/api/me/2fa/disable",
        "/api/me/2fa/recovery-codes",
        "/api/me/2fa/disable",
    ] {
        let (status, body) = as_user(&hub, &token, "POST", uri, Some(attempt("000000"))).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("wrong code"))
        );
    }
    // Even with the right password and a right code: refused, and the code
    // isn't used up.
    let (status, body) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/disable",
        Some(attempt(&recovery[0])),
    )
    .await;
    assert_eq!(
        (status, &body["error"]),
        (
            StatusCode::TOO_MANY_REQUESTS,
            &json!("too many wrong codes, try again later")
        )
    );
    assert!(is_enabled(&pool, alice).await.unwrap());
    assert_eq!(recovery_codes_left(&pool, alice).await.unwrap(), 2);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_requirement_locks_it_in_and_needs_it_first(pool: PgPool) {
    let hub = hub(&pool);
    let secret = totp::new_secret();
    let alice = create_user(&pool, "alice").await;
    let token = auth::create_session(&pool, alice, None).await.unwrap();

    // Requiring it of everyone without having it would lock alice out.
    let (status, body) = as_user(
        &hub,
        &token,
        "PATCH",
        "/api/settings",
        Some(json!({ "require_two_factor": true })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "two_factor_needed_first");

    enable_for(&pool, alice, &secret).await;
    let (status, body) = as_user(
        &hub,
        &token,
        "PATCH",
        "/api/settings",
        Some(json!({ "require_two_factor": true })),
    )
    .await;
    assert_eq!(
        (status, &body["require_two_factor"]),
        (StatusCode::OK, &json!(true))
    );
    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        "/api/me/2fa/disable",
        Some(json!({ "password": PASSWORD, "code": code(&secret, 1) })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, body) = as_user(&hub, &token, "GET", "/api/me/2fa", None).await;
    assert_eq!(body["required"], true);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn another_account_or_the_cli_can_reset_it(pool: PgPool) {
    let hub = hub(&pool);
    let (alice, bob) = (
        create_user(&pool, "alice").await,
        create_user(&pool, "bob").await,
    );
    let token = auth::create_session(&pool, alice, None).await.unwrap();
    enable_for(&pool, bob, &totp::new_secret()).await;
    let uri = format!("/api/users/{bob}/2fa/reset");

    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        &uri,
        Some(json!({ "password": "nope nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_enabled(&pool, bob).await.unwrap());
    let own = format!("/api/users/{alice}/2fa/reset");
    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        &own,
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = as_user(
        &hub,
        &token,
        "POST",
        &uri,
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!is_enabled(&pool, bob).await.unwrap());
    // bob signs in with his password alone again.
    assert_eq!(login(&hub, CLIENT, "bob").await.status, StatusCode::OK);

    // The CLI does the same, with no one signed in.
    enable_for(&pool, bob, &totp::new_secret()).await;
    assert_eq!(reset_by_username(&pool, "bob").await.unwrap(), Some(true));
    assert_eq!(reset_by_username(&pool, "bob").await.unwrap(), Some(false));
    assert_eq!(reset_by_username(&pool, "nobody").await.unwrap(), None);
    assert!(!is_enabled(&pool, bob).await.unwrap());
    let details: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT kind, username FROM activity WHERE kind = 'two_factor_reset' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        details,
        [
            ("two_factor_reset".to_owned(), Some("alice".to_owned())),
            ("two_factor_reset".to_owned(), None)
        ]
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn lists_which_accounts_have_it(pool: PgPool) {
    let hub = hub(&pool);
    let (alice, bob) = (
        create_user(&pool, "alice").await,
        create_user(&pool, "bob").await,
    );
    enable_for(&pool, bob, &totp::new_secret()).await;
    let token = auth::create_session(&pool, alice, None).await.unwrap();
    let (_, members) = as_user(&hub, &token, "GET", "/api/users", None).await;
    let flags: Vec<(&str, bool)> = members
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["username"].as_str().unwrap(),
                m["two_factor"].as_bool().unwrap(),
            )
        })
        .collect();
    assert!(flags.contains(&("alice", false)) && flags.contains(&("bob", true)));
}
