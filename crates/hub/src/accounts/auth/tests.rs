use axum::http::HeaderValue;

use super::*;

fn origin_headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.insert(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

#[test]
fn email_is_lowercased_and_free_of_control_characters() {
    assert_eq!(
        validate_email(" Bob@Example.COM ").unwrap(),
        "bob@example.com"
    );
    for bad in [
        "a\u{7}b@c.d",
        "a\u{0}b@c.d",
        "a b@c.d",
        "a@@c.d",
        "@c.d",
        "a@",
    ] {
        assert!(validate_email(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn accepts_only_pages_of_the_hub() {
    let same = |pairs: &[(&'static str, &str)]| same_origin(&origin_headers(pairs), false);
    assert!(same(&[
        ("origin", "http://localhost:5173"),
        ("host", "localhost:5173")
    ]));
    assert!(same(&[
        ("origin", "https://Hinoko.example.com"),
        ("host", "hinoko.example.com:443")
    ]));
    assert!(same(&[
        ("origin", "http://10.73.0.1:8080"),
        ("host", "10.73.0.1:8080")
    ]));
    assert!(!same(&[
        ("origin", "https://evil.example"),
        ("host", "hinoko.example.com")
    ]));
    assert!(!same(&[
        ("origin", "https://hinoko.example.com.evil"),
        ("host", "hinoko.example.com")
    ]));
    assert!(!same(&[
        ("origin", "http://localhost:5174"),
        ("host", "localhost:5173")
    ]));
    assert!(!same(&[("origin", "null"), ("host", "localhost")]));
    assert!(!same(&[("host", "localhost")]), "no origin");
    assert!(!same(&[("origin", "http://localhost")]), "no host");
}

#[test]
fn reads_the_proxy_s_host_only_when_trusted() {
    let pairs = [
        ("origin", "https://hinoko.example.com"),
        ("host", "127.0.0.1:8080"),
        ("x-forwarded-host", "hinoko.example.com"),
    ];
    assert!(same_origin(&origin_headers(&pairs), true));
    assert!(!same_origin(&origin_headers(&pairs), false));
    let spoofed = [
        ("origin", "https://evil.example"),
        ("host", "hinoko.example.com"),
        ("x-forwarded-host", "evil.example"),
    ];
    assert!(!same_origin(&origin_headers(&spoofed), false));
}

#[test]
fn refuses_writes_from_pages_of_other_origins() {
    let public = url::Url::parse("https://hinoko.example.com").unwrap();
    let refused = |method: Method, pairs: &[(&'static str, &str)]| {
        cross_origin_write(&method, &origin_headers(pairs), false, Some(&public))
    };
    let host = ("host", "hinoko.example.com");
    // Reading is never refused: `SameSite` and CORS keep its answer away.
    assert!(!refused(
        Method::GET,
        &[("origin", "https://evil.test"), host]
    ));
    assert!(!refused(
        Method::HEAD,
        &[("origin", "https://evil.test"), host]
    ));
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert!(refused(
            method.clone(),
            &[("origin", "https://evil.test"), host]
        ));
        // A sibling subdomain is same-site, not same-origin.
        assert!(refused(
            method.clone(),
            &[("origin", "https://app.example.com"), host]
        ));
        assert!(refused(method.clone(), &[("origin", "null"), host]));
        assert!(!refused(
            method.clone(),
            &[("origin", "https://hinoko.example.com"), host]
        ));
    }
    // The public URL is the hub's, whatever host a proxy sent.
    assert!(!refused(
        Method::POST,
        &[
            ("origin", "https://hinoko.example.com"),
            ("host", "127.0.0.1:8080")
        ]
    ));
    assert!(refused(
        Method::POST,
        &[
            ("origin", "http://hinoko.example.com"),
            ("host", "127.0.0.1:8080")
        ]
    ));
    // Without `Origin`: `Sec-Fetch-Site`, then `Referer`.
    assert!(!refused(
        Method::POST,
        &[("sec-fetch-site", "same-origin"), host]
    ));
    assert!(refused(
        Method::POST,
        &[("sec-fetch-site", "same-site"), host]
    ));
    assert!(refused(
        Method::POST,
        &[("sec-fetch-site", "cross-site"), host]
    ));
    assert!(!refused(
        Method::POST,
        &[("referer", "https://hinoko.example.com/profile"), host]
    ));
    assert!(refused(
        Method::POST,
        &[("referer", "https://app.example.com/"), host]
    ));
    // No browser page behind it (`curl`, a script): let through.
    assert!(!refused(Method::POST, &[host]));
    assert!(!refused(Method::DELETE, &[]));
}

#[test]
fn password_roundtrip() {
    let hash = hash_password("correct horse").unwrap();
    assert!(hash.starts_with("$argon2id$"), "{hash}");
    assert!(verify_password("correct horse", &hash));
    assert!(!verify_password("wrong horse", &hash));
    assert!(!verify_password("x", "not a hash"));
}

#[test]
fn tokens_are_random_and_hashed() {
    let (a, b) = (new_token(), new_token());
    assert_eq!(a.len(), 64);
    assert_ne!(a, b);
    assert_eq!(hash_token(&a).len(), 32);
    assert_ne!(hash_token(&a), hash_token(&b));
}

#[test]
fn reads_the_session_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        "a=1; hinoko_session=abc; b=2".parse().unwrap(),
    );
    assert_eq!(token_from_headers(&headers, false), Some("abc"));
    headers.insert(header::COOKIE, "other=1".parse().unwrap());
    assert_eq!(token_from_headers(&headers, false), None);
}

#[test]
fn a_secure_hub_reads_only_its_host_only_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        "hinoko_session=planted; __Host-hinoko_session=abc"
            .parse()
            .unwrap(),
    );
    assert_eq!(token_from_headers(&headers, true), Some("abc"));
    assert_eq!(token_from_headers(&headers, false), Some("planted"));
    // A cookie set by a sibling host, or before the rename: signed out.
    headers.insert(header::COOKIE, "hinoko_session=abc".parse().unwrap());
    assert_eq!(token_from_headers(&headers, true), None);
}

#[test]
fn describes_the_device_coarsely() {
    let device = |ua: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, ua.parse().unwrap());
        device_from(&headers)
    };
    let firefox =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
    assert_eq!(device(firefox).as_deref(), Some("Firefox · Windows"));
    let edge = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0";
    assert_eq!(device(edge).as_deref(), Some("Edge · Windows"));
    let safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
    assert_eq!(device(safari).as_deref(), Some("Safari · iOS"));
    let android = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36";
    assert_eq!(device(android).as_deref(), Some("Chrome · Android"));
    assert_eq!(device("something else"), None);
    assert_eq!(device_from(&HeaderMap::new()), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn caps_the_argon2_computations_at_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hashing = Arc::new(PasswordHashing::new(3, Duration::from_secs(60)));
    let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let tasks: Vec<_> = (0..12)
        .map(|_| {
            let (hashing, running, peak) = (
                Arc::clone(&hashing),
                Arc::clone(&running),
                Arc::clone(&peak),
            );
            tokio::spawn(async move {
                hashing
                    .run(move || {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(50));
                        running.fetch_sub(1, Ordering::SeqCst);
                    })
                    .await
            })
        })
        .collect();
    for task in tasks {
        assert!(task.await.unwrap().is_ok());
    }
    let peak = peak.load(Ordering::SeqCst);
    assert!((2..=3).contains(&peak), "{peak} at once");
}

#[tokio::test]
async fn refuses_a_password_when_no_slot_frees_in_time() {
    let hashing = Arc::new(PasswordHashing::new(1, Duration::from_millis(50)));
    let (started_tx, started) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let first = tokio::spawn({
        let hashing = Arc::clone(&hashing);
        async move {
            hashing
                .run(move || {
                    started_tx.send(()).unwrap();
                    released.recv().unwrap();
                })
                .await
        }
    });
    started.await.unwrap();
    // The request goes away, but its Argon2 still runs and holds the slot.
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let refused = hashing.run(|| ()).await.unwrap_err().into_response();
    assert_eq!(
        answer(refused).await,
        (StatusCode::TOO_MANY_REQUESTS, "busy".to_owned())
    );
    // Once it is done, the slot is free again.
    release.send(()).unwrap();
    let hashing = PasswordHashing {
        wait: Duration::from_secs(60),
        slots: Arc::clone(&hashing.slots),
    };
    assert!(hashing.run(|| ()).await.is_ok());
}

/// The status of an answer and its error code or message.
async fn answer(res: Response) -> (StatusCode, String) {
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let error = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_default();
    (status, error)
}

/// `POST /api/auth/login` from `client`: its status and error.
pub(super) async fn sign_in(
    hub: &Router,
    client: &str,
    username: &str,
    password: &str,
) -> (StatusCode, String) {
    use tower::ServiceExt;
    let body = serde_json::json!({ "username": username, "password": password });
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let addr = SocketAddr::new(client.parse().unwrap(), 50_000);
    req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
    answer(hub.clone().oneshot(req).await.unwrap()).await
}

/// `POST /api/auth/login` from `client`.
pub(super) async fn login_from(
    hub: &Router,
    client: &str,
    username: &str,
    password: &str,
) -> StatusCode {
    sign_in(hub, client, username, password).await.0
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn failed_sign_ins_are_throttled(pool: PgPool) {
    let state = AppState::new(pool.clone(), false);
    let hub: Router = Router::new()
        .nest("/api", crate::api::router(state.clone()))
        .with_state(state.clone());
    let (attacker, user) = ("203.0.113.7", "198.51.100.2");
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', $2, 'admin')",
    )
    .bind(Uuid::new_v4())
    .bind(hash_password("correct horse").unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // A successful sign-in starts the count over: twice just under the
    // limit, with a sign-in in between, is never refused.
    for _ in 0..2 {
        for _ in 0..MAX_SIGN_IN_FAILURES - 1 {
            let status = login_from(&hub, user, "alice", "typo").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let status = login_from(&hub, user, "alice", "correct horse").await;
        assert_eq!(status, StatusCode::OK);
    }

    // Unknown and known usernames are counted alike.
    for i in 0..MAX_SIGN_IN_FAILURES {
        let username = if i % 2 == 0 { "alice" } else { "nobody" };
        let status = login_from(&hub, attacker, username, "guess").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    for username in ["alice", "nobody"] {
        let status = login_from(&hub, attacker, username, "guess").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }
    // Even the right password is refused from that address, so guessing
    // cannot go on; the real user, from elsewhere, still signs in.
    let status = login_from(&hub, attacker, "alice", "correct horse").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let status = login_from(&hub, user, "alice", "correct horse").await;
    assert_eq!(status, StatusCode::OK);

    // Each failure is an attack on the hub; the attempts refused unchecked are not.
    let attacks = state.attacks.take();
    let from = |address: &str| -> u32 {
        attacks
            .iter()
            .filter(|e| e.address == address && e.kind == hinoko_protocol::AttackKind::HubSignIn)
            .map(|e| e.count)
            .sum()
    };
    assert_eq!(from(attacker), MAX_SIGN_IN_FAILURES);
    assert_eq!(from(user), 2 * (MAX_SIGN_IN_FAILURES - 1));
    assert!(
        attacks
            .iter()
            .any(|e| e.username.as_deref() == Some("nobody"))
    );
}

/// A hub whose Argon2 computations are capped at `slots`, with `alice`.
pub(super) async fn hub_with_slots(
    pool: &PgPool,
    slots: usize,
    wait: Duration,
) -> (Router, AppState) {
    let mut state = AppState::new(pool.clone(), false);
    state.password_hashing = Arc::new(PasswordHashing::new(slots, wait));
    let hub: Router = Router::new()
        .nest("/api", crate::api::router(state.clone()))
        .with_state(state.clone());
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', $2, 'admin')",
    )
    .bind(Uuid::new_v4())
    .bind(hash_password("correct horse").unwrap())
    .execute(pool)
    .await
    .unwrap();
    (hub, state)
}

/// `POST /api/auth/setup` with `body`: its status and error code.
async fn setup_with(hub: &Router, body: serde_json::Value) -> (StatusCode, String) {
    use tower::ServiceExt;
    let req = Request::builder()
        .method("POST")
        .uri("/api/auth/setup")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    answer(hub.clone().oneshot(req).await.unwrap()).await
}

#[test]
fn checks_the_setup_token() {
    let setup = SetupToken::default();
    // None issued: nothing matches, the empty string included.
    assert!(!setup.matches(""));
    let token = setup.issue();
    assert_eq!(token.len(), 32);
    assert!(setup.matches(&token));
    // Pasted with the line break of the log.
    assert!(setup.matches(&format!(" {token}\n")));
    assert!(!setup.matches(&token[..31]));
    assert!(!setup.matches(&token.to_uppercase()));
    assert!(!setup.matches(""));
    // A new token replaces the previous one.
    let new = setup.issue();
    assert!(!setup.matches(&token) && setup.matches(&new));
    setup.spend();
    assert!(!setup.matches(&new));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn setup_needs_the_token_once(pool: PgPool) {
    let state = AppState::new(pool.clone(), false);
    let token = state.setup_token.issue();
    let hub: Router = Router::new()
        .nest("/api", crate::api::router(state.clone()))
        .with_state(state);
    let admin = |token: Option<&str>| {
        let mut body = serde_json::json!({ "username": "admin", "password": "correct horse" });
        if let Some(token) = token {
            body["token"] = token.into();
        }
        body
    };
    let refused = (StatusCode::FORBIDDEN, "invalid_setup_token".to_owned());

    // Without the token, with an empty or a wrong one: refused.
    assert_eq!(setup_with(&hub, admin(None)).await, refused);
    assert_eq!(setup_with(&hub, admin(Some(""))).await, refused);
    let wrong = "0".repeat(token.len());
    assert_eq!(setup_with(&hub, admin(Some(&wrong))).await, refused);
    assert_eq!(user_count(&pool).await.unwrap(), 0);

    // The right token is checked before the fields, and kept when they
    // are wrong.
    let short = serde_json::json!({ "username": "admin", "password": "short", "token": token });
    assert_eq!(setup_with(&hub, short).await.0, StatusCode::BAD_REQUEST);
    let (status, _) = setup_with(&hub, admin(Some(&token))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(user_count(&pool).await.unwrap(), 1);

    // Once used, it is spent.
    let again =
        serde_json::json!({ "username": "other", "password": "correct horse", "token": token });
    assert_eq!(setup_with(&hub, again).await, refused);
    assert_eq!(user_count(&pool).await.unwrap(), 1);
}

#[test]
fn reads_the_client_address() {
    let peer: IpAddr = "172.18.0.1".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", "10.0.0.9, 203.0.113.7".parse().unwrap());
    headers.append("x-forwarded-for", "198.51.100.2".parse().unwrap());
    // Without a trusted proxy the header is ignored: anyone can send it.
    assert_eq!(client_address(false, &headers, Some(peer)), peer);
    // Behind one, the last entry is the address the proxy saw.
    assert_eq!(
        client_address(true, &headers, Some(peer)),
        "198.51.100.2".parse::<IpAddr>().unwrap()
    );
    assert_eq!(client_address(true, &HeaderMap::new(), Some(peer)), peer);
    // IPv6 hosts are grouped by /64; IPv4-mapped addresses are IPv4.
    let v6 = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
    assert_eq!(
        client_address(false, &HeaderMap::new(), Some(v6)),
        "2001:db8:1:2::".parse::<IpAddr>().unwrap()
    );
    let mapped = "::ffff:203.0.113.7".parse().unwrap();
    assert_eq!(
        client_address(false, &HeaderMap::new(), Some(mapped)),
        "203.0.113.7".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn cookie_flags() {
    let c = session_cookie("t", false, 10);
    assert!(c.starts_with("hinoko_session=t;"), "{c}");
    assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && !c.contains("Secure"));
    // `__Host-`: Secure, Path=/ and no Domain, or browsers drop it.
    let c = session_cookie("t", true, 10);
    assert!(c.starts_with("__Host-hinoko_session=t;"), "{c}");
    assert!(c.contains("; Path=/;") && c.ends_with("; Secure") && !c.contains("Domain"));
}
