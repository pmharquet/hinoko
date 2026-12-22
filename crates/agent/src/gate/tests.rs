use std::sync::Arc;

use hyper::header::HeaderValue;

use super::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CODE: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// A gate whose hub answers with `answer`, counting the questions.
fn gate_with(
    answer: impl Fn(&GateQuery) -> GateAnswer + Send + 'static,
) -> (Arc<Gate>, Arc<AtomicU64>) {
    let gate = Arc::new(Gate::default());
    let asked = Arc::new(AtomicU64::new(0));
    let (out, mut questions) = mpsc::unbounded_channel();
    gate.connected(out);
    gate.set_entry(Some("https://hinoko.example.com/api/gate/authorize".into()));
    let (hub, count) = (Arc::clone(&gate), Arc::clone(&asked));
    tokio::spawn(async move {
        while let Some(AgentMessage::Gate { id, query }) = questions.recv().await {
            count.fetch_add(1, Ordering::Relaxed);
            hub.answered(id, answer(&query));
        }
    });
    (gate, asked)
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

async fn ask(
    gate: &Gate,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Response<Full<Bytes>> {
    gate.respond(&Asked {
        path,
        query,
        headers,
    })
    .await
}

fn location(response: &Response<Full<Bytes>>) -> &str {
    response.headers()[header::LOCATION].to_str().unwrap()
}

#[tokio::test]
async fn lets_a_known_cookie_through_and_keeps_the_answer() {
    let (gate, asked) = gate_with(|query| match query {
        GateQuery::Check { host, token } if host == "app.example.com" && token == TOKEN => {
            GateAnswer::Allowed {
                username: "Zoé Martin".into(),
            }
        }
        _ => GateAnswer::Denied,
    });
    let cookie = format!("theme=dark; {GATE_COOKIE}={TOKEN}");
    let request = headers(&[
        ("x-forwarded-host", "App.Example.com:443"),
        ("cookie", &cookie),
    ]);
    let response = ask(&gate, "/check", None, &request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[GATE_USER_HEADER], "Zo%C3%A9%20Martin");
    ask(&gate, "/check", None, &request).await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the answer is kept");

    // The same cookie on another name is another question.
    let other = headers(&[
        ("x-forwarded-host", "admin.example.com"),
        ("cookie", &cookie),
    ]);
    let response = ask(&gate, "/check", None, &other).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

/// An access token as the hub makes them.
fn access_token() -> String {
    format!("{GATE_TOKEN_PREFIX}{TOKEN}")
}

#[tokio::test]
async fn lets_an_access_token_through_whatever_the_method() {
    let (gate, asked) = gate_with(|query| match query {
        GateQuery::Token { host, token }
            if host == "api.example.com" && *token == access_token() =>
        {
            GateAnswer::Allowed {
                username: "token:ci".into(),
            }
        }
        _ => GateAnswer::Denied,
    });
    let token = access_token();
    for method in ["POST", "GET", "DELETE"] {
        let request = headers(&[
            ("x-forwarded-host", "api.example.com"),
            ("x-forwarded-method", method),
            ("x-forwarded-uri", "/v1"),
            ("x-hinoko-token", &token),
        ]);
        let response = ask(&gate, "/check", None, &request).await;
        assert_eq!(response.status(), StatusCode::OK, "{method}");
        assert_eq!(response.headers()[GATE_USER_HEADER], "token:ci");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the answer is kept");

    // The same token on another name is another question.
    let other = headers(&[
        ("x-forwarded-host", "admin.example.com"),
        ("x-forwarded-method", "POST"),
        ("x-hinoko-token", &token),
    ]);
    let response = ask(&gate, "/check", None, &other).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn treats_a_wrong_token_like_no_session() {
    let (gate, asked) = gate_with(|_| GateAnswer::Denied);
    let wrong = format!("{GATE_TOKEN_PREFIX}{CODE}");
    let upper = wrong.to_uppercase();
    // Not one the hub makes: not asked about.
    for token in [TOKEN, "hk_short", "Bearer hk_x", upper.as_str()] {
        let call = headers(&[
            ("x-forwarded-host", "api.example.com"),
            ("x-forwarded-method", "POST"),
            ("x-hinoko-token", token),
        ]);
        let response = ask(&gate, "/check", None, &call).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{token}");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    // Unknown, expired or revoked: a call gets 401, a page the sign-in.
    let call = headers(&[
        ("x-forwarded-host", "api.example.com"),
        ("x-forwarded-method", "POST"),
        ("x-hinoko-token", &wrong),
    ]);
    let response = ask(&gate, "/check", None, &call).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(GATE_USER_HEADER).is_none());
    let page = headers(&[
        ("x-forwarded-host", "api.example.com"),
        ("x-forwarded-method", "GET"),
        ("x-forwarded-uri", "/"),
        ("x-hinoko-token", &wrong),
    ]);
    let response = ask(&gate, "/check", None, &page).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn asks_about_the_token_when_the_cookie_does_not_hold() {
    let (gate, asked) = gate_with(|query| match query {
        GateQuery::Check { .. } => GateAnswer::Denied,
        GateQuery::Token { .. } => GateAnswer::Allowed {
            username: "token:ci".into(),
        },
        GateQuery::Redeem { .. } => unreachable!(),
    });
    let request = headers(&[
        ("x-forwarded-host", "api.example.com"),
        ("cookie", &format!("{GATE_COOKIE}={TOKEN}")),
        ("x-hinoko-token", &access_token()),
    ]);
    let response = ask(&gate, "/check", None, &request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[GATE_USER_HEADER], "token:ci");
    assert_eq!(asked.load(Ordering::Relaxed), 2);

    // Without the hub, nothing goes through.
    let offline = Gate::default();
    let response = ask(&offline, "/check", None, &request).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn tells_the_requests_it_turns_away() {
    let (gate, _) = gate_with(|_| GateAnswer::Denied);
    let wrong = format!("{GATE_TOKEN_PREFIX}{CODE}");
    let visitor = |method: &str, uri: &str, token: Option<&str>| {
        let mut pairs = vec![
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-for", "198.51.100.1, 203.0.113.7"),
            ("x-forwarded-method", method),
            ("x-forwarded-uri", uri),
        ];
        if let Some(token) = token {
            pairs.push(("x-hinoko-token", token));
        }
        headers(&pairs)
    };
    // A page sent to sign in: that is how a visitor signs in.
    let response = ask(&gate, "/check", None, &visitor("GET", "/", None)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(gate.attacks.take().is_empty());

    // A wrong token, even on a page; a call without a session; a wrong code.
    ask(&gate, "/check", None, &visitor("GET", "/", Some(&wrong))).await;
    ask(
        &gate,
        "/check",
        None,
        &visitor("POST", "/api/save?id=4", None),
    )
    .await;
    let code = format!("code={CODE}");
    let callback = visitor("GET", "/.hinoko/callback", None);
    ask(&gate, "/callback", Some(&code), &callback).await;
    ask(&gate, "/callback", None, &callback).await;
    let events = gate.attacks.take();
    let mut paths: Vec<(&str, u32)> = events
        .iter()
        .map(|e| (e.path.as_deref().unwrap(), e.count))
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [("/", 1), ("/.hinoko/callback", 2), ("/api/save", 1)]
    );
    assert!(events.iter().all(|e| e.kind == AttackKind::GateRefused
        && e.address == "203.0.113.7"
        && e.host.as_deref() == Some("app.example.com")));
}

#[tokio::test]
async fn sends_pages_to_sign_in_and_refuses_the_rest() {
    let (gate, asked) = gate_with(|_| GateAnswer::Denied);
    let page = headers(&[
        ("x-forwarded-host", "app.example.com"),
        ("x-forwarded-method", "GET"),
        ("x-forwarded-uri", "/reports?year=2026&q=a b"),
    ]);
    let response = ask(&gate, "/check", None, &page).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        "https://hinoko.example.com/api/gate/authorize?url=https%3A%2F%2Fapp.example.com%2Freports%3Fyear%3D2026%26q%3Da%20b"
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(asked.load(Ordering::Relaxed), 0, "no cookie, no question");

    let form = headers(&[
        ("x-forwarded-host", "app.example.com"),
        ("x-forwarded-method", "POST"),
        ("x-forwarded-uri", "/save"),
    ]);
    assert_eq!(
        ask(&gate, "/check", None, &form).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // A cookie that is not one of the hub's is not asked about.
    let forged = headers(&[
        ("x-forwarded-host", "app.example.com"),
        ("cookie", &format!("{GATE_COOKIE}=../../etc")),
    ]);
    assert_eq!(
        ask(&gate, "/check", None, &forged).await.status(),
        StatusCode::FOUND
    );
    assert_eq!(asked.load(Ordering::Relaxed), 0);

    // Without the hub's address, nowhere to send anyone.
    gate.set_entry(None);
    assert_eq!(
        ask(&gate, "/check", None, &page).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // Neither a name to protect.
    assert_eq!(
        ask(&gate, "/check", None, &HeaderMap::new()).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn lets_nothing_through_without_the_hub() {
    let gate = Gate::default();
    let request = headers(&[
        ("x-forwarded-host", "app.example.com"),
        ("cookie", &format!("{GATE_COOKIE}={TOKEN}")),
    ]);
    let response = ask(&gate, "/check", None, &request).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get(GATE_USER_HEADER).is_none());
}

#[tokio::test]
async fn redeems_a_code_for_the_domains_cookie() {
    let (gate, _) = gate_with(|query| match query {
        GateQuery::Redeem {
            host,
            code,
            client,
            user_agent,
        } if host == "app.example.com" && code == CODE => {
            assert_eq!(client.as_deref(), Some("203.0.113.7"));
            assert_eq!(user_agent.as_deref(), Some("Firefox"));
            GateAnswer::Redeemed {
                token: TOKEN.into(),
                max_age_secs: 3600,
                path: "/reports?year=2026".into(),
            }
        }
        _ => GateAnswer::Denied,
    });
    let request = headers(&[
        ("x-forwarded-host", "app.example.com"),
        ("x-forwarded-for", "203.0.113.7"),
        ("user-agent", "Firefox"),
    ]);
    let response = ask(&gate, "/callback", Some(&format!("code={CODE}")), &request).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/reports?year=2026");
    assert_eq!(
        response.headers()[header::SET_COOKIE],
        format!("{GATE_COOKIE}={TOKEN}; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Lax")
    );

    let other = headers(&[("x-forwarded-host", "admin.example.com")]);
    let response = ask(&gate, "/callback", Some(&format!("code={CODE}")), &other).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        ask(&gate, "/callback", Some("code=nope"), &request)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn goes_back_only_to_a_path_of_the_domain() {
    let (gate, _) = gate_with(|_| GateAnswer::Redeemed {
        token: TOKEN.into(),
        max_age_secs: 60,
        path: "//evil.example/".into(),
    });
    let request = headers(&[("x-forwarded-host", "app.example.com")]);
    let response = ask(&gate, "/callback", Some(&format!("code={CODE}")), &request).await;
    assert_eq!(location(&response), "/");
    assert!(!is_local_path("/\\evil.example"));
    assert!(!is_local_path("https://evil.example"));
    assert!(is_local_path("/a//b?c=//d"));
}

#[cfg(unix)]
#[tokio::test]
async fn answers_on_a_socket_root_alone_can_open() {
    use std::os::unix::fs::PermissionsExt;

    use http_body_util::Empty;
    use hyper_util::rt::TokioIo;

    let dir = std::env::temp_dir().join(format!("hinoko-gate-{}", uuid::Uuid::new_v4()));
    let (gate, _) = gate_with(|_| GateAnswer::Denied);
    gate.listen(&dir).unwrap();
    gate.listen(&dir).unwrap();
    let socket = dir.join(SOCKET);
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::get("/check")
        .header("x-forwarded-host", "app.example.com")
        .header("x-forwarded-uri", "/a")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reads_the_host_caddy_matched() {
    let host_of = |v: &str| host(&headers(&[("x-forwarded-host", v)]));
    assert_eq!(
        host_of("App.Example.COM").as_deref(),
        Some("app.example.com")
    );
    assert_eq!(
        host_of("app.example.com:8443").as_deref(),
        Some("app.example.com")
    );
    assert_eq!(host_of("app example.com"), None);
    assert_eq!(host_of(""), None);
}
