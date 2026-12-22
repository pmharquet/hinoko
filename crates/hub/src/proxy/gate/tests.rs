use super::*;

#[test]
fn leaves_open_only_plain_paths() {
    let ok = |p: &str| open_path(p);
    assert_eq!(ok("/health").as_deref(), Some("/health"));
    assert_eq!(ok("/api/public/").as_deref(), Some("/api/public"));
    assert_eq!(
        ok("/webhooks/git-hub_1.0").as_deref(),
        Some("/webhooks/git-hub_1.0")
    );
    for bad in [
        "",
        "/",
        "health",
        "/api/*",
        "/a b",
        "/a%2fb",
        "/a/../admin",
        "/a/./b",
        "//a",
        "/a//b",
        "/a\\b",
        "/a?b",
        "/a#b",
        "/{a}",
        "/.hinoko",
        "/.hinoko/callback",
        "/.HINOKO/x",
    ] {
        assert_eq!(open_path(bad), None, "{bad}");
    }
    assert_eq!(
        open_path(&format!("/{}", "a".repeat(MAX_OPEN_PATH_LEN))),
        None
    );

    let paths: Vec<String> = ["/a", " /b/ ", "", "/a"].map(String::from).to_vec();
    assert_eq!(open_paths(&paths).unwrap(), ["/a", "/b"]);
    let many: Vec<String> = (0..=MAX_OPEN_PATHS).map(|i| format!("/p{i}")).collect();
    assert!(open_paths(&many).is_err());
}

#[test]
fn goes_back_only_to_a_page_of_the_domain() {
    let target = |url: &str| Target::parse(url);
    assert_eq!(
        target("https://App.Example.com/reports?year=2026#top"),
        Some(Target {
            host: "app.example.com".into(),
            path: "/reports?year=2026".into(),
        })
    );
    assert_eq!(target("https://app.example.com:443").unwrap().path, "/");
    assert_eq!(target("https://app.example.com?a=b").unwrap().path, "/?a=b");
    // A path that would lead off the domain goes back to its root.
    assert_eq!(
        target("https://app.example.com//evil.example/")
            .unwrap()
            .path,
        "/"
    );
    assert_eq!(
        target("https://app.example.com/\\evil.example")
            .unwrap()
            .path,
        "/"
    );
    for bad in [
        "http://app.example.com/",
        "https://app.example.com:8443/",
        "https://user@app.example.com/",
        "https://app.example.com/a b",
        "https://app.example.com/\n",
        "javascript:alert(1)",
        "/relative",
        "https:///x",
    ] {
        assert_eq!(target(bad), None, "{bad}");
    }
}

async fn user_with_session(db: &PgPool, username: &str) -> (Uuid, String) {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, '!', 'admin')",
    )
    .bind(id)
    .bind(username)
    .execute(db)
    .await
    .unwrap();
    (id, auth::create_session(db, id, None).await.unwrap())
}

/// A served server (the same one each time) with a new protected project
/// answering on `hostname`.
async fn protected_site(db: &PgPool, hostname: &str) -> (Uuid, Uuid) {
    let server_id = crate::projects::tests::server(db).await;
    sqlx::query("UPDATE servers SET proxy_enabled = true WHERE id = $1")
        .bind(server_id)
        .execute(db)
        .await
        .unwrap();
    let project_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, gate_enabled)
             VALUES ($1, $2, 'app', '/srv/' || $3, 'ready', true)",
    )
    .bind(project_id)
    .bind(server_id)
    .bind(hostname)
    .execute(db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO domains (id, project_id, hostname, port) VALUES ($1, $2, $3, 8080)")
        .bind(Uuid::new_v4())
        .bind(project_id)
        .bind(hostname)
        .execute(db)
        .await
        .unwrap();
    (server_id, project_id)
}

async fn authorize_as(state: &AppState, token: Option<&str>, url: &str) -> Response {
    let mut headers = HeaderMap::new();
    if let Some(token) = token {
        let cookie = format!("{}={token}", auth::cookie_name(state.secure_cookie));
        headers.insert(header::COOKIE, cookie.parse().unwrap());
    }
    let query = AuthorizeQuery {
        url: Some(url.into()),
    };
    authorize(State(state.clone()), headers, Query(query)).await
}

fn location(response: &Response) -> &str {
    response.headers()[header::LOCATION].to_str().unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn signs_a_visitor_in_once_through_the_hub(db: PgPool) {
    let (server_id, project_id) = protected_site(&db, "admin.example.com").await;
    let (_, hub_token) = user_with_session(&db, "ada").await;
    let state = AppState::new(db.clone(), true);
    let page = "https://admin.example.com/reports?year=2026";

    // Not signed in to the hub: through its sign-in, then back here.
    let response = authorize_as(&state, None, page).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        "/?next=%2Fapi%2Fgate%2Fauthorize%3Furl%3Dhttps%253A%252F%252Fadmin.example.com%252Freports%253Fyear%253D2026"
    );

    // Signed in: a code for that domain.
    let response = authorize_as(&state, Some(&hub_token), page).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let code = location(&response)
        .strip_prefix("https://admin.example.com/.hinoko/callback?code=")
        .unwrap()
        .to_owned();
    // Not for a name the gate does not protect.
    let elsewhere = authorize_as(&state, Some(&hub_token), "https://evil.example/").await;
    assert_eq!(elsewhere.status(), StatusCode::NOT_FOUND);

    let redeem = |server, host: &str, code: &str| {
        answer(
            &state,
            server,
            GateQuery::Redeem {
                host: host.into(),
                code: code.into(),
                client: Some("203.0.113.7".into()),
                user_agent: Some("Firefox".into()),
            },
        )
    };
    // Only the proxy of that server, for that name, once.
    assert_eq!(
        redeem(Uuid::new_v4(), "admin.example.com", &code).await,
        GateAnswer::Denied
    );
    let response = authorize_as(&state, Some(&hub_token), page).await;
    let code = location(&response).rsplit('=').next().unwrap().to_owned();
    let GateAnswer::Redeemed {
        token,
        max_age_secs,
        path,
    } = redeem(server_id, "admin.example.com", &code).await
    else {
        panic!("not redeemed");
    };
    assert_eq!(path, "/reports?year=2026");
    assert!(max_age_secs > 29 * 24 * 3600);
    assert_eq!(
        redeem(server_id, "admin.example.com", &code).await,
        GateAnswer::Denied,
        "single use"
    );

    let check = |host: &str| {
        answer(
            &state,
            server_id,
            GateQuery::Check {
                host: host.into(),
                token: token.clone(),
            },
        )
    };
    assert_eq!(
        check("admin.example.com").await,
        GateAnswer::Allowed {
            username: "ada".into()
        }
    );
    assert_eq!(check("other.example.com").await, GateAnswer::Denied);

    // The sign-in journal tells where it happened.
    let journal: (String, String, Option<Uuid>, Option<String>) =
        sqlx::query_as("SELECT username, client, project_id, host FROM sign_in_attempts")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(
        journal,
        (
            "ada".into(),
            "203.0.113.7".into(),
            Some(project_id),
            Some("admin.example.com".into())
        )
    );

    // Signing out of the hub ends it.
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(auth::hash_token(&hub_token))
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(check("admin.example.com").await, GateAnswer::Denied);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM gate_sessions")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn lets_a_member_in_only_on_its_projects(db: PgPool) {
    let (server_id, app) = protected_site(&db, "app.example.com").await;
    protected_site(&db, "wiki.example.com").await;
    // Not the port of the other project's domain, which would keep both off.
    sqlx::query("UPDATE domains SET port = 8081 WHERE hostname = 'wiki.example.com'")
        .execute(&db)
        .await
        .unwrap();
    let (bob, hub_token) = user_with_session(&db, "bob").await;
    sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
        .bind(bob)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
        .bind(bob)
        .bind(app)
        .execute(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), true);

    // Another project: refused, without a word or a code.
    let response = authorize_as(&state, Some(&hub_token), "https://wiki.example.com/").await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::LOCATION).is_none());
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM gate_codes")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(codes, 0);

    // Its project: in.
    let response = authorize_as(&state, Some(&hub_token), "https://app.example.com/").await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let code = location(&response).rsplit('=').next().unwrap().to_owned();
    let redeem = |code: String| {
        answer(
            &state,
            server_id,
            GateQuery::Redeem {
                host: "app.example.com".into(),
                code,
                client: None,
                user_agent: None,
            },
        )
    };
    let GateAnswer::Redeemed { token, .. } = redeem(code).await else {
        panic!("not redeemed");
    };
    let check = || {
        answer(
            &state,
            server_id,
            GateQuery::Check {
                host: "app.example.com".into(),
                token: token.clone(),
            },
        )
    };
    assert_eq!(
        check().await,
        GateAnswer::Allowed {
            username: "bob".into()
        }
    );

    // The project taken away: a code issued before is refused, and so is
    // the gate session.
    let response = authorize_as(&state, Some(&hub_token), "https://app.example.com/").await;
    let code = location(&response).rsplit('=').next().unwrap().to_owned();
    sqlx::query("DELETE FROM user_projects WHERE user_id = $1")
        .bind(bob)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(redeem(code).await, GateAnswer::Denied);
    assert_eq!(check().await, GateAnswer::Denied);

    // Made an administrator: every project.
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(bob)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        check().await,
        GateAnswer::Allowed {
            username: "bob".into()
        }
    );
    let response = authorize_as(&state, Some(&hub_token), "https://wiki.example.com/").await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_a_member_out_of_a_name_given_to_another_project(db: PgPool) {
    // Project A answers on every name of example.com; the member has it.
    let (server_id, a) = protected_site(&db, "*.example.com").await;
    let (bob, hub_token) = user_with_session(&db, "bob").await;
    sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
        .bind(bob)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
        .bind(bob)
        .bind(a)
        .execute(&db)
        .await
        .unwrap();
    let state = AppState::new(db.clone(), true);
    let response = authorize_as(&state, Some(&hub_token), "https://app.example.com/").await;
    let code = location(&response).rsplit('=').next().unwrap().to_owned();
    let GateAnswer::Redeemed { token, .. } = answer(
        &state,
        server_id,
        GateQuery::Redeem {
            host: "app.example.com".into(),
            code,
            client: None,
            user_agent: None,
        },
    )
    .await
    else {
        panic!("not redeemed");
    };
    let check = || {
        answer(
            &state,
            server_id,
            GateQuery::Check {
                host: "app.example.com".into(),
                token: token.clone(),
            },
        )
    };
    let allowed = GateAnswer::Allowed {
        username: "bob".into(),
    };
    assert_eq!(check().await, allowed);

    // The name given to project B, which the member lacks: its own
    // domain wins over A's wildcard, and the gate session of A is refused.
    let b = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, gate_enabled)
             VALUES ($1, $2, 'b', '/srv/b', 'ready', true)",
    )
    .bind(b)
    .bind(server_id)
    .execute(&db)
    .await
    .unwrap();
    let add_to_b = || {
        sqlx::query(
            "INSERT INTO domains (id, project_id, hostname, port)
                 VALUES ($1, $2, 'app.example.com', 8081)",
        )
        .bind(Uuid::new_v4())
        .bind(b)
        .execute(&db)
    };
    add_to_b().await.unwrap();
    assert_eq!(check().await, GateAnswer::Denied);

    // Deleted from B: the name leads to A again.
    sqlx::query("DELETE FROM domains WHERE project_id = $1")
        .bind(b)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(check().await, allowed);

    // A's wildcard deleted, then the name added to B: refused as well.
    sqlx::query("DELETE FROM domains WHERE project_id = $1")
        .bind(a)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(check().await, GateAnswer::Denied);
    add_to_b().await.unwrap();
    assert_eq!(check().await, GateAnswer::Denied);
}

#[test]
fn names_a_token_plainly() {
    assert_eq!(token_name("  ci  ").unwrap(), "ci");
    assert_eq!(token_name("Zoé’s runner").unwrap(), "Zoé’s runner");
    assert!(token_name(&"é".repeat(MAX_GATE_TOKEN_NAME)).is_ok());
    for bad in [
        String::new(),
        " ".into(),
        "a\nb".into(),
        "é".repeat(MAX_GATE_TOKEN_NAME + 1),
    ] {
        assert!(token_name(&bad).is_err(), "{bad:?}");
    }
    assert!(is_access_token(&format!("hk_{}", random_token())));
    assert!(!is_access_token(&random_token()));
    assert!(!is_access_token("hk_"));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn lets_a_script_through_with_a_token_until_revoked(db: PgPool) {
    use crate::projects::tests::code;

    let (server_id, project_id) = protected_site(&db, "api.example.com").await;
    let (_, hub_token) = user_with_session(&db, "ada").await;
    let user = auth::user_for_token(&db, &hub_token)
        .await
        .unwrap()
        .unwrap();
    let state = AppState::new(db.clone(), true);
    let create = |project: Uuid, name: &str, expires_at: Option<Timestamp>| {
        create_token(
            State(state.clone()),
            Extension(user.clone()),
            Path(project),
            Json(NewGateToken {
                name: name.into(),
                expires_at,
            }),
        )
    };
    let (status, Json(created)) = create(project_id, " ci ", None).await.unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created.token.name, "ci");
    assert_eq!(created.token.created_by.as_deref(), Some("ada"));
    assert_eq!(created.token.expires_at, None);
    assert_eq!(created.token.last_used_at, None);
    let secret = created.secret.clone();
    assert!(is_access_token(&secret), "{secret}");
    // Only its hash is kept.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM gate_tokens")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(stored, hash(&secret));

    // A name once per project, a plain one, and an expiry to come.
    let refused = create(project_id, "ci", None).await.unwrap_err();
    assert_eq!(code(refused).await, "token_name_taken");
    let refused = create(project_id, " ", None).await.unwrap_err();
    assert_eq!(code(refused).await, "invalid_token_name");
    let past = Timestamp::now() - time::Duration::minutes(1);
    let refused = create(project_id, "late", Some(past)).await.unwrap_err();
    assert_eq!(code(refused).await, "invalid_token_expiry");
    let refused = create(Uuid::new_v4(), "ci", None).await.unwrap_err();
    assert_eq!(refused.into_response().status(), StatusCode::NOT_FOUND);

    let ask = |server: Uuid, host: &str, token: &str| {
        answer(
            &state,
            server,
            GateQuery::Token {
                host: host.into(),
                token: token.into(),
            },
        )
    };
    assert_eq!(
        ask(server_id, "api.example.com", &secret).await,
        GateAnswer::Allowed {
            username: "token:ci".into()
        }
    );
    let Json(listed) = list_tokens(State(state.clone()), Path(project_id))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].last_used_at.is_some(), "its use is dated");

    // Not on a name of another project, nor through another proxy, nor
    // as a cookie, nor a token that is not one.
    let (same_server, other_project) = protected_site(&db, "admin.example.com").await;
    assert_eq!(same_server, server_id);
    // Its own port: two projects on one port are served neither.
    sqlx::query("UPDATE domains SET port = 8081 WHERE hostname = 'admin.example.com'")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        ask(server_id, "admin.example.com", &secret).await,
        GateAnswer::Denied
    );
    assert_eq!(
        ask(Uuid::new_v4(), "api.example.com", &secret).await,
        GateAnswer::Denied
    );
    let (_, Json(other)) = create(other_project, "ci", None).await.unwrap();
    assert_eq!(
        ask(server_id, "api.example.com", &other.secret).await,
        GateAnswer::Denied
    );
    let cookie = GateQuery::Check {
        host: "api.example.com".into(),
        token: secret.clone(),
    };
    assert_eq!(answer(&state, server_id, cookie).await, GateAnswer::Denied);
    let wrong = format!("hk_{}", random_token());
    assert_eq!(
        ask(server_id, "api.example.com", &wrong).await,
        GateAnswer::Denied
    );

    // Expired: refused, still listed.
    let soon = Timestamp::now() + time::Duration::days(30);
    let (_, Json(expiring)) = create(project_id, "deploy", Some(soon)).await.unwrap();
    assert!(expiring.token.expires_at.is_some());
    assert_eq!(
        ask(server_id, "api.example.com", &expiring.secret).await,
        GateAnswer::Allowed {
            username: "token:deploy".into()
        }
    );
    sqlx::query("UPDATE gate_tokens SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(expiring.token.id)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        ask(server_id, "api.example.com", &expiring.secret).await,
        GateAnswer::Denied
    );

    // Without the protection, no token is needed nor taken; turned back
    // on, tokens work again.
    sqlx::query("UPDATE projects SET gate_enabled = false WHERE id = $1")
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        ask(server_id, "api.example.com", &secret).await,
        GateAnswer::Denied
    );
    sqlx::query("UPDATE projects SET gate_enabled = true WHERE id = $1")
        .bind(project_id)
        .execute(&db)
        .await
        .unwrap();

    // Revoked: gone, refused.
    let revoked = revoke_token(
        State(state.clone()),
        Extension(user.clone()),
        Path((project_id, created.token.id)),
    )
    .await
    .unwrap();
    assert_eq!(revoked, StatusCode::NO_CONTENT);
    assert_eq!(
        ask(server_id, "api.example.com", &secret).await,
        GateAnswer::Denied
    );
    // Only through its own project.
    let elsewhere = revoke_token(
        State(state.clone()),
        Extension(user.clone()),
        Path((project_id, other.token.id)),
    )
    .await
    .unwrap_err();
    assert_eq!(elsewhere.into_response().status(), StatusCode::NOT_FOUND);
    let Json(listed) = list_tokens(State(state.clone()), Path(project_id))
        .await
        .unwrap();
    assert_eq!(
        listed.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["deploy"]
    );

    let journal: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT kind, details->>'token' FROM activity WHERE project_id = $1 ORDER BY id",
    )
    .bind(project_id)
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        journal,
        [
            ("gate_token_created".into(), Some("ci".into())),
            ("gate_token_created".into(), Some("deploy".into())),
            ("gate_token_revoked".into(), Some("ci".into())),
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_to_a_hundred_tokens_a_project(db: PgPool) {
    use crate::projects::tests::code;

    let (_, project_id) = protected_site(&db, "api.example.com").await;
    let (_, hub_token) = user_with_session(&db, "ada").await;
    let user = auth::user_for_token(&db, &hub_token)
        .await
        .unwrap()
        .unwrap();
    for i in 0..MAX_GATE_TOKENS {
        sqlx::query(
            "INSERT INTO gate_tokens (id, project_id, name, token_hash) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(project_id)
        .bind(format!("t{i}"))
        .bind(hash(&format!("hk_{}", random_token())))
        .execute(&db)
        .await
        .unwrap();
    }
    let refused = create_token(
        State(AppState::new(db.clone(), true)),
        Extension(user),
        Path(project_id),
        Json(NewGateToken {
            name: "one more".into(),
            expires_at: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(code(refused).await, "too_many_tokens");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn turning_the_gate_off_ends_its_sessions(db: PgPool) {
    let (server_id, project_id) = protected_site(&db, "admin.example.com").await;
    let (user_id, hub_token) = user_with_session(&db, "ada").await;
    let state = AppState::new(db.clone(), true)
        .with_public_url(Some(url::Url::parse("https://hinoko.example.com").unwrap()));
    let response = authorize_as(&state, Some(&hub_token), "https://admin.example.com/").await;
    let code = location(&response).rsplit('=').next().unwrap().to_owned();
    let query = GateQuery::Redeem {
        host: "admin.example.com".into(),
        code,
        client: None,
        user_agent: None,
    };
    let GateAnswer::Redeemed { token, .. } = answer(&state, server_id, query).await else {
        panic!("not redeemed");
    };

    let user = auth::user_for_token(&db, &hub_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.id, user_id);
    let setting = GateSetting {
        enabled: false,
        open_paths: vec!["/health/".into()],
    };
    let Json(gate) = set(
        State(state.clone()),
        Extension(user.clone()),
        Path(project_id),
        Json(setting),
    )
    .await
    .unwrap();
    assert!(!gate.enabled);
    assert_eq!(gate.open_paths, ["/health"]);
    assert_eq!(
        gate.sign_in_url.as_deref(),
        Some("https://hinoko.example.com")
    );
    let check = GateQuery::Check {
        host: "admin.example.com".into(),
        token,
    };
    assert_eq!(answer(&state, server_id, check).await, GateAnswer::Denied);
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM activity ORDER BY at")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(kinds, ["gate_disabled"]);

    // Without its public address, the hub cannot send anyone to sign in.
    let bare = AppState::new(db.clone(), true);
    let setting = GateSetting {
        enabled: true,
        open_paths: Vec::new(),
    };
    let refused = set(
        State(bare),
        Extension(user),
        Path(project_id),
        Json(setting),
    )
    .await;
    assert!(refused.is_err());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_domains_outside_the_tunnels_zones_closed(db: PgPool) {
    use crate::vpn::{
        Vpn,
        relay::Target,
        zones::{self as tunnel_zones},
    };

    let (server_id, project_id) = protected_site(&db, "admin.example.com").await;
    let outside = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO domains (id, project_id, hostname, port) VALUES ($1, $2, 'github.com', 8081)",
    )
    .bind(outside)
    .bind(project_id)
    .execute(&db)
    .await
    .unwrap();
    let inside: Uuid =
        sqlx::query_scalar("SELECT id FROM domains WHERE hostname = 'admin.example.com'")
            .fetch_one(&db)
            .await
            .unwrap();
    let vpn = std::sync::Arc::new(Vpn::for_tests(true));
    let state = AppState::new(db.clone(), true).with_vpn(Some(vpn.clone()));

    // No zone yet: every domain is outside.
    let gate = gate_of(&state, project_id).await.unwrap().unwrap();
    assert_eq!(gate.outside_zones, ["admin.example.com", "github.com"]);

    let zones = tunnel_zones::for_tests(&["example.com"]);
    tunnel_zones::save(&db, &zones).await.unwrap();
    vpn.routes.set_zones(zones);
    let gate = gate_of(&state, project_id).await.unwrap().unwrap();
    assert_eq!(gate.outside_zones, ["github.com"]);

    // Checked through the relay inside the zones, closed outside them.
    vpn.routes.set(
        server_id,
        Some(Target {
            dial: "10.73.0.2".parse().unwrap(),
            hostnames: vec!["admin.example.com".into(), "github.com".into()],
        }),
    );
    assert!(matches!(reach(&state, inside).await, Reach::Tunnel { .. }));
    assert_eq!(reach(&state, outside).await, Reach::Closed);

    // Without tunnel-only mode, zones do not matter.
    let open =
        AppState::new(db.clone(), true).with_vpn(Some(std::sync::Arc::new(Vpn::for_tests(false))));
    let gate = gate_of(&open, project_id).await.unwrap().unwrap();
    assert!(gate.outside_zones.is_empty());
}
