//! The MCP server through the hub's router: the protocol, the tokens, what
//! each account reaches, and the bounds of the answers. Most need Postgres:
//! see `accounts/me.rs`.

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use hinoko_protocol::ActivityKind;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use super::tools::{MAX_ANSWER, MAX_LIMIT};
use crate::{
    accounts::auth,
    activity::{self, Entry},
    api,
    http::serve::Unanswered,
    state::AppState,
};

const PASSWORD: &str = "correct horse battery";

fn hub(pool: &PgPool) -> Router {
    let state = AppState::new(pool.clone(), false);
    Router::new()
        .nest("/api", api::router(state.clone()))
        .merge(super::router())
        .with_state(state)
}

struct Answer {
    status: StatusCode,
    /// The connection is closed without a word.
    unanswered: bool,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

async fn send(hub: &Router, req: Request<Body>) -> Answer {
    let res = hub.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let unanswered = res.extensions().get::<Unanswered>().is_some();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Answer {
        status,
        unanswered,
        text: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

/// A POST to `/mcp` with `authorization` as is.
async fn post(hub: &Router, authorization: Option<&str>, body: &Value) -> Answer {
    let mut req = Request::post("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(value) = authorization {
        req = req.header(header::AUTHORIZATION, value);
    }
    send(hub, req.body(Body::from(body.to_string())).unwrap()).await
}

/// A JSON-RPC request's result, or its error.
async fn rpc(hub: &Router, token: &str, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let answer = post(hub, Some(&format!("Bearer {token}")), &body).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let answer = answer.json();
    assert_eq!(answer["id"], 1);
    if answer.get("error").is_some() {
        answer
    } else {
        answer["result"].clone()
    }
}

/// What a tool answers: its JSON, or its error text.
async fn call(hub: &Router, token: &str, tool: &str, arguments: Value) -> Result<Value, String> {
    let result = rpc(
        hub,
        token,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    let text = result["content"][0]["text"].as_str().unwrap().to_owned();
    assert!(text.len() <= MAX_ANSWER, "{tool}: {} bytes", text.len());
    if result["isError"] == true {
        Err(text)
    } else {
        Ok(serde_json::from_str(&text).unwrap())
    }
}

async fn account(pool: &PgPool, username: &str, role: &str, projects: &[Uuid]) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(username)
        .bind(auth::hash_password(PASSWORD).unwrap())
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    for project in projects {
        sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
            .bind(id)
            .bind(project)
            .execute(pool)
            .await
            .unwrap();
    }
    id
}

/// A session cookie of `user`.
async fn cookie(pool: &PgPool, user: Uuid) -> String {
    let token = auth::create_session(pool, user, None).await.unwrap();
    format!("{}={token}", auth::COOKIE_NAME)
}

async fn api(hub: &Router, cookie: &str, method: &str, uri: &str, body: Option<Value>) -> Answer {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    send(hub, req.body(body).unwrap()).await
}

/// A token of `user`, made on its profile.
async fn token(pool: &PgPool, hub: &Router, user: Uuid) -> String {
    let cookie = cookie(pool, user).await;
    let made = api(
        hub,
        &cookie,
        "POST",
        "/api/me/mcp-tokens",
        Some(json!({ "name": "claude code", "password": PASSWORD })),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    made.json()["secret"].as_str().unwrap().to_owned()
}

async fn project(pool: &PgPool, name: &str) -> Uuid {
    let server = crate::projects::tests::server(pool).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, deploy_commands)
         VALUES ($1, $2, $3, '/srv/' || $3, 'ready', ARRAY['docker login -p hunter2hunter2 registry.example.com'])",
    )
    .bind(id)
    .bind(server)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn alert(pool: &PgPool, project: Option<Uuid>, details: Value) {
    let server = crate::projects::tests::server(pool).await;
    let kind = if project.is_some() {
        "deployment_failed"
    } else {
        "server_offline"
    };
    sqlx::query(
        "INSERT INTO alerts (id, kind, severity, subject_id, server_id, server_name, project_id, \
                             project_name, details) \
         VALUES ($1, $2, 'warning', coalesce($3, $4), $4, 'web', $3, 'shop', $5)",
    )
    .bind(Uuid::new_v4())
    .bind(kind)
    .bind(project)
    .bind(server)
    .bind(sqlx::types::Json(details))
    .execute(pool)
    .await
    .unwrap();
}

async fn deployment(pool: &PgPool, project: Uuid, log: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, project_id, status, started_at, finished_at, log) \
         VALUES ($1, $2, 'failed', now(), now(), $3)",
    )
    .bind(id)
    .bind(project)
    .bind(log)
    .execute(pool)
    .await
    .unwrap();
    id
}

fn ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_owned())
        .collect()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_client_initializes_lists_and_calls_tools(pool: PgPool) {
    let hub = hub(&pool);
    let admin = account(&pool, "ada", "admin", &[]).await;
    let token = token(&pool, &hub, admin).await;
    let shop = project(&pool, "shop").await;
    alert(&pool, Some(shop), json!({ "exit_code": "1" })).await;
    alert(&pool, None, json!({})).await;

    let init = rpc(
        &hub,
        &token,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        }),
    )
    .await;
    assert_eq!(init["protocolVersion"], "2025-06-18");
    assert_eq!(init["serverInfo"]["name"], "hinoko");
    assert!(init["capabilities"]["tools"].is_object());
    // A version the hub doesn't speak: it offers its own.
    let init = rpc(
        &hub,
        &token,
        "initialize",
        json!({ "protocolVersion": "2024-01-01" }),
    )
    .await;
    assert_eq!(init["protocolVersion"], "2025-06-18");

    // A notification gets no body.
    let note = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let answer = post(&hub, Some(&format!("Bearer {token}")), &note).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    assert!(answer.text.is_empty());
    assert_eq!(rpc(&hub, &token, "ping", json!({})).await, json!({}));
    let unknown = rpc(&hub, &token, "resources/list", json!({})).await;
    assert_eq!(unknown["error"]["code"], -32601);

    let tools = rpc(&hub, &token, "tools/list", json!({})).await;
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for name in [
        "list_servers",
        "get_server_metrics",
        "list_projects",
        "list_project_containers",
        "list_alerts",
        "list_deployments",
        "get_deployment_log",
        "list_vulnerabilities",
        "get_security_checklist",
        "list_activity",
    ] {
        assert!(names.contains(&name), "{name}");
    }
    for tool in tools["tools"].as_array().unwrap() {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["inputSchema"]["type"], "object");
    }

    let servers = call(&hub, &token, "list_servers", json!({})).await.unwrap();
    assert_eq!(servers["total"], 1);
    assert_eq!(servers["items"][0]["name"], "web");
    let server = servers["items"][0]["id"].as_str().unwrap();
    let metrics = call(
        &hub,
        &token,
        "get_server_metrics",
        json!({ "server_id": server, "range": "1h" }),
    )
    .await
    .unwrap();
    assert!(metrics["points"].is_array());
    let checklist = call(
        &hub,
        &token,
        "get_security_checklist",
        json!({ "server_id": server }),
    )
    .await
    .unwrap();
    assert_eq!(checklist["server_id"], server);
    let projects = call(&hub, &token, "list_projects", json!({}))
        .await
        .unwrap();
    assert_eq!(ids(&projects), [shop.to_string()]);
    let alerts = call(&hub, &token, "list_alerts", json!({})).await.unwrap();
    assert_eq!(alerts["total"], 2);
    let vulnerabilities = call(&hub, &token, "list_vulnerabilities", json!({}))
        .await
        .unwrap();
    assert_eq!(vulnerabilities["total"], 0);
    // The server's agent isn't connected.
    let containers = call(
        &hub,
        &token,
        "list_project_containers",
        json!({ "project_id": shop }),
    )
    .await
    .unwrap_err();
    assert!(containers.contains("offline"), "{containers}");
    // Wrong arguments: the model reads why.
    let wrong = call(&hub, &token, "get_server_metrics", json!({})).await;
    assert!(wrong.unwrap_err().contains("server_id"));
    let unknown = rpc(&hub, &token, "tools/call", json!({ "name": "deploy" })).await;
    assert_eq!(unknown["error"]["code"], -32602);

    // Its use is noted.
    let used: bool =
        sqlx::query_scalar("SELECT last_used_at IS NOT NULL FROM mcp_tokens WHERE user_id = $1")
            .bind(admin)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(used);
    // GET opens no stream, and a version the hub doesn't speak is refused.
    let req = Request::get("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&hub, req).await.status, StatusCode::METHOD_NOT_ALLOWED);
    let req = Request::post("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("mcp-protocol-version", "1999-01-01")
        .body(Body::from(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&hub, req).await.status, StatusCode::BAD_REQUEST);
    // A body past the bound isn't read.
    let big = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping", "params": { "pad": "x".repeat(super::MAX_REQUEST) } });
    let answer = post(&hub, Some(&format!("Bearer {token}")), &big).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    // `arguments: null` reads as none.
    let projects = rpc(
        &hub,
        &token,
        "tools/call",
        json!({ "name": "list_projects", "arguments": null }),
    )
    .await;
    assert_eq!(projects["isError"], false, "{projects}");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_bad_token_gets_no_answer(pool: PgPool) {
    let hub = hub(&pool);
    let admin = account(&pool, "ada", "admin", &[]).await;
    let token = token(&pool, &hub, admin).await;
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    let wrong = crate::agents::tokens::generate().unwrap();
    for authorization in [
        None,
        Some("Bearer nope".to_owned()),
        Some(format!("Basic {token}")),
        Some(format!("Bearer {wrong}")),
    ] {
        let answer = post(&hub, authorization.as_deref(), &ping).await;
        assert!(answer.unanswered, "{authorization:?}");
        assert!(answer.text.is_empty(), "{authorization:?}");
    }
    // Neither does a page of another site, token or not.
    let req = Request::post("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::ORIGIN, "https://evil.test")
        .header(header::HOST, "hinoko.example.com")
        .body(Body::from(ping.to_string()))
        .unwrap();
    assert!(send(&hub, req).await.unanswered);

    // A revoked token.
    let cookie = cookie(&pool, admin).await;
    let listed = api(&hub, &cookie, "GET", "/api/me/mcp-tokens", None).await;
    let id = listed.json()[0]["id"].as_str().unwrap().to_owned();
    let revoked = api(
        &hub,
        &cookie,
        "DELETE",
        &format!("/api/me/mcp-tokens/{id}"),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert!(
        post(&hub, Some(&format!("Bearer {token}")), &ping)
            .await
            .unanswered
    );

    // Failures count with the sign-ins of their address: past the limit,
    // even a good token gets no answer, and the journal says so.
    let token = self::token(&pool, &hub, admin).await;
    for _ in 0..auth::MAX_SIGN_IN_FAILURES {
        post(&hub, Some(&format!("Bearer {wrong}")), &ping).await;
    }
    let answer = post(&hub, Some(&format!("Bearer {token}")), &ping).await;
    assert!(answer.unanswered);
    let throttled: i64 =
        sqlx::query_scalar("SELECT count(*) FROM activity WHERE kind = 'sign_ins_throttled'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(throttled, 1);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn tokens_are_hashed_confirmed_and_managed(pool: PgPool) {
    let hub = hub(&pool);
    let admin = account(&pool, "ada", "admin", &[]).await;
    let member = account(&pool, "bob", "member", &[]).await;
    let (admin_cookie, member_cookie) = (cookie(&pool, admin).await, cookie(&pool, member).await);
    let wrong = api(
        &hub,
        &member_cookie,
        "POST",
        "/api/me/mcp-tokens",
        Some(json!({ "name": "cursor", "password": "wrong password" })),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    let unnamed = api(
        &hub,
        &member_cookie,
        "POST",
        "/api/me/mcp-tokens",
        Some(json!({ "name": " a/b ", "password": PASSWORD })),
    )
    .await;
    assert_eq!(unnamed.json()["error"], "invalid_name");

    let secret = token(&pool, &hub, member).await;
    assert!(crate::agents::tokens::is_well_formed(&secret));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM mcp_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, crate::agents::tokens::hash(&secret));
    let own = api(&hub, &member_cookie, "GET", "/api/me/mcp-tokens", None).await;
    assert_eq!(own.json()[0]["name"], "claude code");
    assert_eq!(own.json()[0]["username"], "bob");
    // Every account's, for administrators only.
    let all = api(
        &hub,
        &member_cookie,
        "GET",
        "/api/security/mcp-tokens",
        None,
    )
    .await;
    assert_eq!(all.status, StatusCode::FORBIDDEN);
    let all = api(&hub, &admin_cookie, "GET", "/api/security/mcp-tokens", None).await;
    let id = all.json()[0]["id"].as_str().unwrap().to_owned();
    // Another account's token isn't one's own to revoke.
    let theirs = format!("/api/me/mcp-tokens/{id}");
    assert_eq!(
        api(&hub, &admin_cookie, "DELETE", &theirs, None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let any = format!("/api/security/mcp-tokens/{id}");
    assert_eq!(
        api(&hub, &admin_cookie, "DELETE", &any, None).await.status,
        StatusCode::NO_CONTENT
    );
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    assert!(
        post(&hub, Some(&format!("Bearer {secret}")), &ping)
            .await
            .unanswered
    );
    // At most 20 per account.
    for _ in 0..20 {
        token(&pool, &hub, member).await;
    }
    let over = api(
        &hub,
        &member_cookie,
        "POST",
        "/api/me/mcp-tokens",
        Some(json!({ "name": "one more", "password": PASSWORD })),
    )
    .await;
    assert_eq!(over.json()["error"], "too_many_mcp_tokens");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_members_token_reaches_only_its_projects(pool: PgPool) {
    let hub = hub(&pool);
    let (shop, blog) = (project(&pool, "shop").await, project(&pool, "blog").await);
    let member = account(&pool, "bob", "member", &[shop]).await;
    let token = token(&pool, &hub, member).await;
    alert(&pool, Some(shop), json!({})).await;
    alert(&pool, Some(blog), json!({})).await;
    alert(&pool, None, json!({})).await;
    let ours = deployment(&pool, shop, "ok\n").await;
    let theirs = deployment(&pool, blog, "ok\n").await;
    for project in [shop, blog] {
        activity::insert(
            &pool,
            &Entry::new(ActivityKind::ProjectAdded).project(project),
        )
        .await
        .unwrap();
    }

    // The tools about servers and the whole hub aren't there.
    let tools = rpc(&hub, &token, "tools/list", json!({})).await;
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for admin_only in [
        "list_servers",
        "get_server_metrics",
        "get_security_checklist",
    ] {
        assert!(!names.contains(&admin_only), "{admin_only}");
        let refused = rpc(&hub, &token, "tools/call", json!({ "name": admin_only })).await;
        assert_eq!(refused["error"]["code"], -32602, "{admin_only}");
    }

    let projects = call(&hub, &token, "list_projects", json!({}))
        .await
        .unwrap();
    assert_eq!(ids(&projects), [shop.to_string()]);
    let alerts = call(&hub, &token, "list_alerts", json!({})).await.unwrap();
    assert_eq!(alerts["total"], 1);
    assert_eq!(alerts["items"][0]["project_id"], shop.to_string());
    let deployments = call(&hub, &token, "list_deployments", json!({}))
        .await
        .unwrap();
    assert_eq!(ids(&deployments), [ours.to_string()]);
    let activity = call(&hub, &token, "list_activity", json!({}))
        .await
        .unwrap();
    let entries = activity["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["project_id"], shop.to_string());
    assert!(
        call(
            &hub,
            &token,
            "get_deployment_log",
            json!({ "deployment_id": ours })
        )
        .await
        .is_ok()
    );
    // Another project answers as if it didn't exist.
    for (tool, arguments) in [
        ("get_deployment_log", json!({ "deployment_id": theirs })),
        ("list_deployments", json!({ "project_id": blog })),
        ("list_project_containers", json!({ "project_id": blog })),
        ("list_activity", json!({ "project_id": blog })),
    ] {
        let refused = call(&hub, &token, tool, arguments).await.unwrap_err();
        assert!(refused.starts_with("Not found"), "{tool}: {refused}");
    }

    // Given the project, the member reads it on the next call; made an
    // administrator, it reads everything.
    sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
        .bind(member)
        .bind(blog)
        .execute(&pool)
        .await
        .unwrap();
    let projects = call(&hub, &token, "list_projects", json!({}))
        .await
        .unwrap();
    assert_eq!(projects["total"], 2);
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(member)
        .execute(&pool)
        .await
        .unwrap();
    let alerts = call(&hub, &token, "list_alerts", json!({})).await.unwrap();
    assert_eq!(alerts["total"], 3);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn answers_are_bounded_and_redacted(pool: PgPool) {
    let hub = hub(&pool);
    let admin = account(&pool, "ada", "admin", &[]).await;
    let token = token(&pool, &hub, admin).await;
    let shop = project(&pool, "shop").await;
    for i in 0..60 {
        project(&pool, &format!("p{i:02}")).await;
    }
    let jwt = [
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ]
    .join(".");
    let mut log = String::new();
    for i in 0..400 {
        log.push_str(&format!("line {i} {}\n", "x".repeat(600)));
    }
    log.push_str(&format!(
        "Authorization: Bearer {jwt}\nDB_PASSWORD=hunter2 from 203.0.113.7\n"
    ));
    let id = deployment(&pool, shop, &log).await;
    alert(
        &pool,
        Some(shop),
        json!({ "error": format!("token={jwt} from 203.0.113.7") }),
    )
    .await;

    // Pages of at most MAX_LIMIT items, whatever is asked.
    let page = call(&hub, &token, "list_projects", json!({ "limit": 1000 }))
        .await
        .unwrap();
    assert_eq!(page["total"], 61);
    assert_eq!(page["items"].as_array().unwrap().len(), MAX_LIMIT);
    assert_eq!(page["next_offset"], MAX_LIMIT);
    let rest = call(
        &hub,
        &token,
        "list_projects",
        json!({ "offset": MAX_LIMIT }),
    )
    .await
    .unwrap();
    assert_eq!(rest["items"].as_array().unwrap().len(), 11);
    assert!(rest["next_offset"].is_null());
    // Deployment commands are redacted too.
    assert!(!page.to_string().contains("hunter2hunter2"));

    // The output's last lines, clipped, within the answer's bound.
    let output = call(
        &hub,
        &token,
        "get_deployment_log",
        json!({ "deployment_id": id }),
    )
    .await
    .unwrap();
    let lines = output["deployment"]["log"].as_array().unwrap();
    assert!(!lines.is_empty() && lines.len() <= 150);
    assert!(
        lines
            .iter()
            .all(|l| l.as_str().unwrap().chars().count() <= 501)
    );
    let text = output.to_string();
    assert!(text.contains("[redacted]"));
    assert!(!text.contains(&jwt) && !text.contains("hunter2"));
    assert!(text.contains("203.0.113.7"));
    let alerts = call(&hub, &token, "list_alerts", json!({})).await.unwrap();
    assert!(!alerts.to_string().contains(&jwt));
    // A secret cut by the clipping is masked all the same: none of it goes
    // out. The fake token is put together here, never written whole.
    let github = ["gh", "p_", &"A1b2".repeat(9)].concat();
    alert(
        &pool,
        None,
        json!({ "error": format!("{} {github}", "x".repeat(480)) }),
    )
    .await;
    let alerts = call(&hub, &token, "list_alerts", json!({})).await.unwrap();
    assert!(!alerts.to_string().contains(&github[..12]), "{alerts}");
    sqlx::query("DELETE FROM alerts WHERE project_id IS NULL")
        .execute(&pool)
        .await
        .unwrap();

    // Addresses get pseudonyms when the AI settings ask for them, and
    // projects left out of analyses are left out here.
    sqlx::query("UPDATE ai_settings SET pseudonymize_ips = true")
        .execute(&pool)
        .await
        .unwrap();
    let output = call(
        &hub,
        &token,
        "get_deployment_log",
        json!({ "deployment_id": id }),
    )
    .await
    .unwrap();
    assert!(!output.to_string().contains("203.0.113.7"));
    assert!(output.to_string().contains("ip-1"));
    sqlx::query("INSERT INTO ai_excluded_projects (project_id) VALUES ($1)")
        .bind(shop)
        .execute(&pool)
        .await
        .unwrap();
    let page = call(
        &hub,
        &token,
        "list_projects",
        json!({ "limit": 50, "offset": 0 }),
    )
    .await
    .unwrap();
    assert_eq!(page["total"], 60);
    assert!(!ids(&page).contains(&shop.to_string()));
    let alerts = call(&hub, &token, "list_alerts", json!({})).await.unwrap();
    assert_eq!(alerts["total"], 0);
    let refused = call(
        &hub,
        &token,
        "get_deployment_log",
        json!({ "deployment_id": id }),
    )
    .await
    .unwrap_err();
    assert!(refused.starts_with("Not found"));
}

/// The `(kind, token, owner, ended)` of every MCP token entry, oldest first.
async fn token_entries(pool: &PgPool) -> Vec<(String, String, Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT kind, details->>'token', details->>'owner', details->>'ended' FROM activity \
         WHERE kind LIKE 'mcp_token_%' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn alive(hub: &Router, secret: &str) -> bool {
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    !post(hub, Some(&format!("Bearer {secret}")), &ping)
        .await
        .unanswered
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn making_and_revoking_a_token_is_journaled(pool: PgPool) {
    let hub = hub(&pool);
    let admin = account(&pool, "ada", "admin", &[]).await;
    let member = account(&pool, "bob", "member", &[]).await;
    let (admin_cookie, member_cookie) = (cookie(&pool, admin).await, cookie(&pool, member).await);
    token(&pool, &hub, member).await;
    token(&pool, &hub, member).await;
    let own = api(&hub, &member_cookie, "GET", "/api/me/mcp-tokens", None).await;
    let ids: Vec<String> = own
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap().to_owned())
        .collect();
    api(
        &hub,
        &member_cookie,
        "DELETE",
        &format!("/api/me/mcp-tokens/{}", ids[0]),
        None,
    )
    .await;
    api(
        &hub,
        &admin_cookie,
        "DELETE",
        &format!("/api/security/mcp-tokens/{}", ids[1]),
        None,
    )
    .await;
    // A token that is not there leaves nothing.
    api(
        &hub,
        &admin_cookie,
        "DELETE",
        &format!("/api/security/mcp-tokens/{}", Uuid::new_v4()),
        None,
    )
    .await;
    let name = |kind: &str, owner: Option<&str>| {
        (
            kind.to_owned(),
            "claude code".to_owned(),
            owner.map(str::to_owned),
            None,
        )
    };
    assert_eq!(
        token_entries(&pool).await,
        [
            name("mcp_token_created", None),
            name("mcp_token_created", None),
            name("mcp_token_revoked", Some("bob")),
            name("mcp_token_revoked", Some("bob")),
        ]
    );
    let who: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT username FROM activity WHERE kind = 'mcp_token_revoked' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(who, [Some("bob".to_owned()), Some("ada".to_owned())]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_password_change_revokes_the_tokens(pool: PgPool) {
    let hub = hub(&pool);
    let member = account(&pool, "bob", "member", &[]).await;
    let other = account(&pool, "cat", "member", &[]).await;
    let (secret, kept) = (
        token(&pool, &hub, member).await,
        token(&pool, &hub, other).await,
    );
    let cookie = cookie(&pool, member).await;
    let changed = api(
        &hub,
        &cookie,
        "POST",
        "/api/me/password",
        Some(json!({ "current_password": PASSWORD, "new_password": "another long passphrase" })),
    )
    .await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT, "{}", changed.text);
    assert!(!alive(&hub, &secret).await);
    assert!(alive(&hub, &kept).await, "another account's token stays");
    let ended = ("mcp_token_revoked".to_owned(), "claude code".to_owned());
    let entries = token_entries(&pool).await;
    let revoked: Vec<_> = entries.iter().filter(|e| e.0 == ended.0).collect();
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].2.as_deref(), Some("bob"));
    assert_eq!(revoked[0].3.as_deref(), Some("true"));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn signing_out_the_other_sessions_revokes_the_tokens(pool: PgPool) {
    let hub = hub(&pool);
    let member = account(&pool, "bob", "member", &[]).await;
    let secret = token(&pool, &hub, member).await;
    let cookie = cookie(&pool, member).await;
    // One session goes alone: the token stays.
    let other = auth::create_session(&pool, member, None).await.unwrap();
    let id: Uuid = sqlx::query_scalar("SELECT id FROM sessions WHERE token_hash = $1")
        .bind(crate::agents::tokens::hash(&other))
        .fetch_one(&pool)
        .await
        .unwrap();
    let one = api(
        &hub,
        &cookie,
        "DELETE",
        &format!("/api/me/sessions/{id}"),
        None,
    )
    .await;
    assert_eq!(one.status, StatusCode::NO_CONTENT);
    assert!(alive(&hub, &secret).await);
    let all = api(&hub, &cookie, "DELETE", "/api/me/sessions", None).await;
    assert_eq!(all.status, StatusCode::NO_CONTENT);
    assert!(!alive(&hub, &secret).await);
    assert_eq!(token_entries(&pool).await.len(), 2);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn taking_rights_away_revokes_the_tokens(pool: PgPool) {
    let hub = hub(&pool);
    let (shop, blog) = (project(&pool, "shop").await, project(&pool, "blog").await);
    let admin = account(&pool, "ada", "admin", &[]).await;
    let member = account(&pool, "bob", "member", &[shop, blog]).await;
    let secret = token(&pool, &hub, member).await;
    let cookie = cookie(&pool, admin).await;
    let uri = format!("/api/users/{member}/access");
    // A project given changes nothing.
    let given = api(
        &hub,
        &cookie,
        "PUT",
        &uri,
        Some(json!({ "role": "member", "projects": [shop, blog] })),
    )
    .await;
    assert_eq!(given.status, StatusCode::OK, "{}", given.text);
    assert!(alive(&hub, &secret).await);
    // A project taken away ends the account's sessions and tokens.
    let taken = api(
        &hub,
        &cookie,
        "PUT",
        &uri,
        Some(json!({ "role": "member", "projects": [shop] })),
    )
    .await;
    assert_eq!(taken.status, StatusCode::OK, "{}", taken.text);
    assert!(!alive(&hub, &secret).await);
    let entries = token_entries(&pool).await;
    assert_eq!(entries.last().unwrap().0, "mcp_token_revoked");
    assert_eq!(entries.last().unwrap().2.as_deref(), Some("bob"));
    let by: Option<String> =
        sqlx::query_scalar("SELECT username FROM activity WHERE kind = 'mcp_token_revoked'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(by.as_deref(), Some("ada"));

    // A demotion does too.
    let boss = account(&pool, "dan", "admin", &[]).await;
    let secret = token(&pool, &hub, boss).await;
    let demoted = api(
        &hub,
        &cookie,
        "PUT",
        &format!("/api/users/{boss}/access"),
        Some(json!({ "role": "member", "projects": [] })),
    )
    .await;
    assert_eq!(demoted.status, StatusCode::OK, "{}", demoted.text);
    assert!(!alive(&hub, &secret).await);
}
