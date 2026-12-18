use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, header},
};
use hinoko_protocol::{CommitInfo, GitCredential, WorkspaceDiff, WorkspaceInfo, WorkspaceStatus};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tower::ServiceExt;

use super::*;

const API_KEY: &str = "sk-ant-secret-key";
const ADA_TOKEN: &str = "sk-ant-oat-ada";
const BOB_TOKEN: &str = "sk-ant-oat-bob";
const PUSH_TOKEN: &str = "github_pat_secret";

/// What the fake agent answers each workspace request with.
fn answer(request: &AgentRequest) -> AgentReply {
    match request {
        AgentRequest::CreateWorkspace { workspace, .. }
        | AgentRequest::StartWorkspace { workspace, .. } => AgentReply::Workspace {
            workspace: WorkspaceInfo {
                id: *workspace,
                running: true,
            },
        },
        AgentRequest::StopWorkspace { workspace } => AgentReply::Workspace {
            workspace: WorkspaceInfo {
                id: *workspace,
                running: false,
            },
        },
        AgentRequest::RemoveWorkspace { .. } => AgentReply::Deleted,
        AgentRequest::Workspaces { keep } => AgentReply::Workspaces {
            workspaces: keep
                .iter()
                .map(|id| WorkspaceInfo {
                    id: *id,
                    running: false,
                })
                .collect(),
        },
        AgentRequest::WorkspaceDiff { .. } => AgentReply::WorkspaceDiff {
            diff: WorkspaceDiff {
                patch: "diff --git a/x b/x\n".into(),
                truncated: false,
            },
        },
        AgentRequest::WorkspaceStatus { .. }
        | AgentRequest::WorkspaceCommit { .. }
        | AgentRequest::WorkspacePush { .. } => AgentReply::WorkspaceStatus {
            status: WorkspaceStatus {
                branch: Some("ai/fix".into()),
                head: Some(CommitInfo {
                    sha: "0123456789abcdef0123".into(),
                    summary: "Fix the login".into(),
                    author: "Ada".into(),
                    at: Timestamp::now(),
                }),
                ..WorkspaceStatus::default()
            },
        },
        _ => AgentReply::Error {
            code: AgentError::Other,
            message: "not expected".into(),
        },
    }
}

struct Hub {
    db: PgPool,
    state: AppState,
    app: Router,
    server_id: Uuid,
    project: Uuid,
    /// The requests the agent got.
    seen: mpsc::UnboundedReceiver<AgentRequest>,
    ada: (Uuid, String),
    bob: (Uuid, String),
}

async fn account(db: &PgPool, name: &str, role: &str, email: Option<&str>) -> (Uuid, String) {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role, email) VALUES ($1, $2, '!', $3, $4)",
    )
    .bind(id)
    .bind(name)
    .bind(role)
    .bind(email)
    .execute(db)
    .await
    .unwrap();
    (id, auth::create_session(db, id, None).await.unwrap())
}

async fn project(db: &PgPool, server_id: Uuid, name: &str, remote: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    let repo = json!({
        "branch": "main", "head": null, "remote_url": remote, "dirty": false, "stack": null,
    });
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state, repo) \
         VALUES ($1, $2, $3, $4, 'ready', $5::jsonb)",
    )
    .bind(id)
    .bind(server_id)
    .bind(name)
    .bind(format!("/srv/{name}"))
    .bind(repo.to_string())
    .execute(db)
    .await
    .unwrap();
    id
}

/// A hub whose server runs an agent with workspaces, at most `max_active`.
async fn hub(db: PgPool, max_active: usize) -> Hub {
    let server_id = crate::projects::tests::server(&db).await;
    let (state, seen) = crate::containers::tests::with_agent(db.clone(), server_id, answer);
    let state = state.with_workspaces(Live::new(max_active, None, Some("harness:test".into())));
    let can = crate::proxy::Capabilities {
        workspaces: true,
        container_tools: true,
        ..Default::default()
    };
    crate::proxy::announced(&state, server_id, can);
    let project = project(
        &db,
        server_id,
        "app",
        Some("https://git.example.com/team/app.git"),
    )
    .await;
    let ada = account(&db, "ada", "admin", Some("ada@example.com")).await;
    let bob = account(&db, "bob", "admin", None).await;
    let app = Router::new()
        .nest("/api", crate::api::router(state.clone()))
        .with_state(state.clone());
    Hub {
        db,
        state,
        app,
        server_id,
        project,
        seen,
        ada,
        bob,
    }
}

impl Hub {
    async fn call(
        &self,
        token: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        let answer = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = answer.status();
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        for secret in [API_KEY, ADA_TOKEN, BOB_TOKEN, PUSH_TOKEN, "PRIVATE KEY"] {
            assert!(
                !text.contains(secret),
                "{method} {uri} sent a secret back: {text}"
            );
        }
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn ada(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(&self.ada.1.clone(), method, uri, body).await
    }

    async fn bob(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(&self.bob.1.clone(), method, uri, body).await
    }

    /// Creates a workspace as Ada and waits until it is made.
    async fn create(&mut self, body: Value) -> Value {
        let uri = format!("/api/projects/{}/workspaces", self.project);
        let (status, created) = self.ada("POST", &uri, Some(body)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{created}");
        assert_eq!(created["state"], "creating");
        let id = created["id"].as_str().unwrap().to_owned();
        for _ in 0..100 {
            let (_, workspace) = self
                .ada("GET", &format!("/api/workspaces/{id}"), None)
                .await;
            if workspace["state"] != "creating" {
                return workspace;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the workspace was never made");
    }

    /// The spec of the last create or start the agent got.
    fn last_spec(&mut self) -> WorkspaceSpec {
        let mut spec = None;
        while let Ok(request) = self.seen.try_recv() {
            if let AgentRequest::CreateWorkspace { spec: s, .. }
            | AgentRequest::StartWorkspace { spec: s, .. } = request
            {
                spec = Some(*s);
            }
        }
        spec.expect("no spec sent")
    }

    fn requests(&mut self) -> Vec<AgentRequest> {
        std::iter::from_fn(|| self.seen.try_recv().ok()).collect()
    }

    async fn presets(&self) -> Vec<Value> {
        let (status, presets) = self.ada("GET", "/api/ai/presets", None).await;
        assert_eq!(status, StatusCode::OK);
        presets.as_array().unwrap().clone()
    }

    async fn preset(&self, builtin: &str) -> String {
        self.presets()
            .await
            .into_iter()
            .find(|p| p["builtin"] == builtin)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn activity(&self) -> Vec<(String, Value)> {
        sqlx::query_as::<_, (String, Value)>("SELECT kind, details FROM activity ORDER BY id")
            .fetch_all(&self.db)
            .await
            .unwrap()
    }
}

fn var<'a>(spec: &'a WorkspaceSpec, name: &str) -> Option<&'a str> {
    spec.env
        .iter()
        .find(|v| v.name == name)
        .map(|v| v.value.as_str())
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn creates_a_workspace_with_each_preset_and_seals_its_keys(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let presets = hub.presets().await;
    let builtins: Vec<&str> = presets
        .iter()
        .filter_map(|p| p["builtin"].as_str())
        .collect();
    assert_eq!(
        builtins,
        ["aider", "claude_code", "codex", "goose", "opencode"]
    );
    let claude = presets
        .iter()
        .find(|p| p["builtin"] == "claude_code")
        .unwrap();
    assert_eq!(claude["command"], "claude");
    assert_eq!(claude["token_vars"], json!(["CLAUDE_CODE_OAUTH_TOKEN"]));
    assert_eq!(claude["image"], Value::Null);

    // A custom preset: checked, then changed and listed after the built-in ones.
    let custom = json!({
        "name": "Gemini CLI", "image": "example.com/gemini:1", "command": "gemini",
        "key_vars": ["GEMINI_API_KEY"], "state_dirs": ["~/.gemini"],
    });
    let (status, _) = hub
        .ada(
            "POST",
            "/api/ai/presets",
            Some(json!({"name": "x", "command": "x", "key_vars": ["HINOKO_AGENT_TOKEN"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, gemini) = hub
        .ada("POST", "/api/ai/presets", Some(custom.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let gemini_id = gemini["id"].as_str().unwrap().to_owned();
    let mut changed = custom.clone();
    changed["command"] = json!("gemini --yolo");
    let (status, gemini) = hub
        .ada(
            "PUT",
            &format!("/api/ai/presets/{gemini_id}"),
            Some(changed),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gemini["state_dirs"], json!([".gemini"]));
    let claude_id = claude["id"].as_str().unwrap();
    let (status, body) = hub
        .ada("PUT", &format!("/api/ai/presets/{claude_id}"), Some(custom))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("builtin_preset"))
    );
    let (status, _) = hub
        .ada("DELETE", &format!("/api/ai/presets/{claude_id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        hub.presets().await.last().unwrap()["id"],
        gemini_id.as_str()
    );

    // One workspace per preset, each with what its preset says.
    let mut ids = Vec::new();
    for (n, preset) in hub.presets().await.iter().enumerate() {
        let workspace = hub
            .create(json!({
                "name": format!("w{n}"),
                "preset_id": preset["id"],
                "base": "main",
                "keys": [{ "name": "ANTHROPIC_API_KEY", "value": API_KEY }],
            }))
            .await;
        assert_eq!(workspace["state"], "running", "{workspace}");
        assert_eq!(workspace["keys"], json!(["ANTHROPIC_API_KEY"]));
        assert_eq!(workspace["branch"], format!("ai/w{n}"));
        assert_eq!(workspace["author_email"], "ada@example.com");
        let spec = hub.last_spec();
        assert_eq!(spec.command, preset["command"].as_str().unwrap());
        let image = preset["image"].as_str().unwrap_or("harness:test");
        assert_eq!(spec.image, image);
        assert_eq!(spec.url, "https://git.example.com/team/app.git");
        assert_eq!(spec.base.as_deref(), Some("main"));
        assert_eq!(spec.branch, format!("ai/w{n}"));
        assert_eq!(var(&spec, "ANTHROPIC_API_KEY"), Some(API_KEY));
        assert_eq!(spec.author.as_ref().unwrap().name, "ada");
        assert_eq!(spec.limits, DEFAULT_LIMITS);
        assert!(!spec.docker_socket);
        assert_eq!(spec.git, None);
        let dirs: Vec<String> = serde_json::from_value(preset["state_dirs"].clone()).unwrap();
        assert_eq!(spec.state_dirs, dirs);
        ids.push(workspace["id"].as_str().unwrap().to_owned());
    }

    // Sealed in the database, under its own column.
    let sealed: Vec<String> = sqlx::query_scalar("SELECT value FROM ai_workspace_keys")
        .fetch_all(&hub.db)
        .await
        .unwrap();
    assert_eq!(sealed.len(), 6);
    for value in &sealed {
        assert!(!value.contains(API_KEY) && value.starts_with("enc:v1:"));
        assert_eq!(
            crate::secrets::open_text(crate::secrets::Column::WorkspaceKey, value).unwrap(),
            API_KEY
        );
        assert!(crate::secrets::open_text(crate::secrets::Column::AiToken, value).is_err());
    }

    // A deleted preset leaves its workspace as it was.
    let (status, _) = hub
        .ada("DELETE", &format!("/api/ai/presets/{gemini_id}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, workspace) = hub
        .ada("GET", &format!("/api/workspaces/{}", ids[5]), None)
        .await;
    assert_eq!(workspace["preset_id"], Value::Null);
    assert_eq!(workspace["preset_name"], "Gemini CLI");

    // What a new workspace refuses.
    let claude_id = hub.preset("claude_code").await;
    let uri = format!("/api/projects/{}/workspaces", hub.project);
    for (body, code) in [
        (
            json!({"name": "w0", "preset_id": claude_id}),
            "workspace_exists",
        ),
        (
            json!({"name": "../x", "preset_id": claude_id}),
            "invalid_name",
        ),
        (
            json!({"name": "x", "preset_id": claude_id, "base": "-x"}),
            "invalid_base",
        ),
        (
            json!({"name": "x", "preset_id": Uuid::new_v4()}),
            "preset_not_found",
        ),
        (
            json!({"name": "x", "preset_id": claude_id, "limits": {"millicpus": 1, "memory_mb": 1024, "pids": 100}}),
            "invalid_limits",
        ),
        (
            json!({"name": "x", "preset_id": claude_id, "keys": [{"name": "HINOKO_AGENT_TOKEN", "value": "x"}]}),
            "invalid_variable",
        ),
    ] {
        let (status, refused) = hub.ada("POST", &uri, Some(body)).await;
        assert_eq!(refused["error"], code, "{status} {refused}");
    }
    // Bob has no email: he says who the commits are by.
    let (_, refused) = hub
        .bob(
            "POST",
            &uri,
            Some(json!({"name": "b", "preset_id": claude_id})),
        )
        .await;
    assert_eq!(refused["error"], "author_required");
    // A project without a remote has nothing to clone.
    let local = project(&hub.db, hub.server_id, "local", None).await;
    let (_, refused) = hub
        .ada(
            "POST",
            &format!("/api/projects/{local}/workspaces"),
            Some(json!({"name": "x", "preset_id": claude_id})),
        )
        .await;
    assert_eq!(refused["error"], "no_remote");

    let (_, listed) = hub.ada("GET", &uri, None).await;
    assert_eq!(listed.as_array().unwrap().len(), 6);
    let created = hub
        .activity()
        .await
        .into_iter()
        .filter(|(kind, _)| kind == "ai_workspace_created")
        .count();
    assert_eq!(created, 6);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn subscription_tokens_stay_with_their_account(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let token = |value: &str| Some(json!({ "value": value }));
    let (status, _) = hub
        .ada(
            "PUT",
            "/api/ai/tokens/CLAUDE_CODE_OAUTH_TOKEN",
            token(ADA_TOKEN),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    hub.bob(
        "PUT",
        "/api/ai/tokens/CLAUDE_CODE_OAUTH_TOKEN",
        token(BOB_TOKEN),
    )
    .await;
    let (status, _) = hub
        .ada("PUT", "/api/ai/tokens/HINOKO_AGENT_TOKEN", token("x"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, listed) = hub.ada("GET", "/api/ai/tokens", None).await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["name"], "CLAUDE_CODE_OAUTH_TOKEN");
    let sealed: Vec<String> = sqlx::query_scalar("SELECT value FROM ai_tokens")
        .fetch_all(&hub.db)
        .await
        .unwrap();
    assert!(sealed.iter().all(|v| !v.contains("oat")));

    // Ada's workspace gets her token, never Bob's.
    let claude = hub.preset("claude_code").await;
    let mine = hub
        .create(json!({ "name": "mine", "preset_id": claude, "use_tokens": true }))
        .await;
    let spec = hub.last_spec();
    assert_eq!(var(&spec, "CLAUDE_CODE_OAUTH_TOKEN"), Some(ADA_TOKEN));
    assert!(!format!("{:?}", spec.env).contains("oat"));
    // Without use_tokens, none.
    hub.create(json!({ "name": "plain", "preset_id": claude }))
        .await;
    assert_eq!(var(&hub.last_spec(), "CLAUDE_CODE_OAUTH_TOKEN"), None);

    // Bob may stop Ada's workspace, but neither start it nor open it.
    let id = mine["id"].as_str().unwrap();
    let (status, _) = hub
        .bob("POST", &format!("/api/workspaces/{id}/stop"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = hub
        .bob("POST", &format!("/api/workspaces/{id}/start"), None)
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("workspace_not_yours"))
    );
    let bob = CurrentUser {
        id: hub.bob.0,
        username: "bob".into(),
        role: hinoko_protocol::AccountRole::Admin,
        preferences: hinoko_protocol::Preferences::default(),
        session_id: Uuid::new_v4(),
    };
    let id = Uuid::parse_str(id).unwrap();
    let refused = terminal_shell(&hub.db, &bob, id, WorkspaceSession::Agent)
        .await
        .unwrap_err();
    assert!(format!("{refused:?}").contains("workspace_not_yours"));
    let (status, _) = hub
        .ada("POST", &format!("/api/workspaces/{id}/start"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    // Ada changed her token meanwhile: the next start from stopped gets it.
    hub.ada(
        "PUT",
        "/api/ai/tokens/CLAUDE_CODE_OAUTH_TOKEN",
        token("sk-ant-oat-ada-2"),
    )
    .await;
    hub.ada("POST", &format!("/api/workspaces/{id}/stop"), None)
        .await;
    hub.requests();
    hub.ada("POST", &format!("/api/workspaces/{id}/start"), None)
        .await;
    let requests = hub.requests();
    assert!(
        matches!(
            requests.as_slice(),
            [AgentRequest::RemoveWorkspace { delete_files: false, .. }, AgentRequest::StartWorkspace { spec, .. }]
                if var(spec, "CLAUDE_CODE_OAUTH_TOKEN") == Some("sk-ant-oat-ada-2")
        ),
        "{requests:?}"
    );

    // Gone with her account.
    let (status, _) = hub
        .ada("DELETE", "/api/ai/tokens/CLAUDE_CODE_OAUTH_TOKEN", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, listed) = hub.ada("GET", "/api/ai/tokens", None).await;
    assert_eq!(listed, json!([]));
    let changes: Vec<Value> = hub
        .activity()
        .await
        .into_iter()
        .filter(|(kind, _)| kind == "ai_credential_changed")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(changes.len(), 4);
    assert_eq!(
        changes[3],
        json!({ "scope": "account", "variable": "CLAUDE_CODE_OAUTH_TOKEN", "removed": "true" })
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn drives_a_workspace_from_start_to_removal(db: PgPool) {
    let mut hub = hub(db, 1).await;
    let claude = hub.preset("claude_code").await;

    // The push credential: sealed, described, never shown.
    let push = format!("/api/projects/{}/push-credential", hub.project);
    let (_, none) = hub.ada("GET", &push, None).await;
    assert_eq!(none, Value::Null);
    let (status, _) = hub
        .ada(
            "PUT",
            &push,
            Some(json!({ "kind": "token", "token": "bad\ntoken" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let credential = json!({ "kind": "token", "username": "bot", "token": PUSH_TOKEN });
    let (status, _) = hub.ada("PUT", &push, Some(credential)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, shown) = hub.ada("GET", &push, None).await;
    assert_eq!(
        (shown["kind"].as_str(), shown["username"].as_str()),
        (Some("token"), Some("bot"))
    );

    let workspace = hub
        .create(json!({
            "name": "fix", "preset_id": claude, "docker_socket": true,
            "limits": { "millicpus": 500, "memory_mb": 512, "pids": 128 },
            "author_name": "Ada L.", "author_email": "ada@lovelace.example",
        }))
        .await;
    let id = workspace["id"].as_str().unwrap().to_owned();
    let spec = hub.last_spec();
    assert_eq!(
        spec.git,
        Some(GitCredential::Token {
            username: Some("bot".into()),
            token: PUSH_TOKEN.into()
        })
    );
    assert!(spec.docker_socket);
    assert_eq!(spec.limits.millicpus, 500);
    assert_eq!(spec.author.unwrap().email, "ada@lovelace.example");

    // One running workspace at most on this server.
    let uri = format!("/api/projects/{}/workspaces", hub.project);
    let (status, refused) = hub
        .ada(
            "POST",
            &uri,
            Some(json!({ "name": "two", "preset_id": claude })),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("too_many_workspaces"))
    );

    let base = format!("/api/workspaces/{id}");
    let (status, stopped) = hub.ada("POST", &format!("{base}/stop"), None).await;
    assert_eq!(
        (status, stopped["state"].as_str()),
        (StatusCode::OK, Some("stopped"))
    );
    // Stopped, it leaves room for another; which then holds the place.
    let other = hub
        .create(json!({ "name": "two", "preset_id": claude }))
        .await;
    let (status, refused) = hub.ada("POST", &format!("{base}/start"), None).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("too_many_workspaces"))
    );
    let other = other["id"].as_str().unwrap();
    hub.ada("DELETE", &format!("/api/workspaces/{other}"), None)
        .await;
    hub.requests();
    let (status, started) = hub.ada("POST", &format!("{base}/start"), None).await;
    assert_eq!(
        (status, started["state"].as_str()),
        (StatusCode::OK, Some("running"))
    );
    // Same spec: the container is started as it is.
    assert!(matches!(
        hub.requests().as_slice(),
        [AgentRequest::StartWorkspace { .. }]
    ));

    // A new key reaches the container at the next start from stopped.
    let key = format!("{base}/keys/OPENAI_API_KEY");
    let (status, _) = hub
        .ada("PUT", &key, Some(json!({ "value": API_KEY })))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    hub.ada("POST", &format!("{base}/start"), None).await;
    assert!(
        matches!(
            hub.requests().as_slice(),
            [AgentRequest::StartWorkspace { .. }]
        ),
        "running: left alone"
    );
    hub.ada("POST", &format!("{base}/stop"), None).await;
    hub.requests();
    hub.ada("POST", &format!("{base}/start"), None).await;
    let requests = hub.requests();
    assert!(
        matches!(
            requests.as_slice(),
            [AgentRequest::RemoveWorkspace { delete_files: false, .. }, AgentRequest::StartWorkspace { spec, .. }]
                if var(spec, "OPENAI_API_KEY") == Some(API_KEY)
        ),
        "{requests:?}"
    );
    let (_, read) = hub.ada("GET", &base, None).await;
    assert_eq!(read["keys"], json!(["OPENAI_API_KEY"]));
    hub.ada("DELETE", &key, None).await;

    // git in the container.
    let (status, status_body) = hub.ada("GET", &format!("{base}/status"), None).await;
    assert_eq!(
        (status, status_body["branch"].as_str()),
        (StatusCode::OK, Some("ai/fix"))
    );
    let (_, diff) = hub.ada("GET", &format!("{base}/diff"), None).await;
    assert_eq!(diff["patch"], "diff --git a/x b/x\n");
    let (status, _) = hub
        .ada(
            "POST",
            &format!("{base}/commit"),
            Some(json!({ "message": " " })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = hub
        .ada(
            "POST",
            &format!("{base}/commit"),
            Some(json!({ "message": "Fix the login\n" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = hub.ada("POST", &format!("{base}/push"), None).await;
    assert_eq!(status, StatusCode::OK);
    let requests = hub.requests();
    assert!(requests.iter().any(
        |r| matches!(r, AgentRequest::WorkspaceCommit { message, .. } if message == "Fix the login")
    ));
    assert!(
        requests
            .iter()
            .any(|r| matches!(r, AgentRequest::WorkspacePush { branch, .. } if branch == "ai/fix"))
    );

    // Removed with its files.
    let (status, _) = hub
        .ada("DELETE", &format!("{base}?delete_files=true"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(matches!(
        hub.requests().as_slice(),
        [AgentRequest::RemoveWorkspace {
            delete_files: true,
            ..
        }]
    ));
    let (status, _) = hub.ada("GET", &base, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ai_workspace_keys")
        .fetch_one(&hub.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let (status, _) = hub.ada("DELETE", &push, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let kinds: Vec<String> = hub
        .activity()
        .await
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    for kind in [
        "ai_workspace_created",
        "ai_workspace_started",
        "ai_workspace_stopped",
        "ai_workspace_committed",
        "ai_workspace_pushed",
        "ai_workspace_removed",
    ] {
        assert!(kinds.iter().any(|k| k == kind), "{kind} in {kinds:?}");
    }
    let details: Vec<Value> = sqlx::query_scalar(
        "SELECT details FROM activity WHERE kind IN ('ai_workspace_committed', 'ai_workspace_removed') ORDER BY id",
    )
    .fetch_all(&hub.db)
    .await
    .unwrap();
    assert_eq!(
        details[0],
        json!({ "name": "two", "files_deleted": "false" })
    );
    assert_eq!(
        details[1],
        json!({ "name": "fix", "commit": "0123456789ab", "summary": "Fix the login" })
    );
    assert_eq!(
        details.last().unwrap(),
        &json!({ "name": "fix", "files_deleted": "true" })
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn only_administrators_reach_workspaces(db: PgPool) {
    let hub = hub(db, 4).await;
    let (_, member) = account(&hub.db, "max", "member", None).await;
    let id = Uuid::new_v4();
    let project = hub.project;
    for (method, uri) in [
        ("GET", "/api/ai/presets".to_owned()),
        ("POST", "/api/ai/presets".to_owned()),
        ("PUT", format!("/api/ai/presets/{id}")),
        ("DELETE", format!("/api/ai/presets/{id}")),
        ("GET", "/api/ai/tokens".to_owned()),
        ("PUT", "/api/ai/tokens/CLAUDE_CODE_OAUTH_TOKEN".to_owned()),
        (
            "DELETE",
            "/api/ai/tokens/CLAUDE_CODE_OAUTH_TOKEN".to_owned(),
        ),
        ("GET", format!("/api/projects/{project}/workspaces")),
        ("POST", format!("/api/projects/{project}/workspaces")),
        ("GET", format!("/api/projects/{project}/push-credential")),
        ("PUT", format!("/api/projects/{project}/push-credential")),
        ("DELETE", format!("/api/projects/{project}/push-credential")),
        ("GET", format!("/api/workspaces/{id}")),
        ("DELETE", format!("/api/workspaces/{id}")),
        ("POST", format!("/api/workspaces/{id}/start")),
        ("POST", format!("/api/workspaces/{id}/stop")),
        ("GET", format!("/api/workspaces/{id}/status")),
        ("GET", format!("/api/workspaces/{id}/diff")),
        ("POST", format!("/api/workspaces/{id}/commit")),
        ("POST", format!("/api/workspaces/{id}/push")),
        ("PUT", format!("/api/workspaces/{id}/keys/OPENAI_API_KEY")),
        (
            "DELETE",
            format!("/api/workspaces/{id}/keys/OPENAI_API_KEY"),
        ),
        (
            "GET",
            format!("/api/workspaces/{id}/terminal?session=agent"),
        ),
    ] {
        let (status, _) = hub.call(&member, method, &uri, Some(json!({}))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        let (status, _) = hub.call("nobody", method, &uri, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn asks_only_an_agent_that_runs_workspaces(db: PgPool) {
    let mut hub = hub(db, 4).await;
    crate::proxy::announced(
        &hub.state,
        hub.server_id,
        crate::proxy::Capabilities::default(),
    );
    let claude = hub.preset("claude_code").await;
    let uri = format!("/api/projects/{}/workspaces", hub.project);
    let (status, refused) = hub
        .ada(
            "POST",
            &uri,
            Some(json!({ "name": "x", "preset_id": claude })),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("workspaces_unavailable"))
    );
    // Nothing is synced with it either.
    sync(hub.state.clone(), hub.server_id).await;
    assert!(hub.requests().is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn syncs_with_the_agent_and_stops_idle_workspaces(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let claude = hub.preset("claude_code").await;
    let running = hub
        .create(json!({ "name": "a", "preset_id": claude }))
        .await;
    let running = Uuid::parse_str(running["id"].as_str().unwrap()).unwrap();
    let busy = hub
        .create(json!({ "name": "b", "preset_id": claude }))
        .await;
    let busy = Uuid::parse_str(busy["id"].as_str().unwrap()).unwrap();
    // Left `creating` by a hub that restarted.
    let orphan = hub
        .create(json!({ "name": "c", "preset_id": claude }))
        .await;
    let orphan = Uuid::parse_str(orphan["id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE ai_workspaces SET state = 'creating' WHERE id = $1")
        .bind(orphan)
        .execute(&hub.db)
        .await
        .unwrap();
    // Failed when its agent dropped mid-create: the agent made it all the same.
    let failed = hub
        .create(json!({ "name": "d", "preset_id": claude }))
        .await;
    let failed = Uuid::parse_str(failed["id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE ai_workspaces SET state = 'failed', error = 'offline' WHERE id = $1")
        .bind(failed)
        .execute(&hub.db)
        .await
        .unwrap();
    hub.requests();

    // Idle for an hour; the one with a terminal open stays.
    sqlx::query("UPDATE ai_workspaces SET used_at = now() - interval '1 hour'")
        .execute(&hub.db)
        .await
        .unwrap();
    let open = hub.state.workspaces.terminal_opened(busy);
    stop_idle(&hub.state, Duration::from_secs(30 * 60))
        .await
        .unwrap();
    let stopped: Vec<Uuid> = hub
        .requests()
        .into_iter()
        .filter_map(|r| match r {
            AgentRequest::StopWorkspace { workspace } => Some(workspace),
            _ => None,
        })
        .collect();
    assert_eq!(stopped, [running]);
    let db = hub.db.clone();
    let state = move |id: Uuid| {
        let db = db.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT state FROM ai_workspaces WHERE id = $1")
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    assert_eq!(state(running).await, "stopped");
    assert_eq!(state(busy).await, "running");
    let idle: Vec<Value> =
        sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'ai_workspace_stopped'")
            .fetch_all(&hub.db)
            .await
            .unwrap();
    assert_eq!(idle, [json!({ "name": "a", "idle": "true" })]);
    drop(open);

    // The agent keeps what the hub knows, and says none runs. The failed
    // one keeps no container: it is removed, its files left.
    sync(hub.state.clone(), hub.server_id).await;
    let (mut keep, mut removed) = (None, None);
    for _ in 0..100 {
        for request in hub.requests() {
            match request {
                AgentRequest::Workspaces { keep: k } => keep = Some(k),
                AgentRequest::RemoveWorkspace {
                    workspace,
                    delete_files,
                } => removed = Some((workspace, delete_files)),
                _ => {}
            }
        }
        if keep.is_some() && removed.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let keep = keep.unwrap();
    assert_eq!(keep.len(), 3);
    assert!([running, busy, orphan].iter().all(|id| keep.contains(id)));
    assert_eq!(removed, Some((failed, false)));
    assert_eq!(state(failed).await, "failed");
    assert_eq!(state(busy).await, "stopped");
    // The fake agent lists every kept one: the orphan was made after all.
    assert_eq!(state(orphan).await, "stopped");

    // A project removed takes its workspaces: the agent is told at once to
    // delete each of them, files included, and the hub forgets each removal
    // it did.
    let token = hub.ada.1.clone();
    let (status, _) = hub
        .call(
            &token,
            "DELETE",
            &format!("/api/projects/{}", hub.project),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (mut told, mut deleted) = (None, Vec::new());
    for _ in 0..100 {
        for request in hub.requests() {
            match request {
                AgentRequest::Workspaces { keep } => told = Some(keep),
                AgentRequest::RemoveWorkspace {
                    workspace,
                    delete_files: true,
                } => deleted.push(workspace),
                _ => {}
            }
        }
        if told.is_some() && deleted.len() == 4 && queued(&hub.db).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(told, Some(Vec::new()));
    deleted.sort();
    let mut all = vec![running, busy, orphan, failed];
    all.sort();
    assert_eq!(deleted, all);
    assert_eq!(queued(&hub.db).await, []);
}

/// The removals queued for the agents: workspace, server, files deleted.
async fn queued(db: &PgPool) -> Vec<(Uuid, Uuid, bool)> {
    sqlx::query_as(
        "SELECT workspace_id, server_id, delete_files FROM ai_workspace_deletions \
         ORDER BY created_at, workspace_id",
    )
    .fetch_all(db)
    .await
    .unwrap()
}

/// Takes the server's agent offline.
fn disconnect(hub: &Hub) {
    let link = hub.state.agent(hub.server_id).unwrap();
    hub.state.detach_agent(hub.server_id, &link);
    link.close();
}

/// Connects an agent to `server_id` that answers with `answer`, and returns
/// the requests it gets.
/// Waits until every sync started in the background is done.
async fn settled(live: &Live) {
    use std::sync::atomic::Ordering;
    loop {
        let done = live.background_done.notified();
        tokio::pin!(done);
        done.as_mut().enable();
        if live.background.load(Ordering::SeqCst) == 0 {
            return;
        }
        done.await;
    }
}

fn connect(
    hub: &Hub,
    server_id: Uuid,
    answer: fn(&AgentRequest) -> AgentReply,
) -> mpsc::UnboundedReceiver<AgentRequest> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    hub.state.attach_agent(server_id, link.clone());
    let can = crate::proxy::Capabilities {
        workspaces: true,
        ..Default::default()
    };
    crate::proxy::announced(&hub.state, server_id, can);
    let (seen_tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let hinoko_protocol::HubMessage::Request { id, request } = message {
                let reply = answer(&request);
                let _ = seen_tx.send(request);
                link.resolve(id, reply);
            }
        }
    });
    seen
}

/// The removals an agent got.
fn removals(seen: &mut mpsc::UnboundedReceiver<AgentRequest>) -> Vec<(Uuid, bool)> {
    std::iter::from_fn(|| seen.try_recv().ok())
        .filter_map(|request| match request {
            AgentRequest::RemoveWorkspace {
                workspace,
                delete_files,
            } => Some((workspace, delete_files)),
            _ => None,
        })
        .collect()
}

async fn made(hub: &mut Hub, name: &str) -> Uuid {
    let claude = hub.preset("claude_code").await;
    let made = hub
        .create(json!({ "name": name, "preset_id": claude }))
        .await;
    Uuid::parse_str(made["id"].as_str().unwrap()).unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_project_removed_offline_deletes_its_folders_when_the_agent_connects(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let (a, b) = (made(&mut hub, "a").await, made(&mut hub, "b").await);
    // Removed with its files kept before: the project's removal doesn't
    // name it again.
    let (status, _) = hub
        .ada("DELETE", &format!("/api/workspaces/{b}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(removals(&mut hub.seen), [(b, false)]);
    assert_eq!(queued(&hub.db).await, []);
    let c = made(&mut hub, "c").await;
    hub.requests();

    disconnect(&hub);
    let (status, _) = hub
        .ada("DELETE", &format!("/api/projects/{}", hub.project), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // The removal's own sync ends before the agent connects: it would
    // otherwise send the queued removals again.
    settled(&hub.state.workspaces).await;
    let mut waiting = queued(&hub.db).await;
    waiting.sort();
    let mut expected = vec![(a, hub.server_id, true), (c, hub.server_id, true)];
    expected.sort();
    assert_eq!(waiting, expected);

    // An agent that fails a removal keeps it queued.
    let mut seen = connect(&hub, hub.server_id, |request| match request {
        AgentRequest::RemoveWorkspace { .. } => AgentReply::Error {
            code: AgentError::Docker,
            message: "busy".into(),
        },
        other => answer(other),
    });
    sync(hub.state.clone(), hub.server_id).await;
    assert_eq!(removals(&mut seen).len(), 2);
    assert_eq!(queued(&hub.db).await.len(), 2);

    // Connected again: each removal is done, then forgotten.
    let mut seen = connect(&hub, hub.server_id, answer);
    sync(hub.state.clone(), hub.server_id).await;
    let mut done = removals(&mut seen);
    done.sort();
    let mut expected = vec![(a, true), (c, true)];
    expected.sort();
    assert_eq!(done, expected);
    assert_eq!(queued(&hub.db).await, []);
    // Nothing is sent twice.
    sync(hub.state.clone(), hub.server_id).await;
    assert_eq!(removals(&mut seen), []);
}

/// Two syncs of one server at once send each queued removal once.
#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn syncs_of_one_server_do_not_send_a_removal_twice(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let (a, b) = (made(&mut hub, "a").await, made(&mut hub, "b").await);
    hub.requests();
    disconnect(&hub);
    let (status, _) = hub
        .ada("DELETE", &format!("/api/projects/{}", hub.project), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    settled(&hub.state.workspaces).await;
    assert_eq!(queued(&hub.db).await.len(), 2);
    let mut seen = connect(&hub, hub.server_id, answer);
    settled(&hub.state.workspaces).await;
    tokio::join!(
        sync(hub.state.clone(), hub.server_id),
        sync(hub.state.clone(), hub.server_id),
        sync(hub.state.clone(), hub.server_id),
    );
    let mut done = removals(&mut seen);
    done.sort();
    let mut expected = vec![(a, true), (b, true)];
    expected.sort();
    assert_eq!(done, expected);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_workspace_removed_with_its_files_kept_keeps_them(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let a = made(&mut hub, "a").await;
    hub.requests();
    // Offline: its container goes when the agent connects, its files stay.
    disconnect(&hub);
    let (status, _) = hub
        .ada(
            "DELETE",
            &format!("/api/workspaces/{a}?delete_files=true"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = hub
        .ada("DELETE", &format!("/api/workspaces/{a}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(queued(&hub.db).await, [(a, hub.server_id, false)]);
    // Its project removed meanwhile: still kept.
    let (status, _) = hub
        .ada("DELETE", &format!("/api/projects/{}", hub.project), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // The removal's own sync ends before the agent connects: it would
    // otherwise send the queued removals again.
    settled(&hub.state.workspaces).await;
    assert_eq!(queued(&hub.db).await, [(a, hub.server_id, false)]);
    let mut seen = connect(&hub, hub.server_id, answer);
    sync(hub.state.clone(), hub.server_id).await;
    assert_eq!(removals(&mut seen), [(a, false)]);
    assert_eq!(queued(&hub.db).await, []);
}

/// A database restored from before a workspace existed, or a keep list
/// that leaves workspaces out, sends no deletion of a folder.
#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_restored_database_deletes_no_folder(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let a = made(&mut hub, "a").await;
    // The restore brings back a database without the workspace, nor its
    // removal: the dump's tables are dropped, no trigger runs.
    sqlx::query("ALTER TABLE ai_workspaces DISABLE TRIGGER USER")
        .execute(&hub.db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM ai_workspaces WHERE id = $1")
        .bind(a)
        .execute(&hub.db)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE ai_workspaces ENABLE TRIGGER USER")
        .execute(&hub.db)
        .await
        .unwrap();
    hub.requests();
    sync(hub.state.clone(), hub.server_id).await;
    let requests = hub.requests();
    assert!(
        matches!(requests.as_slice(), [AgentRequest::Workspaces { keep }] if keep.is_empty()),
        "{requests:?}"
    );
}

/// The requests `seen` gets until a keep list, which ends a sync.
async fn until_keep_list(seen: &mut mpsc::UnboundedReceiver<AgentRequest>) -> Vec<AgentRequest> {
    let mut got = Vec::new();
    while let Ok(Some(request)) = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await {
        let done = matches!(request, AgentRequest::Workspaces { .. });
        got.push(request);
        if done {
            return got;
        }
    }
    panic!("no keep list: {got:?}");
}

/// A workspace deleted while it is being made is removed once it is made,
/// never before, which could reach the agent first and find nothing.
#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_workspace_deleted_while_being_made_is_removed_once_made(db: PgPool) {
    let mut hub = hub(db, 10).await;
    // An agent that makes a workspace only when the test says so.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let agent = Arc::new(AgentLink::new(tx));
    hub.state.attach_agent(hub.server_id, agent.clone());
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let (held_tx, mut held) = mpsc::unbounded_channel();
    let link = agent.clone();
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let hinoko_protocol::HubMessage::Request { id, request } = message {
                let reply = answer(&request);
                let creating = matches!(request, AgentRequest::CreateWorkspace { .. });
                let _ = seen_tx.send(request);
                if creating {
                    let _ = held_tx.send((id, reply));
                } else {
                    link.resolve(id, reply);
                }
            }
        }
    });
    let claude = hub.preset("claude_code").await;
    let mut being_made = async |hub: &Hub, name: &str| {
        let uri = format!("/api/projects/{}/workspaces", hub.project);
        let (status, made) = hub
            .ada(
                "POST",
                &uri,
                Some(json!({ "name": name, "preset_id": claude })),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{made}");
        let held = held.recv().await.unwrap();
        (Uuid::parse_str(made["id"].as_str().unwrap()).unwrap(), held)
    };

    // Its project removed: the removal waits until it is made.
    let (a, (request, made)) = being_made(&hub, "a").await;
    let (status, _) = hub
        .ada("DELETE", &format!("/api/projects/{}", hub.project), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // The removal's own sync ends before the agent connects: it would
    // otherwise send the queued removals again.
    settled(&hub.state.workspaces).await;
    let sent = until_keep_list(&mut seen).await;
    assert!(
        !sent
            .iter()
            .any(|r| matches!(r, AgentRequest::RemoveWorkspace { .. })),
        "{sent:?}"
    );
    assert_eq!(queued(&hub.db).await, [(a, hub.server_id, true)]);
    agent.resolve(request, made);
    // Then removed, before the keep list removes the same container.
    let sent = until_keep_list(&mut seen).await;
    assert!(
        matches!(
            sent.as_slice(),
            [
                AgentRequest::RemoveWorkspace { workspace, delete_files: true },
                AgentRequest::Workspaces { .. },
            ] if *workspace == a
        ),
        "{sent:?}"
    );
    assert_eq!(queued(&hub.db).await, []);

    // Its server removed: the removal is sent without holding the server's
    // up, and stays queued in case the agent never gets to it.
    hub.project = project(
        &hub.db,
        hub.server_id,
        "other",
        Some("https://git.example.com/team/other.git"),
    )
    .await;
    let (b, _) = being_made(&hub, "b").await;
    let (status, _) = hub
        .ada("DELETE", &format!("/api/servers/{}", hub.server_id), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(queued(&hub.db).await, [(b, hub.server_id, true)]);
    let removal = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(AgentRequest::RemoveWorkspace { workspace, .. }) = seen.recv().await {
                return workspace;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(removal, b);
}

/// Replaces the agent by one that answers a start as `start` says and
/// every other request as usual.
fn agent_starting(hub: &Hub, start: fn(&AgentLink, u64) -> bool) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    hub.state.attach_agent(hub.server_id, link.clone());
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let hinoko_protocol::HubMessage::Request { id, request } = message {
                if matches!(request, AgentRequest::StartWorkspace { .. }) && start(&link, id) {
                    continue;
                }
                link.resolve(id, answer(&request));
            }
        }
    });
}

async fn state_of(hub: &Hub, id: &str) -> String {
    let (_, workspace) = hub.ada("GET", &format!("/api/workspaces/{id}"), None).await;
    workspace["state"].as_str().unwrap().to_owned()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_start_that_may_have_worked_keeps_the_workspace_running(db: PgPool) {
    let mut hub = hub(db, 1).await;
    let claude = hub.preset("claude_code").await;
    let made = hub
        .create(json!({ "name": "a", "preset_id": claude }))
        .await;
    let id = made["id"].as_str().unwrap().to_owned();
    let base = format!("/api/workspaces/{id}");
    hub.ada("POST", &format!("{base}/stop"), None).await;
    assert_eq!(state_of(&hub, &id).await, "stopped");

    // The agent says no: it did not start, so the workspace stays stopped.
    agent_starting(&hub, |link, id| {
        link.resolve(
            id,
            AgentReply::Error {
                code: AgentError::Docker,
                message: "no".into(),
            },
        );
        true
    });
    let (status, _) = hub.ada("POST", &format!("{base}/start"), None).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(state_of(&hub, &id).await, "stopped");

    // The connection drops with the start in flight: the container may run,
    // so the workspace stays counted and idle-stopped.
    agent_starting(&hub, |link, _| {
        link.close();
        true
    });
    let (status, _) = hub.ada("POST", &format!("{base}/start"), None).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(state_of(&hub, &id).await, "running");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn removing_a_server_deletes_its_workspaces(db: PgPool) {
    let mut hub = hub(db, 10).await;
    let a = made(&mut hub, "a").await;
    hub.requests();

    // Online: deleted first, so nothing stays queued.
    let (status, _) = hub
        .ada("DELETE", &format!("/api/servers/{}", hub.server_id), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(removals(&mut hub.seen), [(a, true)]);
    assert_eq!(queued(&hub.db).await, []);

    // Offline: queued, and sent once the server is added again under its
    // name, with a new id.
    let server = crate::projects::tests::server(&hub.db).await;
    hub.project = project(
        &hub.db,
        server,
        "app",
        Some("https://git.example.com/team/app.git"),
    )
    .await;
    hub.server_id = server;
    let mut seen = connect(&hub, server, answer);
    let b = made(&mut hub, "b").await;
    disconnect(&hub);
    let (status, _) = hub
        .ada("DELETE", &format!("/api/servers/{server}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(queued(&hub.db).await, [(b, server, true)]);
    seen.close();
    let again = crate::projects::tests::server(&hub.db).await;
    assert_ne!(again, server);
    let mut seen = connect(&hub, again, answer);
    sync(hub.state.clone(), again).await;
    assert_eq!(removals(&mut seen), [(b, true)]);
    assert_eq!(queued(&hub.db).await, []);
}

#[test]
fn reads_the_limits_from_the_environment() {
    let live = Live::from_settings("", "", "").unwrap();
    assert_eq!(live.max_active, DEFAULT_MAX_ACTIVE);
    assert_eq!(
        live.idle,
        Some(Duration::from_secs(DEFAULT_IDLE_MINUTES * 60))
    );
    assert_eq!(
        live.image,
        format!("{HARNESS_IMAGE}:v{}", env!("CARGO_PKG_VERSION"))
    );
    let live = Live::from_settings(" 2 ", "0", "registry.example.com/harness:1").unwrap();
    assert_eq!((live.max_active, live.idle), (2, None));
    assert_eq!(live.image, "registry.example.com/harness:1");
    for (max, idle, image) in [
        ("0", "", ""),
        ("x", "", ""),
        ("", "-1", ""),
        ("", "99999999", ""),
        ("", "", "--privileged"),
    ] {
        assert!(
            Live::from_settings(max, idle, image).is_err(),
            "{max:?} {idle:?} {image:?}"
        );
    }
}

#[test]
fn names_make_plain_branches() {
    assert_eq!(valid_name(" fix-login ").unwrap(), "fix-login");
    for bad in [
        "",
        ".x",
        "-x",
        "a/b",
        "a..b",
        "x.lock",
        "a b",
        &"x".repeat(MAX_NAME + 1),
    ] {
        assert!(valid_name(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn counts_the_terminals_open_on_a_workspace() {
    let live = Arc::new(Live::default());
    let id = Uuid::new_v4();
    let first = live.terminal_opened(id);
    let second = live.terminal_opened(id);
    drop(first);
    assert!(live.has_terminal(id));
    drop(second);
    assert!(!live.has_terminal(id));
    let creating = live.creating(id);
    assert!(live.is_creating(id));
    drop(creating);
    assert!(!live.is_creating(id));
}
