use axum::response::IntoResponse;
use hinoko_protocol::{ContainerState, HubMessage};
use sqlx::PgPool;
use tokio::sync::mpsc;

use super::*;

pub(crate) fn container(name: &str, working_dir: Option<&str>) -> ContainerInfo {
    ContainerInfo {
        id: format!("{name}-id"),
        name: name.into(),
        image: "busybox".into(),
        state: ContainerState::Running,
        health: None,
        exit_code: None,
        ports: Vec::new(),
        compose_project: None,
        compose_service: None,
        working_dir: working_dir.map(Into::into),
        restart_count: 0,
        created_at: Timestamp::UNIX_EPOCH,
        started_at: None,
        finished_at: None,
    }
}

/// A state where server `server_id` has an agent answering with `answer`;
/// the requests it got are sent to the returned receiver.
pub(crate) fn with_agent(
    db: PgPool,
    server_id: Uuid,
    answer: impl Fn(&AgentRequest) -> AgentReply + Send + 'static,
) -> (AppState, mpsc::UnboundedReceiver<AgentRequest>) {
    let state = AppState::new(db, false);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(server_id, link.clone());
    let (seen_tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let HubMessage::Request { id, request } = message {
                let reply = answer(&request);
                let _ = seen_tx.send(request);
                link.resolve(id, reply);
            }
        }
    });
    (state, seen)
}

/// No database: the journal fails at once (it never fails the action).
fn lazy_pool() -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(50))
        .connect_lazy("postgres://invalid@127.0.0.1:1/none")
        .unwrap()
}

fn user() -> Extension<CurrentUser> {
    Extension(CurrentUser {
        id: Uuid::new_v4(),
        username: "ada".into(),
        role: hinoko_protocol::AccountRole::Admin,
        preferences: hinoko_protocol::Preferences::default(),
        session_id: Uuid::new_v4(),
    })
}

#[test]
fn tells_a_restart_loop_once_in_a_while() {
    let journal = RestartJournal::default();
    let (server, start) = (Uuid::new_v4(), Instant::now());
    assert_eq!(journal.admit(server, "api", 1, start), Some(1));
    for minute in 1..60 {
        let at = start + Duration::from_secs(minute * 60);
        assert_eq!(journal.admit(server, "api", 1, at), None);
    }
    // Another container, or the same name on another server, has its own pace.
    assert_eq!(journal.admit(server, "db", 2, start), Some(2));
    assert_eq!(journal.admit(Uuid::new_v4(), "api", 1, start), Some(1));
    // After the quiet time: the restarts held back come with the new one.
    assert_eq!(journal.admit(server, "api", 1, start + QUIET), Some(60));
    assert_eq!(journal.admit(server, "api", 1, start + QUIET), None);
}

fn status(err: ApiError) -> StatusCode {
    err.into_response().status()
}

#[test]
fn refuses_a_log_since_out_of_range_in_utc() {
    let query = |since: &str| {
        let uri = format!("/logs?since={since}").parse().unwrap();
        Query::<LogsQuery>::try_from_uri(&uri).map(|Query(q)| q.since)
    };
    assert_eq!(
        query("2026-12-14T22:15:00%2B01:00").unwrap(),
        Some("2026-12-14T21:15:00Z".parse().unwrap())
    );
    // In year 9999 in its own offset, past it in UTC: a 400, not a panic.
    let refused = query("9999-12-31T23:30:00-01:00").unwrap_err();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn a_project_has_the_containers_started_from_its_folder() {
    let list = ContainerList {
        docker: true,
        containers: vec![
            container("app-web-1", Some("/srv/app")),
            container("app-db-1", Some("/srv/app/")),
            container("other-1", Some("/srv/app2")),
            container("sub-1", Some("/srv/app/deploy")),
            container("desktop-1", Some("D:\\srv\\app")),
            container("plain", None),
        ],
        live: true,
        own_compose: None,
    };
    let own = of_project("/srv/app", None, list);
    let names: Vec<_> = own.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["app-web-1", "app-db-1"]);
    assert!(own.docker && own.live);
}

#[test]
fn the_builtin_project_also_has_its_compose_project() {
    let in_project = |name: &str, dir: &str, project: &str| {
        let mut c = container(name, Some(dir));
        c.compose_project = Some(project.into());
        c
    };
    let list = || ContainerList {
        docker: true,
        containers: vec![
            in_project("hinoko-hub-1", "D:\\hinoko", "hinoko"),
            in_project("hinoko-web-1", "/srv/hinoko-dev", "hinoko"),
            in_project("blog-1", "/srv/blog", "blog"),
            container("plain", None),
        ],
        live: false,
        own_compose: Some("hinoko".into()),
    };
    let names = |own: Option<&str>| -> Vec<String> {
        of_project("/srv/hinoko-dev", own, list())
            .containers
            .into_iter()
            .map(|c| c.name)
            .collect()
    };
    // Built-in project: working dir match or Compose project match.
    assert_eq!(names(Some("hinoko")), ["hinoko-hub-1", "hinoko-web-1"]);
    // Another project sharing that Compose project name gets no extra
    // container (it passes no own Compose project), only its folder's.
    assert_eq!(names(None), ["hinoko-web-1"]);
    let other = of_project("/srv/blog", None, list());
    assert_eq!(other.containers.len(), 1);
    // Without a recorded name, nothing matches by Compose project.
    assert!(!is_own_compose(None, Some("hinoko")));
    assert!(!is_own_compose(Some("hinoko"), None));
    assert!(is_own_compose(Some("hinoko"), Some("hinoko")));
}

#[tokio::test]
async fn lists_containers_or_says_there_is_no_docker() {
    let id = Uuid::new_v4();
    let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Containers {
        containers: vec![container("web", None)],
        live: true,
    });
    let Json(found) = list(State(state), Path(id)).await.unwrap();
    assert!(found.docker && found.live);
    assert_eq!(found.containers.len(), 1);

    // An older agent, or one that cannot follow Docker's events.
    let reply: AgentReply =
        serde_json::from_str(r#"{"kind":"containers","containers":[]}"#).unwrap();
    let (state, _) = with_agent(lazy_pool(), id, move |_| reply.clone());
    let Json(polled) = list(State(state), Path(id)).await.unwrap();
    assert!(polled.docker && !polled.live);

    let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Error {
        code: AgentError::NoDocker,
        message: "no socket".into(),
    });
    let Json(none) = list(State(state.clone()), Path(id)).await.unwrap();
    assert!(!none.docker && none.containers.is_empty());

    let offline = list(State(state), Path(Uuid::new_v4())).await.unwrap_err();
    assert_eq!(status(offline), StatusCode::CONFLICT);
}

#[tokio::test]
async fn acts_on_valid_containers_only() {
    let id = Uuid::new_v4();
    let (state, mut seen) = with_agent(lazy_pool(), id, |request| match request {
        AgentRequest::Container { container, .. } if container == "web" => AgentReply::Container {
            container: super::tests::container("web", None),
        },
        _ => AgentReply::Error {
            code: AgentError::NotFound,
            message: "No such container".into(),
        },
    });
    let path = |name: &str| Path((id, name.to_owned(), ContainerAction::Restart));
    let Json(web) = act(State(state.clone()), user(), path("web"))
        .await
        .unwrap();
    assert_eq!(web.name, "web");
    assert!(matches!(
        seen.recv().await,
        Some(AgentRequest::Container {
            action: ContainerAction::Restart,
            ..
        })
    ));
    let missing = act(State(state.clone()), user(), path("gone"))
        .await
        .unwrap_err();
    assert_eq!(status(missing), StatusCode::NOT_FOUND);
    // Refused before reaching the agent.
    let invalid = act(State(state), user(), path("../images"))
        .await
        .unwrap_err();
    assert_eq!(status(invalid), StatusCode::NOT_FOUND);
    seen.recv().await.unwrap();
    assert!(seen.try_recv().is_err());
}

/// The error code of a refusal.
fn refusal(err: &ApiError) -> String {
    let debug = format!("{err:?}");
    debug.split('"').nth(1).unwrap_or_default().to_owned()
}

/// The server's agent measures, deletes and prunes.
fn can_use_tools(state: &AppState, server_id: Uuid) {
    let can = crate::proxy::Capabilities {
        container_tools: true,
        ..Default::default()
    };
    crate::proxy::announced(state, server_id, can);
}

#[tokio::test]
async fn measures_containers_on_agents_that_can() {
    let id = Uuid::new_v4();
    let measured = ContainerStats {
        id: "web-id".into(),
        name: "web".into(),
        cpu: Some(12.5),
        memory: 1 << 20,
        memory_limit: 1 << 30,
    };
    let reply = measured.clone();
    let (state, mut seen) = with_agent(lazy_pool(), id, move |_| AgentReply::ContainerStats {
        stats: vec![reply.clone()],
    });
    // An older agent is not asked.
    let outdated = stats(State(state.clone()), Path(id)).await.unwrap_err();
    assert_eq!(refusal(&outdated), "agent_outdated");
    assert_eq!(status(outdated), StatusCode::CONFLICT);
    assert!(seen.try_recv().is_err());

    can_use_tools(&state, id);
    let Json(found) = stats(State(state.clone()), Path(id)).await.unwrap();
    assert_eq!(found, [measured]);
    assert!(matches!(
        seen.recv().await,
        Some(AgentRequest::ContainerStats)
    ));
    let offline = stats(State(state), Path(Uuid::new_v4())).await.unwrap_err();
    assert_eq!(refusal(&offline), "server_offline");

    let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Error {
        code: AgentError::NoDocker,
        message: "no socket".into(),
    });
    can_use_tools(&state, id);
    let Json(none) = stats(State(state), Path(id)).await.unwrap();
    assert!(none.is_empty());
}

#[tokio::test]
async fn deletes_stopped_containers_but_not_hinoko_s_own() {
    let id = Uuid::new_v4();
    let stopped = |name: &str, compose: Option<&str>| {
        let mut c = container(name, None);
        c.state = ContainerState::Exited;
        c.compose_project = compose.map(Into::into);
        c
    };
    let containers = vec![
        container("web", None),
        stopped("job", None),
        stopped("raced", None),
        stopped("hinoko-hub-1", Some("hinoko")),
    ];
    let (state, mut seen) = with_agent(lazy_pool(), id, move |request| match request {
        AgentRequest::Containers => AgentReply::Containers {
            containers: containers.clone(),
            live: true,
        },
        AgentRequest::RemoveContainer { container } if container == "raced-id" => {
            AgentReply::Error {
                code: AgentError::ContainerRunning,
                message: "raced is running".into(),
            }
        }
        AgentRequest::RemoveContainer { .. } => AgentReply::Deleted,
        _ => AgentReply::Following,
    });
    state.set_own_compose(id, Some("hinoko".into()));
    let delete = |name: &str| remove(State(state.clone()), user(), Path((id, name.to_owned())));

    assert_eq!(refusal(&delete("job").await.unwrap_err()), "agent_outdated");
    can_use_tools(&state, id);
    assert_eq!(delete("job").await.unwrap(), StatusCode::NO_CONTENT);
    let mut removed = Vec::new();
    while let Ok(request) = seen.try_recv() {
        if let AgentRequest::RemoveContainer { container } = request {
            removed.push(container);
        }
    }
    assert_eq!(removed, ["job-id"], "by id, once");

    for (name, code) in [
        ("web", "container_running"),
        ("raced", "container_running"),
        ("hinoko-hub-1", "own_container"),
        ("gone", "container_not_found"),
        ("../images", "container_not_found"),
    ] {
        let refused = delete(name).await.unwrap_err();
        assert_eq!(refusal(&refused), code, "{name}");
    }
    // Only `raced` reached the agent, which found it running by then.
    let mut asked = Vec::new();
    while let Ok(request) = seen.try_recv() {
        if let AgentRequest::RemoveContainer { container } = request {
            asked.push(container);
        }
    }
    assert_eq!(asked, ["raced-id"]);
}

#[tokio::test]
async fn prunes_images_on_agents_that_can() {
    let id = Uuid::new_v4();
    let (state, mut seen) = with_agent(lazy_pool(), id, |_| AgentReply::ImagesPruned {
        pruned: PrunedImages { space: 42 << 20 },
    });
    let outdated = prune_images(State(state.clone()), user(), Path(id))
        .await
        .unwrap_err();
    assert_eq!(refusal(&outdated), "agent_outdated");
    can_use_tools(&state, id);
    let Json(pruned) = prune_images(State(state), user(), Path(id)).await.unwrap();
    assert_eq!(pruned.space, 42 << 20);
    assert!(matches!(seen.recv().await, Some(AgentRequest::PruneImages)));

    let (state, _) = with_agent(lazy_pool(), id, |_| AgentReply::Error {
        code: AgentError::Docker,
        message: "409 Conflict: a prune operation is already running".into(),
    });
    can_use_tools(&state, id);
    let failed = prune_images(State(state), user(), Path(id))
        .await
        .unwrap_err();
    assert_eq!(refusal(&failed), "docker_failed");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn journals_deletions_and_prunes(db: PgPool) {
    let server_id = crate::projects::tests::server(&db).await;
    let app = Uuid::new_v4();
    sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, 'app', '/srv/app', 'ready')")
            .bind(app)
            .bind(server_id)
            .execute(&db)
            .await
            .unwrap();
    let mut job = container("app-job-1", Some("/srv/app"));
    job.state = ContainerState::Exited;
    let (state, _) = with_agent(db.clone(), server_id, move |request| match request {
        AgentRequest::Containers => AgentReply::Containers {
            containers: vec![job.clone()],
            live: true,
        },
        AgentRequest::PruneImages => AgentReply::ImagesPruned {
            pruned: PrunedImages { space: 1_048_576 },
        },
        _ => AgentReply::Deleted,
    });
    can_use_tools(&state, server_id);
    let Extension(ada) = user();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(ada.id)
    .execute(&db)
    .await
    .unwrap();
    remove(
        State(state.clone()),
        Extension(ada.clone()),
        Path((server_id, "app-job-1".into())),
    )
    .await
    .unwrap();
    let Json(pruned) = prune_images(State(state), Extension(ada), Path(server_id))
        .await
        .unwrap();
    assert_eq!(pruned.space, 1_048_576);
    let entries: Vec<(String, Option<Uuid>, Option<String>, serde_json::Value)> =
        sqlx::query_as("SELECT kind, project_id, username, details FROM activity ORDER BY id")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(
        entries,
        [
            (
                "container_deleted".to_owned(),
                Some(app),
                Some("ada".to_owned()),
                serde_json::json!({"container": "app-job-1"})
            ),
            (
                "images_pruned".to_owned(),
                None,
                Some("ada".to_owned()),
                serde_json::json!({"size": "1048576"})
            ),
        ]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn attributes_own_compose_containers_to_the_builtin_project(db: PgPool) {
    let server_id = crate::projects::tests::server(&db).await;
    let (builtin, other) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, path, is_builtin) in [
        (builtin, "/srv/hinoko-dev", true),
        (other, "/srv/blog", false),
    ] {
        sqlx::query("INSERT INTO projects (id, server_id, name, path, state, builtin) VALUES ($1, $2, $3, $3, 'ready', $4)")
                .bind(id)
                .bind(server_id)
                .bind(path)
                .bind(is_builtin)
                .execute(&db)
                .await
                .unwrap();
    }
    let state = AppState::new(db, false);
    let at = |dir: Option<&'static str>, compose: Option<&'static str>| {
        project_at(&state, server_id, dir, compose)
    };
    // Not told yet by the local agent: only the folder counts.
    assert_eq!(at(Some("/home/dev/hinoko"), Some("hinoko")).await, None);
    state.set_own_compose(server_id, Some("hinoko".into()));
    assert_eq!(
        at(Some("/home/dev/hinoko"), Some("hinoko")).await,
        Some(builtin)
    );
    assert_eq!(at(None, Some("hinoko")).await, Some(builtin));
    // The folder wins; another Compose project is not hinoko's.
    assert_eq!(at(Some("/srv/blog"), Some("hinoko")).await, Some(other));
    assert_eq!(at(Some("/home/dev/blog"), Some("blog")).await, None);
    state.set_own_compose(server_id, None);
    assert_eq!(at(None, Some("hinoko")).await, None);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn restarts_the_containers_of_a_project(db: PgPool) {
    let containers = vec![
        container("app-web-1", Some("/srv/app")),
        container("app-db-1", Some("/srv/app")),
        container("other-1", Some("/srv/other")),
    ];
    let server_id = crate::projects::tests::server(&db).await;
    let (state, mut seen) = with_agent(db.clone(), server_id, move |request| match request {
        AgentRequest::Containers => AgentReply::Containers {
            containers: containers.clone(),
            live: true,
        },
        AgentRequest::Container { container, .. } => AgentReply::Container {
            container: super::tests::container(container.trim_end_matches("-id"), None),
        },
        _ => AgentReply::Following,
    });
    let project = |path: &str| {
        let (db, path) = (db.clone(), path.to_owned());
        async move {
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO projects (id, server_id, name, path, state) VALUES ($1, $2, $3, $3, 'ready')")
                    .bind(id)
                    .bind(server_id)
                    .bind(&path)
                    .execute(&db)
                    .await
                    .unwrap();
            id
        }
    };
    let app = project("/srv/app").await;
    let Json(own) = project_containers(State(state.clone()), Path(app))
        .await
        .unwrap();
    assert_eq!(own.containers.len(), 2);

    let Extension(ada) = user();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', '!', 'admin')",
    )
    .bind(ada.id)
    .execute(&db)
    .await
    .unwrap();
    let Json(restarted) = restart_project(State(state.clone()), Extension(ada.clone()), Path(app))
        .await
        .unwrap();
    let names: Vec<_> = restarted
        .containers
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["app-db-1", "app-web-1"]);
    let mut restarts = Vec::new();
    while let Ok(request) = seen.try_recv() {
        if let AgentRequest::Container { container, action } = request {
            assert_eq!(action, ContainerAction::Restart);
            restarts.push(container);
        }
    }
    restarts.sort();
    assert_eq!(restarts, ["app-db-1-id", "app-web-1-id"]);

    let empty = project("/srv/empty").await;
    let refused = restart_project(State(state.clone()), Extension(ada), Path(empty))
        .await
        .unwrap_err();
    assert_eq!(status(refused), StatusCode::CONFLICT);

    // One entry for the click, about the project, by its user.
    let entries: Vec<(String, Option<Uuid>, Option<String>, String)> = sqlx::query_as(
        "SELECT kind, project_id, username, details->>'container' FROM activity ORDER BY id",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        entries,
        [(
            "container_restarted".to_owned(),
            Some(app),
            Some("ada".to_owned()),
            "app-db-1, app-web-1".to_owned()
        )]
    );

    // Docker's own restarts: told, then held back while it keeps restarting.
    let crash = || AutoRestart {
        container: "app-web-1".into(),
        working_dir: Some("/srv/app".into()),
        compose_project: None,
        count: 1,
    };
    auto_restarted(&state, server_id, vec![crash()]).await;
    auto_restarted(&state, server_id, vec![crash(), crash()]).await;
    let auto: Vec<(Option<Uuid>, Option<String>, String)> = sqlx::query_as(
            "SELECT project_id, username, details->>'count' FROM activity WHERE kind = 'container_auto_restarted'",
        )
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(auto, [(Some(app), None, "1".to_owned())]);
}

/// A user with a session: its id and its cookie's token.
async fn signed_in(db: &PgPool) -> (Uuid, String) {
    let user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'alice', 'x', 'admin')",
    )
    .bind(user)
    .execute(db)
    .await
    .unwrap();
    let token = auth::create_session(db, user, None).await.unwrap();
    let session = sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1")
        .bind(user)
        .fetch_one(db)
        .await
        .unwrap();
    (session, token)
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn refuses_logs_to_other_origins(db: PgPool) {
    use axum::{body::Body, http::Request, http::header};
    use tower::ServiceExt;

    let state = AppState::new(db.clone(), false);
    let hub: Router = Router::new()
        .nest("/api", crate::api::router(state.clone()))
        .with_state(state);
    let (_, token) = signed_in(&db).await;
    let status = |origin: Option<&'static str>| {
        let (hub, token) = (hub.clone(), token.clone());
        async move {
            let uri = format!("/api/servers/{}/containers/web/logs", Uuid::new_v4());
            let mut req = Request::get(uri)
                .header(header::HOST, "hinoko.example.com")
                .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
            if let Some(origin) = origin {
                req = req.header(header::ORIGIN, origin);
            }
            hub.oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(status(None).await, StatusCode::FORBIDDEN);
    assert_eq!(
        status(Some("https://other.example.com")).await,
        StatusCode::FORBIDDEN
    );
    // From the hub's own page the request reaches the WebSocket upgrade,
    // which a plain request cannot complete.
    assert_ne!(
        status(Some("https://hinoko.example.com")).await,
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_followed_log_ends_with_its_session(db: PgPool) {
    let state = AppState::new(db.clone(), false);
    let _listener = crate::accounts::revocations::listen_through(&state.revocations, &db).await;
    let (session, _) = signed_in(&db).await;
    let ended = auth::session_ended(&state, session);
    tokio::pin!(ended);
    let still = tokio::time::timeout(Duration::from_secs(4), &mut ended);
    assert!(still.await.is_err(), "a signed-in session keeps the log");
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session)
        .execute(&db)
        .await
        .unwrap();
    // Told at once, well before any check of the database.
    let gone = tokio::time::timeout(Duration::from_secs(1), &mut ended);
    assert!(gone.await.is_ok(), "signing out ends the log");
}
