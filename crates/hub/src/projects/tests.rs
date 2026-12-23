use std::sync::{Arc, Mutex};

use axum::response::IntoResponse;
use hinoko_protocol::{AgentError, AgentHello};

use super::*;

pub(crate) fn user() -> CurrentUser {
    CurrentUser {
        id: Uuid::new_v4(),
        username: "ada".into(),
        role: hinoko_protocol::AccountRole::Admin,
        preferences: Default::default(),
        session_id: Uuid::new_v4(),
    }
}

pub(crate) async fn server(db: &PgPool) -> Uuid {
    let hello = AgentHello {
        name: "web".into(),
        hostname: "web".into(),
        os: "Linux".into(),
        ip: None,
        cpu_cores: 2,
        memory_total: 1,
        disk_total: 1,
        agent_version: "0.1.0".into(),
        install_dir: None,
        compose_project: None,
        local_key: None,
        gate: false,
        tunnel: false,
        containers: false,
        folders: false,
        access_log: false,
        headers: false,
        container_tools: false,
        gate_tokens: false,
        limits: false,
        security: false,
        redirects: false,
        backup_files: false,
        vulnerabilities: false,
        one_off_scans: false,
        traffic: false,
        network_on_demand: false,
        bans: false,
        terminal: true,
        workspaces: false,
        databases: None,
    };
    crate::servers::db::upsert_server(db, "web", &hello)
        .await
        .unwrap()
}

fn repo(summary: &str, dirty: bool) -> RepoInfo {
    RepoInfo {
        branch: Some("main".into()),
        head: Some(CommitInfo {
            sha: "abc".into(),
            summary: summary.into(),
            author: "Ada".into(),
            at: Timestamp::from_unix_seconds(1_800_000_000).unwrap(),
        }),
        remote_url: None,
        dirty,
        stack: Some("Rust".into()),
        behind: None,
        tag: None,
        latest: None,
        fetched_at: None,
        fetch_error: None,
    }
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn reports_update_projects_only_when_they_change(db: PgPool) {
    let server_id = server(&db).await;
    let r = repo("feat: a", false);
    let project = insert_project(
        &db,
        server_id,
        "app",
        "/srv/app",
        ProjectState::Ready,
        Some(&r),
    )
    .await
    .unwrap();
    assert_eq!(project.repo.as_ref(), Some(&r));
    let again = insert_project(
        &db,
        server_id,
        "app 2",
        "/srv/app",
        ProjectState::Ready,
        None,
    )
    .await;
    assert!(again.is_err(), "same path twice");

    let report = |repo| ProjectReport {
        id: project.id,
        repo,
        folder: None,
    };
    assert!(
        apply_report(&db, server_id, report(Some(r.clone())), true)
            .await
            .unwrap()
            .is_none()
    );
    let changed = apply_report(&db, server_id, report(Some(repo("feat: a", true))), true)
        .await
        .unwrap()
        .expect("dirty is a change");
    assert!(changed.repo.unwrap().dirty);

    // Missing: the last known repository stays.
    let missing = apply_report(&db, server_id, report(None), true)
        .await
        .unwrap()
        .unwrap();
    assert!(!missing.found);
    assert!(missing.repo.is_some());

    // Another server cannot report on it.
    let other = Uuid::new_v4();
    assert!(
        apply_report(&db, other, report(Some(r)), true)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn dates_projects_reported_or_checked_unchanged(db: PgPool) {
    let server_id = server(&db).await;
    let r = repo("feat: a", false);
    let mut ids = Vec::new();
    for (name, state) in [
        ("a", ProjectState::Ready),
        ("b", ProjectState::Ready),
        ("c", ProjectState::Cloning),
    ] {
        let path = format!("/srv/{name}");
        let project = insert_project(&db, server_id, name, &path, state, Some(&r))
            .await
            .unwrap();
        ids.push(project.id);
    }
    let long_ago = Timestamp::from_unix_seconds(1_700_000_000).unwrap();
    sqlx::query("UPDATE projects SET checked_at = $1")
        .bind(long_ago)
        .execute(&db)
        .await
        .unwrap();
    let checked = |id| {
        let db = db.clone();
        async move { get_project(&db, id).await.unwrap().unwrap().checked_at }
    };

    // A report on one project leaves the others as they were.
    let report = ProjectReport {
        id: ids[0],
        repo: Some(repo("feat: a", true)),
        folder: None,
    };
    assert!(
        apply_report(&db, server_id, report, true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(checked(ids[0]).await > Some(long_ago));
    assert_eq!(checked(ids[1]).await, Some(long_ago));

    // Checked unchanged: dated in one query, never one being cloned, and
    // only by its own server.
    assert_eq!(touch_checked(&db, Uuid::new_v4(), &ids).await.unwrap(), 0);
    assert_eq!(checked(ids[1]).await, Some(long_ago));
    assert_eq!(touch_checked(&db, server_id, &ids[1..]).await.unwrap(), 1);
    assert!(checked(ids[1]).await > Some(long_ago));
    assert_eq!(checked(ids[2]).await, Some(long_ago));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn stores_how_a_project_follows_its_remote(db: PgPool) {
    let server_id = server(&db).await;
    let project = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
        .await
        .unwrap();
    assert_eq!(project.track, ProjectTrack::Branch);
    let release = ProjectTrack::Release {
        pattern: "v*".into(),
        stable_only: true,
    };
    let saved = save_track(&db, project.id, &release)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.track, release);
    assert_eq!(watched(&db, server_id).await.unwrap()[0].track, release);
    let back = save_track(&db, project.id, &ProjectTrack::Branch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.track, ProjectTrack::Branch);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn registers_the_builtin_project_once(db: PgPool) {
    let server_id = server(&db).await;
    let added = ensure_builtin(&db, server_id, "/opt/hinoko")
        .await
        .unwrap()
        .unwrap();
    assert!(added.builtin);
    assert_eq!(added.commands, SELF_UPDATE);
    assert_eq!(
        (added.name.as_str(), &added.track),
        ("hinoko", &builtin_track())
    );
    // Every reconnection reports it again: nothing changes.
    assert!(
        ensure_builtin(&db, server_id, "/opt/hinoko")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(list_projects(&db).await.unwrap().len(), 1);

    // Moved: the new folder is the built-in project, the old one a plain project.
    let mine = insert_project(
        &db,
        server_id,
        "mine",
        "/srv/hinoko",
        ProjectState::Ready,
        None,
    )
    .await
    .unwrap();
    let adopted = ensure_builtin(&db, server_id, "/srv/hinoko")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (adopted.id, adopted.name.as_str(), adopted.builtin),
        (mine.id, "mine", true)
    );
    let old = get_project(&db, added.id).await.unwrap().unwrap();
    assert!(!old.builtin);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn migration_0026_replaces_only_the_untouched_defaults(db: PgPool) {
    let server_id = server(&db).await;
    let old_default = [
        "docker rm -f hinoko-self-update >/dev/null 2>&1 || true",
        r#"docker run -d --name hinoko-self-update -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" docker:cli compose up -d --build --remove-orphans"#,
    ];
    let builtin = ensure_builtin(&db, server_id, "/opt/hinoko")
        .await
        .unwrap()
        .unwrap();
    let plain = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
        .await
        .unwrap();
    let set = |id: Uuid, commands: Vec<String>| {
        let db = db.clone();
        async move {
            sqlx::query("UPDATE projects SET deploy_commands = $2 WHERE id = $1")
                .bind(id)
                .bind(commands)
                .execute(&db)
                .await
                .unwrap();
        }
    };
    let commands = |id: Uuid| {
        let db = db.clone();
        async move {
            sqlx::query_scalar::<_, Vec<String>>(
                "SELECT deploy_commands FROM projects WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap()
        }
    };
    let migrate = || async {
        sqlx::raw_sql(include_str!(
            "../../migrations/0026_self_update_pulls_images.sql"
        ))
        .execute(&db)
        .await
        .unwrap();
    };

    // The stored 0010 default moves to the new commands...
    set(builtin.id, old_default.map(String::from).to_vec()).await;
    // ...an old default on a plain project, and an edited one, stay.
    set(plain.id, old_default.map(String::from).to_vec()).await;
    migrate().await;
    assert_eq!(commands(builtin.id).await, SELF_UPDATE);
    assert_eq!(commands(plain.id).await, old_default);

    let edited = vec!["make deploy".to_owned()];
    set(builtin.id, edited.clone()).await;
    migrate().await;
    assert_eq!(commands(builtin.id).await, edited);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn keeps_the_builtin_project(db: PgPool) {
    let server_id = server(&db).await;
    let state = AppState::new(db.clone(), false);
    let hinoko = ensure_builtin(&db, server_id, "/opt/hinoko")
        .await
        .unwrap()
        .unwrap();
    let refused = remove(State(state.clone()), Extension(user()), Path(hinoko.id))
        .await
        .unwrap_err();
    assert_eq!(refused.into_response().status(), StatusCode::CONFLICT);
    assert!(get_project(&db, hinoko.id).await.unwrap().is_some());
    let other = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
        .await
        .unwrap();
    assert_eq!(
        remove(State(state), Extension(user()), Path(other.id))
            .await
            .unwrap(),
        StatusCode::NO_CONTENT
    );
}

#[test]
fn validates_commands() {
    let ok = valid_commands(vec![
        "  npm ci ".into(),
        String::new(),
        "npm run build".into(),
    ]);
    assert_eq!(ok.unwrap(), ["npm ci", "npm run build"]);
    assert!(valid_commands(vec!["a\nb".into()]).is_err());
    assert!(valid_commands(vec!["x".repeat(MAX_COMMAND + 1)]).is_err());
    assert!(valid_commands(vec!["ls".into(); MAX_COMMANDS + 1]).is_err());
}

#[test]
fn validates_tag_patterns() {
    let release = |p: &str| ProjectTrack::Release {
        pattern: p.into(),
        stable_only: false,
    };
    assert_eq!(valid_track(release(" v* ")).unwrap(), release("v*"));
    assert!(valid_track(release("")).is_err());
    assert!(valid_track(release("v 1")).is_err());
    assert!(valid_track(release(&"x".repeat(MAX_PATTERN + 1))).is_err());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn renames_only_the_display_name(db: PgPool) {
    let server_id = server(&db).await;
    let project = insert_project(&db, server_id, "app", "/srv/app", ProjectState::Ready, None)
        .await
        .unwrap();
    let renamed = rename_project(&db, project.id, "Front office")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renamed.name, "Front office");
    assert_eq!(renamed.path, "/srv/app");
    assert!(
        rename_project(&db, Uuid::new_v4(), "x")
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn clones_end_ready_or_failed(db: PgPool) {
    let server_id = server(&db).await;
    let a = insert_project(&db, server_id, "a", "/srv/a", ProjectState::Cloning, None)
        .await
        .unwrap();
    // Reports never touch a project being cloned, and it is not watched.
    let report = ProjectReport {
        id: a.id,
        repo: None,
        folder: None,
    };
    assert!(
        apply_report(&db, server_id, report, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(watched(&db, server_id).await.unwrap().is_empty());

    let ready = finish_clone(&db, a.id, Ok(repo("init", false)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ready.state, ProjectState::Ready);
    assert!(ready.found);

    let b = insert_project(&db, server_id, "b", "/srv/b", ProjectState::Cloning, None)
        .await
        .unwrap();
    let failed = finish_clone(&db, b.id, Err("fatal: nope".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.state, ProjectState::Failed);
    assert_eq!(failed.error.as_deref(), Some("fatal: nope"));

    // The repository shows up after all: the project recovers.
    let report = ProjectReport {
        id: b.id,
        repo: Some(repo("init", false)),
        folder: None,
    };
    let recovered = apply_report(&db, server_id, report, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.state, ProjectState::Ready);
    assert_eq!(recovered.error, None);

    let c = insert_project(&db, server_id, "c", "/srv/c", ProjectState::Cloning, None)
        .await
        .unwrap();
    assert_eq!(fail_interrupted_clones(&db).await.unwrap(), 1);
    assert_eq!(
        get_project(&db, c.id).await.unwrap().unwrap().state,
        ProjectState::Failed
    );
}

/// A parent folder another user can change is refused before the project
/// exists, and nothing is cloned there.
#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn clones_only_into_a_folder_no_other_user_can_change(db: PgPool) {
    let server_id = server(&db).await;
    let (state, seen) = with_agent(&db, server_id, true, |request| match request {
        AgentRequest::ListDir { path } => Some(AgentReply::Dir {
            listing: DirListing {
                path: path.clone(),
                parent: Some("/".into()),
                repo: false,
                entries: Vec::new(),
                truncated: false,
                shared: path == "/srv/shared",
            },
        }),
        AgentRequest::Clone { .. } => Some(AgentReply::Repo {
            repo: Some(repo("init", false)),
        }),
        _ => None,
    })
    .await;
    let clone_into = |parent: &str| {
        Json(CloneProject {
            server_id,
            url: "https://example.com/app.git".into(),
            parent: parent.into(),
            name: "app".into(),
        })
    };
    let projects = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM projects WHERE server_id = $1")
            .bind(server_id)
            .fetch_one(&db)
    };

    let refused = clone(
        State(state.clone()),
        Extension(user()),
        clone_into("/srv/shared"),
    )
    .await
    .unwrap_err();
    assert_eq!(code(refused).await, "shared_folder");
    assert_eq!(projects().await.unwrap(), 0);
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|r| matches!(r, AgentRequest::ListDir { .. })),
        "{seen:?}"
    );

    let (status, Json(project)) =
        clone(State(state.clone()), Extension(user()), clone_into("/srv"))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        (project.state, project.path.as_str()),
        (ProjectState::Cloning, "/srv/app")
    );
    assert_eq!(projects().await.unwrap(), 1);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn switches_no_version_during_a_restore(db: PgPool) {
    let server_id = server(&db).await;
    let main = repo("init", false);
    let app = insert_project(
        &db,
        server_id,
        "app",
        "/srv/app",
        ProjectState::Ready,
        Some(&main),
    )
    .await
    .unwrap();
    let (state, seen) = with_agent(&db, server_id, true, |request| match request {
        AgentRequest::Checkout { .. } => Some(AgentReply::Repo {
            repo: Some(repo("next", false)),
        }),
        _ => None,
    })
    .await;
    let switch = || {
        let target = CheckoutTarget::Branch {
            name: "next".into(),
        };
        checkout(
            State(state.clone()),
            Extension(user()),
            Path(app.id),
            Json(target),
        )
    };

    sqlx::query(
        "INSERT INTO backups (id, project_id, status, trigger, restore_status) \
             VALUES ($1, $2, 'succeeded', 'manual', 'running')",
    )
    .bind(Uuid::new_v4())
    .bind(app.id)
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(code(switch().await.unwrap_err()).await, "restore_running");
    assert!(seen.lock().unwrap().is_empty(), "{seen:?}");

    sqlx::query("UPDATE backups SET restore_status = 'succeeded'")
        .execute(&db)
        .await
        .unwrap();
    let Json(switched) = switch().await.unwrap();
    assert_eq!(switched.repo.unwrap().head.unwrap().summary, "next");
}

fn folder(stack: &str) -> FolderInfo {
    FolderInfo {
        stack: Some(stack.into()),
    }
}

/// The code of a refused request (`{"error": code}`).
pub(crate) async fn code(err: ApiError) -> String {
    let body = err.into_response().into_body();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    json["error"].as_str().unwrap().to_owned()
}

/// A state where `server_id` has a connected agent, reporting plain folders
/// or not, that answers with `answer` (`None`: no answer); returns the
/// requests it answered.
async fn with_agent(
    db: &PgPool,
    server_id: Uuid,
    folders: bool,
    answer: impl Fn(&AgentRequest) -> Option<AgentReply> + Send + 'static,
) -> (AppState, Arc<Mutex<Vec<AgentRequest>>>) {
    let state = AppState::new(db.clone(), false);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let link = Arc::new(AgentLink::new(tx));
    state.attach_agent(server_id, link.clone());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let answered = seen.clone();
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let HubMessage::Request { id, request } = message
                && let Some(reply) = answer(&request)
            {
                answered.lock().unwrap().push(request);
                link.resolve(id, reply);
            }
        }
    });
    let can = crate::proxy::Capabilities {
        folders,
        ..Default::default()
    };
    crate::proxy::connected(&state, server_id, can).await;
    (state, seen)
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn adds_plain_folders_and_never_fetches_them(db: PgPool) {
    let server_id = server(&db).await;
    let (state, seen) = with_agent(&db, server_id, true, |request| match request {
        AgentRequest::InspectFolder { path } if path == "/srv/repo" => Some(AgentReply::Folder {
            repo: Some(repo("init", false)),
            folder: None,
        }),
        AgentRequest::InspectFolder { .. } => Some(AgentReply::Folder {
            repo: None,
            folder: Some(folder("Docker")),
        }),
        AgentRequest::Proxy { .. } => None,
        _ => Some(AgentReply::Error {
            code: AgentError::Other,
            message: "not for a plain folder".into(),
        }),
    })
    .await;
    let new = |path: &str| {
        Json(NewProject {
            server_id,
            path: path.into(),
            name: "site".into(),
        })
    };

    let (status, Json(site)) = add(State(state.clone()), Extension(user()), new("/srv/site"))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        (site.kind, &site.folder, &site.repo, site.found),
        (ProjectKind::Folder, &Some(folder("Docker")), &None, true)
    );
    let (_, Json(git)) = add(State(state.clone()), Extension(user()), new("/srv/repo"))
        .await
        .unwrap();
    assert_eq!((git.kind, git.folder), (ProjectKind::Git, None));
    // The whole server is not a project folder.
    let root = add(State(state.clone()), Extension(user()), new("/"))
        .await
        .unwrap_err();
    assert_eq!(code(root).await, "root_folder");

    // Nothing of git for a plain folder, and nothing asked of its agent.
    let id = || Path(site.id);
    let main = Json(CheckoutTarget::Branch {
        name: "main".into(),
    });
    let refused = [
        commits(State(state.clone()), id()).await.err(),
        remote_refs(State(state.clone()), id()).await.err(),
        fetch(State(state.clone()), id()).await.err(),
        checkout(State(state.clone()), Extension(user()), id(), main)
            .await
            .err(),
    ];
    for err in refused {
        assert_eq!(code(err.unwrap()).await, "not_a_repository");
    }
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|r| matches!(r, AgentRequest::InspectFolder { .. })),
        "{seen:?}"
    );

    // An agent that does not report plain folders finds repositories only.
    let (older, _) = with_agent(&db, server_id, false, |request| match request {
        AgentRequest::InspectRepo { .. } => Some(AgentReply::Repo { repo: None }),
        _ => None,
    })
    .await;
    let unsupported = add(State(older), Extension(user()), new("/srv/other"))
        .await
        .unwrap_err();
    assert_eq!(code(unsupported).await, "folder_unsupported");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn switches_kind_and_keeps_its_settings(db: PgPool) {
    let server_id = server(&db).await;
    let php = Some(folder("PHP"));
    let site = insert_row(
        &db,
        server_id,
        "site",
        "/srv/site",
        ProjectState::Ready,
        None,
        php.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!((site.kind, site.found), (ProjectKind::Folder, true));
    let commands = vec!["docker compose up -d".to_owned()];
    save_commands(&db, site.id, &commands).await.unwrap();
    sqlx::query("UPDATE projects SET gate_enabled = true WHERE id = $1")
        .bind(site.id)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO domains (id, project_id, hostname) VALUES ($1, $2, 'site.example.com')",
    )
    .bind(Uuid::new_v4())
    .bind(site.id)
    .execute(&db)
    .await
    .unwrap();
    let report = |repo, folder| ProjectReport {
        id: site.id,
        repo,
        folder,
    };
    let apply = |report, folders| apply_report(&db, server_id, report, folders);

    assert!(
        apply(report(None, php.clone()), true)
            .await
            .unwrap()
            .is_none()
    );
    // `git init`, then `.git` removed.
    let git = apply(report(Some(repo("init", false)), None), true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((git.kind, &git.folder), (ProjectKind::Git, &None));
    let plain = apply(report(None, php.clone()), true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((plain.kind, &plain.repo), (ProjectKind::Folder, &None));
    // Gone: missing, the folder it was still on display; then back.
    let missing = apply(report(None, None), true).await.unwrap().unwrap();
    assert_eq!(
        (missing.kind, missing.found, &missing.folder),
        (ProjectKind::Folder, false, &php)
    );
    assert!(
        apply(report(None, php.clone()), true)
            .await
            .unwrap()
            .unwrap()
            .found
    );

    // An older agent cannot see a plain folder: it stays as it was, until
    // a repository shows up there.
    assert!(apply(report(None, None), false).await.unwrap().is_none());
    assert!(get_project(&db, site.id).await.unwrap().unwrap().found);
    let git = apply(report(Some(repo("init", false)), None), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(git.kind, ProjectKind::Git);

    // Its settings are keyed by the project, whatever its kind.
    let kept: (Vec<String>, bool, i64) = sqlx::query_as(
            "SELECT deploy_commands, gate_enabled, (SELECT count(*) FROM domains WHERE project_id = $1) FROM projects WHERE id = $1",
        )
        .bind(site.id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(kept, (commands, true, 1));
    assert_eq!(watched(&db, server_id).await.unwrap().len(), 1);

    // A plain folder left where a clone failed does not make it a project.
    let failed = insert_project(&db, server_id, "b", "/srv/b", ProjectState::Cloning, None)
        .await
        .unwrap();
    finish_clone(&db, failed.id, Err("fatal: nope".into()))
        .await
        .unwrap();
    let leftover = ProjectReport {
        id: failed.id,
        repo: None,
        folder: php,
    };
    assert!(
        apply_report(&db, server_id, leftover, true)
            .await
            .unwrap()
            .is_none()
    );
}
