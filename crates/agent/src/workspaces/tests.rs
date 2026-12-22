use hinoko_protocol::{GitAuthor, WorkspaceLimits, WorkspaceVar};

use super::*;

fn spec() -> WorkspaceSpec {
    WorkspaceSpec {
        image: "ghcr.io/pmharquet/hinoko-harness:v0.5.0".into(),
        command: "claude".into(),
        url: "https://git.example.com/team/app.git".into(),
        base: Some("main".into()),
        branch: "ai/fix-login".into(),
        env: vec![WorkspaceVar {
            name: "ANTHROPIC_API_KEY".into(),
            value: "sk-secret".into(),
        }],
        git: Some(GitCredential::Token {
            username: None,
            token: "ghp_secret".into(),
        }),
        author: Some(GitAuthor {
            name: "Ada".into(),
            email: "ada@example.com".into(),
        }),
        state_dirs: vec![".claude".into(), ".config/opencode".into()],
        limits: WorkspaceLimits {
            millicpus: 2000,
            memory_mb: 4096,
            pids: 1024,
        },
        docker_socket: false,
    }
}

fn mounts(socket: bool) -> Mounts {
    Mounts {
        repo: DataMount::Bind("/var/lib/hinoko/workspaces/1/repo".into()),
        state: vec![(
            DataMount::Bind("/var/lib/hinoko/workspaces/1/state/0".into()),
            format!("{HOME}/.claude"),
        )],
        socket: socket.then(|| (DataMount::Bind("/var/run/docker.sock".into()), 988)),
    }
}

#[test]
fn runs_the_container_unprivileged_within_its_limits() {
    let id = Uuid::nil();
    let spec = spec();
    let config = container_spec(id, &spec, &mounts(false));
    assert_eq!(config["User"], "60317:60317");
    assert_eq!(config["Labels"][ROLE_LABEL], "workspace");
    assert_eq!(config["Labels"][ID_LABEL], id.to_string());
    let host = &config["HostConfig"];
    assert_eq!(host["CapDrop"], json!(["ALL"]));
    assert!(host.get("CapAdd").is_none());
    assert!(host.get("Privileged").is_none());
    assert_eq!(host["SecurityOpt"], json!(["no-new-privileges:true"]));
    assert_eq!(host["NanoCpus"], 2_000_000_000_i64);
    assert_eq!(host["Memory"], 4_294_967_296_i64);
    assert_eq!(host["MemorySwap"], host["Memory"]);
    assert_eq!(host["PidsLimit"], 1024);
    assert_eq!(host["NetworkMode"], NETWORK);
    assert_eq!(host["RestartPolicy"]["Name"], "no");
    assert!(host.get("PortBindings").is_none());
    assert!(host.get("Binds").is_none());
    assert_eq!(host["GroupAdd"], json!([]));
    // The clone and the kept folders alone: no socket, no server root,
    // no volume of hinoko's.
    assert_eq!(
        host["Mounts"],
        json!([
            {"Type": "bind", "Source": "/var/lib/hinoko/workspaces/1/repo", "Target": "/workspace"},
            {"Type": "bind", "Source": "/var/lib/hinoko/workspaces/1/state/0", "Target": "/home/hinoko/.claude"},
        ])
    );
    let text = config.to_string();
    for absent in ["docker.sock", "/host", "HINOKO_AGENT_TOKEN", "hinoko_"] {
        assert!(!text.contains(absent), "{absent} in {text}");
    }
    let env: Vec<&str> = config["Env"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        env,
        [
            "HOME=/home/hinoko",
            "HINOKO_AGENT_COMMAND=claude",
            "HINOKO_GIT_HOST=git.example.com",
            "HINOKO_GIT_TOKEN=ghp_secret",
            "GIT_AUTHOR_NAME=Ada",
            "GIT_AUTHOR_EMAIL=ada@example.com",
            "GIT_COMMITTER_NAME=Ada",
            "GIT_COMMITTER_EMAIL=ada@example.com",
            "ANTHROPIC_API_KEY=sk-secret",
        ]
    );
}

#[test]
fn mounts_the_docker_socket_only_when_asked() {
    let mut spec = spec();
    spec.docker_socket = true;
    let config = container_spec(Uuid::nil(), &spec, &mounts(true));
    let host = &config["HostConfig"];
    assert_eq!(host["GroupAdd"], json!(["988"]));
    assert_eq!(
        host["Mounts"][2],
        json!({"Type": "bind", "Source": "/var/run/docker.sock", "Target": "/var/run/docker.sock"})
    );
    assert_eq!(config["User"], "60317:60317");
}

#[test]
fn hands_an_ssh_key_or_a_token_to_the_harness() {
    let mut spec = spec();
    spec.url = "git@git.example.com:team/app.git".into();
    spec.git = Some(GitCredential::SshKey {
        key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
    });
    let env = env(&spec);
    assert!(env.contains(&"HINOKO_GIT_SSH_KEY=-----BEGIN OPENSSH PRIVATE KEY-----".into()));
    assert!(!env.iter().any(|v| v.starts_with("HINOKO_GIT_HOST=")));
    assert_eq!(
        https_host("https://x@Git.Example.com:8443/a.git").as_deref(),
        Some("git.example.com:8443")
    );
    assert_eq!(https_host("http://git.example.com/a.git"), None);
}

#[test]
fn refuses_a_spec_it_would_not_run() {
    assert!(validate(&spec()).is_ok());
    let refused = |change: fn(&mut WorkspaceSpec)| {
        let mut spec = spec();
        change(&mut spec);
        validate(&spec).is_err()
    };
    assert!(refused(|s| s.image = "--privileged".into()));
    assert!(refused(|s| s.url = "/srv/app".into()));
    assert!(refused(
        |s| s.url = "https://me:pass@git.example.com/a.git".into()
    ));
    assert!(refused(|s| s.branch = "main".into()));
    assert!(refused(|s| s.branch = "ai/../x".into()));
    assert!(refused(|s| s.base = Some("-x".into())));
    assert!(refused(|s| s.command = " ".into()));
    assert!(refused(|s| s.env[0].name = "HINOKO_AGENT_TOKEN".into()));
    assert!(refused(|s| s.env[0].name = "HOME".into()));
    assert!(refused(|s| s.state_dirs = vec!["../.ssh".into()]));
    assert!(refused(|s| s.limits.memory_mb = 1));
    assert!(refused(|s| s.limits.pids = 0));
    assert!(refused(|s| s.limits.millicpus = u32::MAX));
}

#[test]
fn reads_git_status() {
    let out = b"# branch.oid 1111\0# branch.head ai/fix\0# branch.upstream origin/ai/fix\0# branch.ab +2 -1\0\
1 .M N... 100644 100644 100644 aaa aaa src/main.rs\0\
1 A. N... 000000 100644 100644 000 bbb new file.rs\0\
1 D. N... 100644 000000 000000 ccc 000 gone.rs\0\
2 R. N... 100644 100644 100644 ddd ddd R100 to.rs\0from.rs\0\
u UU N... 100644 100644 100644 100644 e f g both.rs\0\
? notes.txt\0";
    let status = parse_status(out);
    assert_eq!(status.branch.as_deref(), Some("ai/fix"));
    assert_eq!(status.upstream.as_deref(), Some("origin/ai/fix"));
    assert_eq!((status.ahead, status.behind), (Some(2), Some(1)));
    let files: Vec<(&str, Option<&str>, FileChange)> = status
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.from.as_deref(), f.change))
        .collect();
    assert_eq!(
        files,
        [
            ("src/main.rs", None, FileChange::Modified),
            ("new file.rs", None, FileChange::Added),
            ("gone.rs", None, FileChange::Deleted),
            ("to.rs", Some("from.rs"), FileChange::Renamed),
            ("both.rs", None, FileChange::Conflicted),
            ("notes.txt", None, FileChange::Untracked),
        ]
    );
    assert!(!status.truncated);
    let detached = parse_status(b"# branch.oid 1111\0# branch.head (detached)\0");
    assert_eq!(detached.branch, None);
    let many: Vec<u8> = (0..=MAX_FILES)
        .flat_map(|n| format!("? f{n}\0").into_bytes())
        .collect();
    let cut = parse_status(&many);
    assert_eq!(cut.files.len(), MAX_FILES);
    assert!(cut.truncated);
}

/// The AI agent names the files and writes them: control characters
/// take six bytes each in JSON, and the reply must stay well under the
/// hub's 16 MiB frame.
#[test]
fn keeps_replies_within_the_hub_s_frame() {
    let name = "\u{1}".repeat(4000);
    let mut out = format!("# branch.head ai/{}\0", "\"".repeat(1000)).into_bytes();
    while out.len() < MAX_STATUS {
        out.extend_from_slice(format!("? {name}\0").as_bytes());
    }
    out.truncate(MAX_STATUS);
    let status = parse_status(&out);
    assert!(status.truncated);
    assert!(status.branch.is_some());
    let sent = serde_json::to_string(&status).unwrap();
    assert!(sent.len() <= MAX_STATUS + 1024, "{}", sent.len());

    let mut patch = "\u{1b}[31mred\n".repeat(MAX_DIFF / 4);
    assert!(cut_for_json(&mut patch, MAX_DIFF));
    let sent = serde_json::to_string(&WorkspaceDiff {
        patch,
        truncated: true,
    })
    .unwrap();
    assert!(sent.len() <= MAX_DIFF + 64, "{}", sent.len());
    let mut plain = "é\"\\\n\u{7f}".to_owned();
    assert!(!cut_for_json(&mut plain, 64));
    assert_eq!(
        json_size(&plain) + 2,
        serde_json::to_string(&plain).unwrap().len()
    );
    assert_eq!(
        json_size("\u{1}\u{8}"),
        serde_json::to_string("\u{1}\u{8}").unwrap().len() - 2
    );
}

#[test]
fn tells_a_rejected_push() {
    assert!(push_rejected(
        "To https://git.example.com/a.git\n!\trefs/heads/ai/x:refs/heads/ai/x\t[rejected] (fetch first)\nDone\n"
    ));
    assert!(!push_rejected(
        "To https://git.example.com/a.git\n*\trefs/heads/ai/x:refs/heads/ai/x\t[new branch]\nDone\n"
    ));
}

#[test]
fn keeps_what_fits() {
    use tokio::io::AsyncWriteExt;
    let mut capped = Capped::new(4);
    futures_util::FutureExt::now_or_never(async {
        capped.write_all(b"abcdef").await.unwrap();
    })
    .unwrap();
    assert_eq!(capped.buf, b"abcd");
    assert!(capped.truncated);
}

#[cfg(unix)]
#[test]
fn tells_a_folder_in_the_workspaces() {
    let root = std::env::temp_dir().join(format!("hinoko-ws-in-{}", Uuid::new_v4()));
    let base = root.join("workspaces");
    std::fs::create_dir_all(base.join("1/repo")).unwrap();
    std::os::unix::fs::symlink(base.join("1/repo"), root.join("link")).unwrap();
    let base = real(&base);
    assert!(is_inside(
        &base,
        &real(&root.join("workspaces/1/repo/sub/new"))
    ));
    assert!(is_inside(&base, &real(&root.join("link"))));
    assert!(is_inside(
        &base,
        &real(&root.join("workspaces/1/../1/repo"))
    ));
    assert!(!is_inside(&base, &real(&root.join("workspaces-old"))));
    assert!(!is_inside(&base, &real(&root)));
    let _ = std::fs::remove_dir_all(&root);
}

/// A Docker that records its calls and plays a workspace's container.
#[cfg(unix)]
mod fake {
    use std::{
        convert::Infallible,
        sync::{Arc, Mutex},
    };

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixListener;

    use super::*;

    #[derive(Default)]
    pub struct Fake {
        /// `METHOD /path?query`, in order.
        pub calls: Mutex<Vec<String>>,
        /// What `docker create` got, while the container is there.
        pub created: Mutex<Option<Value>>,
        /// The commands run in it.
        pub execs: Mutex<Vec<Value>>,
    }

    pub fn docker(fake: Fake) -> (Docker, Arc<Fake>) {
        let dir = std::env::temp_dir().join(format!("hinoko-fake-ws-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let fake = Arc::new(fake);
        let kept = fake.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let fake = kept.clone();
                let service = service_fn(move |request| answer(fake.clone(), request));
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });
        (Docker::at(socket), fake)
    }

    fn json(status: u16, body: &str) -> Result<Response<Full<Bytes>>, Infallible> {
        Ok(Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap())
    }

    async fn answer(
        fake: Arc<Fake>,
        request: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = request.uri().path().to_owned();
        let call = match request.uri().query() {
            Some(query) => format!("{} {path}?{query}", request.method()),
            None => format!("{} {path}", request.method()),
        };
        fake.calls.lock().unwrap().push(call.clone());
        let body = request.into_body().collect().await.unwrap().to_bytes();
        let created = fake.created.lock().unwrap().clone();
        let name = format!("/containers/{}", workspace_container(Uuid::nil()));
        match call.as_str() {
                c if c == format!("GET {name}/json") => match created {
                    Some(spec) => json(
                        200,
                        &json!({
                            "Id": "ws1",
                            "State": {"Status": "running"},
                            "Config": {"Labels": spec["Labels"]},
                        })
                        .to_string(),
                    ),
                    None => json(404, r#"{"message":"no such container"}"#),
                },
                // Any other workspace has no container.
                c if c.starts_with("GET /containers/hinoko-workspace-") && c.ends_with("/json") => {
                    json(404, r#"{"message":"no such container"}"#)
                }
                c if c.starts_with("POST /containers/create?name=") => {
                    *fake.created.lock().unwrap() = Some(serde_json::from_slice(&body).unwrap());
                    json(201, r#"{"Id":"ws1"}"#)
                }
                c if c == format!("POST {name}/exec") => {
                    fake.execs
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                    json(201, r#"{"Id":"exec1"}"#)
                }
                "POST /containers/ws1/start" => json(204, ""),
                "DELETE /containers/ws1?force=1" => {
                    *fake.created.lock().unwrap() = None;
                    json(204, "")
                }
                c if c.starts_with("GET /containers/json?all=1&filters=") => json(
                    200,
                    &json!([{
                        "Id": "old1",
                        "Names": ["/hinoko-workspace-gone"],
                        "State": "exited",
                        "Labels": {"hinoko.role": "workspace", "hinoko.workspace": Uuid::max().to_string()},
                    }])
                    .to_string(),
                ),
                "DELETE /containers/old1?force=1" => json(204, ""),
                "GET /networks/hinoko-workspaces" => json(404, r#"{"message":"no network"}"#),
                "POST /networks/create" => json(201, r#"{"Id":"net1"}"#),
                _ if call.starts_with("GET /images/") => json(200, "{}"),
                // git cannot run: the exec fails to start.
                _ => json(500, r#"{"message":"cannot start"}"#),
            }
    }
}

/// A workspace whose clone fails leaves nothing; its git ran in its
/// container alone, never on the server.
#[cfg(unix)]
#[tokio::test]
async fn clones_in_the_container_and_cleans_up_a_failure() {
    let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let (docker, fake) = fake::docker(fake::Fake::default());
    let guarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let guard: Guard = {
        let guarded = guarded.clone();
        Arc::new(move || {
            guarded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        })
    };
    let workspaces = Workspaces::new(docker, HostFs::new(root.clone()), guard);
    let id = Uuid::nil();
    let reply = workspaces
        .answer(AgentRequest::CreateWorkspace {
            workspace: id,
            spec: Box::new(spec()),
        })
        .await;
    assert!(
        matches!(
            reply,
            AgentReply::Error {
                code: AgentError::Docker,
                ..
            }
        ),
        "{reply:?}"
    );
    assert_eq!(guarded.load(std::sync::atomic::Ordering::SeqCst), 1);
    let calls = fake.calls.lock().unwrap().clone();
    let at = |call: &str| calls.iter().position(|c| c == call).unwrap();
    assert!(at("POST /networks/create") < at("POST /containers/ws1/start"));
    assert!(at("POST /containers/ws1/start") < at("DELETE /containers/ws1?force=1"));
    let execs = fake.execs.lock().unwrap().clone();
    assert_eq!(
        execs[0]["Cmd"],
        json!([
            "git",
            "clone",
            "--quiet",
            "--branch",
            "main",
            "--",
            "https://git.example.com/team/app.git",
            "."
        ])
    );
    assert_eq!(execs[0]["WorkingDir"], CLONE);
    assert!(execs[0].get("User").is_none(), "the container's own user");
    // Nothing left: no container, no folder.
    assert!(fake.created.lock().unwrap().is_none());
    assert!(
        !root
            .join("var/lib/hinoko/workspaces")
            .join(id.to_string())
            .exists()
    );
    // Unknown now.
    let reply = workspaces
        .answer(AgentRequest::WorkspaceStatus { workspace: id })
        .await;
    assert!(
        matches!(
            reply,
            AgentReply::Error {
                code: AgentError::NoWorkspace,
                ..
            }
        ),
        "{reply:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The containers of workspaces the hub no longer knows go; folders stay.
#[cfg(unix)]
#[tokio::test]
async fn removes_the_containers_of_unknown_workspaces() {
    let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
    let kept = Uuid::new_v4();
    std::fs::create_dir_all(
        root.join("var/lib/hinoko/workspaces")
            .join(kept.to_string())
            .join("repo"),
    )
    .unwrap();
    let (docker, fake) = fake::docker(fake::Fake::default());
    let workspaces = Workspaces::new(
        docker,
        HostFs::new(root.clone()),
        Arc::new(|| Box::pin(async { Ok(()) })),
    );
    let reply = workspaces.list(&[kept]).await;
    // The fake lists nothing: the kept one is stopped, its folder there.
    assert_eq!(
        reply.unwrap(),
        [WorkspaceInfo {
            id: kept,
            running: false
        }]
    );
    let calls = fake.calls.lock().unwrap().clone();
    assert!(
        calls[0].starts_with("GET /containers/json?all=1&filters="),
        "{calls:?}"
    );
    assert!(
        calls.contains(&"DELETE /containers/old1?force=1".to_owned()),
        "{calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("DELETE /containers/ws1"))
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Workspace folders with a sign-in each, on a fake server under `root`.
#[cfg(unix)]
fn folders(root: &Path, ids: &[Uuid]) -> PathBuf {
    let base = root.join("var/lib/hinoko/workspaces");
    for id in ids {
        let state = base.join(id.to_string()).join("state/0");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(base.join(id.to_string()).join("repo")).unwrap();
        std::fs::write(state.join("auth.json"), "{}").unwrap();
    }
    base
}

#[cfg(unix)]
async fn removal(workspaces: &Workspaces, id: Uuid, delete_files: bool) -> AgentReply {
    workspaces
        .answer(AgentRequest::RemoveWorkspace {
            workspace: id,
            delete_files,
        })
        .await
}

/// A list of the workspaces to keep deletes no folder, whatever it
/// leaves out: one from a hub restored from an older database, an empty
/// one, an older hub's.
#[cfg(unix)]
#[tokio::test]
async fn a_keep_list_deletes_no_folder() {
    let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
    let (kept, unknown) = (Uuid::new_v4(), Uuid::new_v4());
    let base = folders(&root, &[kept, unknown]);
    let (docker, fake) = fake::docker(fake::Fake::default());
    let workspaces = Workspaces::new(
        docker,
        HostFs::new(root.clone()),
        Arc::new(|| Box::pin(async { Ok(()) })),
    );
    workspaces.list(&[kept]).await.unwrap();
    workspaces.list(&[]).await.unwrap();
    for id in [kept, unknown] {
        assert!(base.join(format!("{id}/state/0/auth.json")).is_file());
    }
    // Only the container of the workspace it doesn't know went.
    let calls = fake.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .all(|c| !c.starts_with("DELETE ") || c == "DELETE /containers/old1?force=1")
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A removal deletes the folder it names, only when asked, never through
/// a link, and never while the workspace is being made.
#[cfg(unix)]
#[tokio::test]
async fn deletes_only_the_folder_named() {
    let root = std::env::temp_dir().join(format!("hinoko-ws-{}", Uuid::new_v4()));
    let (gone, other, kept, making, linked) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let base = folders(&root, &[gone, other, kept, making]);
    // Outside the workspaces, reachable through a link in a folder and
    // through a link named like a workspace.
    let outside = root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("precious"), "x").unwrap();
    std::os::unix::fs::symlink(&outside, base.join(format!("{gone}/repo/link"))).unwrap();
    std::os::unix::fs::symlink(&outside, base.join(linked.to_string())).unwrap();
    let (docker, _fake) = fake::docker(fake::Fake::default());
    let workspaces = Arc::new(Workspaces::new(
        docker,
        HostFs::new(root.clone()),
        Arc::new(|| Box::pin(async { Ok(()) })),
    ));

    assert!(matches!(
        removal(&workspaces, gone, true).await,
        AgentReply::Deleted
    ));
    assert!(!base.join(gone.to_string()).exists());
    assert!(base.join(format!("{other}/state/0/auth.json")).is_file());
    assert!(outside.join("precious").is_file(), "a link was followed");

    // Removed with its files kept.
    assert!(matches!(
        removal(&workspaces, kept, false).await,
        AgentReply::Deleted
    ));
    assert!(base.join(format!("{kept}/state/0/auth.json")).is_file());

    // A link named like a workspace stays, and so does what it leads to.
    assert!(matches!(
        removal(&workspaces, linked, true).await,
        AgentReply::Deleted
    ));
    assert!(base.join(linked.to_string()).symlink_metadata().is_ok());
    assert!(outside.join("precious").is_file());

    // Gone already: done all the same.
    assert!(matches!(
        removal(&workspaces, gone, true).await,
        AgentReply::Deleted
    ));

    // Being made: the removal waits for it.
    let lock = workspaces.lock(making);
    let held = lock.lock().await;
    let removing = tokio::spawn({
        let workspaces = workspaces.clone();
        async move { removal(&workspaces, making, true).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!removing.is_finished());
    assert!(
        base.join(making.to_string()).is_dir(),
        "deleted while being made"
    );
    drop(held);
    assert!(matches!(removing.await.unwrap(), AgentReply::Deleted));
    assert!(!base.join(making.to_string()).exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// The whole life of a workspace on a real Docker, with the harness's
/// image: `HINOKO_TEST_WORKSPACE_IMAGE` names it, and the test runs as
/// root in a container with Docker's socket, `/data` a volume.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs Docker, the harness image and HINOKO_TEST_WORKSPACE_IMAGE"]
async fn runs_a_workspace_on_a_real_docker() {
    let info = |reply: AgentReply| match reply {
        AgentReply::Workspace { workspace } => workspace,
        other => panic!("{other:?}"),
    };
    let Ok(image) = std::env::var("HINOKO_TEST_WORKSPACE_IMAGE") else {
        eprintln!("HINOKO_TEST_WORKSPACE_IMAGE is not set: skipped");
        return;
    };
    let fs = HostFs::new(PathBuf::from("/data"));
    let docker = Docker::at(PathBuf::from("/var/run/docker.sock"));
    let workspaces = Workspaces::new(docker.clone(), fs, Arc::new(|| Box::pin(async { Ok(()) })));
    let id = Uuid::new_v4();
    let mut spec = spec();
    spec.image = image;
    spec.url = "https://github.com/octocat/Hello-World.git".into();
    spec.base = Some("master".into());
    spec.git = None;
    let reply = workspaces
        .answer(AgentRequest::CreateWorkspace {
            workspace: id,
            spec: Box::new(spec.clone()),
        })
        .await;
    assert_eq!(info(reply), WorkspaceInfo { id, running: true });
    let run = |cmd: &'static str| {
        let docker = docker.clone();
        async move {
            let mut out = Capped::new(1 << 20);
            let config = json!({ "Cmd": ["sh", "-c", cmd], "WorkingDir": CLONE });
            let piped = docker
                .exec_piped_with(
                    &workspace_container(id),
                    config,
                    None::<&[u8]>,
                    &mut out,
                    GIT_TIMEOUT,
                )
                .await
                .unwrap();
            (piped.exit_code, String::from_utf8(out.buf).unwrap())
        }
    };
    // Its user, its limits, and nothing of the server's.
    assert_eq!(run("id -u; id -g").await.1, "60317\n60317\n");
    assert_eq!(
        run("cat /proc/self/status | grep -c '^CapEff:\t0000000000000000$'")
            .await
            .1,
        "1\n"
    );
    assert_eq!(run("test -e /var/run/docker.sock || test -e /host || test -n \"$HINOKO_AGENT_TOKEN\"; echo $?").await.1, "1\n");
    assert_eq!(run("git branch --show-current").await.1, "ai/fix-login\n");
    // A core.fsmonitor of the clone runs in the container, as its user.
    run("git config core.fsmonitor 'id -u > /tmp/who; false'; echo new > new.txt; echo changed >> README").await;
    let AgentReply::WorkspaceStatus { status } = workspaces
        .answer(AgentRequest::WorkspaceStatus { workspace: id })
        .await
    else {
        panic!("no status");
    };
    assert_eq!(run("cat /tmp/who").await.1, "60317\n");
    assert_eq!(status.branch.as_deref(), Some("ai/fix-login"));
    assert!(status.head.is_some());
    let changes: Vec<(&str, FileChange)> = status
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.change))
        .collect();
    assert_eq!(
        changes,
        [
            ("README", FileChange::Modified),
            ("new.txt", FileChange::Untracked)
        ]
    );
    let AgentReply::WorkspaceDiff { diff } = workspaces
        .answer(AgentRequest::WorkspaceDiff { workspace: id })
        .await
    else {
        panic!("no diff");
    };
    assert!(
        diff.patch.contains("+changed") && diff.patch.contains("+++ b/new.txt"),
        "{}",
        diff.patch
    );
    // The diff left the index alone.
    assert_eq!(run("git diff --cached --name-only").await.1, "");
    let reply = workspaces
        .answer(AgentRequest::WorkspaceCommit {
            workspace: id,
            message: "Fix the login\n".into(),
        })
        .await;
    let AgentReply::WorkspaceStatus { status } = reply else {
        panic!("{reply:?}");
    };
    assert!(status.files.is_empty());
    assert_eq!(status.head.unwrap().summary, "Fix the login");
    assert_eq!(
        run("git log -1 --format=%an%n%ae%n%cn").await.1,
        "Ada\nada@example.com\nAda\n"
    );
    let reply = workspaces
        .answer(AgentRequest::WorkspaceCommit {
            workspace: id,
            message: "Again".into(),
        })
        .await;
    assert!(
        matches!(
            reply,
            AgentReply::Error {
                code: AgentError::NothingToCommit,
                ..
            }
        ),
        "{reply:?}"
    );
    // Stopped, then started again: the clone stays.
    let reply = workspaces
        .answer(AgentRequest::StopWorkspace { workspace: id })
        .await;
    assert_eq!(info(reply), WorkspaceInfo { id, running: false });
    let reply = workspaces
        .answer(AgentRequest::WorkspaceDiff { workspace: id })
        .await;
    assert!(
        matches!(
            reply,
            AgentReply::Error {
                code: AgentError::WorkspaceStopped,
                ..
            }
        ),
        "{reply:?}"
    );
    assert_eq!(
        workspaces.list(&[id]).await.unwrap(),
        [WorkspaceInfo { id, running: false }]
    );
    let reply = workspaces
        .answer(AgentRequest::StartWorkspace {
            workspace: id,
            spec: Box::new(spec.clone()),
        })
        .await;
    assert_eq!(info(reply), WorkspaceInfo { id, running: true });
    assert_eq!(run("cat new.txt").await.1, "new\n");
    // Its container removed alone, then made again from the spec.
    let reply = workspaces
        .answer(AgentRequest::RemoveWorkspace {
            workspace: id,
            delete_files: false,
        })
        .await;
    assert!(matches!(reply, AgentReply::Deleted), "{reply:?}");
    let folder = PathBuf::from("/data/var/lib/hinoko/workspaces").join(id.to_string());
    assert!(folder.join("repo/new.txt").exists());
    let reply = workspaces
        .answer(AgentRequest::StartWorkspace {
            workspace: id,
            spec: Box::new(spec),
        })
        .await;
    assert_eq!(info(reply), WorkspaceInfo { id, running: true });
    // Unknown to the hub: its container goes, its folder stays.
    assert_eq!(workspaces.list(&[]).await.unwrap(), []);
    assert!(
        docker
            .details(&workspace_container(id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(folder.is_dir());
    let reply = workspaces
        .answer(AgentRequest::RemoveWorkspace {
            workspace: id,
            delete_files: true,
        })
        .await;
    assert!(matches!(reply, AgentReply::Deleted), "{reply:?}");
    assert!(!folder.exists());
}
