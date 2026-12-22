use super::*;

/// Each attach starts tmux's server without the marker before the
/// client, which carries it: a server killed in the container comes back
/// without it, and its sessions outlive the next terminal.
#[cfg(unix)]
#[test]
fn attaches_to_a_server_started_without_the_marker() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("hinoko-attach-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("calls");
    let tmux = dir.join("tmux");
    std::fs::write(
        &tmux,
        format!(
            "#!/bin/sh\necho \"marker=${{HINOKO_TERMINAL-}} $*\" >> {}\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&tmux, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cmd = command(Some(WorkspaceSession::Agent));
    let args: Vec<&str> = cmd
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    for _ in 0..2 {
        let status = std::process::Command::new(args[0])
            .args(&args[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env(MARKER, "t1")
            .status()
            .unwrap();
        assert!(status.success());
    }
    let calls = std::fs::read_to_string(&log).unwrap();
    let calls: Vec<&str> = calls.lines().collect();
    let start = "marker= start-server ; set-option -g exit-empty off";
    let attach = format!("marker=t1 new-session -A -s agent -c /workspace {AGENT_SESSION}");
    assert_eq!(calls, [start, &attach, start, &attach]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_disabled_agent_refuses_every_terminal() {
    let (out, mut rx) = mpsc::unbounded_channel();
    let fs = HostFs::new("/".into());
    let mut terminals = Terminals::new(fs.clone(), Docker::new(fs), out, false);
    for container in [None, Some("web".to_owned())] {
        let id = Uuid::new_v4();
        terminals.open(id, 80, 24, container, None);
        assert!(matches!(
            rx.try_recv(),
            Ok(AgentMessage::TerminalExit { session, error: Some(_), .. }) if session == id
        ));
    }
    assert!(terminals.sessions.is_empty());
}

#[test]
fn reads_root_s_shell_and_home() {
    let passwd = "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      root:x:0:0:root:/root:/bin/bash\n";
    assert_eq!(root_entry(passwd), (Some("/bin/bash"), Some("/root")));
    assert_eq!(root_entry("root:x:0:0::/:\n"), (None, Some("/")));
    assert_eq!(root_entry("rooter:x:0:0::/r:/bin/zsh\n"), (None, None));
    assert_eq!(root_entry(""), (None, None));
}

#[test]
fn refuses_shells_that_cannot_log_in() {
    let root = std::env::temp_dir().join(format!("hinoko-shells-{}", Uuid::new_v4()));
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("bin/zsh"), "").unwrap();
    std::fs::write(root.join("bin/false"), "").unwrap();
    assert!(usable_shell(&root, "/bin/zsh"));
    assert!(!usable_shell(&root, "/bin/fish"), "missing");
    assert!(!usable_shell(&root, "/bin/false"));
    assert!(!usable_shell(&root, "/usr/sbin/nologin"));

    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(
        root.join("etc/passwd"),
        "root:x:0:0:root:/var/root:/bin/fish\n",
    )
    .unwrap();
    assert_eq!(
        login_shell(&root),
        ("/bin/sh".to_owned(), "/var/root".to_owned())
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[cfg(unix)]
mod shell {
    use std::time::Duration;

    use super::*;

    /// The output of a terminal until `until` shows up in it, acknowledging
    /// each message; `None` when the shell exits first (with its code).
    async fn read_until(
        terminals: &Terminals,
        rx: &mut mpsc::UnboundedReceiver<AgentMessage>,
        id: Uuid,
        until: &str,
    ) -> Result<String, Option<i32>> {
        let mut text = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !text.contains(until) {
            let message = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .unwrap_or_else(|_| panic!("no {until:?} in {text:?}"))
                .expect("channel open");
            match message {
                AgentMessage::TerminalOutput { session, data } if session == id => {
                    text.push_str(&String::from_utf8_lossy(&data));
                    terminals.ack(id);
                }
                AgentMessage::TerminalExit {
                    session, exit_code, ..
                } if session == id => return Err(exit_code),
                _ => {}
            }
        }
        Ok(text)
    }

    fn terminals() -> (Terminals, mpsc::UnboundedReceiver<AgentMessage>) {
        let (out, rx) = mpsc::unbounded_channel();
        let fs = HostFs::new("/".into());
        (Terminals::new(fs.clone(), Docker::new(fs), out, true), rx)
    }

    #[tokio::test]
    async fn runs_a_shell_in_a_terminal() {
        let (mut terminals, mut rx) = terminals();
        let id = Uuid::new_v4();
        terminals.open(id, 100, 30, None, None);
        assert!(matches!(
            rx.recv().await,
            Some(AgentMessage::TerminalOpened { session }) if session == id
        ));
        terminals.input(id, b"stty size; echo \"term=$TERM\"\n".to_vec());
        let text = read_until(&terminals, &mut rx, id, "term=xterm-256color")
            .await
            .unwrap();
        assert!(text.contains("30 100"), "{text}");

        // Before its prompt, readline reads the size and writes it back: a
        // resize in between is undone until it comes again, which a
        // `stty size` sent right after it may not wait for. So wait for
        // the prompt, which the quotes keep the echoed line from matching.
        terminals.input(id, b"PS1='r''dy> '\n".to_vec());
        read_until(&terminals, &mut rx, id, "rdy> ").await.unwrap();

        terminals.resize(id, 120, 40);
        terminals.input(id, b"stty size\n".to_vec());
        read_until(&terminals, &mut rx, id, "40 120").await.unwrap();

        terminals.input(id, b"exit 3\n".to_vec());
        let exit = read_until(&terminals, &mut rx, id, "never printed").await;
        assert_eq!(exit, Err(Some(3)));
    }

    #[tokio::test]
    async fn a_resize_undone_by_the_shell_comes_again() {
        let (mut terminals, mut rx) = terminals();
        let id = Uuid::new_v4();
        terminals.open(id, 100, 30, None, None);
        assert!(matches!(
            rx.recv().await,
            Some(AgentMessage::TerminalOpened { session }) if session == id
        ));
        // Like readline, puts the old size back once after the resize,
        // then prints "restored" once the new size is back. The octal
        // escapes keep the echoed line from matching.
        terminals.input(
                id,
                br#"sh -c 'back() { trap check WINCH; stty rows 30 cols 100; }; check() { [ "$(stty size)" = "40 120" ] && printf "res\164ored\n"; }; trap back WINCH; printf "arm\145d\n"; while :; do sleep 0.05; done'
"#
                .to_vec(),
            );
        read_until(&terminals, &mut rx, id, "armed").await.unwrap();

        terminals.resize(id, 120, 40);
        read_until(&terminals, &mut rx, id, "restored")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn closing_a_terminal_ends_its_shell() {
        let (mut terminals, mut rx) = terminals();
        let id = Uuid::new_v4();
        terminals.open(id, 80, 24, None, None);
        // A foreground program, as a user would run. The quotes keep the
        // echoed command line from matching.
        terminals.input(id, b"echo \"p\"\"id=$$ re\"\"ady\"; sleep 600\n".to_vec());
        let text = read_until(&terminals, &mut rx, id, "ready").await.unwrap();
        let pid: u32 = text
            .split("pid=")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("no pid in {text:?}"));
        let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
        assert!(proc.exists());

        terminals.close(id);
        let deadline = std::time::Instant::now() + HANGUP_GRACE + Duration::from_secs(3);
        // Gone, or a zombie until reaped: either way no longer running.
        while proc.exists()
            && !std::fs::read_to_string(proc.join("stat")).is_ok_and(|s| s.contains(") Z"))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "shell {pid} still running"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Docker as far as a container's terminal needs it: a shell in
    /// `web` that echoes each line it gets and exits with 3 on `exit`; a
    /// shell in `chatty` that prints until it is hung up; `stopped` is not
    /// running. What it was asked is kept.
    mod fake {
        use std::{convert::Infallible, path::PathBuf, sync::Mutex};

        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::{
            Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
        };
        use hyper_util::rt::TokioIo;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixListener,
        };

        use super::*;

        #[derive(Default)]
        pub struct Asked(Mutex<Vec<(String, String)>>);

        impl Asked {
            /// The requests so far: method and path, then the body.
            pub fn all(&self) -> Vec<(String, String)> {
                self.0.lock().unwrap().clone()
            }
        }

        pub fn docker() -> (Docker, Arc<Asked>) {
            let dir = std::env::temp_dir().join(format!("hinoko-fake-docker-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let socket: PathBuf = dir.join("docker.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let asked = Arc::new(Asked::default());
            let kept = asked.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let asked = kept.clone();
                    let service = service_fn(move |request| answer(asked.clone(), request));
                    tokio::spawn(
                        http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades(),
                    );
                }
            });
            (Docker::at(socket), asked)
        }

        async fn answer(
            asked: Arc<Asked>,
            mut request: Request<Incoming>,
        ) -> Result<Response<Full<Bytes>>, Infallible> {
            let call = format!("{} {}", request.method(), request.uri());
            let upgrade = hyper::upgrade::on(&mut request);
            let body = request.into_body().collect().await.unwrap().to_bytes();
            // Execs are numbered by container, from 1.
            let execs = {
                let mut all = asked.0.lock().unwrap();
                all.push((call.clone(), String::from_utf8_lossy(&body).into_owned()));
                all.iter().filter(|(c, _)| *c == call).count()
            };
            let json = |status: u16, body: String| {
                Ok(Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap())
            };
            match call.as_str() {
                "POST /containers/web/exec" => json(201, format!(r#"{{"Id":"exec{execs}"}}"#)),
                "POST /containers/stopped/exec" => {
                    json(409, r#"{"message":"container 4f1c is not running"}"#.into())
                }
                "POST /exec/exec1/start" => {
                    tokio::spawn(async move {
                        let mut terminal = TokioIo::new(upgrade.await.unwrap());
                        terminal.write_all(b"$ ").await.unwrap();
                        let (mut buf, mut line) = ([0; 1024], Vec::new());
                        while let Ok(n @ 1..) = terminal.read(&mut buf).await {
                            line.extend_from_slice(&buf[..n]);
                            while let Some(end) = line.iter().position(|b| *b == b'\n') {
                                let said: Vec<u8> = line.drain(..=end).collect();
                                if said == b"exit\n" {
                                    return;
                                }
                                terminal.write_all(b"echo: ").await.unwrap();
                                terminal.write_all(&said).await.unwrap();
                            }
                        }
                    });
                    Ok(Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "Upgrade")
                        .header("upgrade", "tcp")
                        .body(Full::default())
                        .unwrap())
                }
                "GET /exec/exec1/json" => json(200, r#"{"Running":false,"ExitCode":3}"#.into()),
                "POST /exec/exec2/start" => json(200, String::new()),
                "POST /containers/chatty/exec" => json(201, format!(r#"{{"Id":"chatty{execs}"}}"#)),
                "POST /exec/chatty1/start" => {
                    tokio::spawn(async move {
                        let mut terminal = TokioIo::new(upgrade.await.unwrap());
                        while terminal.write_all(b"tick\n").await.is_ok() {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    });
                    Ok(Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "Upgrade")
                        .header("upgrade", "tcp")
                        .body(Full::default())
                        .unwrap())
                }
                "GET /exec/chatty1/json" => json(200, r#"{"Running":true,"ExitCode":null}"#.into()),
                "POST /exec/chatty2/start" => json(200, String::new()),
                call if call.starts_with("POST /exec/exec1/resize") => json(201, String::new()),
                _ => json(404, r#"{"message":"page not found"}"#.into()),
            }
        }
    }

    fn in_containers() -> (
        Terminals,
        mpsc::UnboundedReceiver<AgentMessage>,
        Arc<fake::Asked>,
    ) {
        let (out, rx) = mpsc::unbounded_channel();
        let (docker, asked) = fake::docker();
        (
            Terminals::new(HostFs::new("/".into()), docker, out, true),
            rx,
            asked,
        )
    }

    #[tokio::test]
    async fn runs_a_shell_in_a_container() {
        let (mut terminals, mut rx, asked) = in_containers();
        let id = Uuid::new_v4();
        terminals.open(id, 100, 30, Some("web".into()), None);
        assert!(matches!(
            rx.recv().await,
            Some(AgentMessage::TerminalOpened { session }) if session == id
        ));
        read_until(&terminals, &mut rx, id, "$ ").await.unwrap();
        terminals.input(id, b"hi\n".to_vec());
        read_until(&terminals, &mut rx, id, "echo: hi")
            .await
            .unwrap();
        terminals.resize(id, 120, 40);
        terminals.input(id, b"exit\n".to_vec());
        let exit = read_until(&terminals, &mut rx, id, "never printed").await;
        assert_eq!(exit, Err(Some(3)));

        let asked = asked.all();
        let (_, created) = &asked[0];
        let created: serde_json::Value = serde_json::from_str(created).unwrap();
        assert_eq!(created["Tty"], true);
        assert_eq!(created["ConsoleSize"], serde_json::json!([30, 100]));
        assert_eq!(
            created["Cmd"],
            serde_json::json!(["/bin/sh", "-c", CONTAINER_SHELL])
        );
        assert!(
            created["Env"]
                .as_array()
                .unwrap()
                .contains(&format!("HINOKO_TERMINAL={id}").into())
        );
        let calls: Vec<_> = asked.iter().map(|(call, _)| call.as_str()).collect();
        assert!(
            calls.contains(&"POST /exec/exec1/resize?h=40&w=120"),
            "{calls:?}"
        );
        // It exited by itself: nothing to hang up.
        assert!(!calls.contains(&"POST /exec/exec2/start"));
    }

    #[tokio::test]
    async fn closing_a_container_terminal_ends_its_processes() {
        let (mut terminals, mut rx, asked) = in_containers();
        let id = Uuid::new_v4();
        terminals.open(id, 80, 24, Some("web".into()), None);
        read_until(&terminals, &mut rx, id, "$ ").await.unwrap();
        terminals.close(id);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let hang_up = loop {
            let asked = asked.all();
            if asked
                .iter()
                .any(|(call, _)| call == "POST /exec/exec2/start")
            {
                break asked;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "not hung up: {asked:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let (_, created) = hang_up
            .iter()
            .filter(|(call, _)| call == "POST /containers/web/exec")
            .nth(1)
            .unwrap();
        let created: serde_json::Value = serde_json::from_str(created).unwrap();
        assert_eq!(
            created["Cmd"],
            serde_json::json!(["/bin/sh", "-c", HANG_UP, "sh", id.to_string()])
        );
        assert!(rx.try_recv().is_err(), "closed: nothing more told");
    }

    #[tokio::test]
    async fn a_container_shell_whose_hub_is_gone_is_hung_up() {
        let (mut terminals, mut rx, asked) = in_containers();
        let id = Uuid::new_v4();
        terminals.open(id, 80, 24, Some("chatty".into()), None);
        read_until(&terminals, &mut rx, id, "tick").await.unwrap();
        // The hub is gone while the shell prints: its output can no
        // longer be sent, and the shell still runs.
        drop(rx);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !asked
            .all()
            .iter()
            .any(|(call, _)| call == "POST /exec/chatty2/start")
        {
            assert!(
                std::time::Instant::now() < deadline,
                "not hung up: {:?}",
                asked.all()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let asked = asked.all();
        let (_, created) = asked
            .iter()
            .filter(|(call, _)| call == "POST /containers/chatty/exec")
            .nth(1)
            .unwrap();
        let created: serde_json::Value = serde_json::from_str(created).unwrap();
        assert_eq!(
            created["Cmd"],
            serde_json::json!(["/bin/sh", "-c", HANG_UP, "sh", id.to_string()])
        );
        // The terminal is still open: only its shell's output ended.
        drop(terminals);
    }

    #[tokio::test]
    async fn says_why_a_container_shell_cannot_open() {
        let (mut terminals, mut rx, _) = in_containers();
        let id = Uuid::new_v4();
        terminals.open(id, 80, 24, Some("stopped".into()), None);
        match rx.recv().await {
            Some(AgentMessage::TerminalExit {
                session,
                exit_code: None,
                error: Some(error),
            }) if session == id => assert!(error.contains("is not running"), "{error}"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn output_waits_for_acks() {
        let (mut terminals, mut rx) = terminals();
        let id = Uuid::new_v4();
        terminals.open(id, 80, 24, None, None);
        assert!(matches!(
            rx.recv().await,
            Some(AgentMessage::TerminalOpened { .. })
        ));
        terminals.input(id, b"yes hinoko\n".to_vec());
        // Without acks, the window's worth of messages arrives, then nothing.
        let mut received = 0;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
        {
            if matches!(message, AgentMessage::TerminalOutput { .. }) {
                received += 1;
            }
        }
        assert_eq!(received, TERMINAL_WINDOW);
        terminals.ack(id);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), rx.recv()).await,
            Ok(Some(AgentMessage::TerminalOutput { .. }))
        ));
        terminals.close(id);
    }
}
