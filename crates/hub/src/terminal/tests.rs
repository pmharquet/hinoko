use super::*;

#[tokio::test]
async fn a_hub_with_terminals_off_refuses_them_all() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(50))
        .connect_lazy("postgres://invalid@127.0.0.1:1/none")
        .unwrap();
    let path = "/servers/00000000-0000-4000-8000-000000000001/terminal";
    let body = |terminal: bool| {
        let state = AppState::new(pool.clone(), false).with_terminal(terminal);
        let app = router(state.clone()).with_state(state);
        async move {
            let request = Request::get(path).body(Body::empty()).unwrap();
            let answer = app.oneshot(request).await.unwrap();
            let status = answer.status();
            let bytes = axum::body::to_bytes(answer.into_body(), 4096)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    let (status, text) = body(false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("terminal_disabled"), "{text}");
    // On, the request goes on to the next checks, which refuse it for
    // another reason (the browser's origin).
    let (_, text) = body(true).await;
    assert!(!text.contains("terminal_disabled"), "{text}");
}

#[test]
fn limits_terminals_per_server() {
    let terminals = Arc::new(Terminals::default());
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let mut open: Vec<_> = (0..MAX_PER_SERVER)
        .map(|_| terminals.register(a).unwrap())
        .collect();
    assert!(terminals.register(a).is_none());
    assert!(
        terminals.register(b).is_some(),
        "other servers are not counted"
    );
    open.pop();
    assert!(
        terminals.register(a).is_some(),
        "a closed one frees its place"
    );
}

#[test]
fn routes_only_the_server_s_own_terminals() {
    let terminals = Arc::new(Terminals::default());
    let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
    let mut terminal = terminals.register(server).unwrap();
    terminals.deliver(other, terminal.id, FromAgent::Output(b"spoofed".to_vec()));
    terminals.deliver(server, terminal.id, FromAgent::Output(b"ls".to_vec()));
    assert_eq!(
        terminal.events.try_recv(),
        Ok(FromAgent::Output(b"ls".to_vec()))
    );
    assert!(terminal.events.try_recv().is_err());
}

#[test]
fn drops_a_terminal_flooded_beyond_its_window() {
    let terminals = Arc::new(Terminals::default());
    let server = Uuid::new_v4();
    let mut terminal = terminals.register(server).unwrap();
    for _ in 0..TERMINAL_WINDOW + 3 {
        terminals.deliver(server, terminal.id, FromAgent::Output(vec![b'y']));
    }
    let mut received = 0;
    while let Ok(event) = terminal.events.try_recv() {
        assert_eq!(event, FromAgent::Output(vec![b'y']));
        received += 1;
    }
    assert_eq!(received, TERMINAL_WINDOW + 2);
    assert!(terminal.events.is_closed(), "the sender is gone");
}

/// The relay between a WebSocket client and a fake agent.
mod relay {
    use std::net::SocketAddr;

    use futures_util::{SinkExt, StreamExt};
    use hinoko_protocol::Preferences;
    use sqlx::postgres::PgPoolOptions;
    use tokio::net::TcpStream;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message as Ws};

    use super::*;

    type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

    /// Where the test's terminal runs: what the routes pick.
    #[derive(Deserialize)]
    struct TestOpening {
        container: Option<String>,
        attach: Option<WorkspaceSession>,
        project: Option<Uuid>,
    }

    struct Hub {
        state: AppState,
        server_id: Uuid,
        link: Arc<AgentLink>,
        /// What the hub sends the agent.
        agent: mpsc::UnboundedReceiver<HubMessage>,
        addr: SocketAddr,
    }

    /// A hub with one connected agent, serving the relay without the
    /// session check (its database never answers: what needs it fails).
    async fn hub() -> Hub {
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://invalid@127.0.0.1:1/none")
            .unwrap();
        let state = AppState::new(pool, false);
        let server_id = Uuid::new_v4();
        let (outgoing, agent) = mpsc::unbounded_channel();
        let link = Arc::new(AgentLink::new(outgoing));
        state.attach_agent(server_id, link.clone());
        let user = CurrentUser {
            id: Uuid::new_v4(),
            username: "pol".into(),
            role: hinoko_protocol::AccountRole::Admin,
            preferences: Preferences::default(),
            session_id: Uuid::new_v4(),
        };
        let app = Router::new()
            .route(
                "/terminal",
                get(
                    move |State(state): State<AppState>,
                          Query(opening): Query<TestOpening>,
                          ws: WebSocketUpgrade| {
                        let user = user.clone();
                        let shell = Shell {
                            server_id,
                            container: opening.container,
                            attach: opening.attach,
                            project: opening.project,
                        };
                        async move {
                            ws.on_upgrade(move |socket| {
                                relay(socket, state, shell, user, (100, 30))
                            })
                        }
                    },
                ),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        Hub {
            state,
            server_id,
            link,
            agent,
            addr,
        }
    }

    async fn browser(hub: &Hub) -> Client {
        browser_at(hub, "/terminal").await
    }

    async fn browser_at(hub: &Hub, path: &str) -> Client {
        let url = format!("ws://{}{path}", hub.addr);
        tokio_tungstenite::connect_async(url).await.unwrap().0
    }

    async fn next<T>(future: impl Future<Output = Option<T>>) -> T {
        tokio::time::timeout(Duration::from_secs(5), future)
            .await
            .expect("timed out")
            .expect("ended")
    }

    /// The `Ended` event the client gets, then the end of the connection.
    async fn end_of(client: &mut Client) -> TerminalEvent {
        let Ws::Text(text) = next(client.next()).await.unwrap() else {
            panic!("not text");
        };
        assert!(matches!(next(client.next()).await, Ok(Ws::Close(_))));
        serde_json::from_str(&text).unwrap()
    }

    async fn opened(hub: &mut Hub) -> Uuid {
        match next(hub.agent.recv()).await {
            HubMessage::TerminalOpen {
                session,
                cols: 100,
                rows: 30,
                container: None,
                attach: None,
            } => session,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn relays_between_the_browser_and_the_agent() {
        let mut hub = hub().await;
        let mut client = browser(&hub).await;
        let session = opened(&mut hub).await;
        let terminals = hub.state.terminals.clone();
        terminals.deliver(hub.server_id, session, FromAgent::Opened);
        terminals.deliver(hub.server_id, session, FromAgent::Output(b"$ ".to_vec()));
        assert_eq!(next(client.next()).await.unwrap(), Ws::binary(&b"$ "[..]));

        // An ack per output message reaches the agent, no more.
        for _ in 0..2 {
            client.send(Ws::text(r#"{"type":"ack"}"#)).await.unwrap();
        }
        client.send(Ws::binary(&b"top\r"[..])).await.unwrap();
        assert!(
            matches!(next(hub.agent.recv()).await, HubMessage::TerminalAck { session: s } if s == session)
        );
        assert!(matches!(
            next(hub.agent.recv()).await,
            HubMessage::TerminalInput { data, .. } if data == b"top\r"
        ));

        client
            .send(Ws::text(r#"{"type":"resize","cols":5000,"rows":0}"#))
            .await
            .unwrap();
        assert!(matches!(
            next(hub.agent.recv()).await,
            HubMessage::TerminalResize {
                cols: MAX_COLS,
                rows: 1,
                ..
            }
        ));

        let exit = FromAgent::Exit {
            exit_code: Some(0),
            error: None,
        };
        terminals.deliver(hub.server_id, session, exit);
        assert_eq!(
            end_of(&mut client).await,
            TerminalEvent::Ended {
                reason: TerminalEnd::Exited,
                exit_code: Some(0),
                detail: None
            }
        );
        assert!(
            matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
        );
        assert!(terminals.lock().is_empty());
    }

    #[tokio::test]
    async fn tells_why_the_shell_did_not_start() {
        let mut hub = hub().await;
        let mut client = browser(&hub).await;
        let session = opened(&mut hub).await;
        let exit = FromAgent::Exit {
            exit_code: None,
            error: Some("cannot start /bin/sh".into()),
        };
        hub.state.terminals.deliver(hub.server_id, session, exit);
        assert_eq!(
            end_of(&mut client).await,
            TerminalEvent::Ended {
                reason: TerminalEnd::Failed,
                exit_code: None,
                detail: Some("cannot start /bin/sh".into())
            }
        );
    }

    #[tokio::test]
    async fn closing_the_browser_closes_the_terminal() {
        let mut hub = hub().await;
        let mut client = browser(&hub).await;
        let session = opened(&mut hub).await;
        client.close(None).await.unwrap();
        assert!(
            matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
        );
    }

    #[tokio::test]
    async fn ends_when_the_server_goes_offline() {
        let mut hub = hub().await;
        let mut client = browser(&hub).await;
        opened(&mut hub).await;
        hub.link.close();
        assert_eq!(end_of(&mut client).await, ended(TerminalEnd::ServerOffline));
    }

    #[tokio::test]
    async fn an_agent_that_refuses_terminals_gets_none() {
        let mut hub = hub().await;
        let can = crate::proxy::Capabilities {
            terminal_off: true,
            ..Default::default()
        };
        crate::proxy::announced(&hub.state, hub.server_id, can);
        let mut client = browser(&hub).await;
        assert_eq!(end_of(&mut client).await, ended(TerminalEnd::Disabled));
        assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");
    }

    #[tokio::test]
    async fn opens_a_shell_in_a_container_only_on_an_agent_that_can() {
        let mut hub = hub().await;
        // An older agent would open the server's shell instead.
        let mut client = browser_at(&hub, "/terminal?container=web").await;
        assert_eq!(end_of(&mut client).await, ended(TerminalEnd::AgentOutdated));
        assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");

        let can = crate::proxy::Capabilities {
            container_tools: true,
            ..Default::default()
        };
        crate::proxy::announced(&hub.state, hub.server_id, can);
        let mut client = browser_at(&hub, "/terminal?container=web").await;
        let session = match next(hub.agent.recv()).await {
            HubMessage::TerminalOpen {
                session,
                container: Some(container),
                ..
            } if container == "web" => session,
            other => panic!("{other:?}"),
        };
        // The server's own shell is still the default.
        let mut server = browser(&hub).await;
        opened(&mut hub).await;
        server.close(None).await.unwrap();
        next(hub.agent.recv()).await;
        client.close(None).await.unwrap();
        assert!(
            matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
        );
    }

    #[tokio::test]
    async fn attaches_to_a_workspace_s_session_only_on_an_agent_that_runs_them() {
        let mut hub = hub().await;
        let tools = crate::proxy::Capabilities {
            container_tools: true,
            ..Default::default()
        };
        crate::proxy::announced(&hub.state, hub.server_id, tools);
        let path = "/terminal?container=hinoko-workspace-1&attach=agent";
        // An older agent would open a shell in the container instead.
        let mut client = browser_at(&hub, path).await;
        assert_eq!(end_of(&mut client).await, ended(TerminalEnd::AgentOutdated));
        assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");

        let can = crate::proxy::Capabilities {
            workspaces: true,
            ..tools
        };
        crate::proxy::announced(&hub.state, hub.server_id, can);
        let mut client = browser_at(&hub, path).await;
        let session = match next(hub.agent.recv()).await {
            HubMessage::TerminalOpen {
                session,
                container: Some(container),
                attach: Some(WorkspaceSession::Agent),
                ..
            } if container == "hinoko-workspace-1" => session,
            other => panic!("{other:?}"),
        };
        client.close(None).await.unwrap();
        assert!(
            matches!(next(hub.agent.recv()).await, HubMessage::TerminalClose { session: s } if s == session)
        );
    }

    #[tokio::test]
    async fn journals_a_workspace_s_terminal_with_its_project_and_session() {
        let project = Uuid::new_v4();
        let shell = Shell {
            server_id: Uuid::new_v4(),
            container: Some("hinoko-workspace-1".into()),
            attach: Some(WorkspaceSession::Shell),
            project: Some(project),
        };
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://invalid@127.0.0.1:1/none")
            .unwrap();
        let state = AppState::new(pool, false);
        let entry = opened_entry(&state, &shell, Uuid::new_v4()).await;
        assert_eq!(entry.project.and_then(|p| p.id), Some(project));
        assert_eq!(entry.details["container"], "hinoko-workspace-1");
        assert_eq!(entry.details["session"], "shell");
    }

    #[tokio::test]
    async fn refuses_an_offline_server_or_one_terminal_too_many() {
        let mut hub = hub().await;
        let open: Vec<_> = (0..MAX_PER_SERVER)
            .map(|_| hub.state.terminals.register(hub.server_id).unwrap())
            .collect();
        let mut client = browser(&hub).await;
        assert_eq!(end_of(&mut client).await, ended(TerminalEnd::TooMany));
        drop(open);

        hub.state.detach_agent(hub.server_id, &hub.link);
        let mut client = browser(&hub).await;
        assert_eq!(end_of(&mut client).await, ended(TerminalEnd::ServerOffline));
        assert!(hub.agent.try_recv().is_err(), "nothing sent to the agent");
    }
}
