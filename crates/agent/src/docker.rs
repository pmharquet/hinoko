//! The server's Docker Engine, through its API on the unix socket.
//!
//! The socket is `HINOKO_DOCKER_SOCKET` when set, a path seen from the agent;
//! otherwise the server's `/var/run/docker.sock`, or its `/run/docker.sock`
//! when `/var/run` is a link to `/run` (an absolute link leads out of the
//! mounted root).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fmt::Write as _,
    path::PathBuf,
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use hinoko_protocol::{
    AgentError, ComposeDisk, ContainerAction, ContainerHealth, ContainerInfo, ContainerPort,
    ContainerState, DockerDiskShare, DockerDiskUsage, LogLine, LogSource, MAX_LOG_TAIL,
    PrunedImages, Timestamp, is_container_name,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Incoming};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::files::{Failure, HostFs};

/// Longest wait for Docker to answer a quick request (list, inspect, logs).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest wait for a start, stop or restart: stopping waits for the
/// container's own stop timeout before killing it.
pub const ACTION_TIMEOUT: Duration = Duration::from_secs(180);
/// Longest wait for Docker to prune unused images: it deletes them one by one.
pub const PRUNE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Longest wait for Docker's disk use: it measures every volume.
const DISK_USAGE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Largest answer read whole, in bytes.
const MAX_ANSWER: usize = 16 << 20;
/// Containers inspected at once while listing.
const INSPECT_AT_ONCE: usize = 8;
/// Longest log line kept, in bytes; the rest is cut.
const MAX_LINE: usize = 16 << 10;
/// Largest frame of a multiplexed log accepted (Docker splits long lines at 16 KiB).
const MAX_FRAME: usize = 1 << 20;
/// Largest event of Docker's accepted (its labels make most of it).
const MAX_EVENT: usize = 1 << 20;
/// Compose's labels on the containers it creates.
const PROJECT_LABEL: &str = "com.docker.compose.project";
const SERVICE_LABEL: &str = "com.docker.compose.service";
const WORKING_DIR_LABEL: &str = "com.docker.compose.project.working_dir";

#[derive(Debug, Clone)]
pub struct Docker {
    /// `HINOKO_DOCKER_SOCKET`.
    socket: Option<PathBuf>,
    fs: HostFs,
}

/// A connection to Docker: a unix socket, or anything else in tests.
trait Io: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Io for T {}

/// Keeps a request's connection open while its answer is read.
pub struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Docker {
    pub fn new(fs: HostFs) -> Self {
        let socket = std::env::var("HINOKO_DOCKER_SOCKET")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self { socket, fs }
    }

    /// Docker behind another socket, for tests.
    #[cfg(all(test, unix))]
    pub fn at(socket: PathBuf) -> Self {
        Self {
            socket: Some(socket),
            fs: HostFs::new("/".into()),
        }
    }

    /// Where the socket is, seen from the agent.
    pub fn socket(&self) -> PathBuf {
        if let Some(socket) = &self.socket {
            return socket.clone();
        }
        let candidates = ["var/run/docker.sock", "run/docker.sock"].map(|p| self.fs.root().join(p));
        candidates
            .iter()
            .find(|p| p.exists())
            .unwrap_or(&candidates[0])
            .clone()
    }

    #[cfg(unix)]
    async fn connect(&self) -> std::io::Result<Box<dyn Io>> {
        Ok(Box::new(
            tokio::net::UnixStream::connect(self.socket()).await?,
        ))
    }

    #[cfg(not(unix))]
    async fn connect(&self) -> std::io::Result<Box<dyn Io>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Docker is reached through a unix socket",
        ))
    }

    /// Sends a request on a new connection, which stays open as long as the
    /// returned `Connection`.
    async fn send(
        &self,
        method: Method,
        path: &str,
    ) -> Result<(Response<Incoming>, Connection), Failure> {
        self.send_json(method, path, None).await
    }

    /// Sends a request with a JSON body, if any (see `send`).
    async fn send_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(Response<Incoming>, Connection), Failure> {
        tracing::trace!(%method, path, "Docker request");
        let io = self.connect().await.map_err(|err| {
            Failure::new(
                AgentError::NoDocker,
                format!("{}: {err}", self.socket().display()),
            )
        })?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(broken)?;
        let connection = Connection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, "docker");
        if body.is_some() {
            request = request.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        let body = body.map(|b| Bytes::from(b.to_string())).unwrap_or_default();
        let request = request
            .body(Full::new(body))
            .map_err(|err| Failure::new(AgentError::Other, err.to_string()))?;
        let response = sender.send_request(request).await.map_err(broken)?;
        Ok((response, connection))
    }

    /// A request whose whole answer is read; refused ones become failures.
    async fn call(
        &self,
        method: Method,
        path: &str,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), Failure> {
        self.call_json(method, path, None, timeout).await
    }

    /// A request with a JSON body, if any (see `call`).
    async fn call_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), Failure> {
        let answer = async {
            let (response, _connection) = self.send_json(method, path, body).await?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map_err(|err| Failure::new(AgentError::Docker, err.to_string()))?
                .to_bytes();
            Ok((status, body))
        };
        let (status, body) = tokio::time::timeout(timeout, answer)
            .await
            .map_err(|_| Failure::new(AgentError::Docker, "Docker did not answer in time"))??;
        if status.is_success() || status == StatusCode::NOT_MODIFIED {
            Ok((status, body))
        } else {
            Err(refused(status, &body))
        }
    }

    pub(crate) async fn json<T: DeserializeOwned>(&self, path: &str) -> Result<T, Failure> {
        let (_, body) = self.call(Method::GET, path, ANSWER_TIMEOUT).await?;
        serde_json::from_slice(&body)
            .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))
    }

    async fn inspect(&self, container: &str) -> Result<Inspect, Failure> {
        if !is_container_name(container) {
            return Err(Failure::new(
                AgentError::NotFound,
                format!("no such container: {container}"),
            ));
        }
        self.json(&format!("/containers/{container}/json")).await
    }

    /// One container, by name or id.
    pub async fn get(&self, container: &str) -> Result<ContainerInfo, Failure> {
        self.inspect(container).await.map(container_info)
    }

    /// Every container, stopped ones included, by name.
    pub async fn list(&self) -> Result<Vec<ContainerInfo>, Failure> {
        let summaries: Vec<Summary> = self.json("/containers/json?all=1").await?;
        let inspected: Vec<_> = stream::iter(summaries)
            .map(|s| async move { self.inspect(&s.id).await })
            .buffer_unordered(INSPECT_AT_ONCE)
            .collect()
            .await;
        let mut containers = Vec::with_capacity(inspected.len());
        for result in inspected {
            match result {
                Ok(inspect) => containers.push(container_info(inspect)),
                // Removed since it was listed.
                Err(Failure {
                    code: AgentError::NotFound,
                    ..
                }) => {}
                Err(failure) => return Err(failure),
            }
        }
        containers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(containers)
    }

    /// Starts, stops or restarts a container; then how it is.
    pub async fn act(
        &self,
        container: &str,
        action: ContainerAction,
    ) -> Result<ContainerInfo, Failure> {
        let id = self.inspect(container).await?.id;
        let verb = match action {
            ContainerAction::Start => "start",
            ContainerAction::Stop => "stop",
            ContainerAction::Restart => "restart",
        };
        // 304: it already was in that state.
        self.call(
            Method::POST,
            &format!("/containers/{id}/{verb}"),
            ACTION_TIMEOUT,
        )
        .await?;
        self.get(&id).await
    }

    /// The running containers, as their id and name.
    pub async fn running(&self) -> Result<Vec<(String, String)>, Failure> {
        let summaries: Vec<Summary> = self.json("/containers/json").await?;
        Ok(summaries
            .into_iter()
            .map(|s| {
                let name = s.name();
                (s.id, name)
            })
            .collect())
    }

    /// The running containers, with the Compose project they belong to.
    pub async fn running_compose(&self) -> Result<Vec<Running>, Failure> {
        let summaries: Vec<Summary> = self.json("/containers/json").await?;
        Ok(summaries.into_iter().map(Running::from).collect())
    }

    /// The images running containers use, one per image id: named as the
    /// first container names it, with the names of every container using it.
    pub async fn images_in_use(&self) -> Result<Vec<(String, Vec<String>)>, Failure> {
        let summaries: Vec<Summary> = self.json("/containers/json").await?;
        let mut images: Vec<(String, String, Vec<String>)> = Vec::new();
        for summary in summaries {
            let name = summary.name();
            let id = if summary.image_id.is_empty() {
                summary.image.clone()
            } else {
                summary.image_id
            };
            match images.iter_mut().find(|(known, _, _)| *known == id) {
                Some((_, _, containers)) => containers.push(name),
                None => images.push((id, summary.image, vec![name])),
            }
        }
        let mut images: Vec<_> = images
            .into_iter()
            .map(|(_, image, mut containers)| {
                containers.sort();
                (image, containers)
            })
            .collect();
        images.sort();
        Ok(images)
    }

    /// What a running container uses now (`GET /containers/{id}/stats`).
    /// With `one_shot`, at once and without Docker's previous measure;
    /// otherwise once Docker measured twice, a second apart, to compare.
    pub async fn stats(&self, id: &str, one_shot: bool) -> Result<Stats, Failure> {
        if !is_container_name(id) {
            return Err(Failure::new(
                AgentError::NotFound,
                format!("no such container: {id}"),
            ));
        }
        let once = if one_shot { "&one-shot=true" } else { "" };
        self.json(&format!("/containers/{id}/stats?stream=false{once}"))
            .await
    }

    /// Deletes a container that does not run, keeping its volumes.
    pub async fn delete_stopped(&self, container: &str) -> Result<(), Failure> {
        let inspect = self.inspect(container).await?;
        let state = container_state(&inspect.state.status);
        if matches!(
            state,
            ContainerState::Running | ContainerState::Restarting | ContainerState::Paused
        ) {
            return Err(Failure::new(
                AgentError::ContainerRunning,
                format!("{} is running", inspect.name.trim_start_matches('/')),
            ));
        }
        self.call(
            Method::DELETE,
            &format!("/containers/{}", inspect.id),
            ACTION_TIMEOUT,
        )
        .await
        .map(drop)
    }

    /// Deletes every image no container uses, stopped ones included, like
    /// `docker image prune --all`.
    pub async fn prune_images(&self) -> Result<PrunedImages, Failure> {
        let path = format!("/images/prune?filters={}", escape(UNUSED_IMAGES));
        let (_, body) = self.call(Method::POST, &path, PRUNE_TIMEOUT).await?;
        pruned(&body)
    }

    /// Docker's answer to `/system/df`, what its images, containers, volumes
    /// and build cache take on disk: read with `disk_usage` and `compose_disk`.
    pub async fn system_df(&self) -> Result<Bytes, Failure> {
        let (_, body) = self
            .call(Method::GET, "/system/df", DISK_USAGE_TIMEOUT)
            .await?;
        Ok(body)
    }

    /// Creates a process to run in a running container (`POST
    /// /containers/{id}/exec` with `config`): its exec id.
    pub async fn create_exec(
        &self,
        container: &str,
        config: &serde_json::Value,
    ) -> Result<String, Failure> {
        if !is_container_name(container) {
            return Err(Failure::new(
                AgentError::NotFound,
                format!("no such container: {container}"),
            ));
        }
        let path = format!("/containers/{container}/exec");
        let (_, body) = self
            .call_json(Method::POST, &path, Some(config), ANSWER_TIMEOUT)
            .await?;
        created_id(&body)
    }

    /// Starts an exec created with a terminal and attaches to it: what is
    /// written goes to its terminal, what is read comes from it, until its
    /// process ends.
    pub async fn attach_exec(&self, exec: &str, cols: u16, rows: u16) -> Result<Attached, Failure> {
        let body = serde_json::json!({"Detach": false, "Tty": true, "ConsoleSize": [rows, cols]});
        self.hijack(exec, &body).await
    }

    /// Starts an exec and takes over its connection (`body` says how): its
    /// input one way, its output the other, until its process ends.
    async fn hijack(&self, exec: &str, body: &serde_json::Value) -> Result<Attached, Failure> {
        let exec = valid_exec(exec)?;
        let io = self.connect().await.map_err(|err| {
            Failure::new(
                AgentError::NoDocker,
                format!("{}: {err}", self.socket().display()),
            )
        })?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(broken)?;
        // Ends once the connection is handed over to the exec.
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        let request = Request::post(format!("/exec/{exec}/start"))
            .header(hyper::header::HOST, "docker")
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .header(hyper::header::CONNECTION, "Upgrade")
            .header(hyper::header::UPGRADE, "tcp")
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|err| Failure::new(AgentError::Other, err.to_string()))?;
        let response = tokio::time::timeout(ANSWER_TIMEOUT, sender.send_request(request))
            .await
            .map_err(|_| Failure::new(AgentError::Docker, "Docker did not answer in time"))?
            .map_err(broken)?;
        let status = response.status();
        if status != StatusCode::SWITCHING_PROTOCOLS {
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            return Err(refused(status, &body));
        }
        let upgraded = hyper::upgrade::on(response).await.map_err(broken)?;
        Ok(TokioIo::new(upgraded))
    }

    /// Starts an exec created without a terminal, and lets it run.
    pub async fn start_exec(&self, exec: &str) -> Result<(), Failure> {
        let exec = valid_exec(exec)?;
        let body = serde_json::json!({"Detach": true, "Tty": false});
        self.call_json(
            Method::POST,
            &format!("/exec/{exec}/start"),
            Some(&body),
            ANSWER_TIMEOUT,
        )
        .await
        .map(drop)
    }

    /// Gives an exec's terminal a new size.
    pub async fn resize_exec(&self, exec: &str, cols: u16, rows: u16) -> Result<(), Failure> {
        let exec = valid_exec(exec)?;
        let path = format!("/exec/{exec}/resize?h={rows}&w={cols}");
        self.call(Method::POST, &path, ANSWER_TIMEOUT)
            .await
            .map(drop)
    }

    /// How an exec's process ended: none while it runs; its exit code once ended.
    pub async fn exec_ended(&self, exec: &str) -> Result<Option<Option<i32>>, Failure> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct ExecState {
            running: bool,
            exit_code: Option<i32>,
        }
        let exec = valid_exec(exec)?;
        let state: ExecState = self.json(&format!("/exec/{exec}/json")).await?;
        Ok((!state.running).then_some(state.exit_code))
    }

    /// The id of the running container of Compose service `service` in
    /// Compose project `project`, if there is one.
    pub async fn service_container(
        &self,
        project: &str,
        service: &str,
    ) -> Result<Option<String>, Failure> {
        let filters = serde_json::json!({
            "label": [format!("{PROJECT_LABEL}={project}"), format!("{SERVICE_LABEL}={service}")]
        });
        let path = format!("/containers/json?filters={}", escape(&filters.to_string()));
        let summaries: Vec<Summary> = self.json(&path).await?;
        Ok(summaries.into_iter().next().map(|s| s.id))
    }

    /// Runs `cmd` in the running `container`, without a terminal, and waits
    /// for it to end: `stdin`, when given, is its input, and what it prints
    /// goes to `stdout`. Fails after `timeout`, the process left running.
    pub async fn exec_piped<R, W>(
        &self,
        container: &str,
        cmd: &[&str],
        stdin: Option<R>,
        stdout: &mut W,
        timeout: Duration,
    ) -> Result<Piped, Failure>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let config = serde_json::json!({ "Cmd": cmd });
        self.exec_piped_with(container, config, stdin, stdout, timeout)
            .await
    }

    /// Runs a process in the running `container` like `exec_piped`, as
    /// `config` says (`Cmd`, and `User`, `Env` or `WorkingDir` when given):
    /// its input, output and terminal are set here.
    pub async fn exec_piped_with<R, W>(
        &self,
        container: &str,
        mut config: serde_json::Value,
        stdin: Option<R>,
        stdout: &mut W,
        timeout: Duration,
    ) -> Result<Piped, Failure>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        config["AttachStdin"] = stdin.is_some().into();
        config["AttachStdout"] = true.into();
        config["AttachStderr"] = true.into();
        config["Tty"] = false.into();
        let exec = self.create_exec(container, &config).await?;
        let io = self
            .hijack(&exec, &serde_json::json!({"Detach": false, "Tty": false}))
            .await?;
        let (mut output, mut input) = tokio::io::split(io);
        let feeding = async {
            if let Some(mut stdin) = stdin {
                // The process may end before it read everything: then Docker
                // closes the connection, and how it ended is what counts.
                let _ = tokio::io::copy(&mut stdin, &mut input).await;
                let _ = input.shutdown().await;
            }
            // Without input, the connection stays as it is until the end.
            std::future::pending::<()>().await;
        };
        let draining = demux(&mut output, stdout);
        let drained = tokio::time::timeout(timeout, async {
            tokio::select! {
                () = feeding => unreachable!("feeding never ends"),
                drained = draining => drained,
            }
        })
        .await
        .map_err(|_| Failure::new(AgentError::Other, "the command took too long"))?
        .map_err(|err| Failure::new(AgentError::Docker, format!("the command's output: {err}")))?;
        // Docker may tell it still runs for a moment after its output ended.
        let mut exit_code = None;
        for _ in 0..EXEC_END_CHECKS {
            if let Some(code) = self.exec_ended(&exec).await? {
                exit_code = code;
                break;
            }
            tokio::time::sleep(EXEC_END_EVERY).await;
        }
        Ok(Piped {
            exit_code,
            stderr: String::from_utf8_lossy(&drained).trim().to_owned(),
        })
    }

    /// The containers with the label `label` (`key=value`), stopped ones
    /// included: their id, labels, and whether they run.
    pub async fn labelled(&self, label: &str) -> Result<Vec<Labelled>, Failure> {
        let filters = serde_json::json!({ "label": [label] });
        let path = format!(
            "/containers/json?all=1&filters={}",
            escape(&filters.to_string())
        );
        let summaries: Vec<Summary> = self.json(&path).await?;
        Ok(summaries
            .into_iter()
            .map(|s| Labelled {
                running: s.state == "running",
                labels: s.labels.unwrap_or_default(),
                id: s.id,
            })
            .collect())
    }

    /// Creates the network `name` from `config` (`POST /networks/create`,
    /// its `Name` set here) unless one of that name is there.
    pub async fn ensure_network(
        &self,
        name: &str,
        mut config: serde_json::Value,
    ) -> Result<(), Failure> {
        let path = format!("/networks/{}", escape(name));
        match self.call(Method::GET, &path, ANSWER_TIMEOUT).await {
            Ok(_) => return Ok(()),
            Err(Failure {
                code: AgentError::NotFound,
                ..
            }) => {}
            Err(failure) => return Err(failure),
        }
        config["Name"] = name.into();
        match self
            .call_json(
                Method::POST,
                "/networks/create",
                Some(&config),
                ANSWER_TIMEOUT,
            )
            .await
        {
            Ok(_) => Ok(()),
            // Made meanwhile by another request.
            Err(failure) if failure.message.starts_with("409") => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    /// Whether Docker answers.
    pub async fn ping(&self) -> Result<(), Failure> {
        self.call(Method::GET, "/_ping", ANSWER_TIMEOUT)
            .await
            .map(drop)
    }

    /// A container by name or id, as far as running one of hinoko's own
    /// needs; none when there is none.
    pub async fn details(&self, container: &str) -> Result<Option<Details>, Failure> {
        match self.inspect(container).await {
            Ok(inspect) => Ok(Some(Details {
                state: container_state(&inspect.state.status),
                image: inspect.config.image,
                image_id: inspect.image,
                labels: inspect.config.labels.unwrap_or_default(),
                mounts: inspect.mounts,
                log: inspect.host_config.log_config,
                id: inspect.id,
            })),
            Err(Failure {
                code: AgentError::NotFound,
                ..
            }) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// A container's state, image and environment, to reach the database it
    /// runs; none when there is no such container.
    pub async fn environment(&self, container: &str) -> Result<Option<Environment>, Failure> {
        match self.inspect(container).await {
            Ok(inspect) => Ok(Some(Environment {
                state: container_state(&inspect.state.status),
                image: inspect.config.image,
                env: inspect.config.env.unwrap_or_default(),
            })),
            Err(Failure {
                code: AgentError::NotFound,
                ..
            }) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// Whether the image is on the server.
    pub async fn has_image(&self, image: &str) -> Result<bool, Failure> {
        let path = format!("/images/{}/json", escape(image));
        match self.call(Method::GET, &path, ANSWER_TIMEOUT).await {
            Ok(_) => Ok(true),
            Err(Failure {
                code: AgentError::NotFound,
                ..
            }) => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    /// Pulls the image from its registry (public images only).
    pub async fn pull(&self, image: &str, timeout: Duration) -> Result<(), Failure> {
        let (name, tag) = split_image(image);
        let path = format!(
            "/images/create?fromImage={}&tag={}",
            escape(name),
            escape(tag)
        );
        let (_, body) = self.call(Method::POST, &path, timeout).await?;
        // Docker answers 200, then tells a failure in the progress it streams.
        match pull_error(&body) {
            Some(message) => Err(Failure::new(AgentError::Docker, message)),
            None => Ok(()),
        }
    }

    /// Creates a container named `name` (`POST /containers/create`): its id.
    pub async fn create(&self, name: &str, config: &serde_json::Value) -> Result<String, Failure> {
        let path = format!("/containers/create?name={}", escape(name));
        let (_, body) = self
            .call_json(Method::POST, &path, Some(config), ANSWER_TIMEOUT)
            .await?;
        created_id(&body)
    }

    pub async fn start(&self, id: &str) -> Result<(), Failure> {
        let path = format!("/containers/{}/start", escape(id));
        self.call(Method::POST, &path, ACTION_TIMEOUT)
            .await
            .map(drop)
    }

    /// Waits up to `timeout` for a container to stop: its exit code.
    pub async fn wait(&self, id: &str, timeout: Duration) -> Result<i64, Failure> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Waited {
            status_code: i64,
        }
        let path = format!("/containers/{}/wait", escape(id));
        let (_, body) = self.call(Method::POST, &path, timeout).await?;
        serde_json::from_slice::<Waited>(&body)
            .map(|w| w.status_code)
            .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))
    }

    /// Removes a container, stopping it first when it runs.
    pub async fn remove(&self, id: &str) -> Result<(), Failure> {
        self.remove_at(&format!("/containers/{}?force=1", escape(id)))
            .await
    }

    /// Removes a container like `remove`, with its anonymous volumes.
    pub async fn remove_with_volumes(&self, id: &str) -> Result<(), Failure> {
        self.remove_at(&format!("/containers/{}?force=1&v=1", escape(id)))
            .await
    }

    async fn remove_at(&self, path: &str) -> Result<(), Failure> {
        match self.call(Method::DELETE, path, ACTION_TIMEOUT).await {
            Ok(_)
            | Err(Failure {
                code: AgentError::NotFound,
                ..
            }) => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    /// The container's last `lines` lines of output, without timestamps.
    pub async fn tail(&self, id: &str, lines: u32) -> Result<Vec<LogLine>, Failure> {
        let inspect = self.inspect(id).await?;
        let path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&tail={}",
            inspect.id,
            lines.min(MAX_LOG_TAIL)
        );
        let (_, body) = self.call(Method::GET, &path, ANSWER_TIMEOUT).await?;
        let mut decoder = LogDecoder::new(inspect.config.tty);
        let mut found = decoder.push(&body)?;
        found.extend(decoder.finish());
        Ok(found)
    }

    /// The lines of the container's log written after `since`, of both
    /// outputs, with their timestamps, among the last `most` of them.
    pub async fn lines_since(
        &self,
        container: &str,
        since: Timestamp,
        most: u32,
    ) -> Result<LogPage, Failure> {
        let inspect = self.inspect(container).await?;
        // Both outputs: Docker counts the entries of both in `tail`, then
        // keeps those of the outputs asked for. A page of standard output
        // alone would not tell whether it is full, nor where the log ends.
        let path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&timestamps=1&tail={most}&since={}",
            inspect.id,
            after(since)
        );
        let (_, body) = self.call(Method::GET, &path, ANSWER_TIMEOUT).await?;
        let mut decoder = LogDecoder::new(inspect.config.tty);
        let mut found = decoder.push(&body)?;
        found.extend(decoder.finish());
        // An entry gives one line or more, never none.
        let full = found.len() >= most as usize;
        Ok(LogPage { lines: found, full })
    }

    /// The lines of the container's log written after `since` and up to
    /// `until`, of both outputs, with their timestamps, the oldest first, as
    /// they come. Docker reads the whole log up to `since` to find them:
    /// slower than `lines_since`.
    pub async fn lines_between(
        &self,
        container: &str,
        since: Timestamp,
        until: Timestamp,
    ) -> Result<LogReader, Failure> {
        let inspect = self.inspect(container).await?;
        let path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&timestamps=1&since={}&until={}",
            inspect.id,
            after(since),
            stamp(until)
        );
        self.log_reader(&path, inspect.config.tty).await
    }

    /// The container's last `tail` lines (written after `since`), then the
    /// new ones until it stops.
    pub async fn follow(
        &self,
        container: &str,
        tail: u32,
        since: Option<Timestamp>,
    ) -> Result<LogReader, Failure> {
        let inspect = self.inspect(container).await?;
        let mut path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&follow=1&timestamps=1&tail={}",
            inspect.id,
            tail.min(MAX_LOG_TAIL)
        );
        // Docker counts a line written at `since` in; after it, a nanosecond
        // later. Nothing is later than the last instant: then the whole tail.
        if let Some(since) = since.and_then(|s| s.checked_add(time::Duration::NANOSECOND)) {
            let _ = write!(
                path,
                "&since={}.{:09}",
                since.unix_seconds(),
                since.subsec_nanos()
            );
        }
        self.log_reader(&path, inspect.config.tty).await
    }

    /// The log at `path`, read as it comes.
    async fn log_reader(&self, path: &str, tty: bool) -> Result<LogReader, Failure> {
        let (response, connection) =
            tokio::time::timeout(ANSWER_TIMEOUT, self.send(Method::GET, path))
                .await
                .map_err(|_| Failure::new(AgentError::Docker, "Docker did not answer in time"))??;
        let status = response.status();
        if !status.is_success() {
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            return Err(refused(status, &body));
        }
        Ok(LogReader {
            body: response.into_body(),
            decoder: LogDecoder::new(tty),
            _connection: connection,
        })
    }

    /// Docker's events matching `filters` (its JSON filters), as they come.
    pub async fn events(&self, filters: &str) -> Result<Events, Failure> {
        let path = format!("/events?filters={}", escape(filters));
        let (response, connection) =
            tokio::time::timeout(ANSWER_TIMEOUT, self.send(Method::GET, &path))
                .await
                .map_err(|_| Failure::new(AgentError::Docker, "Docker did not answer in time"))??;
        let status = response.status();
        if !status.is_success() {
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            return Err(refused(status, &body));
        }
        Ok(Events {
            body: response.into_body(),
            decoder: EventDecoder::default(),
            _connection: connection,
        })
    }
}

/// Followed events of Docker (see `Docker::events`).
pub struct Events {
    body: Incoming,
    decoder: EventDecoder,
    _connection: Connection,
}

impl Events {
    /// The next event; none once Docker stopped sending them. Cancel-safe.
    pub async fn next(&mut self) -> Option<Event> {
        loop {
            if let Some(event) = self.decoder.next() {
                return Some(event);
            }
            match self.body.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data()
                        && !self.decoder.push(&data)
                    {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
    }
}

/// One of Docker's events, as far as hinoko reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Event {
    /// What it is about: `container`, `network`, `image`…
    #[serde(rename = "Type")]
    pub kind: String,
    /// `start`, `die`, `health_status: healthy`…
    #[serde(rename = "Action")]
    pub action: String,
    #[serde(rename = "Actor")]
    pub actor: Actor,
}

/// What an event is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Actor {
    /// The container's id, for a container's event.
    #[serde(rename = "ID")]
    pub id: String,
    /// The container's `name`, `image`… for a container's event.
    #[serde(rename = "Attributes", default)]
    pub attributes: HashMap<String, String>,
}

/// Turns the bytes Docker sends while following its events into events: one
/// JSON object a line.
#[derive(Default)]
struct EventDecoder {
    pending: Vec<u8>,
    ready: VecDeque<Event>,
}

impl EventDecoder {
    /// Reads `data`; false when a line grows beyond any event's size.
    fn push(&mut self, data: &[u8]) -> bool {
        self.pending.extend_from_slice(data);
        let mut at = 0;
        while let Some(end) = self.pending[at..].iter().position(|b| *b == b'\n') {
            let line = &self.pending[at..at + end];
            // A line that is no event is skipped, not taken for the end.
            if let Ok(event) = serde_json::from_slice(line) {
                self.ready.push_back(event);
            }
            at += end + 1;
        }
        self.pending.drain(..at);
        self.pending.len() <= MAX_EVENT
    }

    fn next(&mut self) -> Option<Event> {
        self.ready.pop_front()
    }
}

/// A container listed by `Docker::labelled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labelled {
    pub id: String,
    pub labels: HashMap<String, String>,
    pub running: bool,
}

/// The connection of an attached exec: its terminal, both ways.
pub type Attached = TokioIo<hyper::upgrade::Upgraded>;

/// How a process run with `Docker::exec_piped` ended.
#[derive(Debug)]
pub struct Piped {
    /// None when Docker could not tell.
    pub exit_code: Option<i32>,
    /// The end of what it printed on its standard error.
    pub stderr: String,
}

/// Largest end of a piped process's standard error kept, in bytes.
const MAX_STDERR: usize = 4 << 10;
/// How many times, and how often, Docker is asked whether a piped process
/// ended once its output did.
const EXEC_END_CHECKS: u32 = 50;
const EXEC_END_EVERY: Duration = Duration::from_millis(100);

/// Splits the output of a process without a terminal, as Docker multiplexes
/// it (frames of an 8-byte header, the stream then the length, and the
/// data): standard output to `stdout`, the end of standard error returned.
async fn demux<R, W>(reader: &mut R, stdout: &mut W) -> std::io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut header = [0u8; 8];
    const BUF: usize = 64 << 10;
    let mut buf = vec![0u8; BUF];
    let mut stderr = Vec::new();
    loop {
        // The output ends between two frames.
        if reader.read(&mut header[..1]).await? == 0 {
            stdout.flush().await?;
            return Ok(stderr);
        }
        reader.read_exact(&mut header[1..]).await?;
        let mut left = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        while left > 0 {
            let n = reader.read(&mut buf[..left.min(BUF)]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            match header[0] {
                1 => stdout.write_all(&buf[..n]).await?,
                2 => {
                    stderr.extend_from_slice(&buf[..n]);
                    let over = stderr.len().saturating_sub(MAX_STDERR);
                    stderr.drain(..over);
                }
                _ => {}
            }
            left -= n;
        }
    }
}

/// The filter of `docker image prune --all`: every image no container uses,
/// tagged or not.
const UNUSED_IMAGES: &str = r#"{"dangling":["false"]}"#;

/// An exec id as Docker gives it, which goes into a path.
fn valid_exec(exec: &str) -> Result<&str, Failure> {
    if !exec.is_empty() && exec.len() <= 128 && exec.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(exec)
    } else {
        Err(Failure::new(
            AgentError::NotFound,
            format!("no such exec: {exec}"),
        ))
    }
}

/// The id Docker gave what it created (`{"Id": …}`).
fn created_id(body: &[u8]) -> Result<String, Failure> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Created {
        id: String,
    }
    serde_json::from_slice::<Created>(body)
        .map(|c| c.id)
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))
}

/// What a prune freed, from Docker's answer.
fn pruned(body: &[u8]) -> Result<PrunedImages, Failure> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Pruned {
        #[serde(default)]
        space_reclaimed: u64,
    }
    serde_json::from_slice::<Pruned>(body)
        .map(|p| PrunedImages {
            space: p.space_reclaimed,
        })
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))
}

/// Docker's disk use from its answer to `/system/df`: the totals it works
/// out since Engine 29 (API 1.52), else worked out from its lists as
/// `docker system df` does.
pub fn disk_usage(body: &[u8]) -> Result<DockerDiskUsage, Failure> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Totals {
        #[serde(default)]
        total_count: u32,
        #[serde(default)]
        total_size: i64,
        #[serde(default)]
        reclaimable: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Image {
        size: i64,
        shared_size: i64,
        containers: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Container {
        size_rw: i64,
        state: String,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Volume {
        usage_data: Option<VolumeUsage>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct VolumeUsage {
        size: i64,
        ref_count: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Cache {
        size: i64,
        in_use: bool,
        shared: bool,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Df {
        image_usage: Option<Totals>,
        container_usage: Option<Totals>,
        volume_usage: Option<Totals>,
        build_cache_usage: Option<Totals>,
        #[serde(default)]
        layers_size: i64,
        #[serde(default, deserialize_with = "null_as_empty")]
        images: Vec<Image>,
        #[serde(default, deserialize_with = "null_as_empty")]
        containers: Vec<Container>,
        #[serde(default, deserialize_with = "null_as_empty")]
        volumes: Vec<Volume>,
        #[serde(default, deserialize_with = "null_as_empty")]
        build_cache: Vec<Cache>,
    }
    fn share(totals: &Totals) -> DockerDiskShare {
        DockerDiskShare {
            count: totals.total_count,
            size: bytes(totals.total_size),
            reclaimable: bytes(totals.reclaimable),
        }
    }
    fn count<T>(items: &[T]) -> u32 {
        u32::try_from(items.len()).unwrap_or(u32::MAX)
    }

    let df: Df = serde_json::from_slice(body)
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))?;
    let images = df.image_usage.as_ref().map_or_else(
        || {
            let used: u64 = df
                .images
                .iter()
                .filter(|i| i.containers > 0 && i.size >= 0 && i.shared_size >= 0)
                .map(|i| bytes(i.size - i.shared_size))
                .sum();
            DockerDiskShare {
                count: count(&df.images),
                size: bytes(df.layers_size),
                reclaimable: bytes(df.layers_size).saturating_sub(used),
            }
        },
        share,
    );
    let containers = df.container_usage.as_ref().map_or_else(
        || DockerDiskShare {
            count: count(&df.containers),
            size: df.containers.iter().map(|c| bytes(c.size_rw)).sum(),
            reclaimable: df
                .containers
                .iter()
                .filter(|c| c.state != "running")
                .map(|c| bytes(c.size_rw))
                .sum(),
        },
        share,
    );
    let volumes = df.volume_usage.as_ref().map_or_else(
        || {
            let usage = || df.volumes.iter().filter_map(|v| v.usage_data.as_ref());
            DockerDiskShare {
                count: count(&df.volumes),
                size: usage().map(|u| bytes(u.size)).sum(),
                reclaimable: usage()
                    .filter(|u| u.ref_count == 0)
                    .map(|u| bytes(u.size))
                    .sum(),
            }
        },
        share,
    );
    let build_cache = df.build_cache_usage.as_ref().map_or_else(
        || {
            let own = || df.build_cache.iter().filter(|c| !c.shared);
            DockerDiskShare {
                count: count(&df.build_cache),
                size: own().map(|c| bytes(c.size)).sum(),
                reclaimable: own().filter(|c| !c.in_use).map(|c| bytes(c.size)).sum(),
            }
        },
        share,
    );
    Ok(DockerDiskUsage {
        images,
        containers,
        volumes,
        build_cache,
    })
}

fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Docker says -1 for a size it did not measure.
fn bytes(size: i64) -> u64 {
    u64::try_from(size).unwrap_or_default()
}

/// The images and volumes the containers of each Compose project use, from
/// Docker's answer to `/system/df` (see `ComposeDisk`). Docker 29 also lists
/// them under `ImageUsage`, `ContainerUsage` and `VolumeUsage`.
pub fn compose_disk(body: &[u8]) -> Result<Vec<ComposeDisk>, Failure> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Container {
        #[serde(rename = "ImageID")]
        image_id: String,
        labels: Option<HashMap<String, String>>,
        #[serde(deserialize_with = "null_as_empty")]
        mounts: Vec<Mount>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Image {
        id: String,
        size: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Volume {
        name: String,
        labels: Option<HashMap<String, String>>,
        usage_data: Option<VolumeUsage>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct VolumeUsage {
        size: i64,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase", bound(deserialize = "T: Deserialize<'de>"))]
    struct Usage<T> {
        #[serde(default = "Vec::new", deserialize_with = "null_as_empty")]
        items: Vec<T>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Df {
        #[serde(default, deserialize_with = "null_as_empty")]
        images: Vec<Image>,
        #[serde(default, deserialize_with = "null_as_empty")]
        containers: Vec<Container>,
        #[serde(default, deserialize_with = "null_as_empty")]
        volumes: Vec<Volume>,
        image_usage: Option<Usage<Image>>,
        container_usage: Option<Usage<Container>>,
        volume_usage: Option<Usage<Volume>>,
    }
    /// A Compose project, as its containers' labels give it.
    type Key = (Option<String>, Option<String>);
    /// The list Docker filled: the old one, or its 29's.
    fn either<T>(old: Vec<T>, new: Option<Usage<T>>) -> Vec<T> {
        match new {
            Some(usage) if old.is_empty() => usage.items,
            _ => old,
        }
    }
    /// Shares `size` evenly between its `users`.
    fn split(size: u64, users: &BTreeSet<Key>, into: &mut BTreeMap<Key, (u64, u64)>, volume: bool) {
        let count = u64::try_from(users.len()).unwrap_or(u64::MAX).max(1);
        let (share, mut rest) = (size / count, size % count);
        for key in users {
            let extra = u64::from(rest > 0);
            rest = rest.saturating_sub(1);
            let sizes = into.entry(key.clone()).or_default();
            let slot = if volume { &mut sizes.1 } else { &mut sizes.0 };
            *slot = slot.saturating_add(share + extra);
        }
    }

    let df: Df = serde_json::from_slice(body)
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))?;
    let containers = either(df.containers, df.container_usage);
    let images = either(df.images, df.image_usage);
    let volumes = either(df.volumes, df.volume_usage);

    let mut sizes: BTreeMap<Key, (u64, u64)> = BTreeMap::new();
    let mut image_users: HashMap<&str, BTreeSet<Key>> = HashMap::new();
    let mut volume_users: HashMap<&str, BTreeSet<Key>> = HashMap::new();
    for container in &containers {
        let label = |key: &str| container.labels.as_ref().and_then(|l| l.get(key)).cloned();
        let key = (label(PROJECT_LABEL), label(WORKING_DIR_LABEL));
        sizes.entry(key.clone()).or_default();
        image_users
            .entry(container.image_id.as_str())
            .or_default()
            .insert(key.clone());
        for mount in &container.mounts {
            if let (true, Some(name)) = (mount.kind == "volume", mount.name.as_deref()) {
                volume_users.entry(name).or_default().insert(key.clone());
            }
        }
    }
    for image in &images {
        if let Some(users) = image_users.get(image.id.as_str()) {
            split(bytes(image.size), users, &mut sizes, false);
        }
    }
    for volume in &volumes {
        let size = volume.usage_data.as_ref().map_or(0, |u| bytes(u.size));
        if let Some(users) = volume_users.get(volume.name.as_str()) {
            split(size, users, &mut sizes, true);
            continue;
        }
        // Not mounted: to the containers of its Compose project, if any left.
        let Some(project) = volume.labels.as_ref().and_then(|l| l.get(PROJECT_LABEL)) else {
            continue;
        };
        let key = sizes
            .keys()
            .find(|(name, _)| name.as_ref() == Some(project))
            .cloned()
            .unwrap_or_else(|| (Some(project.clone()), None));
        split(size, &BTreeSet::from([key]), &mut sizes, true);
    }
    Ok(sizes
        .into_iter()
        .map(
            |((compose_project, working_dir), (images, volumes))| ComposeDisk {
                compose_project,
                working_dir,
                images,
                volumes,
            },
        )
        .collect())
}

/// A connection that failed after Docker accepted it.
fn broken(err: hyper::Error) -> Failure {
    Failure::new(
        AgentError::Docker,
        format!("Docker connection failed: {err}"),
    )
}

/// A request Docker refused, with what it said.
fn refused(status: StatusCode, body: &[u8]) -> Failure {
    #[derive(Deserialize)]
    struct Refusal {
        message: String,
    }
    let message = serde_json::from_slice::<Refusal>(body)
        .map(|r| r.message)
        .unwrap_or_else(|_| String::from_utf8_lossy(body).trim().to_owned());
    let code = if status == StatusCode::NOT_FOUND {
        AgentError::NotFound
    } else {
        AgentError::Docker
    };
    Failure::new(code, format!("{status}: {message}"))
}

/// A value of a URL path or query: anything but letters, digits and `-._~`
/// percent-encoded.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// An image reference's repository and tag (or digest): `caddy:2.11.9` is
/// `caddy` and `2.11.9`, `registry:5000/caddy` is that and `latest`. A digest
/// wins over the tag next to it: `caddy:2.11.9@sha256:abc` is `caddy` and
/// `sha256:abc`.
fn split_image(image: &str) -> (&str, &str) {
    let (reference, digest) = match image.split_once('@') {
        Some((reference, digest)) => (reference, Some(digest)),
        None => (image, None),
    };
    let last_slash = reference.rfind('/').map_or(0, |i| i + 1);
    let (name, tag) = match reference[last_slash..].rfind(':') {
        Some(i) => (
            &reference[..last_slash + i],
            &reference[last_slash + i + 1..],
        ),
        None => (reference, "latest"),
    };
    (name, digest.unwrap_or(tag))
}

/// The failure told in the progress of a pull, if any: its last `error`.
fn pull_error(body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Progress {
        error: Option<String>,
    }
    serde_json::Deserializer::from_slice(body)
        .into_iter::<Progress>()
        .filter_map(Result::ok)
        .filter_map(|p| p.error)
        .last()
}

/// A time as Docker's logs take it: seconds and nanoseconds.
fn stamp(at: Timestamp) -> String {
    format!("{}.{:09}", at.unix_seconds(), at.subsec_nanos())
}

/// The `since` of the lines written after `at`: Docker counts a line written
/// at `since` in, so a nanosecond later. The last instant stays as it is:
/// nothing follows it.
fn after(at: Timestamp) -> String {
    stamp(at.checked_add(time::Duration::NANOSECOND).unwrap_or(at))
}

/// The last lines of a container's log, of both outputs
/// (`Docker::lines_since`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogPage {
    pub lines: Vec<LogLine>,
    /// The log held as many entries as asked, of both outputs. Docker counts
    /// them from its end, so older lines may lie between `since` and the
    /// first (see `Docker::lines_between`).
    pub full: bool,
}

/// A log read as lines, as they come.
pub struct LogReader {
    body: Incoming,
    decoder: LogDecoder,
    _connection: Connection,
}

impl LogReader {
    /// The next lines; none once the log ended. Cancel-safe.
    pub async fn next(&mut self) -> Option<Result<Vec<LogLine>, Failure>> {
        loop {
            let Some(frame) = self.body.frame().await else {
                let rest = self.decoder.finish();
                return (!rest.is_empty()).then_some(Ok(rest));
            };
            let data = match frame {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => data,
                    Err(_) => continue,
                },
                Err(err) => return Some(Err(broken(err))),
            };
            match self.decoder.push(&data) {
                Ok(lines) if lines.is_empty() => {}
                result => return Some(result),
            }
        }
    }
}

// ---------------------------------------------------------------- answers

/// An item of `GET /containers/json`.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Summary {
    id: String,
    /// With Docker's leading slash.
    #[serde(default)]
    names: Vec<String>,
    /// The image, as the container was created with it.
    #[serde(default)]
    image: String,
    #[serde(default, rename = "ImageID")]
    image_id: String,
    #[serde(default)]
    labels: Option<HashMap<String, String>>,
    #[serde(default)]
    host_config: Option<SummaryHostConfig>,
    /// `running`, `exited`…
    #[serde(default)]
    state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SummaryHostConfig {
    /// `bridge`, a network's name, `host`, `none` or `container:<id>`, which
    /// Compose's `network_mode: service:<name>` becomes.
    #[serde(default)]
    network_mode: String,
}

impl Summary {
    fn name(&self) -> String {
        self.names
            .first()
            .map_or("", |n| n.trim_start_matches('/'))
            .to_owned()
    }

    /// It has a network of its own: not the host's, another container's or
    /// none.
    fn own_network(&self) -> bool {
        let mode = self
            .host_config
            .as_ref()
            .map_or("", |h| h.network_mode.as_str());
        !(mode == "host" || mode == "none" || mode.starts_with("container:"))
    }
}

/// A running container, as `GET /containers/json` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    pub id: String,
    pub name: String,
    pub compose_project: Option<String>,
    pub working_dir: Option<String>,
    /// It has a network of its own. Docker gives a container on another
    /// container's network that container's counters, so they are not its.
    pub own_network: bool,
}

impl From<Summary> for Running {
    fn from(s: Summary) -> Self {
        let label = |key: &str| s.labels.as_ref().and_then(|l| l.get(key)).cloned();
        Running {
            name: s.name(),
            compose_project: label(PROJECT_LABEL),
            working_dir: label(WORKING_DIR_LABEL),
            own_network: s.own_network(),
            id: s.id,
        }
    }
}

/// `GET /containers/{id}/stats` of a Linux container, as far as hinoko reads it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Stats {
    pub cpu_stats: CpuStats,
    /// Docker's measure a second before `cpu_stats`; zero with `one-shot`.
    pub precpu_stats: CpuStats,
    pub memory_stats: MemoryStats,
    /// Its network interfaces' counters, by name; none on the host's network
    /// or none. On another container's network, that container's counters.
    pub networks: Option<HashMap<String, NetworkStats>>,
    pub blkio_stats: BlkioStats,
}

/// The counters of a network interface since the container started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct NetworkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// The bytes read from and written to block devices since the container started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct BlkioStats {
    /// Null on some systems (Docker Desktop, cgroup v2 without io accounting).
    pub io_service_bytes_recursive: Option<Vec<BlkioEntry>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct BlkioEntry {
    /// `read`, `write` (cgroup v2), `Read`, `Write`, `Sync`, `Total`… (v1).
    pub op: String,
    pub value: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CpuStats {
    pub cpu_usage: CpuUsage,
    /// Time every CPU of the server spent, in nanoseconds, since it booted.
    pub system_cpu_usage: u64,
    /// CPUs the container may use; zero from older Docker versions.
    pub online_cpus: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CpuUsage {
    /// CPU time the container used, in nanoseconds.
    pub total_usage: u64,
    /// The same per CPU (cgroup v1 only).
    pub percpu_usage: Option<Vec<u64>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MemoryStats {
    /// Bytes, page cache included.
    pub usage: u64,
    pub limit: u64,
    /// The cgroup's counters (`inactive_file`, `total_inactive_file`…).
    pub stats: HashMap<String, serde_json::Value>,
}

impl Stats {
    /// CPU used between `before` and this measure, in percent of one core,
    /// as `docker stats` counts it; none when they cannot be compared.
    pub fn cpu_since(&self, before: &CpuStats) -> Option<f32> {
        let now = &self.cpu_stats;
        if before.system_cpu_usage == 0 || now.system_cpu_usage <= before.system_cpu_usage {
            return None;
        }
        let cpus = match now.online_cpus {
            0 => now
                .cpu_usage
                .percpu_usage
                .as_ref()
                .map_or(1, Vec::len)
                .max(1),
            n => n as usize,
        };
        let used = now
            .cpu_usage
            .total_usage
            .saturating_sub(before.cpu_usage.total_usage);
        let elapsed = now.system_cpu_usage - before.system_cpu_usage;
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        Some((used as f64 / elapsed as f64 * cpus as f64 * 100.0) as f32)
    }

    /// The bytes received and sent on every interface since the container
    /// started; none on the host's network or none.
    pub fn network_total(&self) -> Option<(u64, u64)> {
        let networks = self.networks.as_ref().filter(|n| !n.is_empty())?;
        Some(networks.values().fold((0, 0), |(rx, tx), n| {
            (rx.saturating_add(n.rx_bytes), tx.saturating_add(n.tx_bytes))
        }))
    }

    /// The bytes read and written on block devices since the container started.
    pub fn block_total(&self) -> (u64, u64) {
        let entries = self.blkio_stats.io_service_bytes_recursive.iter().flatten();
        entries.fold((0, 0), |(read, write), entry| {
            if entry.op.eq_ignore_ascii_case("read") {
                (read.saturating_add(entry.value), write)
            } else if entry.op.eq_ignore_ascii_case("write") {
                (read, write.saturating_add(entry.value))
            } else {
                (read, write)
            }
        })
    }

    /// Memory used, in bytes, without the page cache the container could
    /// give back: what `docker stats` shows.
    pub fn memory_used(&self) -> u64 {
        let memory = &self.memory_stats;
        let counter = |name: &str| memory.stats.get(name).and_then(serde_json::Value::as_u64);
        let below_usage = |name: &str| counter(name).filter(|cache| *cache < memory.usage);
        // cgroup v1 counts `total_inactive_file`, v2 `inactive_file`.
        let cache = below_usage("total_inactive_file")
            .or_else(|| below_usage("inactive_file"))
            .unwrap_or(0);
        memory.usage - cache
    }
}

/// `GET /containers/{id}/json`, as far as hinoko reads it.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspect {
    id: String,
    /// The id of its image (`sha256:…`).
    #[serde(default)]
    image: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    created: String,
    #[serde(default)]
    restart_count: u32,
    #[serde(default)]
    state: InspectState,
    #[serde(default)]
    config: InspectConfig,
    #[serde(default)]
    host_config: HostConfig,
    #[serde(default)]
    network_settings: NetworkSettings,
    #[serde(default)]
    mounts: Vec<Mount>,
}

/// A container, as far as running one of hinoko's own needs.
#[derive(Debug, Clone)]
pub struct Details {
    pub id: String,
    pub state: ContainerState,
    /// Its image as it was named to create it.
    pub image: String,
    /// The id of that image: the one it runs, wherever the name points now.
    pub image_id: String,
    pub labels: HashMap<String, String>,
    pub mounts: Vec<Mount>,
    /// How its output is kept.
    pub log: LogConfig,
}

/// A container, as far as reaching the database it runs needs. Its
/// environment holds secrets: never logged.
pub struct Environment {
    pub state: ContainerState,
    /// Its image as it was named to create it.
    pub image: String,
    /// `NAME=value`.
    pub env: Vec<String>,
}

/// How Docker keeps a container's output (`HostConfig.LogConfig`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct LogConfig {
    /// The logging driver: `json-file`, `local`, `none`…
    #[serde(rename = "Type")]
    pub driver: String,
    /// Its options (`max-size`, `max-file`…).
    pub config: Option<HashMap<String, String>>,
}

impl LogConfig {
    /// Docker keeps every line the container wrote, with no limit: the default
    /// `json-file` driver without a `max-size`.
    pub fn is_unbounded(&self) -> bool {
        matches!(self.driver.as_str(), "" | "json-file")
            && !self
                .config
                .as_ref()
                .and_then(|c| c.get("max-size"))
                .is_some_and(|size| !matches!(size.as_str(), "" | "-1"))
    }
}

/// What is mounted into a container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Mount {
    /// `bind`, `volume`, `tmpfs`…
    #[serde(rename = "Type")]
    pub kind: String,
    /// The volume's name, for a volume.
    pub name: Option<String>,
    /// The folder of the server, for a bind mount.
    pub source: String,
    /// Where it is in the container.
    pub destination: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct InspectState {
    status: String,
    exit_code: i32,
    started_at: String,
    finished_at: String,
    health: Option<Health>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Health {
    status: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct InspectConfig {
    image: String,
    tty: bool,
    env: Option<Vec<String>>,
    labels: Option<HashMap<String, String>>,
    exposed_ports: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct HostConfig {
    port_bindings: Option<HashMap<String, Option<Vec<Binding>>>>,
    log_config: LogConfig,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct NetworkSettings {
    ports: Option<HashMap<String, Option<Vec<Binding>>>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Binding {
    #[serde(default)]
    host_ip: String,
    #[serde(default)]
    host_port: String,
}

fn container_info(inspect: Inspect) -> ContainerInfo {
    let state = container_state(&inspect.state.status);
    let mut labels = inspect.config.labels.unwrap_or_default();
    let health = inspect.state.health.and_then(|h| match h.status.as_str() {
        "starting" => Some(ContainerHealth::Starting),
        "healthy" => Some(ContainerHealth::Healthy),
        "unhealthy" => Some(ContainerHealth::Unhealthy),
        _ => None,
    });
    let stopped = matches!(state, ContainerState::Exited | ContainerState::Dead);
    let ports = ports(
        inspect.config.exposed_ports.unwrap_or_default().into_keys(),
        // While running, where it is published; otherwise where it would be.
        inspect
            .network_settings
            .ports
            .filter(|p| !p.is_empty())
            .or(inspect.host_config.port_bindings)
            .unwrap_or_default(),
    );
    ContainerInfo {
        name: inspect.name.trim_start_matches('/').to_owned(),
        id: inspect.id,
        image: inspect.config.image,
        state,
        health,
        exit_code: stopped.then_some(inspect.state.exit_code),
        ports,
        compose_project: labels.remove(PROJECT_LABEL),
        compose_service: labels.remove(SERVICE_LABEL),
        working_dir: labels.remove(WORKING_DIR_LABEL),
        restart_count: inspect.restart_count,
        created_at: timestamp(&inspect.created).unwrap_or(Timestamp::UNIX_EPOCH),
        started_at: timestamp(&inspect.state.started_at),
        finished_at: timestamp(&inspect.state.finished_at),
    }
}

fn container_state(status: &str) -> ContainerState {
    match status {
        "created" => ContainerState::Created,
        "running" => ContainerState::Running,
        "paused" => ContainerState::Paused,
        "restarting" => ContainerState::Restarting,
        "removing" => ContainerState::Removing,
        "dead" => ContainerState::Dead,
        _ => ContainerState::Exited,
    }
}

/// A time of Docker's; its zero value ("0001-01-01T00:00:00Z") means never.
fn timestamp(value: &str) -> Option<Timestamp> {
    value
        .parse::<Timestamp>()
        .ok()
        .filter(|t| t.unix_seconds() > 0)
}

/// Ports by container port ("8080/tcp"), each with the server ports it is
/// published on, if any. IPv4 and IPv6 bindings of a port count once.
fn ports(
    exposed: impl Iterator<Item = String>,
    bindings: HashMap<String, Option<Vec<Binding>>>,
) -> Vec<ContainerPort> {
    let keys: BTreeSet<String> = exposed.chain(bindings.keys().cloned()).collect();
    let mut ports: Vec<ContainerPort> = Vec::new();
    for key in keys {
        let (port, protocol) = key.split_once('/').unwrap_or((&key, "tcp"));
        let Ok(private) = port.parse() else { continue };
        let published: Vec<_> = bindings
            .get(&key)
            .and_then(Option::as_ref)
            .into_iter()
            .flatten()
            .filter_map(|b| Some((b.host_port.parse::<u16>().ok()?, &b.host_ip)))
            .collect();
        if published.is_empty() {
            ports.push(ContainerPort {
                private,
                public: None,
                ip: None,
                protocol: protocol.to_owned(),
            });
        }
        for (public, ip) in published {
            let known = ports.iter().any(|p| {
                p.private == private && p.public == Some(public) && p.protocol == protocol
            });
            if !known {
                ports.push(ContainerPort {
                    private,
                    public: Some(public),
                    ip: (!ip.is_empty()).then(|| ip.clone()),
                    protocol: protocol.to_owned(),
                });
            }
        }
    }
    ports.sort_by(|a, b| {
        (a.private, &a.protocol, a.public).cmp(&(b.private, &b.protocol, b.public))
    });
    ports
}

// ---------------------------------------------------------------- logs

/// Turns the bytes of a log, as Docker sends them with timestamps, into lines.
///
/// A container without a terminal sends frames: an 8-byte header (the output,
/// then the size of the payload, big-endian, in the last four bytes) and the
/// payload. A container with a terminal (TTY) sends its output as is.
pub struct LogDecoder {
    tty: bool,
    pending: Vec<u8>,
}

impl LogDecoder {
    pub fn new(tty: bool) -> Self {
        Self {
            tty,
            pending: Vec::new(),
        }
    }

    /// The lines completed by `data`.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<LogLine>, Failure> {
        self.pending.extend_from_slice(data);
        let mut lines = Vec::new();
        let mut at = 0;
        if self.tty {
            while let Some(end) = self.pending[at..].iter().position(|b| *b == b'\n') {
                lines.push(parse_line(&self.pending[at..at + end], LogSource::Stdout));
                at += end + 1;
            }
            // A line that does not end is cut.
            if self.pending.len() - at > MAX_LINE {
                lines.push(parse_line(&self.pending[at..], LogSource::Stdout));
                at = self.pending.len();
            }
        } else {
            while self.pending.len() - at >= 8 {
                let header = &self.pending[at..at + 8];
                let size =
                    u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
                if size > MAX_FRAME {
                    return Err(Failure::new(AgentError::Docker, "malformed log stream"));
                }
                if self.pending.len() - at - 8 < size {
                    break;
                }
                // 1 stdout, 2 stderr, 3 Docker's own errors.
                let source = if matches!(header[0], 2 | 3) {
                    LogSource::Stderr
                } else {
                    LogSource::Stdout
                };
                let payload = &self.pending[at + 8..at + 8 + size];
                if !payload.is_empty() {
                    let payload = payload.strip_suffix(b"\n").unwrap_or(payload);
                    lines.extend(
                        payload
                            .split(|b| *b == b'\n')
                            .map(|l| parse_line(l, source)),
                    );
                }
                at += 8 + size;
            }
        }
        self.pending.drain(..at);
        Ok(lines)
    }

    /// What is left once the log ended: a last line without its newline.
    pub fn finish(&mut self) -> Vec<LogLine> {
        let rest = std::mem::take(&mut self.pending);
        if self.tty && !rest.is_empty() {
            vec![parse_line(&rest, LogSource::Stdout)]
        } else {
            Vec::new()
        }
    }
}

/// A line as Docker sends it: its timestamp, a space, the text.
fn parse_line(raw: &[u8], source: LogSource) -> LogLine {
    let stamped = raw.iter().position(|b| *b == b' ').and_then(|space| {
        let ts = std::str::from_utf8(&raw[..space]).ok()?;
        Some((ts.parse::<Timestamp>().ok()?, &raw[space + 1..]))
    });
    let (ts, text) = match stamped {
        Some((ts, text)) => (Some(ts), text),
        None => (None, raw),
    };
    LogLine {
        ts,
        source,
        text: clean(&String::from_utf8_lossy(text)),
    }
}

/// The text a terminal would show: what follows the last carriage return,
/// without escape sequences (colors…) or other control characters; cut when
/// too long.
fn clean(text: &str) -> String {
    let text = text
        .rsplit('\r')
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    let mut out = String::with_capacity(text.len().min(MAX_LINE));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                // CSI: parameters, then a final byte from @ to ~.
                Some('[') => {
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: up to BEL or ESC \.
                Some(']') => {
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' {
                            chars.next_if_eq(&'\\');
                            break;
                        }
                    }
                }
                // Intermediate bytes, then a final one (e.g. ESC ( B).
                Some(c) if (' '..='/').contains(&c) => {
                    while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                    chars.next();
                }
                _ => {}
            },
            '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
        if out.len() > MAX_LINE {
            let mut cut = MAX_LINE;
            while !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push('…');
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(stream: u8, payload: &str) -> Vec<u8> {
        let mut frame = vec![stream, 0, 0, 0];
        frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(payload.as_bytes());
        frame
    }

    fn texts(lines: &[LogLine]) -> Vec<(&str, LogSource)> {
        lines.iter().map(|l| (l.text.as_str(), l.source)).collect()
    }

    #[test]
    fn splits_multiplexed_logs_into_lines() {
        let mut bytes = frame(1, "2026-12-12T10:00:00.123456789Z listening on :8080\n");
        bytes.extend(frame(2, "2026-12-12T10:00:01.000000000Z warning: slow\n"));
        bytes.extend(frame(1, "2026-12-12T10:00:02Z \n"));
        let mut decoder = LogDecoder::new(false);
        // Cut anywhere, even inside a header: lines come once whole.
        let (a, b) = bytes.split_at(5);
        assert!(decoder.push(a).unwrap().is_empty());
        let lines = decoder.push(b).unwrap();
        assert_eq!(
            texts(&lines),
            [
                ("listening on :8080", LogSource::Stdout),
                ("warning: slow", LogSource::Stderr),
                ("", LogSource::Stdout),
            ]
        );
        assert_eq!(
            lines[0].ts.unwrap().to_string(),
            "2026-12-12T10:00:00.123456789Z"
        );
        assert!(decoder.finish().is_empty());
    }

    #[test]
    fn refuses_absurd_frames() {
        let mut decoder = LogDecoder::new(false);
        assert!(decoder.push(&[1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn reads_terminal_logs_as_they_come() {
        let mut decoder = LogDecoder::new(true);
        let lines = decoder
            .push(b"2026-12-12T10:00:00Z \x1b[32mready\x1b[0m\r\n2026-12-12T10:00:01Z 10%\r50%\r100%\r\n2026-12-12T10:00:02Z no newline")
            .unwrap();
        assert_eq!(
            texts(&lines),
            [("ready", LogSource::Stdout), ("100%", LogSource::Stdout)]
        );
        let rest = decoder.finish();
        assert_eq!(texts(&rest), [("no newline", LogSource::Stdout)]);
        assert!(rest[0].ts.is_some());
    }

    #[test]
    fn cuts_endless_lines() {
        let mut decoder = LogDecoder::new(true);
        let lines = decoder.push(&vec![b'x'; MAX_LINE + 10]).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ts.is_none());
        assert!(lines[0].text.ends_with('…'));
        assert!(lines[0].text.len() <= MAX_LINE + '…'.len_utf8());
    }

    #[test]
    fn cleans_terminal_output() {
        assert_eq!(clean("\x1b]0;title\x07plain\ttext\x00"), "plain\ttext");
        assert_eq!(clean("a\x1b(Bb\x1b7c"), "abc");
        assert_eq!(
            clean("é".repeat(MAX_LINE).as_str()).chars().last(),
            Some('…')
        );
    }

    #[test]
    fn reads_an_inspected_container() {
        let inspect = r#"{
            "Id": "4f1c2a9b8e7d",
            "Name": "/hinoko-hub-1",
            "Created": "2026-12-01T08:00:00.5Z",
            "RestartCount": 2,
            "State": {"Status": "running", "ExitCode": 0, "StartedAt": "2026-12-12T09:00:00Z",
                      "FinishedAt": "0001-01-01T00:00:00Z", "Health": {"Status": "healthy"}},
            "Config": {"Image": "hinoko-hub", "Tty": false,
                       "Labels": {"com.docker.compose.project": "hinoko",
                                  "com.docker.compose.service": "hub",
                                  "com.docker.compose.project.working_dir": "/opt/hinoko"},
                       "ExposedPorts": {"8080/tcp": {}, "9090/udp": {}}},
            "HostConfig": {"PortBindings": {"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]}},
            "NetworkSettings": {"Ports": {
                "8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}],
                "9090/udp": null}}
        }"#;
        let info = container_info(serde_json::from_str(inspect).unwrap());
        assert_eq!(info.name, "hinoko-hub-1");
        assert_eq!(info.state, ContainerState::Running);
        assert_eq!(info.health, Some(ContainerHealth::Healthy));
        assert_eq!(info.exit_code, None);
        assert_eq!(info.restart_count, 2);
        assert_eq!(info.working_dir.as_deref(), Some("/opt/hinoko"));
        assert_eq!(info.compose_service.as_deref(), Some("hub"));
        assert!(info.started_at.is_some());
        assert_eq!(info.finished_at, None);
        assert_eq!(
            info.ports,
            [
                ContainerPort {
                    private: 8080,
                    public: Some(8080),
                    ip: Some("0.0.0.0".into()),
                    protocol: "tcp".into()
                },
                ContainerPort {
                    private: 9090,
                    public: None,
                    ip: None,
                    protocol: "udp".into()
                },
            ]
        );
    }

    #[test]
    fn reads_how_a_container_keeps_its_output() {
        let log = |inspect: &str| -> LogConfig {
            let inspect: Inspect = serde_json::from_str(inspect).unwrap();
            inspect.host_config.log_config
        };
        let bounded = log(
            r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file",
                "Config": {"max-file": "5", "max-size": "20m"}}}}"#,
        );
        assert_eq!(bounded.driver, "json-file");
        assert!(!bounded.is_unbounded());
        // Docker's default: every line is kept.
        let json_file =
            log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file", "Config": {}}}}"#);
        assert!(json_file.is_unbounded());
        assert!(
            log(
                r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file", "Config": null}}}"#
            )
            .is_unbounded()
        );
        assert!(log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file", "Config": {"max-size": "-1"}}}}"#).is_unbounded());
        // Another driver is the user's choice.
        assert!(
            !log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "local", "Config": {}}}}"#)
                .is_unbounded()
        );
        assert!(
            !log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "journald"}}}"#)
                .is_unbounded()
        );
        // Nothing said: Docker's default.
        assert!(log(r#"{"Id": "a"}"#).is_unbounded());
    }

    #[test]
    fn reads_a_stopped_container() {
        let inspect = r#"{"Id": "abc", "Name": "/job", "State": {"Status": "exited", "ExitCode": 3},
            "Config": {"Image": "busybox", "Labels": null},
            "HostConfig": {"PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8000"}]}},
            "NetworkSettings": {"Ports": {}}}"#;
        let info = container_info(serde_json::from_str(inspect).unwrap());
        assert_eq!(info.state, ContainerState::Exited);
        assert_eq!(info.exit_code, Some(3));
        assert_eq!(info.compose_project, None);
        assert_eq!(info.created_at, Timestamp::UNIX_EPOCH);
        // Where it would be published once started.
        assert_eq!(info.ports[0].public, Some(8000));
        assert_eq!(info.ports[0].ip.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn reads_an_image_reference() {
        assert_eq!(split_image("caddy:2.11.9"), ("caddy", "2.11.9"));
        assert_eq!(split_image("caddy"), ("caddy", "latest"));
        assert_eq!(
            split_image("registry.example.com:5000/web/caddy"),
            ("registry.example.com:5000/web/caddy", "latest")
        );
        assert_eq!(
            split_image("registry.example.com:5000/caddy:2"),
            ("registry.example.com:5000/caddy", "2")
        );
        assert_eq!(split_image("caddy@sha256:abc"), ("caddy", "sha256:abc"));
        assert_eq!(
            split_image("caddy:2.11.9@sha256:abc"),
            ("caddy", "sha256:abc")
        );
        assert_eq!(
            split_image("registry.example.com:5000/caddy:2@sha256:abc"),
            ("registry.example.com:5000/caddy", "sha256:abc")
        );
        assert_eq!(escape("caddy:2.11.9"), "caddy%3A2.11.9");
        assert_eq!(escape("a/b c"), "a%2Fb%20c");
    }

    #[test]
    fn finds_the_failure_of_a_pull() {
        let ok = br#"{"status":"Pulling from library/caddy","id":"2"}
{"status":"Digest: sha256:abc"}
{"status":"Status: Downloaded newer image for caddy:2"}"#;
        assert_eq!(pull_error(ok), None);
        let failed = br#"{"status":"Pulling from library/caddy"}
{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}"#;
        assert_eq!(pull_error(failed).as_deref(), Some("manifest unknown"));
    }

    #[test]
    fn reads_the_mounts_of_a_container() {
        let inspect = r#"{"Id": "abc", "Name": "/agent", "State": {"Status": "running"},
            "Config": {"Image": "hinoko-agent", "Labels": {"hinoko.role": "proxy"}},
            "Mounts": [{"Type": "volume", "Name": "hinoko_dev-host", "Source": "/var/lib/docker/volumes/hinoko_dev-host/_data",
                        "Destination": "/host", "Driver": "local", "RW": true},
                       {"Type": "bind", "Source": "/", "Destination": "/host2", "RW": true}]}"#;
        let inspect: Inspect = serde_json::from_str(inspect).unwrap();
        assert_eq!(
            inspect.mounts,
            [
                Mount {
                    kind: "volume".into(),
                    name: Some("hinoko_dev-host".into()),
                    source: "/var/lib/docker/volumes/hinoko_dev-host/_data".into(),
                    destination: "/host".into(),
                },
                Mount {
                    kind: "bind".into(),
                    name: None,
                    source: "/".into(),
                    destination: "/host2".into(),
                },
            ]
        );
    }

    #[test]
    fn reads_the_disk_use_totals_of_docker_29() {
        // As Docker 29 answers, its lists cut short.
        let body = br#"{"LayersSize":63753736739,"Images":[{"Containers":1,"Size":10,"SharedSize":0}],
            "Containers":[],"Volumes":null,"BuildCache":[],
            "ImageUsage":{"ActiveCount":25,"Reclaimable":49888579040,"TotalCount":39,"TotalSize":63753736739,"Items":[]},
            "ContainerUsage":{"ActiveCount":4,"Reclaimable":252973056,"TotalCount":30,"TotalSize":265113600,"Items":[]},
            "VolumeUsage":{"ActiveCount":25,"Reclaimable":14210117408,"TotalCount":143,"TotalSize":114832401080,"Items":[]},
            "BuildCacheUsage":{"Reclaimable":12641944391,"TotalCount":644,"TotalSize":37377984165,"Items":[]}}"#;
        let usage = disk_usage(body).unwrap();
        assert_eq!(
            usage.images,
            DockerDiskShare {
                count: 39,
                size: 63_753_736_739,
                reclaimable: 49_888_579_040
            }
        );
        assert_eq!(usage.containers.count, 30);
        assert_eq!(usage.volumes.size, 114_832_401_080);
        assert_eq!(usage.build_cache.reclaimable, 12_641_944_391);
    }

    #[test]
    fn works_out_the_disk_use_of_an_older_docker() {
        // As Docker 28 answers: lists only.
        let body = br#"{"LayersSize":1000,
            "Images":[{"Size":600,"SharedSize":100,"Containers":2},{"Size":400,"SharedSize":100,"Containers":0}],
            "Containers":[{"SizeRw":50,"State":"running"},{"SizeRw":20,"State":"exited"},{"State":"created"}],
            "Volumes":[{"UsageData":{"Size":300,"RefCount":1}},{"UsageData":{"Size":70,"RefCount":0}},
                       {"UsageData":{"Size":-1,"RefCount":-1}},{"Name":"no usage"}],
            "BuildCache":[{"Size":40,"InUse":false,"Shared":false},{"Size":30,"InUse":true,"Shared":false},
                          {"Size":500,"InUse":false,"Shared":true}]}"#;
        let usage = disk_usage(body).unwrap();
        assert_eq!(
            usage,
            DockerDiskUsage {
                images: DockerDiskShare {
                    count: 2,
                    size: 1000,
                    reclaimable: 500
                },
                containers: DockerDiskShare {
                    count: 3,
                    size: 70,
                    reclaimable: 20
                },
                volumes: DockerDiskShare {
                    count: 4,
                    size: 370,
                    reclaimable: 70
                },
                build_cache: DockerDiskShare {
                    count: 3,
                    size: 70,
                    reclaimable: 40
                },
            }
        );
        assert!(disk_usage(b"not json").is_err());
    }

    #[test]
    fn splits_images_and_volumes_by_compose_project() {
        let compose = |project: &str, dir: &str| {
            format!(
                r#"{{"com.docker.compose.project":"{project}","com.docker.compose.project.working_dir":"{dir}"}}"#
            )
        };
        let body = format!(
            r#"{{"Images":[{{"Id":"sha256:web","Size":1000}},{{"Id":"sha256:pg","Size":301}},
                         {{"Id":"sha256:unused","Size":5000}}],
                "Containers":[
                  {{"ImageID":"sha256:web","Labels":{shop},"Mounts":[{{"Type":"volume","Name":"shop_data"}}]}},
                  {{"ImageID":"sha256:pg","Labels":{shop},"Mounts":[{{"Type":"bind","Source":"/srv/shop/db"}}]}},
                  {{"ImageID":"sha256:pg","Labels":{blog},"Mounts":[{{"Type":"volume","Name":"shared"}}]}},
                  {{"ImageID":"sha256:pg","Labels":null,"Mounts":[{{"Type":"volume","Name":"shared"}}]}}],
                "Volumes":[{{"Name":"shop_data","UsageData":{{"Size":200}}}},
                           {{"Name":"shared","UsageData":{{"Size":11}}}},
                           {{"Name":"blog_cache","Labels":{{"com.docker.compose.project":"blog"}},"UsageData":{{"Size":40}}}},
                           {{"Name":"old_data","Labels":{{"com.docker.compose.project":"old"}},"UsageData":{{"Size":7}}}},
                           {{"Name":"stray","UsageData":{{"Size":-1}}}}]}}"#,
            shop = compose("shop", "/srv/shop"),
            blog = compose("blog", "/srv/blog"),
        );
        let disk = |project: Option<&str>, dir: Option<&str>, images, volumes| ComposeDisk {
            compose_project: project.map(Into::into),
            working_dir: dir.map(Into::into),
            images,
            volumes,
        };
        assert_eq!(
            compose_disk(body.as_bytes()).unwrap(),
            vec![
                // The containers Compose did not start. The postgres image,
                // used by three groups, is split in three and the shared
                // volume in two; the first group gets what is left over.
                disk(None, None, 101, 6),
                disk(Some("blog"), Some("/srv/blog"), 100, 45),
                // A project gone but for its volume.
                disk(Some("old"), None, 0, 7),
                disk(Some("shop"), Some("/srv/shop"), 1100, 200),
            ]
        );

        // As Docker 29 may answer: the lists under its totals only.
        let body = br#"{"Images":null,"Containers":[],"Volumes":null,
            "ImageUsage":{"Items":[{"Id":"sha256:a","Size":10}]},
            "ContainerUsage":{"Items":[{"ImageID":"sha256:a","Labels":{},"Mounts":null}]},
            "VolumeUsage":{"Items":null}}"#;
        assert_eq!(compose_disk(body).unwrap(), vec![disk(None, None, 10, 0)]);
        assert!(compose_disk(b"[]").is_err());
    }

    #[test]
    fn tells_the_containers_without_a_network_of_their_own() {
        // As Docker 29 lists them; `b` is Compose's `network_mode: service:a`.
        let body = r#"[
            {"Id":"a1","Names":["/shop-a-1"],"HostConfig":{"NetworkMode":"shop_default"},
             "Labels":{"com.docker.compose.project":"shop","com.docker.compose.project.working_dir":"/srv/shop"}},
            {"Id":"b1","Names":["/shop-b-1"],"HostConfig":{"NetworkMode":"container:a1"},
             "Labels":{"com.docker.compose.project":"shop"}},
            {"Id":"c1","Names":["/c"],"HostConfig":{"NetworkMode":"host"}},
            {"Id":"d1","Names":["/d"],"HostConfig":{"NetworkMode":"none"}},
            {"Id":"e1","Names":["/e"],"HostConfig":{"NetworkMode":"bridge"},"Labels":null},
            {"Id":"f1","Names":["/f"]}
        ]"#;
        let summaries: Vec<Summary> = serde_json::from_str(body).unwrap();
        let running: Vec<Running> = summaries.into_iter().map(Running::from).collect();
        let own: Vec<_> = running
            .iter()
            .map(|r| (r.name.as_str(), r.own_network))
            .collect();
        assert_eq!(
            own,
            [
                ("shop-a-1", true),
                ("shop-b-1", false),
                ("c", false),
                ("d", false),
                ("e", true),
                ("f", true),
            ]
        );
        assert_eq!(
            running[0],
            Running {
                id: "a1".into(),
                name: "shop-a-1".into(),
                compose_project: Some("shop".into()),
                working_dir: Some("/srv/shop".into()),
                own_network: true,
            }
        );
    }

    #[test]
    fn reads_the_traffic_and_disk_io_of_a_container() {
        let stats: Stats = serde_json::from_str(
            r#"{"networks":{"eth0":{"rx_bytes":100,"tx_bytes":10},"eth1":{"rx_bytes":5,"tx_bytes":1}},
                "blkio_stats":{"io_service_bytes_recursive":[{"op":"read","value":7},{"op":"write","value":3},
                                                            {"op":"Read","value":1},{"op":"Total","value":11}]}}"#,
        )
        .unwrap();
        assert_eq!(stats.network_total(), Some((105, 11)));
        assert_eq!(stats.block_total(), (8, 3));
        // On the host's network, and without disk accounting.
        let shared: Stats =
            serde_json::from_str(r#"{"blkio_stats":{"io_service_bytes_recursive":null}}"#).unwrap();
        assert_eq!(shared.network_total(), None);
        assert_eq!(shared.block_total(), (0, 0));
    }

    #[test]
    fn reads_events_as_docker_sends_them() {
        // As Docker 29 sends them, cut anywhere.
        let bytes = concat!(
            r#"{"status":"die","id":"4f1c","from":"busybox","Type":"container","Action":"die","#,
            r#""Actor":{"ID":"4f1c","Attributes":{"exitCode":"1","name":"web"}},"scope":"local","#,
            r#""time":1765530000,"timeNano":1765530000000000000}"#,
            "\n",
            "not an event\n",
            r#"{"Type":"container","Action":"health_status: healthy","Actor":{"ID":"9a2b"}}"#,
            "\n",
            r#"{"Type":"network","Action":"connect","Actor":{"ID":"c260"}}"#,
        )
        .as_bytes();
        let mut decoder = EventDecoder::default();
        let (a, b) = bytes.split_at(40);
        assert!(decoder.push(a));
        assert_eq!(decoder.next(), None, "not a whole line yet");
        assert!(decoder.push(b));
        let event = |kind: &str, action: &str, id: &str| Event {
            kind: kind.into(),
            action: action.into(),
            actor: Actor {
                id: id.into(),
                attributes: HashMap::new(),
            },
        };
        let mut died = event("container", "die", "4f1c");
        died.actor.attributes = HashMap::from([
            ("exitCode".to_owned(), "1".to_owned()),
            ("name".to_owned(), "web".to_owned()),
        ]);
        assert_eq!(decoder.next(), Some(died));
        assert_eq!(
            decoder.next(),
            Some(event("container", "health_status: healthy", "9a2b"))
        );
        assert_eq!(decoder.next(), None, "the last line is not ended");
        assert!(decoder.push(b"\n"));
        assert_eq!(decoder.next(), Some(event("network", "connect", "c260")));
        // Endless: the stream is given up.
        assert!(!decoder.push(&vec![b'x'; MAX_EVENT + 1]));
    }

    /// A Linux container's stats as Docker 29 sends them on cgroup v2, after
    /// two measures (`stream=false`).
    const STATS_V2: &str = r#"{"read":"2026-12-14T08:00:01.5Z","preread":"2026-12-14T08:00:00.5Z",
        "pids_stats":{"current":3,"limit":38274},"num_procs":0,"storage_stats":{},
        "cpu_stats":{"cpu_usage":{"total_usage":2500000000,"usage_in_kernelmode":500000000,"usage_in_usermode":2000000000},
                     "system_cpu_usage":1000000000000,"online_cpus":4,
                     "throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}},
        "precpu_stats":{"cpu_usage":{"total_usage":2000000000,"usage_in_kernelmode":400000000,"usage_in_usermode":1600000000},
                        "system_cpu_usage":996000000000,"online_cpus":4,
                        "throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}},
        "memory_stats":{"usage":104857600,"limit":8589934592,
                        "stats":{"anon":73400320,"file":31457280,"inactive_file":20971520,"active_file":10485760,"pgfault":1234}},
        "name":"/web","id":"4f1c2a9b8e7d"}"#;

    #[test]
    fn reads_what_a_container_uses() {
        let stats: Stats = serde_json::from_str(STATS_V2).unwrap();
        // Half a second of CPU in 4 s of the server's 4 CPUs: half a core.
        assert_eq!(stats.cpu_since(&stats.precpu_stats), Some(50.0));
        // The inactive page cache is not counted, as in `docker stats`.
        assert_eq!(stats.memory_used(), 104_857_600 - 20_971_520);
        assert_eq!(stats.memory_stats.limit, 8_589_934_592);

        // `one-shot`: no previous measure from Docker.
        let one_shot: Stats = serde_json::from_str(
            r#"{"cpu_stats":{"cpu_usage":{"total_usage":7},"system_cpu_usage":9,"online_cpus":2},
                "precpu_stats":{"cpu_usage":{"total_usage":0},"throttling_data":{}},
                "memory_stats":{"usage":0,"limit":0}}"#,
        )
        .unwrap();
        assert_eq!(one_shot.cpu_since(&one_shot.precpu_stats), None);
        assert_eq!(one_shot.memory_used(), 0);
        // A previous measure that is not older: nothing to compare.
        assert_eq!(stats.cpu_since(&stats.cpu_stats), None);
    }

    #[test]
    fn reads_what_a_container_uses_on_cgroup_v1() {
        let stats: Stats = serde_json::from_str(
            r#"{"cpu_stats":{"cpu_usage":{"total_usage":1300,"percpu_usage":[700,600]},"system_cpu_usage":3000},
                "precpu_stats":{"cpu_usage":{"total_usage":1000,"percpu_usage":[500,500]},"system_cpu_usage":2000},
                "memory_stats":{"usage":5000,"limit":9000,
                                "stats":{"cache":3000,"total_inactive_file":1000,"inactive_file":1500}}}"#,
        )
        .unwrap();
        // No `online_cpus` from older Docker: one per `percpu_usage`.
        assert_eq!(stats.cpu_since(&stats.precpu_stats), Some(60.0));
        assert_eq!(stats.memory_used(), 4000);
        // A counter above the usage is not taken.
        let mut odd = stats.clone();
        odd.memory_stats.usage = 1200;
        assert_eq!(odd.memory_used(), 1200 - 1000);
        odd.memory_stats.usage = 900;
        assert_eq!(odd.memory_used(), 900);
    }

    #[test]
    fn reads_what_a_prune_freed() {
        let answer = br#"{"ImagesDeleted":[{"Untagged":"caddy:2.10"},{"Deleted":"sha256:abc"},{"Deleted":"sha256:def"}],"SpaceReclaimed":52428800}"#;
        assert_eq!(pruned(answer).unwrap(), PrunedImages { space: 52_428_800 });
        let nothing = br#"{"ImagesDeleted":null,"SpaceReclaimed":0}"#;
        assert_eq!(pruned(nothing).unwrap(), PrunedImages { space: 0 });
        assert!(pruned(b"oops").is_err());
        assert_eq!(UNUSED_IMAGES, r#"{"dangling":["false"]}"#);
        assert_eq!(
            escape(UNUSED_IMAGES),
            "%7B%22dangling%22%3A%5B%22false%22%5D%7D"
        );
    }

    fn frames(frames: &[(u8, &[u8])]) -> Vec<u8> {
        let mut stream = Vec::new();
        for (kind, data) in frames {
            stream.extend_from_slice(&[*kind, 0, 0, 0]);
            stream.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            stream.extend_from_slice(data);
        }
        stream
    }

    #[tokio::test]
    async fn splits_a_process_s_output() {
        let stream = frames(&[
            (1, b"PGDMP"),
            (2, b"warning: "),
            (1, b""),
            (1, b"rest"),
            (2, b"done"),
        ]);
        let mut out = Vec::new();
        let stderr = demux(&mut &stream[..], &mut out).await.unwrap();
        assert_eq!(
            (out.as_slice(), stderr.as_slice()),
            (&b"PGDMPrest"[..], &b"warning: done"[..])
        );
        // Cut in the middle of a frame: the output is not whole.
        let cut = &stream[..stream.len() - 2];
        assert!(demux(&mut &cut[..], &mut Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn keeps_the_end_of_stderr() {
        let noise = vec![b'x'; MAX_STDERR * 2];
        let stream = frames(&[(2, &noise), (2, b"the error")]);
        let stderr = demux(&mut &stream[..], &mut Vec::new()).await.unwrap();
        assert_eq!(stderr.len(), MAX_STDERR);
        assert!(stderr.ends_with(b"the error"));
    }

    #[test]
    fn exec_ids_stay_in_their_path() {
        assert_eq!(
            created_id(br#"{"Id":"e2c27a73679d"}"#).unwrap(),
            "e2c27a73679d"
        );
        assert!(valid_exec("e2c27a73679dbf148242711bc1c69b79").is_ok());
        for bad in ["", "../containers/json", "a/b", "abc?x=1", &"a".repeat(129)] {
            assert!(valid_exec(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn explains_refusals() {
        let failure = refused(
            StatusCode::NOT_FOUND,
            br#"{"message":"No such container: web"}"#,
        );
        assert_eq!(failure.code, AgentError::NotFound);
        assert!(failure.message.ends_with("No such container: web"));
        let failure = refused(StatusCode::CONFLICT, b"busy");
        assert_eq!(failure.code, AgentError::Docker);
    }

    #[test]
    fn finds_the_socket_under_the_server_root() {
        let root = std::env::temp_dir().join(format!("hinoko-docker-{}", std::process::id()));
        let docker = Docker {
            socket: None,
            fs: HostFs::new(root.clone()),
        };
        assert_eq!(docker.socket(), root.join("var/run/docker.sock"));
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::write(root.join("run/docker.sock"), "").unwrap();
        assert_eq!(docker.socket(), root.join("run/docker.sock"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Against a real Docker: `HINOKO_TEST_CONTAINER` names a running
    /// container that logs a line a second to each output; it is restarted.
    /// E.g. `docker run -d --name hinoko-test busybox sh -c 'while true; do
    /// echo out; echo err >&2; sleep 1; done'`. Passes without it (the CI runs
    /// the ignored tests for the database ones).
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "needs Docker and HINOKO_TEST_CONTAINER"]
    async fn drives_a_real_docker() {
        let Ok(name) = std::env::var("HINOKO_TEST_CONTAINER") else {
            eprintln!("HINOKO_TEST_CONTAINER is not set: skipped");
            return;
        };
        let docker = Docker::new(HostFs::new("/".into()));
        let listed = docker.list().await.unwrap();
        let before = listed.iter().find(|c| c.name == name).expect("listed");
        assert_eq!(before.state, ContainerState::Running);

        async fn next(log: &mut LogReader) -> Vec<LogLine> {
            tokio::time::timeout(Duration::from_secs(10), log.next())
                .await
                .expect("lines in time")
                .expect("not ended")
                .expect("read")
        }
        let mut log = docker.follow(&name, 3, None).await.unwrap();
        let lines = next(&mut log).await;
        assert!(
            !lines.is_empty() && lines.iter().all(|l| l.ts.is_some()),
            "{lines:?}"
        );
        let more = next(&mut log).await;
        assert!(more[0].ts > lines.last().unwrap().ts, "new lines follow");

        let restarted = docker.act(&name, ContainerAction::Restart).await.unwrap();
        assert_eq!(restarted.state, ContainerState::Running);
        assert!(restarted.started_at > before.started_at);
        // The log of the stopped run ends.
        let ended = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(result) = log.next().await {
                result.unwrap();
            }
        })
        .await;
        assert!(ended.is_ok());

        let since = restarted.started_at;
        let mut resumed = docker.follow(&name, MAX_LOG_TAIL, since).await.unwrap();
        let lines = next(&mut resumed).await;
        assert!(
            lines.iter().all(|l| l.ts > since),
            "only the new run: {lines:?}"
        );

        // The last entries of both outputs: a page of as many as asked is full.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let start = since.expect("started");
        let page = docker.lines_since(&name, start, 4).await.unwrap();
        assert!(page.full, "{page:?}");
        assert_eq!(page.lines.len(), 4, "{page:?}");
        for source in [LogSource::Stdout, LogSource::Stderr] {
            assert!(page.lines.iter().any(|l| l.source == source), "{page:?}");
        }
        let all = docker
            .lines_since(&name, start, MAX_LOG_TAIL)
            .await
            .unwrap();
        assert!(!all.full, "{all:?}");

        // From a time on, the oldest first, and only up to the end given.
        let first = page.lines[0].ts.unwrap();
        let until = page.lines.last().unwrap().ts.unwrap();
        let mut between = docker.lines_between(&name, start, until).await.unwrap();
        let mut read = Vec::new();
        while let Some(lines) = between.next().await {
            read.extend(lines.unwrap());
        }
        assert!(
            read.len() > page.lines.len(),
            "older ones than the page: {read:?}"
        );
        assert!(read[0].ts.unwrap() < first);
        assert_eq!(read.last().unwrap().ts, Some(until));
        assert!(read.windows(2).all(|w| w[0].ts <= w[1].ts));
        assert!(read.iter().any(|l| l.source == LogSource::Stderr));
        assert_eq!(
            docker
                .follow("hinoko-surely-missing", 1, None)
                .await
                .err()
                .map(|f| f.code),
            Some(AgentError::NotFound)
        );
    }

    #[tokio::test]
    async fn without_docker_says_so() {
        let docker = Docker {
            socket: Some(std::env::temp_dir().join("hinoko-no-docker.sock")),
            fs: HostFs::new("/".into()),
        };
        let failure = docker.list().await.unwrap_err();
        assert_eq!(failure.code, AgentError::NoDocker);
    }
}
