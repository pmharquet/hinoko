//! The server's Docker Engine, through its API on the unix socket.
//!
//! The socket is `HINOKO_DOCKER_SOCKET` when set, a path seen from the agent;
//! otherwise the server's `/var/run/docker.sock`, or its `/run/docker.sock`
//! when `/var/run` is a link to `/run` (an absolute link leads out of the
//! mounted root).

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    fmt::Write as _,
    path::PathBuf,
    time::Duration,
};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream};
use hinoko_protocol::{
    AgentError, ContainerAction, ContainerHealth, ContainerInfo, ContainerPort, ContainerState,
    LogLine, LogSource, MAX_LOG_TAIL, is_container_name,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Incoming};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::files::{Failure, HostFs};

/// Longest wait for Docker to answer a quick request (list, inspect, logs).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest wait for a start, stop or restart: stopping waits for the
/// container's own stop timeout before killing it.
pub const ACTION_TIMEOUT: Duration = Duration::from_secs(180);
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
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Created {
            id: String,
        }
        let path = format!("/containers/create?name={}", escape(name));
        let (_, body) = self
            .call_json(Method::POST, &path, Some(config), ANSWER_TIMEOUT)
            .await?;
        serde_json::from_slice::<Created>(&body)
            .map(|c| c.id)
            .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))
    }

    pub async fn start(&self, id: &str) -> Result<(), Failure> {
        let path = format!("/containers/{}/start", escape(id));
        self.call(Method::POST, &path, ACTION_TIMEOUT)
            .await
            .map(drop)
    }

    /// Removes a container, stopping it first when it runs.
    pub async fn remove(&self, id: &str) -> Result<(), Failure> {
        let path = format!("/containers/{}?force=1", escape(id));
        match self.call(Method::DELETE, &path, ACTION_TIMEOUT).await {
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

    /// The container's last `tail` lines (written after `since`), then the
    /// new ones until it stops.
    pub async fn follow(
        &self,
        container: &str,
        tail: u32,
        since: Option<DateTime<Utc>>,
    ) -> Result<LogReader, Failure> {
        let inspect = self.inspect(container).await?;
        let mut path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&follow=1&timestamps=1&tail={}",
            inspect.id,
            tail.min(MAX_LOG_TAIL)
        );
        // Docker counts a line written at `since` in; after it, a nanosecond later.
        if let Some(since) = since.map(|s| s + chrono::Duration::nanoseconds(1)) {
            let _ = write!(
                path,
                "&since={}.{:09}",
                since.timestamp(),
                since.timestamp_subsec_nanos()
            );
        }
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
        Ok(LogReader {
            body: response.into_body(),
            decoder: LogDecoder::new(inspect.config.tty),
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
/// `caddy` and `2.11.9`, `registry:5000/caddy` is that and `latest`.
fn split_image(image: &str) -> (&str, &str) {
    if let Some((name, digest)) = image.split_once('@') {
        return (name, digest);
    }
    let last_slash = image.rfind('/').map_or(0, |i| i + 1);
    match image[last_slash..].rfind(':') {
        Some(i) => (&image[..last_slash + i], &image[last_slash + i + 1..]),
        None => (image, "latest"),
    }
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

/// A followed log, read as lines.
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
}

/// `GET /containers/{id}/json`, as far as hinoko reads it.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspect {
    id: String,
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
    pub image: String,
    pub labels: HashMap<String, String>,
    pub mounts: Vec<Mount>,
    /// How its output is kept.
    pub log: LogConfig,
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
        created_at: timestamp(&inspect.created).unwrap_or(DateTime::UNIX_EPOCH),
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
fn timestamp(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|t| t.with_timezone(&Utc))
        .filter(|t| t.timestamp() > 0)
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
        let ts = DateTime::parse_from_rfc3339(ts).ok()?;
        Some((ts.with_timezone(&Utc), &raw[space + 1..]))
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
            lines[0].ts.unwrap().to_rfc3339(),
            "2026-12-12T10:00:00.123456789+00:00"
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
        assert_eq!(info.created_at, DateTime::UNIX_EPOCH);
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
            actor: Actor { id: id.into() },
        };
        assert_eq!(decoder.next(), Some(event("container", "die", "4f1c")));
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
    /// container that logs a line a second; it is restarted. Passes without it
    /// (the CI runs the ignored tests for the database ones).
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
